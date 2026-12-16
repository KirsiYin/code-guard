use crate::ast::extract_outline_with_parsed;
use crate::parser::ParsedFile;
use codeguard_domain::config::{FileNamingRule, NamingConfig, SymbolNamingRule};
use codeguard_domain::models::{Category, Issue, ScannedFile};
use codeguard_domain::util::{build_globset, fingerprint};
use regex::Regex;
use std::path::Path;

/// Return all file naming rules matching `rel_path`.
pub fn matching_file_naming_rules<'a>(
    rel_path: &str,
    cfg: &'a NamingConfig,
) -> Vec<&'a FileNamingRule> {
    cfg.file_rules
        .iter()
        .filter(|r| {
            let Some(inc) = build_globset(&r.paths) else {
                return false;
            };
            if !inc.is_match(rel_path) {
                return false;
            }
            if let Some(exc) = build_globset(&r.exclude_paths) {
                if exc.is_match(rel_path) {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Return all symbol naming rules matching `(rel_path, lang)`.
pub fn matching_symbol_naming_rules<'a>(
    rel_path: &str,
    lang: &str,
    cfg: &'a NamingConfig,
) -> Vec<&'a SymbolNamingRule> {
    cfg.symbol_rules
        .iter()
        .filter(|r| {
            let lang_ok = r
                .languages
                .iter()
                .any(|l| l == "*" || l.eq_ignore_ascii_case(lang));
            if !lang_ok {
                return false;
            }
            if !r.include_paths.is_empty() {
                let Some(inc) = build_globset(&r.include_paths) else {
                    return false;
                };
                if !inc.is_match(rel_path) {
                    return false;
                }
            }
            if let Some(exc) = build_globset(&r.exclude_paths) {
                if exc.is_match(rel_path) {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Check file name conventions for a single relative path.
pub fn check_file_name(rel_path: &str, workspace: &str, cfg: &NamingConfig) -> Vec<Issue> {
    if cfg.file_rules.is_empty() {
        return Vec::new();
    }
    let Some(file_name) = Path::new(rel_path).file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };

    let matched = matching_file_naming_rules(rel_path, cfg);
    let mut issues = Vec::new();

    for rule in matched {
        let Ok(re) = Regex::new(&rule.pattern) else {
            continue;
        };
        if !re.is_match(file_name) {
            let fp = fingerprint(&rule.id, rel_path, file_name);
            issues.push(Issue {
                id: format!("{}:{}:1", rule.id, rel_path),
                rule_id: rule.id.clone(),
                category: Category::Convention,
                severity: rule.severity,
                workspace: workspace.to_string(),
                file: rel_path.to_string(),
                line: 1,
                message: format!("{} (file: `{}`)", rule.message, file_name),
                snippet: Some(file_name.to_string()),
                reuse_hint: rule.reuse_hint.clone().or_else(|| {
                    Some(format!(
                        "Rename file to match pattern `{}`.",
                        rule.pattern
                    ))
                }),
                fingerprint: fp,
                in_baseline: false,
            });
        }
    }

    issues
}

/// Check AST symbol naming conventions inside a single source file.
pub fn check_file_symbol_naming(file: &ScannedFile, cfg: &NamingConfig) -> Vec<Issue> {
    if cfg.symbol_rules.is_empty()
        || matching_symbol_naming_rules(&file.rel_path, file.lang, cfg).is_empty()
    {
        return Vec::new();
    }
    let parsed = ParsedFile::parse(file);
    check_file_symbol_naming_with_parsed(file, &parsed, cfg)
}

pub fn check_file_symbol_naming_with_parsed(
    file: &ScannedFile,
    parsed: &ParsedFile<'_>,
    cfg: &NamingConfig,
) -> Vec<Issue> {
    if cfg.symbol_rules.is_empty() {
        return Vec::new();
    }

    let matched = matching_symbol_naming_rules(&file.rel_path, file.lang, cfg);
    if matched.is_empty() {
        return Vec::new();
    }

    let compiled: Vec<(&SymbolNamingRule, Regex)> = matched
        .into_iter()
        .filter_map(|r| Regex::new(&r.pattern).ok().map(|re| (r, re)))
        .collect();
    if compiled.is_empty() {
        return Vec::new();
    }

    let outline = extract_outline_with_parsed(parsed);
    let mut issues = Vec::new();

    for entry in outline {
        // Skip constructors and impl blocks unless explicitly targeted by kind
        let is_implicit_skip = matches!(entry.kind.as_str(), "ctor" | "impl");

        for (rule, re) in &compiled {
            let kind_ok = if is_implicit_skip {
                rule.kinds
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(&entry.kind))
            } else {
                rule.kinds
                    .iter()
                    .any(|k| k == "*" || k.eq_ignore_ascii_case(&entry.kind))
            };
            if !kind_ok {
                continue;
            }
            if rule.ignore_names.iter().any(|ig| ig == &entry.name) {
                continue;
            }
            if !re.is_match(&entry.name) {
                let key = format!("{}:{}", entry.kind, entry.name);
                let fp = fingerprint(&rule.id, &file.rel_path, &key);
                issues.push(Issue {
                    id: format!("{}:{}:{}", rule.id, file.rel_path, entry.start_line),
                    rule_id: rule.id.clone(),
                    category: Category::Convention,
                    severity: rule.severity,
                    workspace: file.workspace.clone(),
                    file: file.rel_path.clone(),
                    line: entry.start_line,
                    message: format!(
                        "{} (found {} `{}`)",
                        rule.message, entry.kind, entry.name
                    ),
                    snippet: Some(entry.signature.clone()),
                    reuse_hint: rule.reuse_hint.clone().or_else(|| {
                        Some(format!(
                            "Rename {} `{}` to match `{}`.",
                            entry.kind, entry.name, rule.pattern
                        ))
                    }),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }
    }

    issues
}

/// Check both file naming and AST symbol naming for a single source file.
pub fn check_file_naming(file: &ScannedFile, cfg: &NamingConfig) -> Vec<Issue> {
    if cfg.is_empty() {
        return Vec::new();
    }
    let mut issues = check_file_name(&file.rel_path, &file.workspace, cfg);
    issues.extend(check_file_symbol_naming(file, cfg));
    issues
}

pub fn check_file_naming_with_parsed(
    file: &ScannedFile,
    parsed: &ParsedFile<'_>,
    cfg: &NamingConfig,
) -> Vec<Issue> {
    if cfg.is_empty() {
        return Vec::new();
    }
    let mut issues = check_file_name(&file.rel_path, &file.workspace, cfg);
    issues.extend(check_file_symbol_naming_with_parsed(file, parsed, cfg));
    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeguard_domain::models::Severity;

    #[test]
    fn enforces_file_and_ast_symbol_naming_rules() {
        let cfg = NamingConfig {
            file_rules: vec![
                FileNamingRule {
                    id: "naming.vue-view".into(),
                    paths: vec!["**/views/**/*.vue".into()],
                    exclude_paths: vec![],
                    pattern: r"^[A-Z][a-zA-Z0-9]*View\.vue$".into(),
                    message: "Vue View must be PascalCase ending with View.vue.".into(),
                    reuse_hint: None,
                    severity: Severity::Error,
                },
                FileNamingRule {
                    id: "naming.composable".into(),
                    paths: vec!["**/composables/**/*.ts".into()],
                    exclude_paths: vec!["**/index.ts".into()],
                    pattern: r"^use[A-Z][a-zA-Z0-9]*\.ts$".into(),
                    message: "Composable must start with use*.".into(),
                    reuse_hint: None,
                    severity: Severity::Error,
                },
            ],
            symbol_rules: vec![
                SymbolNamingRule {
                    id: "naming.cs-interface".into(),
                    languages: vec!["cs".into()],
                    kinds: vec!["interface".into()],
                    include_paths: vec![],
                    exclude_paths: vec![],
                    pattern: r"^I[A-Z][a-zA-Z0-9]*$".into(),
                    ignore_names: vec![],
                    message: "C# interface must start with I.".into(),
                    reuse_hint: None,
                    severity: Severity::Error,
                },
                SymbolNamingRule {
                    id: "naming.ts-types".into(),
                    languages: vec!["ts".into(), "vue".into()],
                    kinds: vec!["interface".into(), "type".into(), "class".into()],
                    include_paths: vec![],
                    exclude_paths: vec![],
                    pattern: r"^[A-Z][a-zA-Z0-9]*$".into(),
                    ignore_names: vec![],
                    message: "TS type/interface/class must use PascalCase.".into(),
                    reuse_hint: None,
                    severity: Severity::Error,
                },
            ],
        };

        // 1. Bad Vue view file name + bad TS interface inside <script>
        let bad_vue = ScannedFile {
            workspace: "fe".into(),
            rel_path: "src/views/order_list.vue".into(),
            lang: "vue",
            content: "<template><div/></template>\n<script setup lang=\"ts\">\ninterface orderItem { id: number }\ninterface GoodItem { id: number }\n</script>\n".into(),
        };
        let issues = check_file_naming(&bad_vue, &cfg);
        assert_eq!(issues.len(), 2);
        assert!(issues.iter().any(|i| i.rule_id == "naming.vue-view"));
        let sym = issues
            .iter()
            .find(|i| i.rule_id == "naming.ts-types")
            .unwrap();
        assert_eq!(sym.line, 3);

        // 2. Excluded composable index.ts passes
        let idx_ts = ScannedFile {
            workspace: "fe".into(),
            rel_path: "src/composables/index.ts".into(),
            lang: "ts",
            content: "export const ok = 1;\n".into(),
        };
        assert!(check_file_naming(&idx_ts, &cfg).is_empty());

        // 3. C# interface missing I prefix caught via AST; good one passes
        let cs = ScannedFile {
            workspace: "be".into(),
            rel_path: "src/Domain/OrderService.cs".into(),
            lang: "cs",
            content: "public interface OrderRepo {}\npublic interface IOrderService {}\n".into(),
        };
        let cs_issues = check_file_naming(&cs, &cfg);
        assert_eq!(cs_issues.len(), 1);
        assert_eq!(cs_issues[0].rule_id, "naming.cs-interface");
        assert_eq!(cs_issues[0].line, 1);
    }
}
