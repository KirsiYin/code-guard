use crate::ast::language_for_file;
use crate::config::{ArchitectureConfig, ArchitectureRule, CodeguardConfig, TemplateRule};
use crate::models::{Category, Issue};
use crate::scanner::{build_globset, fingerprint, truncate_str, ScannedFile};
use rayon::prelude::*;
use regex::Regex;
use tree_sitter::{Language, Node, Parser};

/// Return all template blueprints matching a relative file path (respecting `exclude_paths`).
pub fn matching_templates<'a>(rel_path: &str, templates: &'a [TemplateRule]) -> Vec<&'a TemplateRule> {
    templates
        .iter()
        .filter(|t| path_matches_globs(rel_path, &t.match_paths, &t.exclude_paths))
        .collect()
}

/// Return all architecture boundary rules matching a relative file path.
pub fn matching_arch_rules<'a>(
    rel_path: &str,
    arch: &'a ArchitectureConfig,
) -> Vec<&'a ArchitectureRule> {
    arch.rules
        .iter()
        .filter(|r| path_matches_globs(rel_path, &r.from, &r.exclude_paths))
        .collect()
}

fn path_matches_globs(rel_path: &str, include: &[String], exclude: &[String]) -> bool {
    let Some(inc) = build_globset(include) else {
        return false;
    };
    if !inc.is_match(rel_path) {
        return false;
    }
    if let Some(exc) = build_globset(exclude) {
        if exc.is_match(rel_path) {
            return false;
        }
    }
    true
}

/// Check a single file against all matching Template Blueprints.
pub fn check_file_templates(file: &ScannedFile, templates: &[TemplateRule]) -> Vec<Issue> {
    if templates.is_empty() {
        return Vec::new();
    }

    let matched = matching_templates(&file.rel_path, templates);
    if matched.is_empty() {
        return Vec::new();
    }

    let mut issues = Vec::new();
    let line_count = file.content.lines().count();

    for tpl in matched {
        let golden_hint = tpl
            .golden_file
            .as_ref()
            .map(|g| format!("Follow canonical template `{}`.", g));

        // 1. Max lines check
        if let Some(max_lines) = tpl.max_lines {
            if line_count > max_lines {
                let rule_id = format!("template.{}.max-lines", tpl.name);
                let fp = fingerprint(&rule_id, &file.rel_path, &max_lines.to_string());
                issues.push(Issue {
                    id: format!("{}:{}:1", rule_id, file.rel_path),
                    rule_id,
                    category: Category::Convention,
                    severity: tpl.severity,
                    workspace: file.workspace.clone(),
                    file: file.rel_path.clone(),
                    line: 1,
                    message: format!(
                        "File exceeds template `{}` line budget ({} > {} lines).",
                        tpl.name, line_count, max_lines
                    ),
                    snippet: None,
                    reuse_hint: Some(
                        golden_hint
                            .clone()
                            .unwrap_or_else(|| {
                                "Split responsibilities into smaller cohesive modules/helpers."
                                    .to_string()
                            }),
                    ),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }

        // 2. Required patterns (file-level presence check)
        for req in &tpl.required_patterns {
            let Ok(re) = Regex::new(&req.pattern) else {
                continue;
            };
            if !re.is_match(&file.content) {
                let rule_id = format!("template.{}.required", tpl.name);
                let fp = fingerprint(&rule_id, &file.rel_path, &req.pattern);
                let hint = combine_hints(req.reuse_hint.as_deref(), golden_hint.as_deref());
                issues.push(Issue {
                    id: format!("{}:{}:1", rule_id, file.rel_path),
                    rule_id,
                    category: Category::Convention,
                    severity: tpl.severity,
                    workspace: file.workspace.clone(),
                    file: file.rel_path.clone(),
                    line: 1,
                    message: format!("[template:{}] {}", tpl.name, req.message),
                    snippet: None,
                    reuse_hint: hint,
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }

        // 3. Forbidden patterns (line-by-line check, skipping comments)
        for forb in &tpl.forbidden_patterns {
            let Ok(re) = Regex::new(&forb.pattern) else {
                continue;
            };
            let mut in_block_comment = false;
            for (idx, raw_line) in file.content.lines().enumerate() {
                let trimmed = raw_line.trim();
                if in_block_comment {
                    if trimmed.contains("*/") || trimmed.contains("-->") {
                        in_block_comment = false;
                    }
                    continue;
                }
                if trimmed.starts_with("/*") || trimmed.starts_with("<!--") {
                    if !trimmed.contains("*/") && !trimmed.contains("-->") {
                        in_block_comment = true;
                    }
                    continue;
                }
                if trimmed.starts_with("//")
                    || (file.lang == "py" && trimmed.starts_with('#'))
                    || trimmed.starts_with('*')
                {
                    continue;
                }

                if re.is_match(raw_line) {
                    let line_no = idx + 1;
                    let snip = truncate_str(trimmed, 120);
                    let rule_id = format!("template.{}.forbidden", tpl.name);
                    let fp = fingerprint(&rule_id, &file.rel_path, &snip);
                    let hint = combine_hints(forb.reuse_hint.as_deref(), golden_hint.as_deref());
                    issues.push(Issue {
                        id: format!("{}:{}:{}", rule_id, file.rel_path, line_no),
                        rule_id,
                        category: Category::Convention,
                        severity: tpl.severity,
                        workspace: file.workspace.clone(),
                        file: file.rel_path.clone(),
                        line: line_no,
                        message: format!("[template:{}] {}", tpl.name, forb.message),
                        snippet: Some(snip),
                        reuse_hint: hint,
                        fingerprint: fp,
                        in_baseline: false,
                    });
                }
            }
        }
    }

    issues
}

/// Check a single file against all matching Tree-sitter AST Architecture Boundary rules.
pub fn check_file_architecture(file: &ScannedFile, arch: &ArchitectureConfig) -> Vec<Issue> {
    if arch.rules.is_empty() {
        return Vec::new();
    }

    let matched = matching_arch_rules(&file.rel_path, arch);
    if matched.is_empty() {
        return Vec::new();
    }

    let imports = extract_ast_imports(file);
    if imports.is_empty() {
        return Vec::new();
    }

    let mut issues = Vec::new();
    for rule in matched {
        for (line_no, imp_text) in &imports {
            let violated = rule.forbid_imports.iter().find(|forbid| {
                if let Some(pat) = forbid.strip_prefix("re:") {
                    Regex::new(pat).map(|r| r.is_match(imp_text)).unwrap_or(false)
                } else {
                    imp_text.contains(forbid.as_str())
                }
            });

            if let Some(matched_forbid) = violated {
                let snip = truncate_str(imp_text.trim(), 120);
                let fp = fingerprint(&rule.id, &file.rel_path, &snip);
                issues.push(Issue {
                    id: format!("{}:{}:{}", rule.id, file.rel_path, line_no),
                    rule_id: rule.id.clone(),
                    category: Category::Convention,
                    severity: rule.severity,
                    workspace: file.workspace.clone(),
                    file: file.rel_path.clone(),
                    line: *line_no,
                    message: format!("{} (forbidden import: `{}`)", rule.message, matched_forbid),
                    snippet: Some(snip),
                    reuse_hint: rule.reuse_hint.clone().or_else(|| {
                        Some(
                            "Respect layer boundaries — depend on abstractions or move shared types to a lower layer."
                                .to_string(),
                        )
                    }),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }
    }

    issues
}

/// Run Template Blueprint + Architecture Boundary checks across a slice of files in parallel.
pub fn check_all_files_templates_and_arch(
    files: &[ScannedFile],
    cfg: &CodeguardConfig,
) -> Vec<Issue> {
    if cfg.templates.is_empty() && cfg.architecture.rules.is_empty() {
        return Vec::new();
    }

    files
        .par_iter()
        .flat_map(|f| {
            let mut out = check_file_templates(f, &cfg.templates);
            out.extend(check_file_architecture(f, &cfg.architecture));
            out
        })
        .collect()
}

/// Extract real import/using/use statements via Tree-sitter AST (comments and non-import strings excluded).
pub fn extract_ast_imports(file: &ScannedFile) -> Vec<(usize, String)> {
    let mut out = Vec::new();

    if file.lang == "vue" {
        let lines: Vec<&str> = file.content.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("<script") && !t.contains("</script>") {
                let start_line = i + 1;
                let mut j = start_line;
                while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                    j += 1;
                }
                let script_src = lines[start_line..j].join("\n");
                let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
                collect_imports_in_source(&script_src, start_line, lang, "ts", &mut out);
                i = j + 1;
            } else {
                i += 1;
            }
        }
        return out;
    }

    if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        collect_imports_in_source(&file.content, 0, language, file.lang, &mut out);
    }

    out
}

fn collect_imports_in_source(
    source: &str,
    line_offset: usize,
    language: Language,
    lang: &str,
    out: &mut Vec<(usize, String)>,
) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let src = source.as_bytes();
    walk_imports(tree.root_node(), src, line_offset, lang, out);
}

fn walk_imports(
    node: Node,
    src: &[u8],
    line_offset: usize,
    lang: &str,
    out: &mut Vec<(usize, String)>,
) {
    let kind = node.kind();
    let line = node.start_position().row + 1 + line_offset;

    let is_import_node = match lang {
        "ts" | "js" => match kind {
            "import_statement" => true,
            "export_statement" => node.child_by_field_name("source").is_some(),
            "call_expression" => node
                .child_by_field_name("function")
                .and_then(|f| f.utf8_text(src).ok())
                .map(|fn_name| fn_name == "require" || fn_name == "import")
                .unwrap_or(false),
            _ => false,
        },
        "cs" => kind == "using_directive",
        "py" => matches!(kind, "import_statement" | "import_from_statement"),
        "go" => kind == "import_spec",
        "php" => kind == "namespace_use_declaration",
        "rs" => kind == "use_declaration",
        _ => false,
    };

    if is_import_node {
        if let Ok(text) = node.utf8_text(src) {
            let collapsed = text
                .lines()
                .map(|l| l.trim())
                .collect::<Vec<_>>()
                .join(" ");
            if !collapsed.is_empty() {
                out.push((line, collapsed));
            }
        }
        return;
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if !ch.kind().contains("comment") {
            walk_imports(ch, src, line_offset, lang, out);
        }
    }
}

fn combine_hints(primary: Option<&str>, secondary: Option<&str>) -> Option<String> {
    match (primary, secondary) {
        (Some(a), Some(b)) => Some(format!("{} {}", a, b)),
        (Some(a), None) => Some(a.to_string()),
        (None, Some(b)) => Some(b.to_string()),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ArchitectureRule, TemplatePattern};
    use crate::models::Severity;

    fn sample_file(rel_path: &str, lang: &'static str, content: &str) -> ScannedFile {
        ScannedFile {
            workspace: "test".into(),
            rel_path: rel_path.into(),
            lang,
            content: content.into(),
        }
    }

    #[test]
    fn template_enforces_required_forbidden_and_max_lines() {
        let tpl = TemplateRule {
            name: "api-controller".into(),
            description: Some("REST Controller blueprint".into()),
            match_paths: vec!["**/Controllers/**/*Controller.cs".into()],
            exclude_paths: vec!["**/HealthController.cs".into()],
            golden_file: Some("src/Api/Controllers/AuthController.cs".into()),
            max_lines: Some(5),
            severity: Severity::Error,
            required_patterns: vec![TemplatePattern {
                pattern: r"\[ApiController\]".into(),
                message: "Controller requires [ApiController].".into(),
                reuse_hint: None,
            }],
            forbidden_patterns: vec![TemplatePattern {
                pattern: r"\bAppDbContext\b".into(),
                message: "Do not inject AppDbContext in Controller.".into(),
                reuse_hint: Some("Inject an application service instead.".into()),
            }],
        };

        let bad = sample_file(
            "src/Api/Controllers/OrdersController.cs",
            "cs",
            "public class OrdersController\n{\n    // AppDbContext in comment should be ignored\n    private readonly AppDbContext _db;\n    public void Get() {}\n}\n",
        );
        let issues = check_file_templates(&bad, &[tpl.clone()]);
        assert_eq!(issues.len(), 3);
        assert!(issues.iter().any(|i| i.rule_id == "template.api-controller.max-lines"));
        assert!(issues.iter().any(|i| i.rule_id == "template.api-controller.required"));
        let forb = issues
            .iter()
            .find(|i| i.rule_id == "template.api-controller.forbidden")
            .unwrap();
        assert_eq!(forb.line, 4);
        assert!(forb
            .reuse_hint
            .as_deref()
            .unwrap_or("")
            .contains("AuthController.cs"));

        // Excluded file should produce zero issues
        let excluded = sample_file("src/Api/Controllers/HealthController.cs", "cs", "class HealthController {}");
        assert!(check_file_templates(&excluded, &[tpl]).is_empty());
    }

    #[test]
    fn architecture_blocks_forbidden_ast_imports_only_not_comments_or_strings() {
        let arch = ArchitectureConfig {
            rules: vec![
                ArchitectureRule {
                    id: "arch.atoms-pure".into(),
                    from: vec!["**/components/atoms/**".into()],
                    exclude_paths: vec![],
                    forbid_imports: vec!["@/stores".into(), "/organisms/".into()],
                    message: "Atom components must remain pure.".into(),
                    reuse_hint: None,
                    severity: Severity::Error,
                },
                ArchitectureRule {
                    id: "arch.domain-no-ef".into(),
                    from: vec!["**/Domain/**".into()],
                    exclude_paths: vec![],
                    forbid_imports: vec!["Microsoft.EntityFrameworkCore".into()],
                    message: "Domain cannot depend on EF Core.".into(),
                    reuse_hint: None,
                    severity: Severity::Error,
                },
            ],
        };

        let vue_atom = sample_file(
            "frontend/src/components/atoms/AButton.vue",
            "vue",
            r#"<template><button>OK</button></template>
<script setup lang="ts">
// import { useAuth } from '@/stores/auth' -> comment must NOT trigger
const doc = "@/stores/auth"; // plain string literal must NOT trigger
import { useOrderStore } from '@/stores/order'
</script>
"#,
        );
        let vue_issues = check_file_architecture(&vue_atom, &arch);
        assert_eq!(vue_issues.len(), 1);
        assert_eq!(vue_issues[0].rule_id, "arch.atoms-pure");
        assert_eq!(vue_issues[0].line, 5);

        let cs_domain = sample_file(
            "backend/src/Domain/Order.cs",
            "cs",
            "// using Microsoft.EntityFrameworkCore;\nusing System;\nusing Microsoft.EntityFrameworkCore;\npublic class Order {}\n",
        );
        let cs_issues = check_file_architecture(&cs_domain, &arch);
        assert_eq!(cs_issues.len(), 1);
        assert_eq!(cs_issues[0].rule_id, "arch.domain-no-ef");
        assert_eq!(cs_issues[0].line, 3);
    }
}
