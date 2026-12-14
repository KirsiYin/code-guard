use crate::config::{is_source_file, lang_from_path, CodeguardConfig, RuleDefinition, RulePack, WorkspaceConfig};
use crate::models::{Category, Issue, Severity};
use anyhow::Result;
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use rayon::prelude::*;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub workspace: String,
    pub rel_path: String,
    pub lang: &'static str,
    pub content: String,
}

pub struct CompiledRule {
    pub def: RuleDefinition,
    pub regex: Regex,
    pub not_regex: Option<Regex>,
    pub include: Option<GlobSet>,
    pub exclude: Option<GlobSet>,
}

pub fn build_globset(patterns: &[String]) -> Option<GlobSet> {
    if patterns.is_empty() {
        return None;
    }
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        if let Ok(g) = Glob::new(p) {
            b.add(g);
        }
    }
    b.build().ok()
}

pub fn fingerprint(rule_id: &str, rel_path: &str, normalized_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"|");
    hasher.update(normalized_key.trim().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

pub fn collect_workspace_files(root: &Path, ws: &WorkspaceConfig) -> Vec<ScannedFile> {
    let ws_root = if ws.root == "." {
        root.to_path_buf()
    } else {
        root.join(&ws.root)
    };
    if !ws_root.exists() {
        return Vec::new();
    }

    let ignore_set = build_globset(&ws.ignore_paths);
    let mut paths = Vec::new();

    let walker = WalkBuilder::new(&ws_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .build();

    for entry in walker.flatten() {
        let p = entry.path();
        if !p.is_file() || !is_source_file(p) {
            continue;
        }
        // Skip common build/vendor/git directories even if not in .gitignore
        let rel_ws = p
            .strip_prefix(&ws_root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");

        if rel_ws.contains("node_modules/")
            || rel_ws.contains("/bin/")
            || rel_ws.contains("/obj/")
            || rel_ws.starts_with("bin/")
            || rel_ws.starts_with("obj/")
            || rel_ws.contains("/dist/")
            || rel_ws.starts_with("dist/")
            || rel_ws.contains("/target/")
            || rel_ws.starts_with(".git/")
            || rel_ws.contains("/.git/")
        {
            continue;
        }

        if let Some(ref ig) = ignore_set {
            if ig.is_match(&rel_ws) {
                continue;
            }
        }
        paths.push(p.to_path_buf());
    }

    paths
        .par_iter()
        .filter_map(|p| {
            // Skip huge generated files (> 512 KB)
            let meta = fs::metadata(p).ok()?;
            if meta.len() > 512 * 1024 {
                return None;
            }
            let content = fs::read_to_string(p).ok()?;
            let rel_path = p
                .strip_prefix(root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/");
            Some(ScannedFile {
                workspace: ws.name.clone(),
                rel_path,
                lang: lang_from_path(p),
                content,
            })
        })
        .collect()
}

pub fn collect_all_files(root: &Path, cfg: &CodeguardConfig) -> Vec<ScannedFile> {
    let mut all = Vec::new();
    for ws in &cfg.workspaces {
        all.extend(collect_workspace_files(root, ws));
    }
    all
}

pub fn load_compiled_rules(root: &Path, cfg: &CodeguardConfig) -> Result<Vec<CompiledRule>> {
    let mut defs = Vec::new();

    if cfg.rules.enable_anti_bypass {
        let mut excl = vec![
            "**/*.spec.*".into(),
            "**/*.test.*".into(),
            "**/tests/**".into(),
            "**/Tests/**".into(),
        ];
        excl.extend(cfg.rules.bypass_exclude_paths.clone());

        defs.push(RuleDefinition {
            id: "builtin.anti-lint-bypass".into(),
            severity: Severity::Error,
            category: Category::Bypass,
            languages: vec!["*".into()],
            include_paths: vec![],
            exclude_paths: excl,
            pattern: r"(eslint-disable|@ts-ignore|@ts-nocheck|@ts-expect-error|#pragma\s+warning\s+disable|//\s*nolint|#\s*noqa|//\s*codeguard-ignore)".into(),
            not_pattern: cfg.rules.bypass_allow_pattern.clone(),
            vue_section: None,
            message: "Do not suppress lint/type/analyzer warnings inline — fix the root cause instead.".into(),
            reuse_hint: Some("Fix the violation directly rather than disabling the rule.".into()),
        });
    }

    if cfg.rules.enable_anti_test_gaming {
        defs.push(RuleDefinition {
            id: "builtin.anti-test-gaming".into(),
            severity: Severity::Error,
            category: Category::Bypass,
            languages: vec!["*".into()],
            include_paths: vec![
                "**/*.spec.*".into(),
                "**/*.test.*".into(),
                "**/__tests__/**".into(),
                "**/tests/**".into(),
                "**/Tests/**".into(),
                "**/*Tests.cs".into(),
                "**/*Test.cs".into(),
                "**/*_test.py".into(),
                "**/*_test.go".into(),
                "**/*_test.rs".into(),
            ],
            exclude_paths: vec![],
            pattern: r"(\b(it|test|describe|suite)\.(skip|only)\s*\(|\b(xit|xtest|xdescribe)\s*\(|\[(Fact|Theory)\s*\([^)]*Skip\s*=|\[Ignore(\s*\(|\])|@(pytest\.mark|unittest)\.skip\b|\bt\.Skip(f|Now)?\s*\(|#\[ignore\b|markTestSkipped\s*\()".into(),
            not_pattern: None,
            vue_section: None,
            message: "Do not skip, ignore, or narrow tests (.skip/.only/Skip=/#[ignore]) to make CI pass.".into(),
            reuse_hint: Some("Fix the failing code or update the test assertion instead of disabling the test.".into()),
        });
    }

    if cfg.rules.enable_builtin_secrets {
        defs.push(RuleDefinition {
            id: "builtin.hardcoded-secret".into(),
            severity: Severity::Error,
            category: Category::Security,
            languages: vec!["*".into()],
            include_paths: vec![],
            exclude_paths: vec![
                "**/*.spec.*".into(),
                "**/*.test.*".into(),
                "**/tests/**".into(),
                "**/Tests/**".into(),
                "**/Fixtures/**".into(),
            ],
            pattern: r#"(?i)(api[_-]?key|secret[_-]?key|jwt[_-]?secret|private[_-]?key|access[_-]?token)\s*[:=]\s*["'][A-Za-z0-9_\-/+=]{16,}["']"#.into(),
            not_pattern: Some(r"(?i)(example|placeholder|dummy|changeme|your[_-]|xxx|test)".into()),
            vue_section: None,
            message: "Possible hardcoded secret or API key detected.".into(),
            reuse_hint: Some("Load secrets from environment variables / IConfiguration / import.meta.env.".into()),
        });
    }

    let rules_dir = root.join(&cfg.rules.custom_dir);
    if rules_dir.is_dir() {
        let mut rule_files: Vec<PathBuf> = fs::read_dir(&rules_dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("yml") | Some("yaml")
                )
            })
            .collect();
        rule_files.sort();

        for rf in rule_files {
            if let Ok(text) = fs::read_to_string(&rf) {
                if let Ok(pack) = serde_yaml::from_str::<RulePack>(&text) {
                    defs.extend(pack.rules);
                }
            }
        }
    }

    let mut compiled = Vec::new();
    for def in defs {
        if let Ok(regex) = Regex::new(&def.pattern) {
            let not_regex = def
                .not_pattern
                .as_ref()
                .and_then(|p| Regex::new(p).ok());
            let include = build_globset(&def.include_paths);
            let exclude = build_globset(&def.exclude_paths);
            compiled.push(CompiledRule {
                def,
                regex,
                not_regex,
                include,
                exclude,
            });
        }
    }

    Ok(compiled)
}

pub fn scan_files(files: &[ScannedFile], rules: &[CompiledRule]) -> Vec<Issue> {
    files
        .par_iter()
        .flat_map(|f| scan_single_file(f, rules))
        .collect()
}

pub fn scan_single_file(file: &ScannedFile, rules: &[CompiledRule]) -> Vec<Issue> {
    let mut issues = Vec::new();

    // Precompute Vue SFC section per line if needed
    let vue_sections = if file.lang == "vue" {
        Some(compute_vue_sections(&file.content))
    } else {
        None
    };

    for rule in rules {
        if !rule_applies_to_file(rule, file) {
            continue;
        }

        let is_bypass_rule = rule.def.category == Category::Bypass;
        let mut in_block_comment = false;

        for (idx, raw_line) in file.content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();

            if !is_bypass_rule {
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
                    || trimmed.starts_with('#')
                    || trimmed.starts_with('*')
                {
                    continue;
                }
            }

            if let (Some(ref req_sec), Some(ref sections)) = (&rule.def.vue_section, &vue_sections)
            {
                if sections.get(idx).map(|s| s.as_str()) != Some(req_sec.as_str()) {
                    continue;
                }
            }

            let line_to_check = if is_bypass_rule {
                raw_line
            } else {
                strip_trailing_line_comment(raw_line)
            };

            if !rule.regex.is_match(line_to_check) {
                continue;
            }
            if let Some(ref nr) = rule.not_regex {
                if nr.is_match(line_to_check) {
                    continue;
                }
            }

            let snippet = truncate_str(trimmed, 120);
            let fp = fingerprint(&rule.def.id, &file.rel_path, &snippet);
            issues.push(Issue {
                id: format!("{}:{}:{}", rule.def.id, file.rel_path, line_no),
                rule_id: rule.def.id.clone(),
                category: rule.def.category,
                severity: rule.def.severity,
                workspace: file.workspace.clone(),
                file: file.rel_path.clone(),
                line: line_no,
                message: rule.def.message.clone(),
                snippet: Some(snippet),
                reuse_hint: rule.def.reuse_hint.clone(),
                fingerprint: fp,
                in_baseline: false,
            });
        }
    }

    issues
}

fn rule_applies_to_file(rule: &CompiledRule, file: &ScannedFile) -> bool {
    let lang_ok = rule
        .def
        .languages
        .iter()
        .any(|l| l == "*" || l == file.lang);
    if !lang_ok {
        return false;
    }
    if let Some(ref inc) = rule.include {
        if !inc.is_match(&file.rel_path) {
            return false;
        }
    }
    if let Some(ref exc) = rule.exclude {
        if exc.is_match(&file.rel_path) {
            return false;
        }
    }
    true
}

fn compute_vue_sections(content: &str) -> Vec<String> {
    let mut current = "none".to_string();
    let mut out = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with("<template") {
            current = "template".to_string();
        } else if t.starts_with("<script") {
            current = "script".to_string();
        } else if t.starts_with("<style") {
            current = "style".to_string();
        }
        out.push(current.clone());
        if t.starts_with("</template>")
            || t.starts_with("</script>")
            || t.starts_with("</style>")
        {
            current = "none".to_string();
        }
    }
    out
}

fn strip_trailing_line_comment(line: &str) -> &str {
    // Keep URLs like http:// or https:// intact while removing trailing // comments
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_double && !in_backtick {
            in_single = !in_single;
        } else if b == b'"' && !in_single && !in_backtick {
            in_double = !in_double;
        } else if b == b'`' && !in_single && !in_double {
            in_backtick = !in_backtick;
        } else if !in_single && !in_double && !in_backtick {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                return &line[..i];
            }
        }
        i += 1;
    }
    line
}

pub fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}...", taken)
    } else {
        taken
    }
}
