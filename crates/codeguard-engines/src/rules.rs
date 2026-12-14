use codeguard_domain::config::{CodeguardConfig, RuleDefinition};
use codeguard_domain::models::{Category, Issue, ScannedFile, Severity};
use codeguard_domain::util::{build_globset, fingerprint, truncate_str};
use globset::GlobSet;
use regex::Regex;

pub struct CompiledRule {
    pub def: RuleDefinition,
    pub regex: Regex,
    pub not_regex: Option<Regex>,
    pub include: Option<GlobSet>,
    pub exclude: Option<GlobSet>,
}

/// Build built-in security, anti-bypass, and anti-test-gaming rules from config (pure in-memory).
pub fn builtin_rule_defs(cfg: &CodeguardConfig) -> Vec<RuleDefinition> {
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

    defs
}

/// Compile built-in + custom YAML rules into ready-to-scan regex/glob matchers.
pub fn compile_rules(cfg: &CodeguardConfig, custom_defs: Vec<RuleDefinition>) -> Vec<CompiledRule> {
    let mut defs = builtin_rule_defs(cfg);
    defs.extend(custom_defs);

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
    compiled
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

pub fn contains_test_gaming_directive(s: &str) -> bool {
    let Ok(re) = regex::Regex::new(
        r"(\b(it|test|describe|suite)\.(skip|only)\s*\(|\b(xit|xtest|xdescribe)\s*\(|\[(Fact|Theory)\s*\([^)]*Skip\s*=|\[Ignore(\s*\(|\])|@(pytest\.mark|unittest)\.skip\b|\bt\.Skip(f|Now)?\s*\(|#\[ignore\b|markTestSkipped\s*\()",
    ) else {
        return false;
    };
    s.lines().any(|line| {
        let t = line.trim();
        !t.starts_with("//") && !t.starts_with('#') && re.is_match(line)
    })
}

pub fn has_disallowed_bypass_line(text: &str, allow_re: Option<&regex::Regex>) -> bool {
    text.lines().any(|line| {
        if !contains_bypass_directive(line) {
            return false;
        }
        if let Some(re) = allow_re {
            if re.is_match(line) {
                return false;
            }
        }
        true
    })
}

pub fn contains_bypass_directive(s: &str) -> bool {
    let patterns = [
        "eslint-disable",
        "@ts-ignore",
        "@ts-nocheck",
        "#pragma warning disable",
        "codeguard-ignore",
    ];
    patterns.iter().any(|p| s.contains(p))
}

