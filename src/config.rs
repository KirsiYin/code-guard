use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeguardConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_mode")]
    pub mode: String, // "ratchet" | "strict"
    #[serde(default = "default_baseline_path")]
    pub baseline: String,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceConfig>,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub duplicate: DuplicateConfig,
    #[serde(default)]
    pub deadcode: DeadcodeConfig,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub templates: Vec<TemplateRule>,
    #[serde(default, skip_serializing_if = "ArchitectureConfig::is_empty")]
    pub architecture: ArchitectureConfig,
    #[serde(default, skip_serializing_if = "NamingConfig::is_empty")]
    pub naming: NamingConfig,
    #[serde(default)]
    pub complexity: ComplexityConfig,
    #[serde(default)]
    pub constants: ConstantsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstantsConfig {
    /// Defaults to `false` when omitted from legacy `.codeguard.yml` so upgrading the binary
    /// never breaks existing projects; `codeguard init` enables it explicitly for new projects.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub check_known_literals: bool,
    #[serde(default = "default_true")]
    pub check_magic_literals: bool,
    #[serde(default = "default_true")]
    pub check_sql_literals: bool,
    #[serde(default = "default_magic_min_occurrences")]
    pub min_occurrences: usize,
    #[serde(default = "default_error_severity")]
    pub severity: crate::models::Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_values: Vec<String>,
}

impl Default for ConstantsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            check_known_literals: true,
            check_magic_literals: true,
            check_sql_literals: true,
            min_occurrences: default_magic_min_occurrences(),
            severity: default_error_severity(),
            exclude_paths: Vec::new(),
            ignore_values: Vec::new(),
        }
    }
}

impl ConstantsConfig {
    pub fn enabled_default() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

fn default_magic_min_occurrences() -> usize {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplexityConfig {
    /// Defaults to `false` when omitted from legacy `.codeguard.yml` so upgrading the binary
    /// never breaks existing projects; `codeguard init` enables it explicitly for new projects.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_cc")]
    pub max_cc: usize,
    #[serde(default = "default_max_nesting")]
    pub max_nesting: usize,
    #[serde(default = "default_max_fn_lines")]
    pub max_fn_lines: usize,
    #[serde(default = "default_max_params")]
    pub max_params: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    #[serde(default = "default_error_severity")]
    pub severity: crate::models::Severity,
}

impl Default for ComplexityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_cc: default_max_cc(),
            max_nesting: default_max_nesting(),
            max_fn_lines: default_max_fn_lines(),
            max_params: default_max_params(),
            exclude_paths: Vec::new(),
            severity: default_error_severity(),
        }
    }
}

impl ComplexityConfig {
    pub fn enabled_default() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NamingConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_rules: Vec<FileNamingRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_rules: Vec<SymbolNamingRule>,
}

impl NamingConfig {
    pub fn is_empty(&self) -> bool {
        self.file_rules.is_empty() && self.symbol_rules.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileNamingRule {
    pub id: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    pub pattern: String,
    pub message: String,
    #[serde(default)]
    pub reuse_hint: Option<String>,
    #[serde(default = "default_error_severity")]
    pub severity: crate::models::Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolNamingRule {
    pub id: String,
    #[serde(default = "default_all_langs")]
    pub languages: Vec<String>,
    #[serde(default = "default_all_langs")]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    pub pattern: String,
    #[serde(default)]
    pub ignore_names: Vec<String>,
    pub message: String,
    #[serde(default)]
    pub reuse_hint: Option<String>,
    #[serde(default = "default_error_severity")]
    pub severity: crate::models::Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplatePattern {
    pub pattern: String,
    pub message: String,
    #[serde(default)]
    pub reuse_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateRule {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub match_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default)]
    pub golden_file: Option<String>,
    #[serde(default)]
    pub max_lines: Option<usize>,
    #[serde(default = "default_error_severity")]
    pub severity: crate::models::Severity,
    #[serde(default)]
    pub required_patterns: Vec<TemplatePattern>,
    #[serde(default)]
    pub forbidden_patterns: Vec<TemplatePattern>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchitectureConfig {
    #[serde(default)]
    pub rules: Vec<ArchitectureRule>,
}

impl ArchitectureConfig {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchitectureRule {
    pub id: String,
    pub from: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    pub forbid_imports: Vec<String>,
    pub message: String,
    #[serde(default)]
    pub reuse_hint: Option<String>,
    #[serde(default = "default_error_severity")]
    pub severity: crate::models::Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub name: String,
    pub root: String,
    pub stack: String, // "ts-vue" | "ts-react" | "js-ts" | "dotnet" | "python" | "go" | "php" | "rust" | "generic"
    #[serde(default)]
    pub solution: Option<String>,
    #[serde(default)]
    pub golden_examples: BTreeMap<String, String>,
    #[serde(default)]
    pub reuse_roots: Vec<String>,
    #[serde(default)]
    pub standards_docs: Vec<String>,
    #[serde(default)]
    pub extra_checks: Vec<String>,
    #[serde(default)]
    pub ignore_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default = "default_true")]
    pub enable_builtin_secrets: bool,
    #[serde(default = "default_true")]
    pub enable_anti_bypass: bool,
    #[serde(default = "default_true")]
    pub enable_anti_test_gaming: bool,
    /// Optional project-specific exclusions for anti-bypass rule (e.g. EF1002 in Seeders)
    #[serde(default)]
    pub bypass_exclude_paths: Vec<String>,
    /// Optional regex of allowed bypass directives (e.g. `EF1002|EF1003`)
    #[serde(default)]
    pub bypass_allow_pattern: Option<String>,
    #[serde(default = "default_custom_rules_dir")]
    pub custom_dir: String,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            enable_builtin_secrets: true,
            enable_anti_bypass: true,
            enable_anti_test_gaming: true,
            bypass_exclude_paths: vec![],
            bypass_allow_pattern: None,
            custom_dir: default_custom_rules_dir(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_min_lines")]
    pub min_lines: usize,
    #[serde(default = "default_min_tokens")]
    pub min_tokens: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
}

impl Default for DuplicateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_lines: default_min_lines(),
            min_tokens: default_min_tokens(),
            exclude_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadcodeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub check_orphan_files: bool,
    #[serde(default = "default_true")]
    pub check_unused_exports: bool,
    #[serde(default = "default_true")]
    pub check_commented_blocks: bool,
    #[serde(default = "default_commented_min_lines")]
    pub commented_min_lines: usize,
    #[serde(default)]
    pub entrypoints: Vec<String>,
}

impl Default for DeadcodeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_orphan_files: true,
            check_unused_exports: true,
            check_commented_blocks: true,
            commented_min_lines: default_commented_min_lines(),
            entrypoints: default_entrypoints(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleDefinition {
    pub id: String,
    pub severity: crate::models::Severity,
    pub category: crate::models::Category,
    #[serde(default = "default_all_langs")]
    pub languages: Vec<String>,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    pub pattern: String,
    #[serde(default)]
    pub not_pattern: Option<String>,
    #[serde(default)]
    pub vue_section: Option<String>, // "template" | "script" | "style"
    pub message: String,
    #[serde(default)]
    pub reuse_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePack {
    pub rules: Vec<RuleDefinition>,
}

fn default_version() -> u32 {
    1
}
fn default_mode() -> String {
    "ratchet".to_string()
}
fn default_baseline_path() -> String {
    ".codeguard/baseline.json".to_string()
}
fn default_custom_rules_dir() -> String {
    ".codeguard/rules".to_string()
}
fn default_true() -> bool {
    true
}
fn default_min_lines() -> usize {
    8
}
fn default_min_tokens() -> usize {
    35
}
fn default_commented_min_lines() -> usize {
    7
}
fn default_all_langs() -> Vec<String> {
    vec!["*".to_string()]
}
fn default_error_severity() -> crate::models::Severity {
    crate::models::Severity::Error
}
fn default_max_cc() -> usize {
    18
}
fn default_max_nesting() -> usize {
    5
}
fn default_max_fn_lines() -> usize {
    100
}
fn default_max_params() -> usize {
    7
}

pub fn default_entrypoints() -> Vec<String> {
    vec![
        // Universal framework & tooling configs (shared across all JS/TS/Vue/React/Nuxt/Next projects)
        "**/*.config.*".into(),
        "**/*.d.ts".into(),
        "**/main.*".into(),
        "**/App.vue".into(),
        "**/App.tsx".into(),
        "**/App.jsx".into(),
        "**/index.*".into(),
        "**/nuxt.config.*".into(),
        "**/next.config.*".into(),
        "**/vite.config.*".into(),
        "**/vitest.config.*".into(),
        "**/tailwind.config.*".into(),
        "**/postcss.config.*".into(),
        "**/playwright.config.*".into(),
        "**/jest.config.*".into(),
        "**/eslint.config.*".into(),
        // .NET / C# entrypoints & DI
        "**/Program.cs".into(),
        "**/Startup.cs".into(),
        "**/*Controller.cs".into(),
        "**/*Controllers.cs".into(),
        "**/*Endpoints.cs".into(),
        "**/*Migration*.cs".into(),
        "**/DependencyInjection.cs".into(),
        "**/GlobalUsings.cs".into(),
        // Python / Go / PHP entrypoints
        "**/manage.py".into(),
        "**/wsgi.py".into(),
        "**/asgi.py".into(),
        "**/conftest.py".into(),
        "**/artisan".into(),
        // Routing, views, pages & test suites
        "**/*.routes.*".into(),
        "**/router/**".into(),
        "**/views/**".into(),
        "**/pages/**".into(),
        "**/app/**/page.*".into(),
        "**/app/**/layout.*".into(),
        "**/*.spec.*".into(),
        "**/*.test.*".into(),
        "**/*.stories.*".into(),
        "**/__tests__/**".into(),
        "**/tests/**".into(),
        "**/Tests/**".into(),
    ]
}

pub fn default_protected_paths() -> Vec<String> {
    vec![
        ".codeguard.yml".into(),
        ".codeguard/baseline.json".into(),
        ".codeguard/rules/**".into(),
        ".cursor/hooks.json".into(),
        ".claude/settings.json".into(),
        ".githooks/**".into(),
        "**/eslint.config.*".into(),
        "**/.eslintrc*".into(),
        "**/.editorconfig".into(),
    ]
}

impl CodeguardConfig {
    pub fn load_or_detect(root: &Path) -> Result<Self> {
        let cfg_path = root.join(".codeguard.yml");
        if cfg_path.exists() {
            let content = fs::read_to_string(&cfg_path)
                .with_context(|| format!("Failed to read {}", cfg_path.display()))?;
            let mut cfg: CodeguardConfig = serde_yaml::from_str(&content)
                .with_context(|| format!("Failed to parse {}", cfg_path.display()))?;
            if cfg.protected_paths.is_empty() {
                cfg.protected_paths = default_protected_paths();
            }
            if cfg.deadcode.entrypoints.is_empty() {
                cfg.deadcode.entrypoints = default_entrypoints();
            }
            return Ok(cfg);
        }
        Ok(Self::auto_detect(root))
    }

    pub fn auto_detect(root: &Path) -> Self {
        let mut workspaces = Vec::new();

        // Candidate roots: current dir, app/*, frontend, backend, web, api, server, client, packages/*
        let mut candidates: Vec<PathBuf> = vec![root.to_path_buf()];
        for sub in ["app", "packages", "services", "apps"] {
            let dir = root.join(sub);
            if dir.is_dir() {
                if let Ok(entries) = fs::read_dir(&dir) {
                    for e in entries.flatten() {
                        if e.path().is_dir() {
                            candidates.push(e.path());
                        }
                    }
                }
            }
        }
        for sub in ["frontend", "backend", "web", "api", "client", "server"] {
            let dir = root.join(sub);
            if dir.is_dir() && !candidates.contains(&dir) {
                candidates.push(dir);
            }
        }

        for cand in candidates {
            let rel = cand
                .strip_prefix(root)
                .map(|p| {
                    let s = p.to_string_lossy().replace('\\', "/");
                    if s.is_empty() {
                        ".".to_string()
                    } else {
                        s
                    }
                })
                .unwrap_or_else(|_| ".".to_string());

            if let Some(ws) = detect_workspace(&cand, &rel) {
                // Avoid adding root "." if child workspaces already detected
                if rel != "." {
                    workspaces.push(ws);
                } else if workspaces.is_empty() {
                    workspaces.push(ws);
                }
            }
        }

        // Remove "." if we detected dedicated sub-workspaces
        if workspaces.len() > 1 {
            workspaces.retain(|w| w.root != ".");
        }

        if workspaces.is_empty() {
            workspaces.push(WorkspaceConfig {
                name: "default".into(),
                root: ".".into(),
                stack: "generic".into(),
                solution: None,
                golden_examples: BTreeMap::new(),
                reuse_roots: vec!["src".into()],
                standards_docs: vec![],
                extra_checks: vec![],
                ignore_paths: vec![],
            });
        }

        let naming = default_naming_for_workspaces(&workspaces);

        Self {
            version: 1,
            mode: "ratchet".into(),
            baseline: default_baseline_path(),
            workspaces,
            rules: RulesConfig::default(),
            duplicate: DuplicateConfig::default(),
            deadcode: DeadcodeConfig::default(),
            protected_paths: default_protected_paths(),
            templates: Vec::new(),
            architecture: ArchitectureConfig::default(),
            naming,
            complexity: ComplexityConfig::enabled_default(),
            constants: ConstantsConfig::enabled_default(),
        }
    }
}

fn default_naming_for_workspaces(workspaces: &[WorkspaceConfig]) -> NamingConfig {
    let mut symbol_rules = Vec::new();
    let has_dotnet = workspaces.iter().any(|w| w.stack == "dotnet");
    let has_js_ts = workspaces
        .iter()
        .any(|w| matches!(w.stack.as_str(), "ts-vue" | "ts-react" | "js-ts"));
    let has_py = workspaces.iter().any(|w| w.stack == "python");
    let has_rust = workspaces.iter().any(|w| w.stack == "rust");

    if has_dotnet {
        symbol_rules.push(SymbolNamingRule {
            id: "naming.cs.interface-i-prefix".into(),
            languages: vec!["cs".into()],
            kinds: vec!["interface".into()],
            include_paths: vec![],
            exclude_paths: vec!["**/Migrations/**".into(), "**/Tests/**".into(), "**/tests/**".into()],
            pattern: r"^I[A-Z][a-zA-Z0-9]*$".into(),
            ignore_names: vec![],
            message: "C# interface must start with `I` followed by PascalCase (e.g. IOrderService).".into(),
            reuse_hint: Some("Rename interface to `I<PascalCaseName>`.".into()),
            severity: crate::models::Severity::Error,
        });
        symbol_rules.push(SymbolNamingRule {
            id: "naming.cs.types-pascal".into(),
            languages: vec!["cs".into()],
            kinds: vec!["class".into(), "record".into(), "struct".into(), "enum".into()],
            include_paths: vec![],
            exclude_paths: vec!["**/Migrations/**".into(), "**/Tests/**".into(), "**/tests/**".into()],
            pattern: r"^[A-Z][a-zA-Z0-9_]*$".into(),
            ignore_names: vec![],
            message: "C# class/record/struct/enum must use PascalCase.".into(),
            reuse_hint: Some("Rename type to PascalCase.".into()),
            severity: crate::models::Severity::Error,
        });
    }

    if has_js_ts {
        symbol_rules.push(SymbolNamingRule {
            id: "naming.ts.types-pascal".into(),
            languages: vec!["ts".into(), "js".into(), "vue".into()],
            kinds: vec!["class".into(), "interface".into(), "type".into(), "enum".into()],
            include_paths: vec![],
            exclude_paths: vec![
                "**/*.d.ts".into(),
                "**/*.spec.*".into(),
                "**/*.test.*".into(),
                "**/__tests__/**".into(),
            ],
            pattern: r"^[A-Z][a-zA-Z0-9_]*$".into(),
            ignore_names: vec![],
            message: "TypeScript class/interface/type/enum must use PascalCase.".into(),
            reuse_hint: Some("Rename type declaration to PascalCase.".into()),
            severity: crate::models::Severity::Error,
        });
    }

    if has_py {
        symbol_rules.push(SymbolNamingRule {
            id: "naming.py.class-pascal".into(),
            languages: vec!["py".into()],
            kinds: vec!["class".into()],
            include_paths: vec![],
            exclude_paths: vec!["**/tests/**".into(), "**/*_test.py".into()],
            pattern: r"^[A-Z][a-zA-Z0-9]*$".into(),
            ignore_names: vec![],
            message: "Python class must use PascalCase (PEP 8).".into(),
            reuse_hint: Some("Rename class to PascalCase.".into()),
            severity: crate::models::Severity::Error,
        });
        symbol_rules.push(SymbolNamingRule {
            id: "naming.py.def-snake".into(),
            languages: vec!["py".into()],
            kinds: vec!["def".into()],
            include_paths: vec![],
            exclude_paths: vec!["**/tests/**".into(), "**/*_test.py".into()],
            pattern: r"^(_?[a-z][a-z0-9_]*|__[a-z][a-z0-9_]*__)$".into(),
            ignore_names: vec![],
            message: "Python function/method must use snake_case (PEP 8).".into(),
            reuse_hint: Some("Rename function to snake_case.".into()),
            severity: crate::models::Severity::Error,
        });
    }

    if has_rust {
        symbol_rules.push(SymbolNamingRule {
            id: "naming.rs.types-pascal".into(),
            languages: vec!["rs".into()],
            kinds: vec!["struct".into(), "enum".into(), "trait".into()],
            include_paths: vec![],
            exclude_paths: vec!["**/tests/**".into()],
            pattern: r"^[A-Z][a-zA-Z0-9]*$".into(),
            ignore_names: vec![],
            message: "Rust struct/enum/trait must use UpperCamelCase.".into(),
            reuse_hint: Some("Rename type to UpperCamelCase.".into()),
            severity: crate::models::Severity::Error,
        });
        symbol_rules.push(SymbolNamingRule {
            id: "naming.rs.fn-snake".into(),
            languages: vec!["rs".into()],
            kinds: vec!["fn".into()],
            include_paths: vec![],
            exclude_paths: vec!["**/tests/**".into()],
            pattern: r"^_?[a-z][a-z0-9_]*$".into(),
            ignore_names: vec![],
            message: "Rust function must use snake_case.".into(),
            reuse_hint: Some("Rename function to snake_case.".into()),
            severity: crate::models::Severity::Error,
        });
    }

    NamingConfig {
        file_rules: Vec::new(),
        symbol_rules,
    }
}

fn detect_workspace(dir: &Path, rel: &str) -> Option<WorkspaceConfig> {
    let dir_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("workspace")
        .to_string();

    // 1. Check Node / TS / Vue / React
    let pkg = dir.join("package.json");
    if pkg.exists() {
        let content = fs::read_to_string(&pkg).unwrap_or_default();
        let stack = if content.contains("\"vue\"") || content.contains("\"nuxt\"") {
            "ts-vue"
        } else if content.contains("\"react\"") || content.contains("\"next\"") {
            "ts-react"
        } else {
            "js-ts"
        };

        let mut reuse_roots = Vec::new();
        for r in [
            "src/components",
            "src/composables",
            "src/hooks",
            "src/constants",
            "src/utils",
            "src/services",
            "src/stores",
            "src/router/paths.ts",
        ] {
            if dir.join(r).exists() {
                reuse_roots.push(r.to_string());
            }
        }

        let mut golden = BTreeMap::new();
        for (k, p) in [
            ("paths", "src/router/paths.ts"),
            ("store", "src/stores/auth.ts"),
            ("service", "src/services/authApi.ts"),
        ] {
            if dir.join(p).exists() {
                golden.insert(k.to_string(), p.to_string());
            }
        }
        // Smart Init: auto-discover clean representative golden_examples from conventional folders
        for (key, subdirs, exts) in [
            ("view", &["src/views", "src/pages", "pages"][..], &[".vue", ".tsx", ".jsx"][..]),
            ("component", &["src/components/atoms", "src/components"][..], &[".vue", ".tsx", ".jsx"][..]),
            ("composable", &["src/composables", "src/hooks"][..], &[".ts", ".js"][..]),
            ("store", &["src/stores", "src/store"][..], &[".ts", ".js"][..]),
            ("service", &["src/services", "src/api"][..], &[".ts", ".js"][..]),
        ] {
            if !golden.contains_key(key) {
                if let Some(found) = discover_golden_file(dir, subdirs, exts, None) {
                    golden.insert(key.to_string(), found);
                }
            }
        }

        let mut extra = Vec::new();
        if content.contains("\"lint\"") {
            extra.push("npm run lint".to_string());
        }

        return Some(WorkspaceConfig {
            name: dir_name,
            root: rel.to_string(),
            stack: stack.to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots,
            standards_docs: vec![],
            extra_checks: extra,
            ignore_paths: vec![
                "dist/**".into(),
                "node_modules/**".into(),
                "storybook-static/**".into(),
                "coverage/**".into(),
                "scripts/**".into(),
            ],
        });
    }

    // 2. Check .NET (.sln or .csproj)
    if let Ok(entries) = fs::read_dir(dir) {
        let mut sln_name = None;
        let mut has_csproj = false;
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".sln") {
                sln_name = Some(name);
            } else if name.ends_with(".csproj") {
                has_csproj = true;
            }
        }
        if sln_name.is_some() || has_csproj {
            let mut reuse_roots = Vec::new();
            for candidate in ["src", "Domain", "Common", "Shared"] {
                if dir.join(candidate).exists() {
                    reuse_roots.push(candidate.to_string());
                }
            }
            let mut golden = BTreeMap::new();
            if let Some(ctrl) = discover_golden_file(dir, &["src", "."], &[".cs"], Some("Controller.cs")) {
                golden.insert("controller".to_string(), ctrl);
            }
            if let Some(svc) = discover_golden_file(dir, &["src", "."], &[".cs"], Some("Service.cs")) {
                golden.insert("service".to_string(), svc);
            }
            if let Some(cnst) = discover_golden_file(dir, &["src", "."], &[".cs"], Some("Codes.cs")) {
                golden.insert("constants".to_string(), cnst);
            }
            return Some(WorkspaceConfig {
                name: dir_name,
                root: rel.to_string(),
                stack: "dotnet".to_string(),
                solution: sln_name,
                golden_examples: golden,
                reuse_roots,
                standards_docs: vec![],
                extra_checks: vec![],
                ignore_paths: vec!["**/bin/**".into(), "**/obj/**".into(), "**/Migrations/**".into()],
            });
        }
    }

    // 3. Check Python
    if dir.join("pyproject.toml").exists() || dir.join("requirements.txt").exists() {
        let mut golden = BTreeMap::new();
        if let Some(svc) = discover_golden_file(dir, &["src", "app"], &[".py"], None) {
            golden.insert("module".to_string(), svc);
        }
        return Some(WorkspaceConfig {
            name: dir_name,
            root: rel.to_string(),
            stack: "python".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec!["src".into(), "app".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec![".venv/**".into(), "**/__pycache__/**".into()],
        });
    }

    // 4. Check Go
    if dir.join("go.mod").exists() {
        let mut golden = BTreeMap::new();
        if let Some(svc) = discover_golden_file(dir, &["internal", "pkg"], &[".go"], None) {
            golden.insert("package".to_string(), svc);
        }
        return Some(WorkspaceConfig {
            name: dir_name,
            root: rel.to_string(),
            stack: "go".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec!["pkg".into(), "internal".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec!["vendor/**".into()],
        });
    }

    // 5. Check PHP / Laravel
    if dir.join("composer.json").exists() {
        let mut golden = BTreeMap::new();
        if let Some(ctrl) = discover_golden_file(dir, &["app/Http/Controllers"], &[".php"], Some("Controller.php")) {
            golden.insert("controller".to_string(), ctrl);
        }
        if let Some(svc) = discover_golden_file(dir, &["app/Services"], &[".php"], Some("Service.php")) {
            golden.insert("service".to_string(), svc);
        }
        return Some(WorkspaceConfig {
            name: dir_name,
            root: rel.to_string(),
            stack: "php".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec!["app/Services".into(), "app/Enums".into(), "app/Repositories".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec!["vendor/**".into(), "storage/**".into()],
        });
    }

    // 6. Check Rust
    if dir.join("Cargo.toml").exists() {
        let mut golden = BTreeMap::new();
        if let Some(m) = discover_golden_file(dir, &["src"], &[".rs"], None) {
            golden.insert("module".to_string(), m);
        }
        return Some(WorkspaceConfig {
            name: dir_name,
            root: rel.to_string(),
            stack: "rust".to_string(),
            solution: None,
            golden_examples: golden,
            reuse_roots: vec!["src".into()],
            standards_docs: vec![],
            extra_checks: vec![],
            ignore_paths: vec!["target/**".into()],
        });
    }

    None
}

/// Smart Init helper: locate a clean, moderate-sized (20-260 lines) representative file
/// under conventional subdirectories as a relative path for `golden_examples`.
fn discover_golden_file(
    ws_dir: &Path,
    subdirs: &[&str],
    exts: &[&str],
    required_suffix: Option<&str>,
) -> Option<String> {
    let mut best: Option<(usize, String)> = None;

    for sub in subdirs {
        let base = if *sub == "." {
            ws_dir.to_path_buf()
        } else {
            ws_dir.join(sub)
        };
        if !base.is_dir() {
            continue;
        }
        let mut stack = vec![(base, 0usize)];
        while let Some((curr, depth)) = stack.pop() {
            if depth > 4 {
                continue;
            }
            let Ok(entries) = fs::read_dir(&curr) else {
                continue;
            };
            let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
            sorted.sort();
            for path in sorted {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if path.is_dir() {
                    let low = name.to_lowercase();
                    if matches!(
                        low.as_str(),
                        "node_modules" | "bin" | "obj" | "dist" | "target" | ".git" | "migrations" | "tests" | "__tests__" | "vendor"
                    ) {
                        continue;
                    }
                    stack.push((path, depth + 1));
                    continue;
                }
                if !exts.iter().any(|e| name.ends_with(e)) {
                    continue;
                }
                if let Some(suf) = required_suffix {
                    if !name.ends_with(suf) {
                        continue;
                    }
                }
                let low = name.to_lowercase();
                if low.starts_with("index.")
                    || low == "main.rs"
                    || low == "lib.rs"
                    || low == "__init__.py"
                    || low.contains(".spec.")
                    || low.contains(".test.")
                    || low.contains(".stories.")
                    || low.ends_with("tests.cs")
                    || low.ends_with("_test.go")
                    || low.ends_with("_test.py")
                {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                let lines = text.lines().count();
                if lines < 12 || lines > 350 {
                    continue;
                }
                // Score prefers clean moderate-sized files closest to ~80 lines
                let dist = lines.abs_diff(80);
                let rel = path
                    .strip_prefix(ws_dir)
                    .ok()?
                    .to_string_lossy()
                    .replace('\\', "/");
                if best.as_ref().map(|(d, _)| dist < *d).unwrap_or(true) {
                    best = Some((dist, rel));
                }
            }
        }
        if best.is_some() {
            break;
        }
    }

    best.map(|(_, rel)| rel)
}

pub fn lang_from_path(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "ts" | "mts" | "cts" | "tsx" => "ts",
        "js" | "mjs" | "cjs" | "jsx" => "js",
        "vue" => "vue",
        "cs" => "cs",
        "py" => "py",
        "go" => "go",
        "php" => "php",
        "rs" => "rs",
        "java" => "java",
        "kt" => "kt",
        _ => "other",
    }
}

pub fn is_source_file(path: &Path) -> bool {
    !matches!(lang_from_path(path), "other")
}
