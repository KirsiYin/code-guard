use crate::models::{Category, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeguardConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_mode")]
    pub mode: String, // "ratchet" | "strict"
    /// Inherit thresholds/ignores from ESLint, Biome, Ruff, Clippy, GolangCI, jscpd, knip, .editorconfig:
    /// "sync" (default) | "delegate" | "off"
    #[serde(default = "default_inherit_tool_configs")]
    pub inherit_tool_configs: String,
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
    pub severity: Severity,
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
    /// Optional max lines per file (inherited from ESLint/Oxlint `max-lines` or configured explicitly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_lines: Option<usize>,
    /// Optional max imports per file (inherited from `import/max-dependencies` or configured explicitly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_imports: Option<usize>,
    /// Optional max nested callback depth (inherited from `max-nested-callbacks` or configured explicitly).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nested_callbacks: Option<usize>,
    /// Optional max source files per directory (directory fanout cap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_fanout: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    #[serde(default = "default_error_severity")]
    pub severity: Severity,
}

impl Default for ComplexityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_cc: default_max_cc(),
            max_nesting: default_max_nesting(),
            max_fn_lines: default_max_fn_lines(),
            max_params: default_max_params(),
            max_file_lines: None,
            max_imports: None,
            max_nested_callbacks: None,
            dir_fanout: None,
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
    pub severity: Severity,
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
    pub severity: Severity,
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
    pub severity: Severity,
    #[serde(default)]
    pub required_patterns: Vec<TemplatePattern>,
    #[serde(default)]
    pub forbidden_patterns: Vec<TemplatePattern>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchitectureConfig {
    #[serde(default = "default_true")]
    pub check_import_cycles: bool,
    #[serde(default)]
    pub rules: Vec<ArchitectureRule>,
}

impl Default for ArchitectureConfig {
    fn default() -> Self {
        Self {
            check_import_cycles: true,
            rules: Vec::new(),
        }
    }
}

impl ArchitectureConfig {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.check_import_cycles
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
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub name: String,
    pub root: String,
    pub stack: String,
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
    /// Enable AST anti-AI escape-hatch checks (swallowed errors, double assertions, non-constant-time secret equality).
    #[serde(default = "default_true")]
    pub enable_anti_escape_hatches: bool,
    /// Flag AI refactoring-narration comments (`previously`, `used to`, `replaces legacy`, `phase N`, etc.). Opt-in.
    #[serde(default)]
    pub enable_historical_comments: bool,
    #[serde(default)]
    pub bypass_exclude_paths: Vec<String>,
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
            enable_anti_escape_hatches: true,
            enable_historical_comments: false,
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
    /// Clone matching mode: "strict" (exact tokens) | "mild" (alpha-renamed vars & literals, Type-2) | "weak" (all ids/literals normalized).
    #[serde(default = "default_duplicate_mode")]
    pub mode: String,
    #[serde(default = "default_min_lines")]
    pub min_lines: usize,
    #[serde(default = "default_min_tokens")]
    pub min_tokens: usize,
    #[serde(default = "default_true")]
    pub skip_vue_template: bool,
    /// Flag tiny helper functions (1-5 lines) duplicated with identical name and arity across >=2 files.
    #[serde(default = "default_true")]
    pub check_duplicate_helpers: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
}

impl Default for DuplicateConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: default_duplicate_mode(),
            min_lines: default_min_lines(),
            min_tokens: default_min_tokens(),
            skip_vue_template: true,
            check_duplicate_helpers: true,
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
    #[serde(default = "default_true")]
    pub production_only: bool,
    #[serde(default)]
    pub check_unused_types: bool,
    /// Flag exported JS/TS/Py symbols that are only used inside their own file (suggests removing `export`).
    #[serde(default)]
    pub check_unnecessary_exports: bool,
    #[serde(default = "default_true")]
    pub check_unused_deps: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_deps: Vec<String>,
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
            production_only: true,
            check_unused_types: false,
            check_unnecessary_exports: false,
            check_unused_deps: true,
            ignore_deps: Vec::new(),
            commented_min_lines: default_commented_min_lines(),
            entrypoints: default_entrypoints(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleDefinition {
    pub id: String,
    pub severity: Severity,
    pub category: Category,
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
    pub vue_section: Option<String>,
    pub message: String,
    #[serde(default)]
    pub reuse_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePack {
    pub rules: Vec<RuleDefinition>,
}

pub fn default_baseline_path() -> String {
    ".codeguard/baseline.json".to_string()
}
fn default_version() -> u32 {
    1
}
fn default_mode() -> String {
    "ratchet".to_string()
}
fn default_inherit_tool_configs() -> String {
    "sync".to_string()
}
fn default_custom_rules_dir() -> String {
    ".codeguard/rules".to_string()
}
fn default_true() -> bool {
    true
}
fn default_duplicate_mode() -> String {
    "mild".to_string()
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
fn default_error_severity() -> Severity {
    Severity::Error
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
fn default_magic_min_occurrences() -> usize {
    2
}

pub fn default_entrypoints() -> Vec<String> {
    vec![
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
        "**/Program.cs".into(),
        "**/Startup.cs".into(),
        "**/*Controller.cs".into(),
        "**/*Controllers.cs".into(),
        "**/*Endpoints.cs".into(),
        "**/*Migration*.cs".into(),
        "**/DependencyInjection.cs".into(),
        "**/GlobalUsings.cs".into(),
        "**/manage.py".into(),
        "**/wsgi.py".into(),
        "**/asgi.py".into(),
        "**/conftest.py".into(),
        "**/artisan".into(),
        "**/cmd/**".into(),
        "**/Console/Commands/**".into(),
        "**/Jobs/**".into(),
        "**/Listeners/**".into(),
        "**/Providers/**".into(),
        "**/*.routes.*".into(),
        "**/router/**".into(),
        "**/views/**".into(),
        "**/pages/**".into(),
        "**/app/**/page.*".into(),
        "**/app/**/layout.*".into(),
        "**/*.spec.*".into(),
        "**/*.test.*".into(),
        "**/*.stories.*".into(),
        "**/.storybook/**".into(),
        "**/__tests__/**".into(),
        "**/test/**".into(),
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
        "**/.oxlintrc*".into(),
        "**/oxlint.json".into(),
        "**/.editorconfig".into(),
    ]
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

pub fn is_test_path(rel: &str) -> bool {
    let low = rel.to_lowercase();
    low.contains(".spec.")
        || low.contains(".test.")
        || low.contains("/__tests__/")
        || low.starts_with("__tests__/")
        || low.contains("/tests/")
        || low.starts_with("tests/")
        || low.contains("/test/")
        || low.starts_with("test/")
        || low.ends_with("tests.cs")
        || low.ends_with("test.cs")
        || low.ends_with("_test.py")
        || low.ends_with("_test.go")
        || low.ends_with("_test.rs")
}

fn normalized_workspace_root(raw: &str) -> &str {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed == "." { "" } else { trimmed }
}

/// Match a repository-relative path to the most specific configured workspace.
/// Prefers longest matching non-root workspace (`root != "."`), falling back to a root `"."` workspace.
pub fn find_workspace_for_rel_path<'a>(
    workspaces: &'a [WorkspaceConfig],
    rel: &str,
) -> Option<&'a WorkspaceConfig> {
    let clean_rel = rel.trim_start_matches("./");
    let specific = workspaces
        .iter()
        .filter_map(|w| {
            let root = normalized_workspace_root(&w.root);
            if root.is_empty() {
                return None;
            }
            if clean_rel == root
                || clean_rel
                    .strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                Some((root.len(), w))
            } else {
                None
            }
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, w)| w);

    specific.or_else(|| {
        workspaces
            .iter()
            .find(|w| normalized_workspace_root(&w.root).is_empty())
    })
}

/// Strip a workspace's normalized root prefix from a repo-relative path.
pub fn workspace_relative_path<'a>(ws: &WorkspaceConfig, rel: &'a str) -> &'a str {
    let clean_rel = rel.trim_start_matches("./");
    let root = normalized_workspace_root(&ws.root);
    if root.is_empty() {
        clean_rel
    } else {
        clean_rel
            .strip_prefix(root)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(clean_rel)
    }
}
