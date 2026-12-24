use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub workspace: String,
    pub rel_path: String,
    pub lang: &'static str,
    pub content: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Error => write!(f, "error"),
            Severity::Warning => write!(f, "warning"),
            Severity::Info => write!(f, "info"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Hardcode,
    Deadcode,
    Duplicate,
    Convention,
    Security,
    Bypass,
    Build,
}

impl std::fmt::Display for Category {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Category::Hardcode => write!(f, "hardcode"),
            Category::Deadcode => write!(f, "deadcode"),
            Category::Duplicate => write!(f, "duplicate"),
            Category::Convention => write!(f, "convention"),
            Category::Security => write!(f, "security"),
            Category::Bypass => write!(f, "bypass"),
            Category::Build => write!(f, "build"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issue {
    pub id: String,
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    pub workspace: String,
    pub file: String,
    pub line: usize,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reuse_hint: Option<String>,
    pub fingerprint: String,
    #[serde(default)]
    pub in_baseline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub name: String,
    pub kind: String,
    pub workspace: String,
    pub language: String,
    pub file: String,
    pub line: usize,
    pub signature: String,
    pub usage_count: usize,
    pub is_exported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlineEntry {
    pub kind: String,
    pub name: String,
    pub parent: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReferenceHit {
    pub file: String,
    pub workspace: String,
    pub line: usize,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionComplexity {
    pub workspace: String,
    pub file: String,
    pub name: String,
    pub parent: Option<String>,
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub lines: usize,
    pub cyclomatic: usize,
    pub max_nesting: usize,
    pub param_count: usize,
    pub score: usize,
    pub grade: String,
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ConstantDef {
    pub workspace: String,
    pub qualified_name: String,
    pub value: String,
    pub file: String,
    pub dir: String,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateLocation {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash: String,
    pub line_count: usize,
    pub preview: String,
    pub locations: Vec<DuplicateLocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCheckResult {
    pub workspace: String,
    pub command: String,
    pub passed: bool,
    pub duration_ms: u128,
    pub error_lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceStats {
    pub name: String,
    pub stack: String,
    pub files_scanned: usize,
    pub errors: usize,
    pub warnings: usize,
    pub new_issues: usize,
    pub baseline_issues: usize,
    pub by_category: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub root: String,
    pub mode: String,
    pub duration_ms: u128,
    pub total_files: usize,
    pub total_issues: usize,
    pub new_issues: usize,
    pub baseline_issues: usize,
    /// Fingerprints present in `.codeguard/baseline.json` that no longer exist in the codebase (debt paid down).
    #[serde(default)]
    pub stale_baseline_count: usize,
    pub passed: bool,
    pub workspaces: Vec<WorkspaceStats>,
    pub issues: Vec<Issue>,
    pub duplicates: Vec<DuplicateGroup>,
    pub top_rules: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditOptions<'a> {
    pub path_filter: Option<&'a str>,
    pub category_filter: Option<&'a str>,
    pub only_files: Option<&'a HashSet<String>>,
    pub include_deep: bool,
    pub workspace_filter: Option<&'a str>,
    /// Fail audit when stale entries exist in baseline.json that can be shrunk.
    pub strict_baseline: bool,
    /// Skip repo-wide ModuleGraph / SymbolIndex / Duplicate passes (used by fast `Stop` hook).
    pub skip_repo_graph: bool,
}

impl AuditOptions<'_> {
    /// Returns true if a file `(workspace, rel_path)` falls within the active workspace, path, and `only_files` scope.
    pub fn matches_file(&self, workspace: &str, rel_path: &str) -> bool {
        if let Some(ws) = self.workspace_filter
            && !ws.is_empty()
            && ws != "all"
            && !workspace.eq_ignore_ascii_case(ws)
        {
            return false;
        }
        if let Some(pf) = self.path_filter
            && !pf.is_empty()
            && !rel_path.contains(pf)
        {
            return false;
        }
        if let Some(only) = self.only_files
            && !only.contains(rel_path)
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFile {
    pub version: u32,
    pub created_at_epoch: u64,
    pub total_fingerprints: usize,
    pub entries: BTreeMap<String, BaselineEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct PackageDepManifest {
    pub workspace: String,
    pub manifest_path: String,
    pub dependencies: Vec<String>,
    /// Union of dependencies + devDependencies + peerDependencies + optionalDependencies (for unlisted-dep checks).
    pub all_declared_deps: HashSet<String>,
    pub script_text: String,
}

#[derive(Debug, Clone, Default)]
pub struct ExternalRefs {
    /// Path suffixes / module references harvested from Docker, Compose, CI, Makefile, shell, manifests.
    pub referenced_paths: HashSet<String>,
    /// Import path aliases from tsconfig/jsconfig (prefix -> workspace-relative target dir).
    pub path_aliases: Vec<(String, String)>,
    /// Package manifests (e.g. package.json) for unused & unlisted dependency auditing.
    pub package_manifests: Vec<PackageDepManifest>,
}

/// Rules & thresholds inherited from native project linters/tools (ESLint, Biome, Ruff, Clippy, GolangCI, jscpd, knip, .editorconfig).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InheritedToolPolicy {
    #[serde(default)]
    pub sources: Vec<String>,
    /// `Some(Some(n))` = tool sets limit `n`; `Some(None)` = tool explicitly disabled (`"off"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cc: Option<Option<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nesting: Option<Option<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fn_lines: Option<Option<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_params: Option<Option<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_lines: Option<Option<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_imports: Option<Option<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nested_callbacks: Option<Option<usize>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dup_min_lines: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dup_min_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dup_mode: Option<String>,
    #[serde(default)]
    pub dup_exclude_paths: Vec<String>,
    #[serde(default)]
    pub deadcode_entrypoints: Vec<String>,
    #[serde(default)]
    pub deadcode_ignore_deps: Vec<String>,
    #[serde(default)]
    pub ignore_paths: Vec<String>,
    /// CodeGuard rule IDs disabled because native linter turned them `"off"` (or delegated).
    #[serde(default)]
    pub disabled_rule_ids: Vec<String>,
    /// Native tool owns complexity enforcement (used by `inherit_tool_configs: delegate`).
    #[serde(default)]
    pub native_enforces_complexity: bool,
    /// Native tool owns duplicate enforcement (`.jscpd.json` present).
    #[serde(default)]
    pub native_enforces_duplicate: bool,
}

impl InheritedToolPolicy {
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolConfigCacheEntry {
    pub config_fingerprint: String,
    pub policy: InheritedToolPolicy,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolConfigCache {
    pub version: u32,
    pub workspaces: BTreeMap<String, ToolConfigCacheEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub rule_id: String,
    pub category: Category,
    pub file: String,
    pub line: usize,
    pub message: String,
}
