use crate::ast::{
    check_file_complexity_issues_with_parsed, check_file_hygiene_with_parsed,
    detect_hardcoded_fallbacks_with_parsed,
};
use crate::constants::{ConstantIndex, check_file_constants_with_parsed};
use crate::deadcode::detect_unused_imports_for_file_with_parsed;
use crate::naming::check_file_naming_with_parsed;
use crate::parser::ParsedFile;
use crate::rules::{CompiledRule, scan_single_file};
use crate::templates::{check_file_architecture_with_parsed, check_file_templates};
use codeguard_domain::config::CodeguardConfig;
use codeguard_domain::models::{Issue, ScannedFile};

/// Single source of truth for per-file analysis across Hooks, MCP (`codeguard_check_file`), and Repo Audit.
/// Parses each source file with Tree-sitter **once** (`ParsedFile`) and shares the AST across all analyzers.
pub fn analyze_single_file(
    file: &ScannedFile,
    cfg: &CodeguardConfig,
    compiled_rules: &[CompiledRule],
    const_index: Option<&ConstantIndex>,
    include_unused_imports: bool,
) -> Vec<Issue> {
    let parsed = ParsedFile::parse(file);
    analyze_single_file_with_parsed(
        file,
        &parsed,
        cfg,
        compiled_rules,
        const_index,
        include_unused_imports,
    )
}

/// Same as `analyze_single_file` but reuses a caller-owned `ParsedFile` (for single-pass full-repo audit).
pub fn analyze_single_file_with_parsed(
    file: &ScannedFile,
    parsed: &ParsedFile<'_>,
    cfg: &CodeguardConfig,
    compiled_rules: &[CompiledRule],
    const_index: Option<&ConstantIndex>,
    include_unused_imports: bool,
) -> Vec<Issue> {
    let mut issues = scan_single_file(file, compiled_rules);
    issues.extend(check_file_templates(file, &cfg.templates));

    issues.extend(check_file_architecture_with_parsed(
        file,
        parsed,
        &cfg.architecture,
    ));
    issues.extend(check_file_naming_with_parsed(file, parsed, &cfg.naming));
    issues.extend(detect_hardcoded_fallbacks_with_parsed(file, parsed));
    issues.extend(check_file_hygiene_with_parsed(file, parsed, &cfg.rules));
    issues.extend(check_file_complexity_issues_with_parsed(
        file,
        parsed,
        &cfg.complexity,
    ));

    if cfg.constants.enabled {
        let empty = ConstantIndex::default();
        let active_idx = const_index.unwrap_or(&empty);
        issues.extend(check_file_constants_with_parsed(
            file,
            parsed,
            active_idx,
            &cfg.constants,
        ));
    }

    if include_unused_imports {
        issues.extend(detect_unused_imports_for_file_with_parsed(file, parsed));
    }

    issues
}
