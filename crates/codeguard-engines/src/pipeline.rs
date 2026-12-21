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
use rayon::prelude::*;
use std::borrow::Borrow;

/// Single source of truth for per-file analysis across Hooks, MCP (`codeguard_check_file`), and Repo Audit.
/// Parses each source file with Tree-sitter **once** (`ParsedFile`) and shares the AST across all analyzers.
pub fn analyze_single_file(
    file: &ScannedFile,
    cfg: &CodeguardConfig,
    compiled_rules: &[CompiledRule],
    const_index: Option<&ConstantIndex>,
    include_unused_imports: bool,
) -> Vec<Issue> {
    let mut issues = scan_single_file(file, compiled_rules);
    issues.extend(check_file_templates(file, &cfg.templates));

    let parsed = ParsedFile::parse(file);
    issues.extend(check_file_architecture_with_parsed(
        file,
        &parsed,
        &cfg.architecture,
    ));
    issues.extend(check_file_naming_with_parsed(file, &parsed, &cfg.naming));
    issues.extend(detect_hardcoded_fallbacks_with_parsed(file, &parsed));
    issues.extend(check_file_hygiene_with_parsed(file, &parsed, &cfg.rules));
    issues.extend(check_file_complexity_issues_with_parsed(
        file,
        &parsed,
        &cfg.complexity,
    ));

    if cfg.constants.enabled {
        let empty = ConstantIndex::default();
        let active_idx = const_index.unwrap_or(&empty);
        issues.extend(check_file_constants_with_parsed(
            file,
            &parsed,
            active_idx,
            &cfg.constants,
        ));
    }

    if include_unused_imports {
        issues.extend(detect_unused_imports_for_file_with_parsed(file, &parsed));
    }

    issues
}

/// Parallel execution of the unified single-file pipeline across target files (borrows zero-copy).
pub fn analyze_files_parallel<T: Borrow<ScannedFile> + Sync>(
    files: &[T],
    cfg: &CodeguardConfig,
    compiled_rules: &[CompiledRule],
    const_index: Option<&ConstantIndex>,
) -> Vec<Issue> {
    files
        .par_iter()
        .flat_map(|f| analyze_single_file(f.borrow(), cfg, compiled_rules, const_index, false))
        .collect()
}
