use crate::reuse::SymbolIndex;
use codeguard_domain::config::DeadcodeConfig;
use codeguard_domain::models::{Category, Issue, ScannedFile, Severity};
use codeguard_domain::util::{build_globset, fingerprint, to_kebab_case, truncate_str};
use globset::GlobSet;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub fn detect_deadcode(
    files: &[ScannedFile],
    sym_index: &SymbolIndex,
    cfg: &DeadcodeConfig,
) -> Vec<Issue> {
    if !cfg.enabled {
        return Vec::new();
    }

    let entrypoints = build_globset(&cfg.entrypoints);
    let mut issues = Vec::new();

    if cfg.check_orphan_files {
        issues.extend(detect_orphan_files(files, entrypoints.as_ref()));
    }

    let reported_orphans: HashSet<String> = issues
        .iter()
        .filter(|i| i.rule_id == "builtin.orphan-file")
        .map(|i| i.file.clone())
        .collect();

    if cfg.check_unused_exports {
        issues.extend(detect_unused_exports(
            sym_index,
            entrypoints.as_ref(),
            &reported_orphans,
        ));
    }

    issues.extend(detect_unused_locals_and_imports(
        sym_index,
        &reported_orphans,
    ));

    if cfg.check_commented_blocks {
        let min_lines = cfg.commented_min_lines.max(5);
        let comment_issues: Vec<Issue> = files
            .par_iter()
            .filter(|f| !is_deadcode_test_path(&f.rel_path))
            .flat_map(|f| detect_commented_blocks(f, min_lines))
            .collect();
        issues.extend(comment_issues);
    }

    issues
}

fn is_deadcode_test_path(rel_path: &str) -> bool {
    rel_path.contains(".spec.")
        || rel_path.contains(".test.")
        || rel_path.contains("/__tests__/")
        || rel_path.starts_with("__tests__/")
        || rel_path.contains("/tests/")
        || rel_path.starts_with("tests/")
        || rel_path.contains("/Tests/")
        || rel_path.starts_with("Tests/")
}

fn detect_orphan_files(files: &[ScannedFile], entrypoints: Option<&GlobSet>) -> Vec<Issue> {
    let all_contents: Vec<(&str, &str)> = files
        .iter()
        .map(|f| (f.rel_path.as_str(), f.content.as_str()))
        .collect();

    files
        .par_iter()
        .filter_map(|f| {
            if !matches!(f.lang, "ts" | "js" | "vue") {
                return None;
            }
            if entrypoints.map(|ep| ep.is_match(&f.rel_path)).unwrap_or(false) {
                return None;
            }
            let stem = Path::new(&f.rel_path).file_stem().and_then(|s| s.to_str())?;
            if stem.len() < 3 || stem == "index" || stem == "types" {
                return None;
            }
            let kebab = to_kebab_case(stem);
            let referenced = all_contents.iter().any(|(other_path, content)| {
                *other_path != f.rel_path
                    && (content.contains(stem)
                        || (f.lang == "vue" && !kebab.is_empty() && content.contains(&kebab)))
            });
            if referenced {
                return None;
            }
            let fp = fingerprint("builtin.orphan-file", &f.rel_path, stem);
            Some(Issue {
                id: format!("builtin.orphan-file:{}:1", f.rel_path),
                rule_id: "builtin.orphan-file".into(),
                category: Category::Deadcode,
                severity: Severity::Warning,
                workspace: f.workspace.clone(),
                file: f.rel_path.clone(),
                line: 1,
                message: format!(
                    "Orphan file `{}` is never imported or referenced by any other source file.",
                    stem
                ),
                snippet: None,
                reuse_hint: Some(
                    "Verify if dead code and remove, or wire it into an active module.".into(),
                ),
                fingerprint: fp,
                in_baseline: false,
            })
        })
        .collect()
}

fn is_framework_export_exempt(kind: &str, name: &str) -> bool {
    const EXEMPT_KINDS: &[&str] = &["view", "controller", "interface", "type"];
    const EXEMPT_SUFFIXES: &[&str] = &[
        "Dto", "Request", "Response", "Upsert", "Body", "Payload", "Command", "Query", "Handler",
        "Options", "Settings", "Migration", "Validator", "Seeder", "Profile", "Hub", "Middleware",
        "Attribute", "Exception",
    ];
    EXEMPT_KINDS.contains(&kind) || EXEMPT_SUFFIXES.iter().any(|s| name.ends_with(s))
}

fn detect_unused_exports(
    sym_index: &SymbolIndex,
    entrypoints: Option<&GlobSet>,
    reported_orphans: &HashSet<String>,
) -> Vec<Issue> {
    let analysis_by_file: HashMap<&str, &crate::ast::FileAstAnalysis> = sym_index
        .analyses
        .iter()
        .map(|a| (a.rel_path.as_str(), a))
        .collect();

    let mut issues = Vec::new();
    for sym in &sym_index.symbols {
        if !sym.is_exported || sym.usage_count > 0 || reported_orphans.contains(&sym.file) {
            continue;
        }
        if entrypoints.map(|ep| ep.is_match(&sym.file)).unwrap_or(false) {
            continue;
        }
        if let Some(analysis) = analysis_by_file.get(sym.file.as_str()) {
            let same_file_count = analysis.ident_counts.get(&sym.name).copied().unwrap_or(0);
            if same_file_count > 1 || analysis.template_idents.contains(&sym.name) {
                continue;
            }
        }
        if is_framework_export_exempt(&sym.kind, &sym.name) {
            continue;
        }

        let fp = fingerprint("builtin.unused-export", &sym.file, &sym.name);
        issues.push(Issue {
            id: format!("builtin.unused-export:{}:{}", sym.file, sym.line),
            rule_id: "builtin.unused-export".into(),
            category: Category::Deadcode,
            severity: Severity::Warning,
            workspace: sym.workspace.clone(),
            file: sym.file.clone(),
            line: sym.line,
            message: format!(
                "Exported {} `{}` has 0 AST references across the entire repository.",
                sym.kind, sym.name
            ),
            snippet: Some(sym.signature.clone()),
            reuse_hint: Some(
                "Safe dead-code candidate: delete unused symbol if not invoked dynamically.".into(),
            ),
            fingerprint: fp,
            in_baseline: false,
        });
    }
    issues
}

fn detect_unused_locals_and_imports(
    sym_index: &SymbolIndex,
    reported_orphans: &HashSet<String>,
) -> Vec<Issue> {
    let mut issues = Vec::new();
    for a in &sym_index.analyses {
        if reported_orphans.contains(&a.rel_path) || is_deadcode_test_path(&a.rel_path) {
            continue;
        }
        if !a.is_csharp_partial {
            for decl in &a.private_decls {
                let count = a.ident_counts.get(&decl.name).copied().unwrap_or(0);
                if count <= 1 && !a.template_idents.contains(&decl.name) {
                    let fp = fingerprint("ast.unused-private-fn", &a.rel_path, &decl.name);
                    issues.push(Issue {
                        id: format!("ast.unused-private-fn:{}:{}", a.rel_path, decl.line),
                        rule_id: "ast.unused-private-fn".into(),
                        category: Category::Deadcode,
                        severity: Severity::Warning,
                        workspace: a.workspace.clone(),
                        file: a.rel_path.clone(),
                        line: decl.line,
                        message: format!(
                            "Unused {} `{}` is declared but never called in this file (AST verified).",
                            decl.kind, decl.name
                        ),
                        snippet: Some(decl.signature.clone()),
                        reuse_hint: Some("Delete dead private function/method.".into()),
                        fingerprint: fp,
                        in_baseline: false,
                    });
                }
            }
        }
        for imp in &a.imports {
            let count = a.ident_counts.get(&imp.name).copied().unwrap_or(0);
            if count <= 1 && !a.template_idents.contains(&imp.name) {
                let fp = fingerprint("ast.unused-import", &a.rel_path, &imp.name);
                issues.push(Issue {
                    id: format!("ast.unused-import:{}:{}", a.rel_path, imp.line),
                    rule_id: "ast.unused-import".into(),
                    category: Category::Deadcode,
                    severity: Severity::Warning,
                    workspace: a.workspace.clone(),
                    file: a.rel_path.clone(),
                    line: imp.line,
                    message: format!("Unused import `{}` (AST verified).", imp.name),
                    snippet: Some(imp.snippet.clone()),
                    reuse_hint: Some("Remove unused import statement.".into()),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }
    }
    issues
}

fn flush_comment_block(
    file: &ScannedFile,
    min_lines: usize,
    run_start: usize,
    run_len: usize,
    code_like_count: usize,
    first_line: &str,
    issues: &mut Vec<Issue>,
) {
    if run_len >= min_lines && code_like_count >= (min_lines / 2).max(3) {
        let fp = fingerprint("builtin.commented-code", &file.rel_path, first_line);
        issues.push(Issue {
            id: format!("builtin.commented-code:{}:{}", file.rel_path, run_start),
            rule_id: "builtin.commented-code".into(),
            category: Category::Deadcode,
            severity: Severity::Info,
            workspace: file.workspace.clone(),
            file: file.rel_path.clone(),
            line: run_start,
            message: format!("Large commented-out code block ({} lines).", run_len),
            snippet: Some(first_line.to_string()),
            reuse_hint: Some("Delete dead commented code — Git preserves history.".into()),
            fingerprint: fp,
            in_baseline: false,
        });
    }
}

fn detect_commented_blocks(file: &ScannedFile, min_lines: usize) -> Vec<Issue> {
    let mut issues = Vec::new();
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    let mut code_like_count = 0usize;
    let mut first_line = String::new();

    for (idx, line) in file.content.lines().enumerate() {
        let t = line.trim();
        let is_single_comment = (t.starts_with("//") && !t.starts_with("///"))
            || (file.lang == "py" && t.starts_with('#'));

        if is_single_comment {
            let body = t.trim_start_matches('/').trim_start_matches('#').trim();
            if run_len == 0 {
                run_start = idx + 1;
                first_line = truncate_str(t, 100);
            }
            run_len += 1;
            if looks_like_code(body) {
                code_like_count += 1;
            }
        } else {
            flush_comment_block(
                file,
                min_lines,
                run_start,
                run_len,
                code_like_count,
                &first_line,
                &mut issues,
            );
            run_len = 0;
            code_like_count = 0;
        }
    }

    flush_comment_block(
        file,
        min_lines,
        run_start,
        run_len,
        code_like_count,
        &first_line,
        &mut issues,
    );

    issues
}

fn looks_like_code(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "const ", "let ", "var ", "return ", "if (", "if(", "public ", "private ", "await ",
        "import ", "def ", "func ",
    ];
    s.ends_with(';')
        || s.ends_with('{')
        || s.ends_with('}')
        || s.contains("=>")
        || PREFIXES.iter().any(|p| s.starts_with(p))
}

/// Single-file AST check for unused imports (used by PostToolUse hook).
pub fn detect_unused_imports_for_file(file: &ScannedFile) -> Vec<Issue> {
    let ast_info = crate::ast::analyze_file_ast(file);
    let mut issues = Vec::new();
    for imp in &ast_info.imports {
        let count = ast_info.ident_counts.get(&imp.name).copied().unwrap_or(0);
        if count <= 1 && !ast_info.template_idents.contains(&imp.name) {
            let fp_hash = fingerprint("ast.unused-import", &file.rel_path, &imp.name);
            issues.push(Issue {
                id: format!("ast.unused-import:{}:{}", file.rel_path, imp.line),
                rule_id: "ast.unused-import".into(),
                category: Category::Deadcode,
                severity: Severity::Warning,
                workspace: file.workspace.clone(),
                file: file.rel_path.clone(),
                line: imp.line,
                message: format!("Unused import `{}` (AST verified).", imp.name),
                snippet: Some(imp.snippet.clone()),
                reuse_hint: Some("Remove unused import.".into()),
                fingerprint: fp_hash,
                in_baseline: false,
            });
        }
    }
    issues
}
