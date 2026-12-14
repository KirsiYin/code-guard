use crate::config::DeadcodeConfig;
use crate::models::{Category, Issue, Severity};
use crate::reuse::SymbolIndex;
use crate::scanner::{build_globset, fingerprint, truncate_str, ScannedFile};
use rayon::prelude::*;
use std::collections::HashSet;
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

    // 1. Orphan files (TS/JS/Vue files never imported/referenced in any other file)
    if cfg.check_orphan_files {
        let all_contents: Vec<(&str, &str)> = files
            .iter()
            .map(|f| (f.rel_path.as_str(), f.content.as_str()))
            .collect();

        let orphan_issues: Vec<Issue> = files
            .par_iter()
            .filter_map(|f| {
                if !matches!(f.lang, "ts" | "js" | "vue") {
                    return None;
                }
                if let Some(ref ep) = entrypoints {
                    if ep.is_match(&f.rel_path) {
                        return None;
                    }
                }
                let stem = Path::new(&f.rel_path)
                    .file_stem()
                    .and_then(|s| s.to_str())?;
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
            .collect();

        issues.extend(orphan_issues);
    }

    let reported_orphan_files: HashSet<String> = issues
        .iter()
        .filter(|i| i.rule_id == "builtin.orphan-file")
        .map(|i| i.file.clone())
        .collect();

    // Build fast lookup: file -> FileAstAnalysis (to verify same-file AST usage cleanly!)
    let analysis_by_file: std::collections::HashMap<&str, &crate::ast::FileAstAnalysis> = sym_index
        .analyses
        .iter()
        .map(|a| (a.rel_path.as_str(), a))
        .collect();

    // 2. Unused exported symbols (AST reference graph: truly dead ONLY if 0 cross-file refs AND <= 1 same-file AST ref!)
    if cfg.check_unused_exports {
        for sym in &sym_index.symbols {
            if !sym.is_exported || sym.usage_count > 0 {
                continue;
            }
            if reported_orphan_files.contains(&sym.file) {
                continue;
            }
            if let Some(ref ep) = entrypoints {
                if ep.is_match(&sym.file) {
                    continue;
                }
            }
            // If symbol is actively used inside its own file (e.g. C# record DTO in same controller or TS helper called locally),
            // it is NOT dead code! Only flag truly unused symbols (same_file_count <= 1).
            if let Some(analysis) = analysis_by_file.get(sym.file.as_str()) {
                let same_file_count = analysis.ident_counts.get(&sym.name).copied().unwrap_or(0);
                let in_template = analysis.template_idents.contains(&sym.name);
                if same_file_count > 1 || in_template {
                    continue;
                }
            }
            let n = &sym.name;
            if sym.kind == "view"
                || sym.kind == "controller"
                || sym.kind == "interface"
                || sym.kind == "type"
                || n.ends_with("Dto")
                || n.ends_with("Request")
                || n.ends_with("Response")
                || n.ends_with("Upsert")
                || n.ends_with("Body")
                || n.ends_with("Payload")
                || n.ends_with("Command")
                || n.ends_with("Query")
                || n.ends_with("Handler")
                || n.ends_with("Options")
                || n.ends_with("Settings")
                || n.ends_with("Migration")
                || n.ends_with("Validator")
                || n.ends_with("Seeder")
                || n.ends_with("Profile")
                || n.ends_with("Hub")
                || n.ends_with("Middleware")
                || n.ends_with("Attribute")
                || n.ends_with("Exception")
            {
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
                reuse_hint: Some("Safe dead-code candidate: delete unused symbol if not invoked dynamically.".into()),
                fingerprint: fp,
                in_baseline: false,
            });
        }
    }

    // 3. Tree-sitter AST: Unused private functions/methods & unused imports inside each file
    for a in &sym_index.analyses {
        if reported_orphan_files.contains(&a.rel_path) {
            continue;
        }
        let is_test = a.rel_path.contains(".spec.")
            || a.rel_path.contains(".test.")
            || a.rel_path.contains("/__tests__/")
            || a.rel_path.contains("/tests/")
            || a.rel_path.contains("/Tests/");
        if is_test {
            continue;
        }

        // 3a. Unused private functions/methods (skip C# partial classes where sibling partial files may call private methods)
        if !a.is_csharp_partial {
            for decl in &a.private_decls {
                let count = a.ident_counts.get(&decl.name).copied().unwrap_or(0);
                let in_template = a.template_idents.contains(&decl.name);
                if count <= 1 && !in_template {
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

        // 3b. Unused imports in TS/JS/Vue (appears <= 1 time in AST and not used in Vue <template>)
        for imp in &a.imports {
            let count = a.ident_counts.get(&imp.name).copied().unwrap_or(0);
            let in_template = a.template_idents.contains(&imp.name);
            if count <= 1 && !in_template {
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

    // 4. Large commented-out code blocks
    if cfg.check_commented_blocks {
        let min_lines = cfg.commented_min_lines.max(5);
        let comment_issues: Vec<Issue> = files
            .par_iter()
            .flat_map(|f| detect_commented_blocks(f, min_lines))
            .collect();
        issues.extend(comment_issues);
    }

    issues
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
            if run_len >= min_lines && code_like_count >= (min_lines / 2).max(3) {
                let fp = fingerprint("builtin.commented-code", &file.rel_path, &first_line);
                issues.push(Issue {
                    id: format!("builtin.commented-code:{}:{}", file.rel_path, run_start),
                    rule_id: "builtin.commented-code".into(),
                    category: Category::Deadcode,
                    severity: Severity::Info,
                    workspace: file.workspace.clone(),
                    file: file.rel_path.clone(),
                    line: run_start,
                    message: format!("Large commented-out code block ({} lines).", run_len),
                    snippet: Some(first_line.clone()),
                    reuse_hint: Some("Delete dead commented code — Git preserves history.".into()),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
            run_len = 0;
            code_like_count = 0;
        }
    }

    issues
}

fn looks_like_code(s: &str) -> bool {
    s.ends_with(';')
        || s.ends_with('{')
        || s.ends_with('}')
        || s.contains("=>")
        || s.starts_with("const ")
        || s.starts_with("let ")
        || s.starts_with("var ")
        || s.starts_with("return ")
        || s.starts_with("if (")
        || s.starts_with("if(")
        || s.starts_with("public ")
        || s.starts_with("private ")
        || s.starts_with("await ")
        || s.starts_with("import ")
        || s.starts_with("def ")
        || s.starts_with("func ")
}

fn to_kebab_case(input: &str) -> String {
    let mut out = String::new();
    for (i, ch) in input.chars().enumerate() {
        if ch.is_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
