use crate::ast::ident_hash;
use crate::import_graph::ModuleGraph;
use crate::reuse::SymbolIndex;
use codeguard_domain::config::{DeadcodeConfig, is_test_path};
use codeguard_domain::models::{Category, ExternalRefs, Issue, ScannedFile, Severity};
use codeguard_domain::util::{build_globset, fingerprint, to_kebab_case, truncate_str};
use globset::GlobSet;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub fn detect_deadcode(
    files: &[ScannedFile],
    sym_index: &SymbolIndex,
    cfg: &DeadcodeConfig,
    external_refs: &ExternalRefs,
    prebuilt_graph: Option<&ModuleGraph>,
) -> Vec<Issue> {
    if !cfg.enabled {
        return Vec::new();
    }
    debug_assert!(
        files.is_empty() || !sym_index.analyses.is_empty(),
        "detect_deadcode requires a full SymbolIndex (not one where drop_analyses() was called)"
    );
    let owned_graph;
    let graph = match prebuilt_graph {
        Some(g) => g,
        None => {
            owned_graph = ModuleGraph::build(files, external_refs);
            &owned_graph
        }
    };

    let entrypoints = build_globset(&cfg.entrypoints);
    let mut issues = Vec::new();

    if cfg.check_orphan_files {
        issues.extend(detect_orphan_files(
            files,
            sym_index,
            graph,
            entrypoints.as_ref(),
            external_refs,
            cfg.production_only,
        ));
    }

    let reported_orphans: HashSet<String> = issues
        .iter()
        .filter(|i| i.rule_id == "builtin.orphan-file")
        .map(|i| i.file.clone())
        .collect();

    if cfg.check_unused_exports {
        issues.extend(detect_unused_exports(
            sym_index,
            graph,
            entrypoints.as_ref(),
            external_refs,
            &reported_orphans,
            cfg,
        ));
    }

    issues.extend(detect_unused_locals_and_imports(
        sym_index,
        &reported_orphans,
        cfg.production_only,
    ));

    if cfg.check_unused_deps {
        issues.extend(detect_unused_and_unlisted_dependencies(
            files,
            graph,
            external_refs,
            &cfg.ignore_deps,
        ));
    }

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
    is_test_path(rel_path)
}

fn is_builtin_implicit_entrypoint(file: &ScannedFile) -> bool {
    let p = file.rel_path.to_lowercase();
    if p.ends_with(".d.ts")
        || p.contains(".config.")
        || p.contains("/.storybook/")
        || p.starts_with(".storybook/")
        || p.ends_with("/__init__.py")
        || p == "__init__.py"
        || p.ends_with("/mod.rs")
        || p.ends_with("/lib.rs")
        || p == "lib.rs"
        || p.ends_with("/main.rs")
        || p == "main.rs"
        || p.ends_with("/main.go")
        || p == "main.go"
        || p.ends_with("/build.rs")
        || p == "build.rs"
    {
        return true;
    }
    file.content.starts_with("#!")
}

fn is_externally_referenced(rel_path: &str, external_refs: &ExternalRefs) -> bool {
    if external_refs.referenced_paths.contains(rel_path) {
        return true;
    }
    // Only allow suffix match when the external reference includes a directory segment (`/`),
    // preventing a bare basename like `index.js` or `worker.js` from exempting unrelated files.
    external_refs
        .referenced_paths
        .iter()
        .any(|r| r.contains('/') && rel_path.ends_with(&format!("/{r}")))
}

fn is_root_entrypoint(
    file: &ScannedFile,
    entrypoints: Option<&GlobSet>,
    external_refs: &ExternalRefs,
) -> bool {
    if is_deadcode_test_path(&file.rel_path) {
        return false;
    }
    is_builtin_implicit_entrypoint(file)
        || is_externally_referenced(&file.rel_path, external_refs)
        || entrypoints
            .map(|ep| ep.is_match(&file.rel_path))
            .unwrap_or(false)
}

fn supports_import_graph(lang: &str) -> bool {
    matches!(lang, "ts" | "js" | "vue" | "py" | "rs" | "php" | "go")
}

fn expand_vue_auto_imports(
    files: &[ScannedFile],
    sym_index: &SymbolIndex,
    graph: &ModuleGraph,
    reachable: &mut HashSet<String>,
) {
    let analysis_by_file: HashMap<&str, &crate::ast::FileAstAnalysis> = sym_index
        .analyses
        .iter()
        .map(|a| (a.rel_path.as_str(), a))
        .collect();

    loop {
        let mut newly_added = HashSet::new();
        for f in files {
            if f.lang != "vue"
                || reachable.contains(&f.rel_path)
                || is_deadcode_test_path(&f.rel_path)
            {
                continue;
            }
            let Some(stem) = Path::new(&f.rel_path).file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if stem.len() < 3 {
                continue;
            }
            let kebab = to_kebab_case(stem);
            let used_in_reachable = reachable.iter().any(|rp| {
                analysis_by_file
                    .get(rp.as_str())
                    .map(|a| {
                        a.template_idents.contains(stem)
                            || (!kebab.is_empty() && a.template_idents.contains(&kebab))
                    })
                    .unwrap_or(false)
            });
            if used_in_reachable {
                newly_added.insert(f.rel_path.clone());
            }
        }
        if newly_added.is_empty() {
            break;
        }
        let sub_reach = graph.reachable_from(&newly_added);
        for p in sub_reach {
            reachable.insert(p);
        }
    }
}

fn compute_incoming_count(graph: &ModuleGraph, production_only: bool) -> HashMap<String, usize> {
    let mut incoming: HashMap<String, usize> = HashMap::new();
    for (src, targets) in &graph.edges {
        if production_only && is_deadcode_test_path(src) {
            continue;
        }
        for t in targets {
            *incoming.entry(t.clone()).or_default() += 1;
        }
    }
    incoming
}

fn detect_orphan_files(
    files: &[ScannedFile],
    sym_index: &SymbolIndex,
    graph: &ModuleGraph,
    entrypoints: Option<&GlobSet>,
    external_refs: &ExternalRefs,
    production_only: bool,
) -> Vec<Issue> {
    let mut roots_by_ws: HashMap<&str, HashSet<String>> = HashMap::new();
    for f in files {
        if is_root_entrypoint(f, entrypoints, external_refs) {
            roots_by_ws
                .entry(f.workspace.as_str())
                .or_default()
                .insert(f.rel_path.clone());
        }
    }

    let all_roots: HashSet<String> = roots_by_ws
        .values()
        .flat_map(|s| s.iter().cloned())
        .collect();
    let mut reachable = graph.reachable_from(&all_roots);
    expand_vue_auto_imports(files, sym_index, graph, &mut reachable);

    let incoming = compute_incoming_count(graph, production_only);
    let mut issues = Vec::new();

    for f in files {
        if !supports_import_graph(f.lang)
            || is_deadcode_test_path(&f.rel_path)
            || is_root_entrypoint(f, entrypoints, external_refs)
        {
            continue;
        }
        let Some(stem) = Path::new(&f.rel_path).file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.len() < 3 {
            continue;
        }

        let ws_has_roots = roots_by_ws
            .get(f.workspace.as_str())
            .map(|r| !r.is_empty())
            .unwrap_or(false);

        let is_alive = if ws_has_roots {
            reachable.contains(&f.rel_path)
        } else {
            incoming.get(&f.rel_path).copied().unwrap_or(0) > 0
                || fallback_text_referenced(f, files, stem, production_only)
        };

        if is_alive {
            continue;
        }

        let fp = fingerprint("builtin.orphan-file", &f.rel_path, stem);
        issues.push(Issue {
            id: format!("builtin.orphan-file:{}:1", f.rel_path),
            rule_id: "builtin.orphan-file".into(),
            category: Category::Deadcode,
            severity: Severity::Warning,
            workspace: f.workspace.clone(),
            file: f.rel_path.clone(),
            line: 1,
            message: format!(
                "Orphan file `{stem}` is unreachable from any entrypoint (import graph verified)."
            ),
            snippet: None,
            reuse_hint: Some(
                "Remove dead file, wire it into an active module, or declare it in deadcode.entrypoints if invoked externally."
                    .into(),
            ),
            fingerprint: fp,
            in_baseline: false,
        });
    }
    issues
}

fn fallback_text_referenced(
    file: &ScannedFile,
    files: &[ScannedFile],
    stem: &str,
    production_only: bool,
) -> bool {
    let kebab = to_kebab_case(stem);
    files.iter().any(|other| {
        other.rel_path != file.rel_path
            && (!production_only || !is_deadcode_test_path(&other.rel_path))
            && (other.content.contains(stem)
                || (file.lang == "vue" && !kebab.is_empty() && other.content.contains(&kebab)))
    })
}

fn is_framework_export_exempt(
    kind: &str,
    name: &str,
    lang: &str,
    check_unused_types: bool,
) -> bool {
    const EXEMPT_KINDS: &[&str] = &["view", "controller"];
    const TYPE_KINDS: &[&str] = &["interface", "type"];
    const EXEMPT_SUFFIXES: &[&str] = &[
        "Dto",
        "Request",
        "Response",
        "Upsert",
        "Body",
        "Payload",
        "Command",
        "Query",
        "Handler",
        "Options",
        "Settings",
        "Migration",
        "Validator",
        "Seeder",
        "Profile",
        "Hub",
        "Middleware",
        "Attribute",
        "Exception",
        "Extensions",
        "Configuration",
    ];
    if EXEMPT_KINDS.contains(&kind) {
        return true;
    }
    if TYPE_KINDS.contains(&kind) && (!check_unused_types || !matches!(lang, "ts" | "js" | "vue")) {
        return true;
    }
    EXEMPT_SUFFIXES.iter().any(|s| name.ends_with(s))
}

fn build_active_ident_files<'a>(
    sym_index: &'a SymbolIndex,
    graph: &ModuleGraph,
    reported_orphans: &HashSet<String>,
    production_only: bool,
    target_hashes: &HashSet<u64>,
) -> HashMap<u64, HashSet<&'a str>> {
    let mut map: HashMap<u64, HashSet<&'a str>> = HashMap::with_capacity(target_hashes.len());
    for a in &sym_index.analyses {
        if reported_orphans.contains(&a.rel_path) {
            continue;
        }
        if production_only && is_deadcode_test_path(&a.rel_path) {
            continue;
        }
        // Pure barrel files re-exporting symbols should not count as real consumers
        if graph.barrel_files.contains(&a.rel_path) {
            continue;
        }
        a.for_each_ident_hash(|h, _| {
            if target_hashes.contains(&h) {
                map.entry(h).or_default().insert(a.rel_path.as_str());
            }
        });
    }
    map
}

fn has_external_export_consumer(
    sym: &codeguard_domain::models::SymbolInfo,
    graph: &ModuleGraph,
    active_ident_files: &HashMap<u64, HashSet<&str>>,
    reverse_edges: &HashMap<&str, Vec<&str>>,
) -> bool {
    let Some(ident_files) = active_ident_files.get(&ident_hash(&sym.name)) else {
        return false;
    };
    let use_strict_edges = matches!(sym.language.as_str(), "ts" | "js" | "py");
    if use_strict_edges {
        return graph.has_symbol_consumer(&sym.file, &sym.name, ident_files, reverse_edges);
    }
    ident_files.iter().any(|&p| p != sym.file)
}

fn detect_unused_exports(
    sym_index: &SymbolIndex,
    graph: &ModuleGraph,
    entrypoints: Option<&GlobSet>,
    external_refs: &ExternalRefs,
    reported_orphans: &HashSet<String>,
    cfg: &DeadcodeConfig,
) -> Vec<Issue> {
    let analysis_by_file: HashMap<&str, &crate::ast::FileAstAnalysis> = sym_index
        .analyses
        .iter()
        .map(|a| (a.rel_path.as_str(), a))
        .collect();
    let target_hashes: HashSet<u64> = sym_index
        .symbols
        .iter()
        .filter(|s| s.is_exported)
        .map(|s| ident_hash(&s.name))
        .collect();
    let active_ident_files = build_active_ident_files(
        sym_index,
        graph,
        reported_orphans,
        cfg.production_only,
        &target_hashes,
    );
    let reverse_edges = graph.build_reverse_edges();

    let mut issues = Vec::new();
    for sym in &sym_index.symbols {
        let file_low = sym.file.to_lowercase();
        if !sym.is_exported
            || reported_orphans.contains(&sym.file)
            || is_deadcode_test_path(&sym.file)
            || file_low.ends_with(".d.ts")
            || file_low.contains(".config.")
            || is_externally_referenced(&sym.file, external_refs)
            || entrypoints
                .map(|ep| ep.is_match(&sym.file))
                .unwrap_or(false)
        {
            continue;
        }
        if is_framework_export_exempt(&sym.kind, &sym.name, &sym.language, cfg.check_unused_types) {
            continue;
        }

        if has_external_export_consumer(sym, graph, &active_ident_files, &reverse_edges) {
            continue;
        }

        let same_file_used = analysis_by_file
            .get(sym.file.as_str())
            .map(|a| a.ident_count(&sym.name) > 1 || a.template_idents.contains(&sym.name))
            .unwrap_or(false);

        if same_file_used {
            if cfg.check_unnecessary_exports && matches!(sym.language.as_str(), "ts" | "js" | "py")
            {
                issues.push(make_export_deadcode_issue(sym, true));
            }
            continue;
        }
        issues.push(make_export_deadcode_issue(sym, false));
    }
    issues
}

fn make_export_deadcode_issue(
    sym: &codeguard_domain::models::SymbolInfo,
    same_file_only: bool,
) -> Issue {
    let (rule_id, severity, message, hint) = if same_file_only {
        (
            "builtin.unnecessary-export",
            Severity::Info,
            format!(
                "Exported {} `{}` is only used inside `{}` (0 external importers).",
                sym.kind, sym.name, sym.file
            ),
            "Remove the `export` keyword to keep this symbol private (do not delete the symbol).",
        )
    } else {
        (
            "builtin.unused-export",
            Severity::Warning,
            format!(
                "Exported {} `{}` has 0 production AST references across the repository.",
                sym.kind, sym.name
            ),
            "Safe dead-code candidate: delete unused symbol if not invoked dynamically.",
        )
    };
    Issue {
        id: format!("{rule_id}:{}:{}", sym.file, sym.line),
        rule_id: rule_id.into(),
        category: Category::Deadcode,
        severity,
        workspace: sym.workspace.clone(),
        file: sym.file.clone(),
        line: sym.line,
        message,
        snippet: Some(sym.signature.clone()),
        reuse_hint: Some(hint.into()),
        fingerprint: fingerprint(rule_id, &sym.file, &sym.name),
        in_baseline: false,
    }
}

fn is_implicit_runtime_dep(dep: &str) -> bool {
    const IMPLICIT_DEPS: &[&str] = &[
        "vue",
        "react",
        "react-dom",
        "next",
        "nuxt",
        "vite",
        "tailwindcss",
        "postcss",
        "autoprefixer",
        "typescript",
        "core-js",
        "tslib",
        "zone.js",
        "reflect-metadata",
        "sass",
        "less",
        "esbuild",
        "webpack",
        "rxjs",
    ];
    IMPLICIT_DEPS.contains(&dep)
        || dep.starts_with("@types/")
        || dep.starts_with("@vitejs/")
        || dep.starts_with("@tailwindcss/")
        || dep.starts_with("@storybook/")
        || dep.starts_with("vite-plugin-")
        || dep.starts_with("eslint")
        || dep.starts_with("prettier")
}

fn is_node_builtin_pkg(pkg: &str) -> bool {
    const BUILTINS: &[&str] = &[
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    ];
    BUILTINS.contains(&pkg)
}

fn detect_unused_and_unlisted_dependencies(
    files: &[ScannedFile],
    graph: &ModuleGraph,
    external_refs: &ExternalRefs,
    ignore_deps: &[String],
) -> Vec<Issue> {
    let mut issues = Vec::new();
    let config_contents: Vec<&str> = files
        .iter()
        .filter(|f| {
            f.rel_path.contains(".config.")
                || f.rel_path.ends_with("main.ts")
                || f.rel_path.ends_with("main.js")
        })
        .map(|f| f.content.as_str())
        .collect();

    for manifest in &external_refs.package_manifests {
        for dep in &manifest.dependencies {
            if is_implicit_runtime_dep(dep) || ignore_deps.iter().any(|d| d == dep) {
                continue;
            }
            let imported = graph.external_packages.contains(dep);
            let in_scripts = manifest.script_text.contains(dep.as_str());
            let in_configs = config_contents.iter().any(|c| c.contains(dep.as_str()));
            if imported || in_scripts || in_configs {
                continue;
            }
            let fp = fingerprint("builtin.unused-dependency", &manifest.manifest_path, dep);
            issues.push(Issue {
                id: format!(
                    "builtin.unused-dependency:{}:{}",
                    manifest.manifest_path, dep
                ),
                rule_id: "builtin.unused-dependency".into(),
                category: Category::Deadcode,
                severity: Severity::Warning,
                workspace: manifest.workspace.clone(),
                file: manifest.manifest_path.clone(),
                line: 1,
                message: format!(
                    "Dependency `{}` in `{}` is not imported by any source file.",
                    dep, manifest.manifest_path
                ),
                snippet: Some(format!("\"{dep}\"")),
                reuse_hint: Some("Remove unused package or verify if loaded dynamically.".into()),
                fingerprint: fp,
                in_baseline: false,
            });
        }

        // Unlisted dependencies: imported directly in workspace production code but missing from package.json
        if let Some(imported_map) = graph.external_packages_by_ws.get(&manifest.workspace) {
            let mut unlisted: Vec<(&String, &String)> = imported_map
                .iter()
                .filter(|(pkg, _)| {
                    !is_node_builtin_pkg(pkg)
                        && !manifest.all_declared_deps.contains(*pkg)
                        && !ignore_deps.iter().any(|d| d == *pkg)
                        && !pkg.starts_with('.')
                })
                .collect();
            unlisted.sort_by(|a, b| a.0.cmp(b.0));

            for (pkg, sample_file) in unlisted {
                let fp = fingerprint("builtin.unlisted-dependency", &manifest.manifest_path, pkg);
                issues.push(Issue {
                    id: format!(
                        "builtin.unlisted-dependency:{}:{}",
                        manifest.manifest_path, pkg
                    ),
                    rule_id: "builtin.unlisted-dependency".into(),
                    category: Category::Deadcode,
                    severity: Severity::Warning,
                    workspace: manifest.workspace.clone(),
                    file: sample_file.clone(),
                    line: 1,
                    message: format!(
                        "Unlisted dependency `{}` is imported in `{}` but not declared in `{}`.",
                        pkg, sample_file, manifest.manifest_path
                    ),
                    snippet: Some(format!("import ... from '{pkg}'")),
                    reuse_hint: Some(format!(
                        "Declare `{}` explicitly in `{}` instead of relying on transitive deps.",
                        pkg, manifest.manifest_path
                    )),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }
    }
    issues
}

fn detect_unused_locals_and_imports(
    sym_index: &SymbolIndex,
    reported_orphans: &HashSet<String>,
    production_only: bool,
) -> Vec<Issue> {
    // Only tally workspace-wide totals for private decls actually inside C# `partial` files
    // (typically 0-50 names instead of all ~550k repo identifiers).
    let partial_decl_hashes: HashSet<u64> = sym_index
        .analyses
        .iter()
        .filter(|a| {
            a.is_csharp_partial
                && !reported_orphans.contains(&a.rel_path)
                && !is_deadcode_test_path(&a.rel_path)
        })
        .flat_map(|a| a.private_decls.iter().map(|d| ident_hash(&d.name)))
        .collect();

    let mut ws_ident_totals: HashMap<(&str, u64), usize> =
        HashMap::with_capacity(partial_decl_hashes.len());
    if !partial_decl_hashes.is_empty() {
        for a in &sym_index.analyses {
            if reported_orphans.contains(&a.rel_path)
                || (production_only && is_deadcode_test_path(&a.rel_path))
            {
                continue;
            }
            a.for_each_ident_hash(|h, cnt| {
                if partial_decl_hashes.contains(&h) {
                    *ws_ident_totals
                        .entry((a.workspace.as_str(), h))
                        .or_default() += cnt as usize;
                }
            });
        }
    }

    let mut issues = Vec::new();
    for a in &sym_index.analyses {
        if reported_orphans.contains(&a.rel_path) || is_deadcode_test_path(&a.rel_path) {
            continue;
        }
        for decl in &a.private_decls {
            let count = if a.is_csharp_partial {
                ws_ident_totals
                    .get(&(a.workspace.as_str(), ident_hash(&decl.name)))
                    .copied()
                    .unwrap_or(0)
            } else {
                a.ident_count(&decl.name)
            };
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
                        "Unused {} `{}` is declared but never called (AST verified).",
                        decl.kind, decl.name
                    ),
                    snippet: Some(decl.signature.clone()),
                    reuse_hint: Some("Delete dead private function/method.".into()),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }
        for imp in &a.imports {
            let count = a.ident_count(&imp.name);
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
            message: format!("Large commented-out code block ({run_len} lines)."),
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

/// Single-file AST check for unused imports (used by `analyze_single_file` / PostToolUse hook).
pub fn detect_unused_imports_for_file_with_parsed(
    file: &ScannedFile,
    parsed: &crate::parser::ParsedFile<'_>,
) -> Vec<Issue> {
    let ast_info = crate::ast::analyze_file_ast_with_parsed(file, parsed);
    let mut issues = Vec::new();
    for imp in &ast_info.imports {
        let count = ast_info.ident_count(&imp.name);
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
