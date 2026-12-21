use crate::parser::{extract_vue_script_blocks, language_for_file, node_text};
use codeguard_domain::models::{
    AuditOptions, Category, ExternalRefs, Issue, ScannedFile, Severity,
};
use codeguard_domain::util::fingerprint;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone)]
pub enum ImportedNames {
    Wildcard,
    Named(HashSet<String>),
}

impl ImportedNames {
    fn merge(&mut self, other: ImportedNames) {
        match (self, other) {
            (ImportedNames::Wildcard, _) => {}
            (slot @ ImportedNames::Named(_), ImportedNames::Wildcard) => {
                *slot = ImportedNames::Wildcard;
            }
            (ImportedNames::Named(a), ImportedNames::Named(b)) => {
                a.extend(b);
            }
        }
    }

    pub fn allows(&self, sym: &str) -> bool {
        match self {
            ImportedNames::Wildcard => true,
            ImportedNames::Named(set) => set.contains(sym),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModuleGraph {
    /// File rel_path -> resolved target rel_paths imported/referenced by this file.
    pub edges: HashMap<String, Vec<String>>,
    /// Runtime (non-`import type`) directed edges used for circular-import detection.
    pub value_edges: HashMap<String, Vec<String>>,
    /// (importer, target) -> exact imported symbol names (or Wildcard for `import *` / default / dynamic).
    pub edge_imports: HashMap<(String, String), ImportedNames>,
    /// Target file rel_path -> (reexporter file, re-exported names or Wildcard for `export * from`).
    pub reexport_edges: HashMap<String, Vec<(String, ImportedNames)>>,
    /// Bare external package names imported across JS/TS/Vue files (e.g. "axios", "@heroicons/vue").
    pub external_packages: HashSet<String>,
    /// External packages imported per workspace (excluding test files when checking production deps).
    pub external_packages_by_ws: HashMap<String, HashMap<String, String>>,
    /// Pure barrel files (`has_reexport && !has_own_logic`), excluded from counting as real consumers.
    pub barrel_files: HashSet<String>,
}

/// `(specifier, imported_names, is_type_only)`
type SpecifierEntry = (String, ImportedNames, bool);

struct FileImportExtraction {
    rel_path: String,
    specifiers: Vec<SpecifierEntry>,
    reexport_specifiers: Vec<(String, ImportedNames)>,
    has_reexport: bool,
    has_own_logic: bool,
}

impl ModuleGraph {
    pub fn build(files: &[ScannedFile], external_refs: &ExternalRefs) -> Self {
        let file_set: HashSet<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        let file_list: Vec<&str> = files.iter().map(|f| f.rel_path.as_str()).collect();
        let ws_by_file: HashMap<&str, &str> = files
            .iter()
            .map(|f| (f.rel_path.as_str(), f.workspace.as_str()))
            .collect();

        let extractions: Vec<FileImportExtraction> =
            files.par_iter().map(extract_file_imports).collect();

        let rctx = ResolveCtx {
            file_set: &file_set,
            file_list: &file_list,
            ws_by_file: &ws_by_file,
            external_refs,
        };
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();
        let mut value_edges: HashMap<String, Vec<String>> = HashMap::new();
        let mut edge_imports: HashMap<(String, String), ImportedNames> = HashMap::new();
        let mut reexport_edges: HashMap<String, Vec<(String, ImportedNames)>> = HashMap::new();
        let mut external_packages: HashSet<String> = HashSet::new();
        let mut external_packages_by_ws: HashMap<String, HashMap<String, String>> = HashMap::new();
        let mut barrel_files: HashSet<String> = HashSet::new();

        for ext in extractions {
            if ext.has_reexport && !ext.has_own_logic {
                barrel_files.insert(ext.rel_path.clone());
            }
            let lang = files
                .iter()
                .find(|f| f.rel_path == ext.rel_path)
                .map(|f| f.lang)
                .unwrap_or("other");
            let ws_name = ws_by_file.get(ext.rel_path.as_str()).copied().unwrap_or("");
            let mut resolved = Vec::new();
            let mut resolved_val = Vec::new();
            for (spec, imported_names, is_type_only) in ext.specifiers {
                match resolve_specifier(
                    &ext.rel_path,
                    lang,
                    &spec,
                    &file_set,
                    &file_list,
                    &ws_by_file,
                    external_refs,
                ) {
                    ResolvedImport::Local(targets) => {
                        for t in targets {
                            if t != ext.rel_path {
                                if !resolved.contains(&t) {
                                    resolved.push(t.clone());
                                }
                                if !is_type_only && !resolved_val.contains(&t) {
                                    resolved_val.push(t.clone());
                                }
                                edge_imports
                                    .entry((ext.rel_path.clone(), t))
                                    .and_modify(|cur| cur.merge(imported_names.clone()))
                                    .or_insert_with(|| imported_names.clone());
                            }
                        }
                    }
                    ResolvedImport::ExternalPkg(pkg) => {
                        external_packages.insert(pkg.clone());
                        if !ws_name.is_empty()
                            && !codeguard_domain::config::is_test_path(&ext.rel_path)
                        {
                            external_packages_by_ws
                                .entry(ws_name.to_string())
                                .or_default()
                                .entry(pkg)
                                .or_insert_with(|| ext.rel_path.clone());
                        }
                    }
                    ResolvedImport::None => {}
                }
            }
            record_reexport_edges(
                &ext.rel_path,
                lang,
                ext.reexport_specifiers,
                &rctx,
                &mut reexport_edges,
            );
            value_edges.insert(ext.rel_path.clone(), resolved_val);
            edges.insert(ext.rel_path, resolved);
        }

        Self {
            edges,
            value_edges,
            edge_imports,
            reexport_edges,
            external_packages,
            external_packages_by_ws,
            barrel_files,
        }
    }

    /// Detect runtime circular import cycles (ignoring TS `import type` edges) via Tarjan's SCC.
    /// Reports a cycle whenever ANY member file falls inside `opts` (including `only_files`).
    pub fn detect_import_cycles(&self, files: &[ScannedFile], opts: &AuditOptions) -> Vec<Issue> {
        let ws_by_file: HashMap<&str, &str> = files
            .iter()
            .map(|f| (f.rel_path.as_str(), f.workspace.as_str()))
            .collect();

        let sccs = tarjan_sccs(&self.value_edges);
        let mut issues = Vec::new();
        for mut scc in sccs {
            if scc.len() < 2 {
                continue;
            }
            scc.sort();
            if scc
                .iter()
                .all(|p| codeguard_domain::config::is_test_path(p))
            {
                continue;
            }
            let matching_member = scc.iter().find(|p| {
                let ws = ws_by_file.get(p.as_str()).copied().unwrap_or("default");
                opts.matches_file(ws, p)
            });
            let Some(primary_ref) = matching_member else {
                continue;
            };
            let primary = primary_ref.clone();
            let ws = ws_by_file
                .get(primary.as_str())
                .copied()
                .unwrap_or("default");
            let chain = build_cycle_chain(&scc, &self.value_edges);
            let rule_id = "builtin.import-cycle";
            // Deterministic fingerprint anchored on sorted SCC members so baseline stays stable regardless of edited file
            let fp = fingerprint(rule_id, &scc[0], &scc.join("|"));
            issues.push(Issue {
                id: format!("{rule_id}:{primary}:1"),
                rule_id: rule_id.into(),
                category: Category::Convention,
                severity: Severity::Warning,
                workspace: ws.to_string(),
                file: primary,
                line: 1,
                message: format!("Circular runtime import detected ({} files): {chain}", scc.len()),
                snippet: Some(chain),
                reuse_hint: Some(
                    "Break the cycle by extracting shared types/helpers into a lower-layer leaf module or using `import type`."
                        .into(),
                ),
                fingerprint: fp,
                in_baseline: false,
            });
        }
        issues.sort_by(|a, b| a.file.cmp(&b.file));
        issues
    }

    /// Check whether `sym_name` exported by `target_file` has at least one active non-barrel consumer
    /// (verified at symbol-binding level for direct named imports, and transitively through barrels/facades).
    pub fn has_symbol_consumer(
        &self,
        target_file: &str,
        sym_name: &str,
        active_ident_files: &HashMap<&str, HashSet<&str>>,
        reverse_edges: &HashMap<&str, Vec<&str>>,
    ) -> bool {
        let Some(ident_files) = active_ident_files.get(sym_name) else {
            return false;
        };

        let mut visited: HashSet<&str> = HashSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        visited.insert(target_file);
        queue.push_back(target_file);

        while let Some(curr) = queue.pop_front() {
            if let Some(importers) = reverse_edges.get(curr) {
                for &imp in importers {
                    if imp == target_file {
                        continue;
                    }
                    let allows = self
                        .edge_imports
                        .get(&(imp.to_string(), curr.to_string()))
                        .map(|n| n.allows(sym_name))
                        .unwrap_or(true);
                    if !allows {
                        continue;
                    }
                    if self.barrel_files.contains(imp) {
                        if visited.insert(imp) {
                            queue.push_back(imp);
                        }
                    } else if ident_files.contains(imp) {
                        return true;
                    }
                }
            }
            if let Some(reexporters) = self.reexport_edges.get(curr) {
                for (reexp, reexp_names) in reexporters {
                    if !reexp_names.allows(sym_name) {
                        continue;
                    }
                    if visited.insert(reexp.as_str()) {
                        queue.push_back(reexp.as_str());
                    }
                }
            }
        }
        false
    }

    /// Build reverse adjacency list (`target -> Vec<importer>`) for fast symbol consumer queries.
    pub fn build_reverse_edges(&self) -> HashMap<&str, Vec<&str>> {
        let mut rev: HashMap<&str, Vec<&str>> = HashMap::new();
        for (src, targets) in &self.edges {
            for t in targets {
                rev.entry(t.as_str()).or_default().push(src.as_str());
            }
        }
        rev
    }

    /// Run BFS reachability from root entrypoints across the import graph.
    pub fn reachable_from(&self, roots: &HashSet<String>) -> HashSet<String> {
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        for r in roots {
            if visited.insert(r.clone()) {
                queue.push_back(r.clone());
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(targets) = self.edges.get(&curr) {
                for next in targets {
                    if visited.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        visited
    }
}

enum ResolvedImport {
    Local(Vec<String>),
    ExternalPkg(String),
    None,
}

struct ResolveCtx<'a> {
    file_set: &'a HashSet<&'a str>,
    file_list: &'a [&'a str],
    ws_by_file: &'a HashMap<&'a str, &'a str>,
    external_refs: &'a ExternalRefs,
}

fn record_reexport_edges(
    from_file: &str,
    lang: &str,
    reexport_specifiers: Vec<(String, ImportedNames)>,
    rctx: &ResolveCtx<'_>,
    reexport_edges: &mut HashMap<String, Vec<(String, ImportedNames)>>,
) {
    for (rspec, reexp_names) in reexport_specifiers {
        if let ResolvedImport::Local(targets) = resolve_specifier(
            from_file,
            lang,
            &rspec,
            rctx.file_set,
            rctx.file_list,
            rctx.ws_by_file,
            rctx.external_refs,
        ) {
            for t in targets {
                if t != from_file {
                    let list = reexport_edges.entry(t).or_default();
                    if let Some((_, existing)) = list.iter_mut().find(|(p, _)| p == from_file) {
                        existing.merge(reexp_names.clone());
                    } else {
                        list.push((from_file.to_string(), reexp_names.clone()));
                    }
                }
            }
        }
    }
}

struct ImportSink {
    specifiers: Vec<SpecifierEntry>,
    reexport_specifiers: Vec<(String, ImportedNames)>,
    has_reexport: bool,
    has_own_logic: bool,
}

fn push_wildcard(specifiers: &mut Vec<SpecifierEntry>, spec: String) {
    specifiers.push((spec, ImportedNames::Wildcard, false));
}

fn extract_ts_import_names(stmt: Node, src: &[u8]) -> ImportedNames {
    let mut names = HashSet::new();
    let mut has_clause = false;
    let mut stack = vec![stmt];
    let mut cursor = stmt.walk();
    while let Some(n) = stack.pop() {
        match n.kind() {
            "namespace_import" => return ImportedNames::Wildcard,
            "import_clause" => {
                has_clause = true;
                let mut ic = n.walk();
                for ch in n.children(&mut ic) {
                    if ch.kind() == "identifier" {
                        // Default import (`import Foo from '...'`)
                        return ImportedNames::Wildcard;
                    }
                }
            }
            "import_specifier" => {
                if let Some(orig) = n.child_by_field_name("name") {
                    let s = node_text(orig, src).trim();
                    if !s.is_empty() {
                        names.insert(s.to_string());
                    }
                }
            }
            _ => {}
        }
        for ch in n.children(&mut cursor) {
            stack.push(ch);
        }
    }
    if !has_clause || names.is_empty() {
        ImportedNames::Wildcard
    } else {
        ImportedNames::Named(names)
    }
}

fn extract_ts_reexport_names(stmt: Node, src: &[u8]) -> ImportedNames {
    let mut names = HashSet::new();
    let mut stack = vec![stmt];
    let mut cursor = stmt.walk();
    while let Some(n) = stack.pop() {
        if n.kind() == "export_specifier" {
            if let Some(orig) = n.child_by_field_name("name") {
                let s = node_text(orig, src).trim();
                if !s.is_empty() {
                    names.insert(s.to_string());
                }
            }
        } else if n.kind() == "namespace_export"
            || (!n.is_named() && node_text(n, src).trim() == "*")
        {
            return ImportedNames::Wildcard;
        }
        for ch in n.children(&mut cursor) {
            stack.push(ch);
        }
    }
    if names.is_empty() {
        ImportedNames::Wildcard
    } else {
        ImportedNames::Named(names)
    }
}

fn extract_file_imports(file: &ScannedFile) -> FileImportExtraction {
    let mut sink = ImportSink {
        specifiers: Vec::new(),
        reexport_specifiers: Vec::new(),
        has_reexport: false,
        has_own_logic: false,
    };

    if file.lang == "vue" {
        let ts_lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
        for (_, script_src) in extract_vue_script_blocks(&file.content) {
            parse_imports_in_source(&script_src, ts_lang.clone(), "ts", &mut sink);
        }
    } else if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        parse_imports_in_source(&file.content, language, file.lang, &mut sink);
    }

    FileImportExtraction {
        rel_path: file.rel_path.clone(),
        specifiers: sink.specifiers,
        reexport_specifiers: sink.reexport_specifiers,
        has_reexport: sink.has_reexport,
        has_own_logic: sink.has_own_logic,
    }
}

fn parse_imports_in_source(source: &str, language: Language, lang: &str, sink: &mut ImportSink) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let root = tree.root_node();
    let src = source.as_bytes();
    match lang {
        "ts" | "js" => collect_ts_imports(root, src, sink),
        "py" => collect_py_imports(root, src, &mut sink.specifiers),
        "rs" => collect_rs_imports(root, src, &mut sink.specifiers),
        "go" => collect_go_imports(root, src, &mut sink.specifiers),
        "php" => collect_php_imports(root, src, &mut sink.specifiers),
        _ => {}
    }
}

fn strip_quotes(s: &str) -> String {
    s.trim()
        .trim_matches(|c| matches!(c, '\'' | '"' | '`'))
        .to_string()
}

fn is_ts_inline_type_only(stmt: Node, src: &[u8], spec_kind: &str) -> bool {
    let mut total_specs = 0usize;
    let mut type_specs = 0usize;
    let mut stack = vec![stmt];
    let mut cursor = stmt.walk();
    while let Some(n) = stack.pop() {
        match n.kind() {
            "namespace_import" | "namespace_export" => return false,
            "import_clause" => {
                let mut ic = n.walk();
                if n.children(&mut ic).any(|c| c.kind() == "identifier") {
                    return false; // default runtime import present
                }
            }
            k if k == spec_kind => {
                total_specs += 1;
                let t = node_text(n, src).trim_start();
                if t.starts_with("type ") || t.starts_with("type\t") {
                    type_specs += 1;
                }
            }
            _ => {}
        }
        for ch in n.children(&mut cursor) {
            stack.push(ch);
        }
    }
    total_specs > 0 && total_specs == type_specs
}

fn parse_ts_module_stmt(
    node: Node,
    src: &[u8],
    kw: &str,
    spec_kind: &str,
) -> Option<(String, bool)> {
    let source_node = node.child_by_field_name("source")?;
    let spec = strip_quotes(node_text(source_node, src));
    if spec.is_empty() {
        return None;
    }
    let stmt_txt = node_text(node, src).trim_start();
    let is_type = stmt_txt.starts_with(&format!("{kw} type "))
        || stmt_txt.starts_with(&format!("{kw} type{{"))
        || is_ts_inline_type_only(node, src, spec_kind);
    Some((spec, is_type))
}

fn collect_ts_imports(root: Node, src: &[u8], sink: &mut ImportSink) {
    let mut stack = vec![root];
    let mut cursor = root.walk();
    while let Some(node) = stack.pop() {
        match node.kind() {
            "import_statement" => {
                if let Some((v, is_type)) =
                    parse_ts_module_stmt(node, src, "import", "import_specifier")
                {
                    let names = extract_ts_import_names(node, src);
                    sink.specifiers.push((v, names, is_type));
                }
            }
            "export_statement" => {
                if node.child_by_field_name("source").is_some() {
                    sink.has_reexport = true;
                    if let Some((v, is_type)) =
                        parse_ts_module_stmt(node, src, "export", "export_specifier")
                    {
                        let names = extract_ts_reexport_names(node, src);
                        sink.specifiers.push((v.clone(), names.clone(), is_type));
                        sink.reexport_specifiers.push((v, names));
                    }
                } else {
                    sink.has_own_logic = true;
                }
            }
            "call_expression" => {
                if let Some(callee) = node.child_by_field_name("function") {
                    let callee_txt = node_text(callee, src).trim();
                    if matches!(callee_txt, "import" | "require")
                        && let Some(args) = node.child_by_field_name("arguments")
                    {
                        let mut ac = args.walk();
                        let first = args
                            .children(&mut ac)
                            .find(|c| matches!(c.kind(), "string" | "template_string"));
                        if let Some(first_node) = first {
                            let v = strip_quotes(node_text(first_node, src));
                            if !v.is_empty() && !v.contains("${") {
                                push_wildcard(&mut sink.specifiers, v);
                            }
                        }
                    }
                }
            }
            "function_declaration" | "class_declaration" | "lexical_declaration"
                if node
                    .parent()
                    .map(|p| p.kind() == "program")
                    .unwrap_or(false) =>
            {
                sink.has_own_logic = true;
            }
            _ => {}
        }
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn collect_py_imports(root: Node, src: &[u8], specifiers: &mut Vec<SpecifierEntry>) {
    let mut stack = vec![root];
    let mut cursor = root.walk();
    while let Some(node) = stack.pop() {
        match node.kind() {
            "import_statement" => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    if ch.kind() == "dotted_name" {
                        push_wildcard(specifiers, node_text(ch, src).trim().to_string());
                    } else if ch.kind() == "aliased_import"
                        && let Some(n) = ch.child_by_field_name("name")
                    {
                        push_wildcard(specifiers, node_text(n, src).trim().to_string());
                    }
                }
            }
            "import_from_statement" => {
                if let Some(mod_node) = node.child_by_field_name("module_name") {
                    let base = node_text(mod_node, src).trim().to_string();
                    if !base.is_empty() {
                        push_wildcard(specifiers, base.clone());
                        let mut c = node.walk();
                        for ch in node.children(&mut c) {
                            if ch.kind() == "dotted_name" && ch.id() != mod_node.id() {
                                let name = node_text(ch, src).trim();
                                let sep = if base.ends_with('.') { "" } else { "." };
                                push_wildcard(specifiers, format!("{base}{sep}{name}"));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn collect_rs_imports(root: Node, src: &[u8], specifiers: &mut Vec<SpecifierEntry>) {
    let mut stack = vec![root];
    let mut cursor = root.walk();
    while let Some(node) = stack.pop() {
        if node.kind() == "mod_item" && node.child_by_field_name("body").is_none() {
            if let Some(name_node) = node.child_by_field_name("name") {
                push_wildcard(
                    specifiers,
                    format!("mod:{}", node_text(name_node, src).trim()),
                );
            }
        } else if node.kind() == "use_declaration" {
            let txt = node_text(node, src);
            if let Some(rest) = txt.split("crate::").nth(1)
                && let Some(seg) = rest.split("::").next()
            {
                let seg = seg.trim().trim_end_matches(';');
                if !seg.is_empty() && seg.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    push_wildcard(specifiers, format!("crate:{seg}"));
                }
            }
        }
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn collect_go_imports(root: Node, src: &[u8], specifiers: &mut Vec<SpecifierEntry>) {
    let mut stack = vec![root];
    let mut cursor = root.walk();
    while let Some(node) = stack.pop() {
        if node.kind() == "import_spec"
            && let Some(p) = node.child_by_field_name("path")
        {
            let v = strip_quotes(node_text(p, src));
            if !v.is_empty() {
                push_wildcard(specifiers, v);
            }
        }
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn collect_php_imports(root: Node, src: &[u8], specifiers: &mut Vec<SpecifierEntry>) {
    let mut stack = vec![root];
    let mut cursor = root.walk();
    while let Some(node) = stack.pop() {
        if node.kind() == "namespace_use_clause" {
            let txt = node_text(node, src).trim().replace('\\', "/");
            if let Some(clean) = txt.split_whitespace().next() {
                push_wildcard(specifiers, clean.trim_start_matches('/').to_string());
            }
        } else if matches!(
            node.kind(),
            "require_expression"
                | "require_once_expression"
                | "include_expression"
                | "include_once_expression"
        ) {
            let txt = node_text(node, src);
            for part in txt.split(['\'', '"']) {
                if part.ends_with(".php") {
                    push_wildcard(specifiers, part.trim_start_matches('/').to_string());
                }
            }
        }
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn resolve_specifier(
    from_file: &str,
    lang: &str,
    spec: &str,
    file_set: &HashSet<&str>,
    file_list: &[&str],
    ws_by_file: &HashMap<&str, &str>,
    external_refs: &ExternalRefs,
) -> ResolvedImport {
    match lang {
        "ts" | "js" | "vue" => resolve_js_ts(from_file, spec, file_set, external_refs),
        "py" => resolve_python(from_file, spec, file_set, file_list),
        "rs" => resolve_rust(from_file, spec, file_set),
        "go" => resolve_go(from_file, spec, file_list, ws_by_file),
        "php" => resolve_php(from_file, spec, file_set, file_list),
        _ => ResolvedImport::None,
    }
}

fn normalize_join(base_dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in base_dir.split('/').chain(rel.split('/')) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn match_js_candidate(base: &str, file_set: &HashSet<&str>) -> Option<String> {
    let clean = base.trim_end_matches('/');
    if file_set.contains(clean) {
        return Some(clean.to_string());
    }
    // Strip `.js` / `.mjs` ESM import extension pointing to `.ts` / `.tsx`
    let stripped = clean
        .strip_suffix(".js")
        .or_else(|| clean.strip_suffix(".mjs"))
        .unwrap_or(clean);
    for ext in ["ts", "tsx", "mts", "js", "jsx", "mjs", "cjs", "vue"] {
        let cand = format!("{stripped}.{ext}");
        if file_set.contains(cand.as_str()) {
            return Some(cand);
        }
    }
    for idx in [
        "index.ts",
        "index.tsx",
        "index.js",
        "index.jsx",
        "index.mjs",
        "index.vue",
    ] {
        let cand = format!("{clean}/{idx}");
        if file_set.contains(cand.as_str()) {
            return Some(cand);
        }
    }
    None
}

fn resolve_js_ts(
    from_file: &str,
    spec: &str,
    file_set: &HashSet<&str>,
    external_refs: &ExternalRefs,
) -> ResolvedImport {
    let spec = spec.split('?').next().unwrap_or(spec);
    if spec.starts_with('.') {
        let dir = Path::new(from_file)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        let joined = normalize_join(dir, spec);
        return match match_js_candidate(&joined, file_set) {
            Some(found) => ResolvedImport::Local(vec![found]),
            None => ResolvedImport::None,
        };
    }

    // Try tsconfig path aliases first (never fall through to ExternalPkg if alias matches!)
    let mut matched_alias = false;
    for (prefix, target_dir) in &external_refs.path_aliases {
        if let Some(rest) = spec.strip_prefix(prefix.as_str()) {
            matched_alias = true;
            let joined = format!("{target_dir}{rest}");
            if let Some(found) = match_js_candidate(&joined, file_set) {
                return ResolvedImport::Local(vec![found]);
            }
        }
    }
    if matched_alias {
        return ResolvedImport::None;
    }

    // Common fallback `@/` / `~/` / `#/` -> local alias (never an external npm package)
    if let Some(rest) = spec
        .strip_prefix("@/")
        .or_else(|| spec.strip_prefix("~/"))
        .or_else(|| spec.strip_prefix("#/"))
    {
        let src_base = if let Some(idx) = from_file.find("/src/") {
            format!("{}/src/{}", &from_file[..idx], rest)
        } else {
            format!("src/{rest}")
        };
        return match match_js_candidate(&src_base, file_set) {
            Some(found) => ResolvedImport::Local(vec![found]),
            None => ResolvedImport::None,
        };
    }

    // Bare external package specifier (e.g. `axios`, `@heroicons/vue/24/outline`)
    if let Some(pkg) = extract_npm_package_name(spec) {
        return ResolvedImport::ExternalPkg(pkg);
    }
    ResolvedImport::None
}

fn is_non_code_asset_spec(spec: &str) -> bool {
    const ASSET_EXTS: &[&str] = &[
        ".css", ".scss", ".sass", ".less", ".styl", ".svg", ".png", ".jpg", ".jpeg", ".webp",
        ".gif", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".json", ".wasm", ".txt", ".md",
    ];
    let low = spec.to_lowercase();
    ASSET_EXTS.iter().any(|ext| low.ends_with(ext))
}

fn extract_npm_package_name(spec: &str) -> Option<String> {
    if spec.starts_with('/')
        || spec.starts_with("@/")
        || spec.starts_with("~/")
        || spec.starts_with('#')
        || spec.starts_with("node:")
        || spec.starts_with("virtual:")
        || is_non_code_asset_spec(spec)
    {
        return None;
    }
    if spec.starts_with('@') {
        let mut parts = spec.split('/');
        let scope = parts.next()?;
        let name = parts.next()?;
        if scope.len() < 2 || name.is_empty() {
            return None;
        }
        Some(format!("{scope}/{name}"))
    } else {
        let first = spec.split('/').next()?;
        if first.is_empty() {
            None
        } else {
            Some(first.to_string())
        }
    }
}

fn resolve_python(
    from_file: &str,
    spec: &str,
    file_set: &HashSet<&str>,
    file_list: &[&str],
) -> ResolvedImport {
    let leading_dots = spec.chars().take_while(|&c| c == '.').count();
    let rest = &spec[leading_dots..];
    let mod_rel = rest.replace('.', "/");

    if leading_dots > 0 {
        let mut dir = Path::new(from_file)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("")
            .to_string();
        for _ in 1..leading_dots {
            dir = Path::new(&dir)
                .parent()
                .and_then(|p| p.to_str())
                .unwrap_or("")
                .to_string();
        }
        let joined = normalize_join(&dir, &mod_rel);
        for cand in [format!("{joined}.py"), format!("{joined}/__init__.py")] {
            if file_set.contains(cand.as_str()) {
                return ResolvedImport::Local(vec![cand]);
            }
        }
        return ResolvedImport::None;
    }

    if mod_rel.is_empty() {
        return ResolvedImport::None;
    }
    let py_suffix = format!("{mod_rel}.py");
    let init_suffix = format!("{mod_rel}/__init__.py");
    match_path_suffixes(file_list, &py_suffix, &init_suffix)
}

fn match_path_suffixes(file_list: &[&str], suffix_a: &str, suffix_b: &str) -> ResolvedImport {
    let slash_a = format!("/{suffix_a}");
    let slash_b = format!("/{suffix_b}");
    let matches: Vec<String> = file_list
        .iter()
        .filter(|&&p| {
            p == suffix_a || p == suffix_b || p.ends_with(&slash_a) || p.ends_with(&slash_b)
        })
        .map(|s| (*s).to_string())
        .collect();
    if matches.is_empty() {
        ResolvedImport::None
    } else {
        ResolvedImport::Local(matches)
    }
}

fn resolve_rust(from_file: &str, spec: &str, file_set: &HashSet<&str>) -> ResolvedImport {
    let dir = Path::new(from_file)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let stem = Path::new(from_file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if let Some(mod_name) = spec.strip_prefix("mod:") {
        let base_dirs = if matches!(stem, "lib" | "main" | "mod") {
            vec![dir.to_string()]
        } else {
            vec![normalize_join(dir, stem), dir.to_string()]
        };
        for bd in base_dirs {
            for cand in [
                normalize_join(&bd, &format!("{mod_name}.rs")),
                normalize_join(&bd, &format!("{mod_name}/mod.rs")),
            ] {
                if file_set.contains(cand.as_str()) {
                    return ResolvedImport::Local(vec![cand]);
                }
            }
        }
    } else if let Some(crate_mod) = spec.strip_prefix("crate:") {
        let crate_src = from_file
            .find("/src/")
            .map(|i| format!("{}/src", &from_file[..i]))
            .unwrap_or_else(|| "src".to_string());
        for cand in [
            normalize_join(&crate_src, &format!("{crate_mod}.rs")),
            normalize_join(&crate_src, &format!("{crate_mod}/mod.rs")),
        ] {
            if file_set.contains(cand.as_str()) {
                return ResolvedImport::Local(vec![cand]);
            }
        }
    }
    ResolvedImport::None
}

fn resolve_go(
    from_file: &str,
    spec: &str,
    file_list: &[&str],
    ws_by_file: &HashMap<&str, &str>,
) -> ResolvedImport {
    let from_ws = ws_by_file.get(from_file).copied();
    let parts: Vec<&str> = spec.split('/').collect();
    // Try matching trailing 1..=3 path segments against workspace directories containing .go files
    for take in (1..=parts.len().min(3)).rev() {
        let suffix = parts[parts.len() - take..].join("/");
        let needle_mid = format!("/{suffix}/");
        let needle_start = format!("{suffix}/");
        let matches: Vec<String> = file_list
            .iter()
            .filter(|&&p| {
                p.ends_with(".go")
                    && ws_by_file.get(p).copied() == from_ws
                    && (p.starts_with(&needle_start) || p.contains(&needle_mid))
            })
            .map(|s| (*s).to_string())
            .collect();
        if !matches.is_empty() {
            return ResolvedImport::Local(matches);
        }
    }
    ResolvedImport::None
}

fn resolve_php(
    from_file: &str,
    spec: &str,
    file_set: &HashSet<&str>,
    file_list: &[&str],
) -> ResolvedImport {
    if spec.ends_with(".php") {
        let dir = Path::new(from_file)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        let joined = normalize_join(dir, spec);
        if file_set.contains(joined.as_str()) {
            return ResolvedImport::Local(vec![joined]);
        }
    }
    let suffix = format!("{}.php", spec.trim_end_matches(".php"));
    let stripped_app = suffix
        .strip_prefix("App/")
        .map(|s| format!("app/{s}"))
        .unwrap_or_else(|| suffix.clone());
    match_path_suffixes(file_list, &suffix, &stripped_app)
}

// ── Tarjan Strongly Connected Components (Runtime Circular Import Detection) ──

struct TarjanState<'a> {
    adj: &'a HashMap<String, Vec<String>>,
    index: usize,
    indices: HashMap<&'a str, usize>,
    lowlink: HashMap<&'a str, usize>,
    on_stack: HashSet<&'a str>,
    stack: Vec<&'a str>,
    sccs: Vec<Vec<String>>,
}

fn tarjan_sccs(adj: &HashMap<String, Vec<String>>) -> Vec<Vec<String>> {
    let mut keys: Vec<&str> = adj.keys().map(|s| s.as_str()).collect();
    keys.sort_unstable();
    let mut state = TarjanState {
        adj,
        index: 0,
        indices: HashMap::new(),
        lowlink: HashMap::new(),
        on_stack: HashSet::new(),
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for v in keys {
        if !state.indices.contains_key(v) {
            strongconnect(v, &mut state);
        }
    }
    state.sccs
}

fn strongconnect<'a>(v: &'a str, st: &mut TarjanState<'a>) {
    st.indices.insert(v, st.index);
    st.lowlink.insert(v, st.index);
    st.index += 1;
    st.stack.push(v);
    st.on_stack.insert(v);

    if let Some(neighbors) = st.adj.get(v) {
        for w in neighbors {
            let w_str = w.as_str();
            if !st.indices.contains_key(w_str) {
                strongconnect(w_str, st);
                let lw = st.lowlink[w_str];
                let lv = st.lowlink[v];
                if lw < lv {
                    st.lowlink.insert(v, lw);
                }
            } else if st.on_stack.contains(w_str) {
                let iw = st.indices[w_str];
                let lv = st.lowlink[v];
                if iw < lv {
                    st.lowlink.insert(v, iw);
                }
            }
        }
    }

    if st.lowlink[v] == st.indices[v] {
        let mut scc = Vec::new();
        while let Some(w) = st.stack.pop() {
            st.on_stack.remove(w);
            scc.push(w.to_string());
            if w == v {
                break;
            }
        }
        st.sccs.push(scc);
    }
}

fn build_cycle_chain(scc: &[String], adj: &HashMap<String, Vec<String>>) -> String {
    let member_set: HashSet<&str> = scc.iter().map(|s| s.as_str()).collect();
    let start = scc[0].as_str();
    let mut path = vec![start];
    let mut visited: HashSet<&str> = HashSet::from([start]);
    let mut curr = start;
    for _ in 0..scc.len().min(6) {
        let next = adj
            .get(curr)
            .and_then(|ns| {
                ns.iter()
                    .find(|n| n.as_str() == start && path.len() >= 2)
                    .or_else(|| {
                        ns.iter().find(|n| {
                            member_set.contains(n.as_str()) && !visited.contains(n.as_str())
                        })
                    })
            })
            .map(|s| s.as_str());
        match next {
            Some(n) if n == start => {
                path.push(start);
                break;
            }
            Some(n) => {
                path.push(n);
                visited.insert(n);
                curr = n;
            }
            None => break,
        }
    }
    path.join(" -> ")
}
