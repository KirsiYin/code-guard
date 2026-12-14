use crate::models::SymbolInfo;
use crate::scanner::{truncate_str, ScannedFile};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone)]
pub struct LocalDecl {
    pub name: String,
    pub kind: String,
    pub line: usize,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct ImportBinding {
    pub name: String,
    pub line: usize,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct FileAstAnalysis {
    pub rel_path: String,
    pub workspace: String,
    pub is_csharp_partial: bool,
    pub exported_symbols: Vec<SymbolInfo>,
    pub private_decls: Vec<LocalDecl>,
    pub imports: Vec<ImportBinding>,
    /// Identifier occurrence counts from real AST nodes (comments & strings excluded!)
    pub ident_counts: HashMap<String, usize>,
    /// Extra tokens appearing inside Vue <template> (so imports/locals used in template are not flagged)
    pub template_idents: HashSet<String>,
}

pub fn analyze_file_ast(file: &ScannedFile) -> FileAstAnalysis {
    let is_csharp_partial = file.lang == "cs"
        && (file.content.contains("partial class ")
            || file.content.contains("partial record ")
            || file.content.contains("partial struct "));

    let mut result = FileAstAnalysis {
        rel_path: file.rel_path.clone(),
        workspace: file.workspace.clone(),
        is_csharp_partial,
        exported_symbols: Vec::new(),
        private_decls: Vec::new(),
        imports: Vec::new(),
        ident_counts: HashMap::new(),
        template_idents: HashSet::new(),
    };

    if file.lang == "vue" {
        analyze_vue_sfc(file, &mut result);
        return result;
    }

    let Some(language) = language_for_file(&file.rel_path, file.lang) else {
        return result;
    };

    parse_and_extract(
        &file.content,
        0,
        language,
        file.lang,
        &file.workspace,
        &file.rel_path,
        &mut result,
    );

    result
}

pub(crate) fn language_for_file(rel_path: &str, lang: &str) -> Option<Language> {
    match lang {
        "ts" => {
            if rel_path.ends_with(".tsx") {
                Some(tree_sitter_typescript::LANGUAGE_TSX.into())
            } else {
                Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            }
        }
        "js" => Some(tree_sitter_javascript::LANGUAGE.into()),
        "cs" => Some(tree_sitter_c_sharp::LANGUAGE.into()),
        "py" => Some(tree_sitter_python::LANGUAGE.into()),
        "go" => Some(tree_sitter_go::LANGUAGE.into()),
        "php" => Some(tree_sitter_php::LANGUAGE_PHP.into()),
        "rs" => Some(tree_sitter_rust::LANGUAGE.into()),
        _ => None,
    }
}

fn analyze_vue_sfc(file: &ScannedFile, out: &mut FileAstAnalysis) {
    // 1. Register the Vue SFC component itself as an exported symbol
    let stem = Path::new(&file.rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    if !stem.is_empty() {
        let kind = if file.rel_path.contains("/atoms/") {
            "component:atom"
        } else if file.rel_path.contains("/molecules/") {
            "component:molecule"
        } else if file.rel_path.contains("/organisms/") {
            "component:organism"
        } else if file.rel_path.contains("/templates/") {
            "component:template"
        } else if file.rel_path.contains("/views/") || file.rel_path.contains("/pages/") {
            "view"
        } else {
            "component"
        };

        let props_hint = file
            .content
            .lines()
            .find(|l| l.contains("defineProps"))
            .map(|l| truncate_str(l.trim(), 90))
            .unwrap_or_else(|| format!("<{} />", stem));

        out.exported_symbols.push(SymbolInfo {
            name: stem,
            kind: kind.to_string(),
            workspace: file.workspace.clone(),
            language: "vue".to_string(),
            file: file.rel_path.clone(),
            line: 1,
            signature: props_hint,
            usage_count: 0,
            is_exported: true,
        });
    }

    // 2. Collect template identifiers using nesting depth (handles nested <template #slot> cleanly!)
    let mut template_depth: usize = 0;
    for line in file.content.lines() {
        let opens = line.matches("<template").count();
        let closes = line.matches("</template>").count();
        if template_depth == 0 && opens > 0 {
            template_depth = template_depth.saturating_add(opens).saturating_sub(closes);
            continue;
        }
        if template_depth > 0 {
            for tok in line.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
                if !tok.is_empty() {
                    out.template_idents.insert(tok.to_string());
                    if tok.contains('-') {
                        let pascal = kebab_to_pascal(tok);
                        if !pascal.is_empty() {
                            out.template_idents.insert(pascal);
                        }
                    }
                }
            }
            template_depth = template_depth.saturating_add(opens).saturating_sub(closes);
        }
    }

    // 3. Extract every <script ...>...</script> block and parse with Tree-sitter TypeScript
    let lines: Vec<&str> = file.content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.starts_with("<script") && !t.contains("</script>") {
            let start_line = i + 1;
            let mut j = start_line;
            while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                j += 1;
            }
            let script_src = lines[start_line..j].join("\n");
            let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
            parse_and_extract(
                &script_src,
                start_line,
                lang,
                "ts",
                &file.workspace,
                &file.rel_path,
                out,
            );
            i = j + 1;
        } else {
            i += 1;
        }
    }

    // Merge template_idents into ident_counts so cross-file symbol usage sees Vue template components/helpers
    for tok in &out.template_idents {
        *out.ident_counts.entry(tok.clone()).or_default() += 1;
    }
}

fn parse_and_extract(
    source: &str,
    line_offset: usize,
    language: Language,
    lang: &str,
    workspace: &str,
    rel_path: &str,
    out: &mut FileAstAnalysis,
) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let root = tree.root_node();
    let src = source.as_bytes();

    // 1. Walk full tree once to count real AST identifiers (comments & strings skipped automatically!)
    collect_ast_identifiers(root, src, &mut out.ident_counts);

    // 2. Extract declarations & imports using language-specific AST node structure
    match lang {
        "ts" | "js" => extract_ts_js_ast(root, src, line_offset, lang, workspace, rel_path, out),
        "cs" => extract_csharp_ast(root, src, line_offset, workspace, rel_path, out),
        "py" => extract_python_ast(root, src, line_offset, workspace, rel_path, out),
        "go" => extract_go_ast(root, src, line_offset, workspace, rel_path, out),
        "php" => extract_php_ast(root, src, line_offset, workspace, rel_path, out),
        "rs" => extract_rust_ast(root, src, line_offset, workspace, rel_path, out),
        _ => {}
    }
}

fn collect_ast_identifiers(node: Node, src: &[u8], counts: &mut HashMap<String, usize>) {
    let mut cursor = node.walk();
    let mut stack = vec![(node, false)];

    while let Some((curr, in_attr)) = stack.pop() {
        let kind = curr.kind();
        if kind.contains("comment") {
            continue;
        }

        let is_string_kind = matches!(
            kind,
            "string_literal"
                | "verbatim_string_literal"
                | "raw_string_literal"
                | "interpolated_string_text"
                | "interpolated_verbatim_string_text"
                | "interpolated_raw_string_text"
                | "string_fragment"
                | "string_content"
                | "character_literal"
        );

        if is_string_kind {
            // Inside attributes/decorators (e.g. `#[serde(default = "default_mode")]`, `[MemberData("Cases")]`),
            // string arguments frequently reference private callback/helper names.
            if in_attr {
                if let Ok(text) = curr.utf8_text(src) {
                    for tok in text.split(|c: char| !c.is_alphanumeric() && c != '_') {
                        if tok.len() >= 3 {
                            *counts.entry(tok.to_string()).or_default() += 1;
                        }
                    }
                }
            }
            continue;
        }

        let next_in_attr = in_attr
            || matches!(
                kind,
                "attribute_item" | "inner_attribute_item" | "attribute_list" | "decorator"
            );

        if matches!(
            kind,
            "identifier"
                | "type_identifier"
                | "property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
                | "field_identifier"
                | "name"
        ) {
            if let Ok(text) = curr.utf8_text(src) {
                if !text.is_empty() {
                    *counts.entry(text.to_string()).or_default() += 1;
                }
            }
        }
        for child in curr.children(&mut cursor) {
            stack.push((child, next_in_attr));
        }
    }
}

fn node_text<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

fn first_line_sig(node: Node, src: &[u8]) -> String {
    let txt = node_text(node, src);
    let first = txt.lines().next().unwrap_or("").trim();
    truncate_str(first, 100)
}

fn extract_ts_js_ast(
    root: Node,
    src: &[u8],
    line_offset: usize,
    lang: &str,
    workspace: &str,
    rel_path: &str,
    out: &mut FileAstAnalysis,
) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        let kind = child.kind();
        let line = child.start_position().row + 1 + line_offset;

        match kind {
            "import_statement" => {
                // Skip `import type { ... }` from unused-import checks? Actually type imports are also real bindings in TS AST!
                let stmt_text = first_line_sig(child, src);
                collect_ts_imports(child, src, line, &stmt_text, &mut out.imports);
            }
            "export_statement" => {
                let mut ec = child.walk();
                for inner in child.children(&mut ec) {
                    extract_ts_decl(inner, src, line_offset, lang, workspace, rel_path, true, out);
                }
            }
            "function_declaration" => {
                extract_ts_decl(child, src, line_offset, lang, workspace, rel_path, false, out);
            }
            _ => {}
        }
    }
}

fn collect_ts_imports(
    node: Node,
    src: &[u8],
    line: usize,
    snippet: &str,
    imports: &mut Vec<ImportBinding>,
) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "import_clause" | "named_imports" => {
                collect_ts_imports(child, src, line, snippet, imports);
            }
            "import_specifier" => {
                let bound = child
                    .child_by_field_name("alias")
                    .or_else(|| child.child_by_field_name("name"));
                if let Some(id_node) = bound {
                    let name = node_text(id_node, src).trim();
                    if !name.is_empty() && !name.starts_with('_') {
                        imports.push(ImportBinding {
                            name: name.to_string(),
                            line,
                            snippet: snippet.to_string(),
                        });
                    }
                }
            }
            "namespace_import" => {
                let mut nc = child.walk();
                for nchild in child.children(&mut nc) {
                    if nchild.kind() == "identifier" {
                        let name = node_text(nchild, src).trim();
                        if !name.is_empty() && !name.starts_with('_') {
                            imports.push(ImportBinding {
                                name: name.to_string(),
                                line,
                                snippet: snippet.to_string(),
                            });
                        }
                    }
                }
            }
            "identifier" => {
                // Default import: `import Foo from '...'`
                let name = node_text(child, src).trim();
                if !name.is_empty() && !name.starts_with('_') {
                    imports.push(ImportBinding {
                        name: name.to_string(),
                        line,
                        snippet: snippet.to_string(),
                    });
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_ts_decl(
    node: Node,
    src: &[u8],
    line_offset: usize,
    lang: &str,
    workspace: &str,
    rel_path: &str,
    is_exported: bool,
    out: &mut FileAstAnalysis,
) {
    let line = node.start_position().row + 1 + line_offset;
    let sig = first_line_sig(node, src);

    match node.kind() {
        "function_declaration" => {
            if let Some(n) = node.child_by_field_name("name") {
                let name = node_text(n, src).to_string();
                if is_exported {
                    let kind = classify_ts_kind(&name, "function", rel_path);
                    out.exported_symbols.push(SymbolInfo {
                        name,
                        kind,
                        workspace: workspace.to_string(),
                        language: lang.to_string(),
                        file: rel_path.to_string(),
                        line,
                        signature: sig,
                        usage_count: 0,
                        is_exported: true,
                    });
                } else if !name.starts_with('_') {
                    out.private_decls.push(LocalDecl {
                        name,
                        kind: "function".into(),
                        line,
                        signature: sig,
                    });
                }
            }
        }
        "lexical_declaration" | "variable_declaration" if is_exported => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.kind() == "variable_declarator" {
                    if let Some(n) = ch.child_by_field_name("name") {
                        if n.kind() == "identifier" {
                            let name = node_text(n, src).to_string();
                            let kind = classify_ts_kind(&name, "const", rel_path);
                            out.exported_symbols.push(SymbolInfo {
                                name,
                                kind,
                                workspace: workspace.to_string(),
                                language: lang.to_string(),
                                file: rel_path.to_string(),
                                line,
                                signature: sig.clone(),
                                usage_count: 0,
                                is_exported: true,
                            });
                        }
                    }
                }
            }
        }
        "class_declaration" | "enum_declaration" | "interface_declaration" | "type_alias_declaration"
            if is_exported =>
        {
            if let Some(n) = node.child_by_field_name("name") {
                let name = node_text(n, src).to_string();
                let raw_kind = match node.kind() {
                    "class_declaration" => "class",
                    "enum_declaration" => "enum",
                    "interface_declaration" => "interface",
                    _ => "type",
                };
                out.exported_symbols.push(SymbolInfo {
                    name,
                    kind: raw_kind.to_string(),
                    workspace: workspace.to_string(),
                    language: lang.to_string(),
                    file: rel_path.to_string(),
                    line,
                    signature: sig,
                    usage_count: 0,
                    is_exported: true,
                });
            }
        }
        _ => {}
    }
}

fn classify_ts_kind(name: &str, raw_kind: &str, rel_path: &str) -> String {
    if name.starts_with("use") && (raw_kind == "function" || raw_kind == "const") {
        "composable".into()
    } else if rel_path.contains("constants/") || rel_path.contains("paths.ts") {
        "constant".into()
    } else if rel_path.contains("services/") {
        "service".into()
    } else if rel_path.contains("stores/") {
        "store".into()
    } else {
        raw_kind.into()
    }
}

fn extract_csharp_ast(
    root: Node,
    src: &[u8],
    line_offset: usize,
    workspace: &str,
    rel_path: &str,
    out: &mut FileAstAnalysis,
) {
    let mut stack = vec![root];
    let mut cursor = root.walk();

    while let Some(node) = stack.pop() {
        let kind = node.kind();
        let line = node.start_position().row + 1 + line_offset;

        match kind {
            "class_declaration"
            | "record_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "struct_declaration" => {
                let mods = collect_cs_modifiers(node, src);
                if mods.contains(&"public") {
                    if let Some(n) = node.child_by_field_name("name") {
                        let name = node_text(n, src).to_string();
                        let sym_kind = if kind == "enum_declaration" {
                            "enum"
                        } else if kind == "interface_declaration" {
                            "interface"
                        } else if rel_path.contains("/Constants/") || name.ends_with("Codes") {
                            "constant"
                        } else if name.ends_with("Service") {
                            "service"
                        } else if name.ends_with("Controller") {
                            "controller"
                        } else if name.ends_with("Repository") {
                            "repository"
                        } else if kind == "record_declaration" {
                            "record"
                        } else {
                            "class"
                        };
                        out.exported_symbols.push(SymbolInfo {
                            name,
                            kind: sym_kind.to_string(),
                            workspace: workspace.to_string(),
                            language: "cs".to_string(),
                            file: rel_path.to_string(),
                            line,
                            signature: first_line_sig(node, src),
                            usage_count: 0,
                            is_exported: true,
                        });
                    }
                }
            }
            "method_declaration" => {
                let mods = collect_cs_modifiers(node, src);
                let has_attr = has_cs_attribute(node);
                if mods.contains(&"private")
                    && !mods.contains(&"override")
                    && !has_attr
                {
                    if let Some(n) = node.child_by_field_name("name") {
                        let name = node_text(n, src).to_string();
                        if name.len() >= 3 && !matches!(name.as_str(), "Dispose" | "Main") {
                            out.private_decls.push(LocalDecl {
                                name,
                                kind: "private method".into(),
                                line,
                                signature: first_line_sig(node, src),
                            });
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

fn collect_cs_modifiers<'a>(node: Node, src: &'a [u8]) -> Vec<&'a str> {
    let mut mods = Vec::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "modifier" {
            mods.push(node_text(ch, src).trim());
        }
    }
    mods
}

fn has_cs_attribute(node: Node) -> bool {
    let mut c = node.walk();
    let found = node.children(&mut c).any(|ch| ch.kind() == "attribute_list");
    found
}

fn extract_python_ast(
    root: Node,
    src: &[u8],
    line_offset: usize,
    workspace: &str,
    rel_path: &str,
    out: &mut FileAstAnalysis,
) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        let target = if child.kind() == "decorated_definition" {
            let mut dc = child.walk();
            let found = child
                .children(&mut dc)
                .find(|c| matches!(c.kind(), "function_definition" | "class_definition"));
            found
        } else {
            Some(child)
        };
        let Some(node) = target else { continue };
        let line = node.start_position().row + 1 + line_offset;

        if matches!(node.kind(), "function_definition" | "class_definition") {
            if let Some(n) = node.child_by_field_name("name") {
                let name = node_text(n, src).to_string();
                let kind = if node.kind() == "class_definition" { "class" } else { "def" };
                if name.starts_with('_') && !name.starts_with("__") {
                    out.private_decls.push(LocalDecl {
                        name,
                        kind: "private def".into(),
                        line,
                        signature: first_line_sig(node, src),
                    });
                } else if !name.starts_with("__") {
                    out.exported_symbols.push(SymbolInfo {
                        name,
                        kind: kind.into(),
                        workspace: workspace.to_string(),
                        language: "py".into(),
                        file: rel_path.to_string(),
                        line,
                        signature: first_line_sig(node, src),
                        usage_count: 0,
                        is_exported: true,
                    });
                }
            }
        }
    }
}

fn extract_go_ast(
    root: Node,
    src: &[u8],
    line_offset: usize,
    workspace: &str,
    rel_path: &str,
    out: &mut FileAstAnalysis,
) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        let line = child.start_position().row + 1 + line_offset;
        match child.kind() {
            "function_declaration" | "method_declaration" => {
                if let Some(n) = child.child_by_field_name("name") {
                    let name = node_text(n, src).to_string();
                    let is_pub = name.chars().next().map(|c| c.is_uppercase()).unwrap_or(false);
                    if is_pub {
                        out.exported_symbols.push(SymbolInfo {
                            name,
                            kind: "function".into(),
                            workspace: workspace.to_string(),
                            language: "go".into(),
                            file: rel_path.to_string(),
                            line,
                            signature: first_line_sig(child, src),
                            usage_count: 0,
                            is_exported: true,
                        });
                    } else if child.kind() == "function_declaration" && name != "main" && name != "init" {
                        out.private_decls.push(LocalDecl {
                            name,
                            kind: "unexported func".into(),
                            line,
                            signature: first_line_sig(child, src),
                        });
                    }
                }
            }
            "type_declaration" => {
                let mut tc = child.walk();
                for spec in child.children(&mut tc) {
                    if spec.kind() == "type_spec" {
                        if let Some(n) = spec.child_by_field_name("name") {
                            let name = node_text(n, src).to_string();
                            if name.chars().next().map(|c| c.is_uppercase()).unwrap_or(false) {
                                out.exported_symbols.push(SymbolInfo {
                                    name,
                                    kind: "type".into(),
                                    workspace: workspace.to_string(),
                                    language: "go".into(),
                                    file: rel_path.to_string(),
                                    line,
                                    signature: first_line_sig(child, src),
                                    usage_count: 0,
                                    is_exported: true,
                                });
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_php_ast(
    root: Node,
    src: &[u8],
    line_offset: usize,
    workspace: &str,
    rel_path: &str,
    out: &mut FileAstAnalysis,
) {
    let mut stack = vec![root];
    let mut cursor = root.walk();
    while let Some(node) = stack.pop() {
        let line = node.start_position().row + 1 + line_offset;
        if matches!(
            node.kind(),
            "class_declaration" | "interface_declaration" | "trait_declaration" | "enum_declaration"
        ) {
            if let Some(n) = node.child_by_field_name("name") {
                let name = node_text(n, src).to_string();
                let k = node.kind().trim_end_matches("_declaration");
                out.exported_symbols.push(SymbolInfo {
                    name,
                    kind: k.into(),
                    workspace: workspace.to_string(),
                    language: "php".into(),
                    file: rel_path.to_string(),
                    line,
                    signature: first_line_sig(node, src),
                    usage_count: 0,
                    is_exported: true,
                });
            }
        }
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn extract_rust_ast(
    root: Node,
    src: &[u8],
    line_offset: usize,
    workspace: &str,
    rel_path: &str,
    out: &mut FileAstAnalysis,
) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        let line = child.start_position().row + 1 + line_offset;
        if matches!(
            child.kind(),
            "function_item" | "struct_item" | "enum_item" | "trait_item"
        ) {
            let mut vc = child.walk();
            let is_pub = child
                .children(&mut vc)
                .any(|c| c.kind() == "visibility_modifier");
            if let Some(n) = child.child_by_field_name("name") {
                let name = node_text(n, src).to_string();
                if is_pub {
                    let k = child.kind().trim_end_matches("_item");
                    out.exported_symbols.push(SymbolInfo {
                        name,
                        kind: k.into(),
                        workspace: workspace.to_string(),
                        language: "rs".into(),
                        file: rel_path.to_string(),
                        line,
                        signature: first_line_sig(child, src),
                        usage_count: 0,
                        is_exported: true,
                    });
                } else if child.kind() == "function_item" && name != "main" {
                    out.private_decls.push(LocalDecl {
                        name,
                        kind: "private fn".into(),
                        line,
                        signature: first_line_sig(child, src),
                    });
                }
            }
        }
    }
}

fn kebab_to_pascal(s: &str) -> String {
    s.split('-')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect()
}

// ============================================================================
// v0.3.0 Structural Code Reading (Zero-RAG: Outline, Read Symbol, References)
// ============================================================================

#[derive(Debug, Clone, serde::Serialize)]
pub struct OutlineEntry {
    pub kind: String,
    pub name: String,
    pub parent: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReferenceHit {
    pub file: String,
    pub workspace: String,
    pub line: usize,
    pub code: String,
}

pub fn extract_outline(file: &ScannedFile) -> Vec<OutlineEntry> {
    let mut entries = Vec::new();
    if file.lang == "vue" {
        let lines: Vec<&str> = file.content.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("<script") && !t.contains("</script>") {
                let start_line = i + 1;
                let mut j = start_line;
                while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                    j += 1;
                }
                let script_src = lines[start_line..j].join("\n");
                let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
                collect_outline_for_lang(&script_src, start_line, lang, "ts", &mut entries);
                i = j + 1;
            } else {
                i += 1;
            }
        }
        return entries;
    }

    if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        collect_outline_for_lang(&file.content, 0, language, file.lang, &mut entries);
    }
    entries
}

fn collect_outline_for_lang(
    source: &str,
    line_offset: usize,
    language: Language,
    lang: &str,
    out: &mut Vec<OutlineEntry>,
) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let root = tree.root_node();
    let src = source.as_bytes();
    walk_outline(root, src, line_offset, lang, None, out);
}

fn walk_outline(
    node: Node,
    src: &[u8],
    line_offset: usize,
    lang: &str,
    parent: Option<&str>,
    out: &mut Vec<OutlineEntry>,
) {
    let kind = node.kind();
    let start_line = node.start_position().row + 1 + line_offset;
    let end_line = node.end_position().row + 1 + line_offset;

    let mut next_parent: Option<String> = parent.map(|s| s.to_string());

    let matched: Option<(&str, String)> = match lang {
        "cs" => match kind {
            "class_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("class", node_text(n, src).to_string())),
            "record_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("record", node_text(n, src).to_string())),
            "interface_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("interface", node_text(n, src).to_string())),
            "enum_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("enum", node_text(n, src).to_string())),
            "struct_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("struct", node_text(n, src).to_string())),
            "method_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("method", node_text(n, src).to_string())),
            "constructor_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("ctor", node_text(n, src).to_string())),
            _ => None,
        },
        "ts" | "js" => match kind {
            "class_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("class", node_text(n, src).to_string())),
            "interface_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("interface", node_text(n, src).to_string())),
            "type_alias_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("type", node_text(n, src).to_string())),
            "enum_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("enum", node_text(n, src).to_string())),
            "function_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("function", node_text(n, src).to_string())),
            "method_definition" => node
                .child_by_field_name("name")
                .map(|n| ("method", node_text(n, src).to_string())),
            "variable_declarator" => {
                // Include top-level arrow functions / exported consts / composables
                let is_top_or_export = node
                    .parent()
                    .and_then(|p| p.parent())
                    .map(|gp| matches!(gp.kind(), "program" | "export_statement"))
                    .unwrap_or(false);
                if is_top_or_export {
                    node.child_by_field_name("name")
                        .filter(|n| n.kind() == "identifier")
                        .map(|n| ("const", node_text(n, src).to_string()))
                } else {
                    None
                }
            }
            _ => None,
        },
        "py" => match kind {
            "class_definition" => node
                .child_by_field_name("name")
                .map(|n| ("class", node_text(n, src).to_string())),
            "function_definition" => node
                .child_by_field_name("name")
                .map(|n| ("def", node_text(n, src).to_string())),
            _ => None,
        },
        "go" => match kind {
            "function_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("func", node_text(n, src).to_string())),
            "method_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("method", node_text(n, src).to_string())),
            "type_spec" => node
                .child_by_field_name("name")
                .map(|n| ("type", node_text(n, src).to_string())),
            _ => None,
        },
        "php" => match kind {
            "class_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("class", node_text(n, src).to_string())),
            "interface_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("interface", node_text(n, src).to_string())),
            "trait_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("trait", node_text(n, src).to_string())),
            "method_declaration" => node
                .child_by_field_name("name")
                .map(|n| ("method", node_text(n, src).to_string())),
            "function_definition" => node
                .child_by_field_name("name")
                .map(|n| ("function", node_text(n, src).to_string())),
            _ => None,
        },
        "rs" => match kind {
            "struct_item" => node
                .child_by_field_name("name")
                .map(|n| ("struct", node_text(n, src).to_string())),
            "enum_item" => node
                .child_by_field_name("name")
                .map(|n| ("enum", node_text(n, src).to_string())),
            "trait_item" => node
                .child_by_field_name("name")
                .map(|n| ("trait", node_text(n, src).to_string())),
            "impl_item" => node
                .child_by_field_name("type")
                .map(|n| ("impl", node_text(n, src).to_string())),
            "function_item" => node
                .child_by_field_name("name")
                .map(|n| ("fn", node_text(n, src).to_string())),
            _ => None,
        },
        _ => None,
    };

    if let Some((entry_kind, name)) = matched {
        let sig = compact_signature(node, src);
        out.push(OutlineEntry {
            kind: entry_kind.to_string(),
            name: name.clone(),
            parent: parent.map(|s| s.to_string()),
            start_line,
            end_line,
            signature: sig,
        });
        if matches!(
            entry_kind,
            "class" | "record" | "interface" | "struct" | "trait" | "impl"
        ) {
            next_parent = Some(name);
        }
    }

    // Do not descend inside method/function bodies (keeps outline crisp and fast!)
    if matches!(
        kind,
        "method_declaration"
            | "constructor_declaration"
            | "function_declaration"
            | "method_definition"
            | "function_definition"
            | "function_item"
    ) {
        return;
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        walk_outline(ch, src, line_offset, lang, next_parent.as_deref(), out);
    }
}

fn compact_signature(node: Node, src: &[u8]) -> String {
    let txt = node_text(node, src);
    // Collect header lines up to opening `{` or `=>` (max 3 lines joined)
    let mut header = String::new();
    for (i, line) in txt.lines().take(3).enumerate() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            // Keep attribute brief (e.g. [HttpGet], [RequirePermission(...)])
            if !header.is_empty() {
                header.push(' ');
            }
            header.push_str(t);
            continue;
        }
        if i > 0 && !header.is_empty() {
            header.push(' ');
        }
        if let Some(pos) = t.find('{') {
            header.push_str(t[..pos].trim());
            break;
        }
        header.push_str(t);
        if t.contains("=>") {
            break;
        }
    }
    truncate_str(header.trim(), 120)
}

pub fn read_symbol_slice(
    file: &ScannedFile,
    symbol_name: &str,
) -> Vec<(OutlineEntry, String)> {
    let outline = extract_outline(file);
    let target_l = symbol_name.trim().to_lowercase();
    let lines: Vec<&str> = file.content.lines().collect();

    let mut matches: Vec<OutlineEntry> = outline
        .iter()
        .filter(|e| e.name.to_lowercase() == target_l)
        .cloned()
        .collect();

    if matches.is_empty() {
        matches = outline
            .into_iter()
            .filter(|e| e.name.to_lowercase().contains(&target_l))
            .take(3)
            .collect();
    }

    matches
        .into_iter()
        .map(|entry| {
            // Include up to 2 lines of leading attributes/doc comments if immediately above
            let mut s_idx = entry.start_line.saturating_sub(1);
            let mut back = 0;
            while s_idx > 0 && back < 4 {
                let prev = lines[s_idx - 1].trim();
                if prev.starts_with('[')
                    || prev.starts_with("///")
                    || prev.starts_with("/**")
                    || prev.starts_with('*')
                    || prev.starts_with("@")
                {
                    s_idx -= 1;
                    back += 1;
                } else {
                    break;
                }
            }
            let e_idx = entry.end_line.min(lines.len());
            let mut numbered = String::new();
            for (offset, l) in lines[s_idx..e_idx].iter().enumerate() {
                numbered.push_str(&format!("{:>5} | {}\n", s_idx + offset + 1, l));
            }
            (entry, numbered)
        })
        .collect()
}

pub fn find_ast_references_in_file(file: &ScannedFile, symbol_name: &str) -> Vec<ReferenceHit> {
    let mut hit_lines: Vec<usize> = Vec::new();

    if file.lang == "vue" {
        let lines: Vec<&str> = file.content.lines().collect();
        // Check Vue template tokens
        let mut template_depth: usize = 0;
        let kebab = to_kebab_simple(symbol_name);
        for (idx, line) in lines.iter().enumerate() {
            let opens = line.matches("<template").count();
            let closes = line.matches("</template>").count();
            if template_depth == 0 && opens > 0 {
                template_depth = template_depth.saturating_add(opens).saturating_sub(closes);
                continue;
            }
            if template_depth > 0 {
                let has_exact = line
                    .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
                    .any(|t| t == symbol_name || (!kebab.is_empty() && t == kebab));
                if has_exact {
                    hit_lines.push(idx + 1);
                }
                template_depth = template_depth.saturating_add(opens).saturating_sub(closes);
            }
        }
        // Check Vue <script> blocks via Tree-sitter AST
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("<script") && !t.contains("</script>") {
                let start_line = i + 1;
                let mut j = start_line;
                while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                    j += 1;
                }
                let script_src = lines[start_line..j].join("\n");
                let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
                collect_ref_lines(&script_src, start_line, lang, symbol_name, &mut hit_lines);
                i = j + 1;
            } else {
                i += 1;
            }
        }
    } else if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        collect_ref_lines(&file.content, 0, language, symbol_name, &mut hit_lines);
    }

    hit_lines.sort_unstable();
    hit_lines.dedup();

    let all_lines: Vec<&str> = file.content.lines().collect();
    hit_lines
        .into_iter()
        .map(|ln| ReferenceHit {
            file: file.rel_path.clone(),
            workspace: file.workspace.clone(),
            line: ln,
            code: all_lines
                .get(ln.saturating_sub(1))
                .map(|l| truncate_str(l.trim(), 120))
                .unwrap_or_default(),
        })
        .collect()
}

fn collect_ref_lines(
    source: &str,
    line_offset: usize,
    language: Language,
    target: &str,
    out: &mut Vec<usize>,
) {
    // Fast pre-filter before spinning up Tree-sitter parser!
    if !source.contains(target) {
        return;
    }
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let root = tree.root_node();
    let src = source.as_bytes();

    let mut stack = vec![root];
    let mut cursor = root.walk();
    while let Some(curr) = stack.pop() {
        let kind = curr.kind();
        if kind.contains("comment")
            || matches!(
                kind,
                "string_literal"
                    | "verbatim_string_literal"
                    | "raw_string_literal"
                    | "interpolated_string_text"
                    | "interpolated_verbatim_string_text"
                    | "interpolated_raw_string_text"
                    | "string_fragment"
                    | "string_content"
                    | "character_literal"
            )
        {
            continue;
        }
        if matches!(
            kind,
            "identifier"
                | "type_identifier"
                | "property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
                | "field_identifier"
                | "name"
        ) {
            if curr.utf8_text(src).ok() == Some(target) {
                out.push(curr.start_position().row + 1 + line_offset);
            }
        }
        for ch in curr.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn to_kebab_simple(input: &str) -> String {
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

// ============================================================================
// v0.3.2 Tree-sitter AST Hardcoded-Fallback Detector (Multi-language)
// Catches silent fallback to hardcoded non-empty arrays or MOCK/FALLBACK data
// inside `??`/`||` expressions and `catch`/`except` blocks.
// ============================================================================

pub fn detect_hardcoded_fallbacks(file: &ScannedFile) -> Vec<crate::models::Issue> {
    let p_low = file.rel_path.to_lowercase();
    if p_low.contains(".spec.")
        || p_low.contains(".test.")
        || p_low.contains("/__tests__/")
        || p_low.contains("/tests/")
        || p_low.contains(".stories.")
        || p_low.contains("seeder")
        || p_low.contains("/seed/")
        || p_low.contains("/fixtures/")
        || p_low.contains("/migrations/")
    {
        return Vec::new();
    }

    let mut issues = Vec::new();
    if file.lang == "vue" {
        let lines: Vec<&str> = file.content.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("<script") && !t.contains("</script>") {
                let start_line = i + 1;
                let mut j = start_line;
                while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                    j += 1;
                }
                let script_src = lines[start_line..j].join("\n");
                let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
                scan_fallbacks_in_source(&script_src, start_line, lang, "ts", file, &mut issues);
                i = j + 1;
            } else {
                i += 1;
            }
        }
        return issues;
    }

    if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        scan_fallbacks_in_source(&file.content, 0, language, file.lang, file, &mut issues);
    }
    issues
}

fn scan_fallbacks_in_source(
    source: &str,
    line_offset: usize,
    language: Language,
    lang: &str,
    file: &ScannedFile,
    out: &mut Vec<crate::models::Issue>,
) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let root = tree.root_node();
    let src = source.as_bytes();

    let mut seen_lines = HashSet::new();
    walk_fallbacks(root, src, line_offset, lang, file, false, &mut seen_lines, out);
}

#[allow(clippy::too_many_arguments)]
fn walk_fallbacks(
    node: Node,
    src: &[u8],
    line_offset: usize,
    lang: &str,
    file: &ScannedFile,
    in_catch: bool,
    seen_lines: &mut HashSet<(String, usize)>,
    out: &mut Vec<crate::models::Issue>,
) {
    let kind = node.kind();
    let line = node.start_position().row + 1 + line_offset;

    // 1. Detect `x ?? [non-empty hardcoded array]` or `x || [non-empty hardcoded array]`
    if matches!(kind, "binary_expression" | "boolean_operator") {
        let is_fallback_op = match lang {
            "cs" => has_operator_token(node, src, "??"),
            "ts" | "js" => has_operator_token(node, src, "??") || has_operator_token(node, src, "||"),
            "py" => has_operator_token(node, src, "or"),
            _ => false,
        };
        if is_fallback_op {
            if let Some(rhs) = node.child_by_field_name("right").or_else(|| last_named_child(node)) {
                if is_non_empty_hardcoded_collection(rhs, src) {
                    let rule_id = "ast.hardcoded-fallback-array";
                    if seen_lines.insert((rule_id.to_string(), line)) {
                        let snip = first_line_sig(node, src);
                        let fp = crate::scanner::fingerprint(rule_id, &file.rel_path, &snip);
                        out.push(crate::models::Issue {
                            id: format!("{}:{}:{}", rule_id, file.rel_path, line),
                            rule_id: rule_id.into(),
                            category: crate::models::Category::Hardcode,
                            severity: crate::models::Severity::Error,
                            workspace: file.workspace.clone(),
                            file: file.rel_path.clone(),
                            line,
                            message: "Fallback to a hardcoded non-empty array literal (`?? [...]` / `|| [...]`) hides missing data and causes unpredictable state.".into(),
                            snippet: Some(snip),
                            reuse_hint: Some("Fallback to empty `[]`, throw/surface explicit error, or read canonical master data from API/config.".into()),
                            fingerprint: fp,
                            in_baseline: false,
                        });
                    }
                } else if is_suspicious_fallback_ident(rhs, src) {
                    let rule_id = "ast.hardcoded-fallback-array";
                    if seen_lines.insert((rule_id.to_string(), line)) {
                        let snip = first_line_sig(node, src);
                        let fp = crate::scanner::fingerprint(rule_id, &file.rel_path, &snip);
                        out.push(crate::models::Issue {
                            id: format!("{}:{}:{}", rule_id, file.rel_path, line),
                            rule_id: rule_id.into(),
                            category: crate::models::Category::Hardcode,
                            severity: crate::models::Severity::Warning,
                            workspace: file.workspace.clone(),
                            file: file.rel_path.clone(),
                            line,
                            message: "Fallback to mock/seed/fallback data constant hides API or data-fetch failure.".into(),
                            snippet: Some(snip),
                            reuse_hint: Some("Avoid silent fallback to mock/seed/fallback constants — surface error or use explicit empty state.".into()),
                            fingerprint: fp,
                            in_baseline: false,
                        });
                    }
                }
            }
        }
    }

    // 2. Detect entering a catch / except block
    let now_in_catch = in_catch || matches!(kind, "catch_clause" | "except_clause");

    if in_catch {
        // 2a. Returning or assigning a non-empty hardcoded array literal inside catch
        if matches!(
            kind,
            "return_statement" | "assignment_expression" | "augmented_assignment_expression"
        ) {
            if contains_non_empty_hardcoded_collection(node, src) {
                let rule_id = "ast.catch-hardcoded-fallback";
                if seen_lines.insert((rule_id.to_string(), line)) {
                    let snip = first_line_sig(node, src);
                    let fp = crate::scanner::fingerprint(rule_id, &file.rel_path, &snip);
                    out.push(crate::models::Issue {
                        id: format!("{}:{}:{}", rule_id, file.rel_path, line),
                        rule_id: rule_id.into(),
                        category: crate::models::Category::Hardcode,
                        severity: crate::models::Severity::Error,
                        workspace: file.workspace.clone(),
                        file: file.rel_path.clone(),
                        line,
                        message: "Silent fallback to hardcoded non-empty array inside catch block masks runtime/API failures.".into(),
                        snippet: Some(snip),
                        reuse_hint: Some("Log/rethrow error or set explicit empty/error state instead of injecting hardcoded array data.".into()),
                        fingerprint: fp,
                        in_baseline: false,
                    });
                }
            }
        }

        // 2b. Referencing MOCK_* / FALLBACK_* / SEED_* / DUMMY_* inside catch
        if matches!(kind, "identifier" | "property_identifier") && is_suspicious_fallback_ident(node, src) {
            let rule_id = "ast.catch-hardcoded-fallback";
            if seen_lines.insert((rule_id.to_string(), line)) {
                let parent_snip = node
                    .parent()
                    .map(|p| first_line_sig(p, src))
                    .unwrap_or_else(|| first_line_sig(node, src));
                let fp = crate::scanner::fingerprint(rule_id, &file.rel_path, &parent_snip);
                out.push(crate::models::Issue {
                    id: format!("{}:{}:{}", rule_id, file.rel_path, line),
                    rule_id: rule_id.into(),
                    category: crate::models::Category::Hardcode,
                    severity: crate::models::Severity::Error,
                    workspace: file.workspace.clone(),
                    file: file.rel_path.clone(),
                    line,
                    message: format!(
                        "Catch block falls back to suspicious mock/seed/fallback symbol `{}`.",
                        node_text(node, src)
                    ),
                    snippet: Some(parent_snip),
                    reuse_hint: Some("Do not fall back to mock/seed/fallback data in catch — handle errors explicitly.".into()),
                    fingerprint: fp,
                    in_baseline: false,
                });
            }
        }
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        walk_fallbacks(ch, src, line_offset, lang, file, now_in_catch, seen_lines, out);
    }
}

fn has_operator_token(node: Node, src: &[u8], op: &str) -> bool {
    let mut c = node.walk();
    let found = node
        .children(&mut c)
        .any(|ch| !ch.is_named() && node_text(ch, src).trim() == op);
    found
}

fn last_named_child(node: Node) -> Option<Node> {
    let mut c = node.walk();
    let mut last = None;
    for ch in node.children(&mut c) {
        if ch.is_named() {
            last = Some(ch);
        }
    }
    last
}

fn is_non_empty_hardcoded_collection(node: Node, src: &[u8]) -> bool {
    match node.kind() {
        // JS/TS/Python array/list literal: `[a, b]`
        "array" | "list" | "collection_expression" => has_hardcoded_element(node, src),
        // C# `new[] { ... }`, `new string[] { ... }`, `new List<T> { ... }`
        "array_creation_expression"
        | "implicit_array_creation_expression"
        | "object_creation_expression" => {
            let mut c = node.walk();
            let mut has_init = false;
            for ch in node.children(&mut c) {
                if ch.kind() == "initializer_expression" && has_hardcoded_element(ch, src) {
                    has_init = true;
                    break;
                }
            }
            has_init
        }
        // Unwrap `as const` / parenthesized / type assertion
        "as_expression" | "parenthesized_expression" => {
            let mut c = node.walk();
            let mut inner = false;
            for ch in node.children(&mut c) {
                if ch.is_named() && is_non_empty_hardcoded_collection(ch, src) {
                    inner = true;
                    break;
                }
            }
            inner
        }
        _ => false,
    }
}

fn has_hardcoded_element(container: Node, src: &[u8]) -> bool {
    let mut c = container.walk();
    let mut literal_count = 0usize;
    let mut has_object_or_nested = false;
    for ch in container.children(&mut c) {
        if !ch.is_named() || ch.kind().contains("comment") {
            continue;
        }
        let k = ch.kind();
        if matches!(
            k,
            "object"
                | "dictionary"
                | "object_creation_expression"
                | "anonymous_object_creation_expression"
                | "implicit_object_creation_expression"
                | "array"
                | "list"
                | "collection_expression"
        ) {
            has_object_or_nested = true;
        } else if k.contains("string") || k.contains("number") || k.contains("literal") {
            literal_count += 1;
        }
    }
    // Catch any array of hardcoded objects/records (`[{ ... }]` / `new[] { new Foo() }`)
    // OR an array of >= 2 hardcoded primitive literals (`['DRAFT', 'PUBLISHED']`),
    // while allowing 2-element UI badge tuples like `[r.status, 'mute']` (only 1 literal).
    let _ = src;
    has_object_or_nested || literal_count >= 2
}

fn contains_non_empty_hardcoded_collection(node: Node, src: &[u8]) -> bool {
    if is_non_empty_hardcoded_collection(node, src) {
        return true;
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if contains_non_empty_hardcoded_collection(ch, src) {
            return true;
        }
    }
    false
}

fn is_suspicious_fallback_ident(node: Node, src: &[u8]) -> bool {
    let txt = node_text(node, src).trim();
    if txt.len() < 5 || txt.contains(' ') {
        return false;
    }
    let low = txt.to_lowercase();
    // Ignore benign scalar fallback parameters like `fallback`, `fallbackError`, `fallbackOperator`, `fallbackFromBatch`
    if low == "fallback" || low.contains("error") || low.contains("msg") || low.contains("message") || low.contains("label") {
        return false;
    }
    low.starts_with("mock_")
        || low.contains("_mock")
        || low.contains("mockdata")
        || low.contains("mockitems")
        || low.contains("mocklist")
        || low.starts_with("dummy_")
        || low.contains("dummydata")
        || low.contains("fallback_data")
        || low.contains("fallback_list")
        || low.contains("fallback_items")
        || low.contains("fallbackdata")
        || low.contains("fallbacklist")
        || low.contains("fallbackitems")
        || low.contains("seeddata")
        || low.contains("seed_data")
        || low.contains("sampledata")
        || low.contains("sample_data")
        || low.contains("default_items")
        || low.contains("default_list")
        || low.contains("defaultitems")
        || low.contains("defaultdata")
}

// ============================================================================
// v0.4.0 Tree-sitter AST Function Complexity Analyzer & Refactoring Advisor
// Computes Cyclomatic Complexity (CC), Max Nesting Depth, LOC, Parameter Count
// across all 7 languages and generates concrete refactoring recommendations.
// ============================================================================

#[derive(Debug, Clone, serde::Serialize)]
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

pub fn analyze_file_complexity(file: &ScannedFile) -> Vec<FunctionComplexity> {
    let p_low = file.rel_path.to_lowercase();
    if p_low.contains(".spec.")
        || p_low.contains(".test.")
        || p_low.contains("/__tests__/")
        || p_low.contains("/tests/")
        || p_low.contains(".stories.")
        || p_low.contains("/migrations/")
    {
        return Vec::new();
    }

    let mut out = Vec::new();
    if file.lang == "vue" {
        let lines: Vec<&str> = file.content.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with("<script") && !t.contains("</script>") {
                let start_line = i + 1;
                let mut j = start_line;
                while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                    j += 1;
                }
                let script_src = lines[start_line..j].join("\n");
                let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
                collect_complexity_in_source(&script_src, start_line, lang, "ts", file, &mut out);
                i = j + 1;
            } else {
                i += 1;
            }
        }
        return out;
    }

    if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        collect_complexity_in_source(&file.content, 0, language, file.lang, file, &mut out);
    }
    out
}

fn collect_complexity_in_source(
    source: &str,
    line_offset: usize,
    language: Language,
    lang: &str,
    file: &ScannedFile,
    out: &mut Vec<FunctionComplexity>,
) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    walk_complexity_fns(
        tree.root_node(),
        source.as_bytes(),
        line_offset,
        lang,
        file,
        None,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn walk_complexity_fns(
    node: Node,
    src: &[u8],
    line_offset: usize,
    lang: &str,
    file: &ScannedFile,
    parent: Option<&str>,
    out: &mut Vec<FunctionComplexity>,
) {
    let kind = node.kind();
    let mut next_parent: Option<String> = parent.map(|s| s.to_string());

    if matches!(
        kind,
        "class_declaration"
            | "record_declaration"
            | "struct_declaration"
            | "class_definition"
            | "struct_item"
            | "impl_item"
    ) {
        if let Some(n) = node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("type"))
        {
            next_parent = Some(node_text(n, src).to_string());
        }
    }

    let fn_info: Option<(&str, String)> = match kind {
        "method_declaration" => node
            .child_by_field_name("name")
            .map(|n| ("method", node_text(n, src).to_string())),
        "function_declaration" => node
            .child_by_field_name("name")
            .map(|n| ("function", node_text(n, src).to_string())),
        "method_definition" => node
            .child_by_field_name("name")
            .map(|n| ("method", node_text(n, src).to_string())),
        "function_definition" => node
            .child_by_field_name("name")
            .map(|n| ("def", node_text(n, src).to_string())),
        "function_item" => node
            .child_by_field_name("name")
            .map(|n| ("fn", node_text(n, src).to_string())),
        "variable_declarator" => {
            // Capture arrow functions assigned to consts (`const foo = (...) => { ... }`)
            let has_arrow = node
                .child_by_field_name("value")
                .map(|v| v.kind() == "arrow_function")
                .unwrap_or(false);
            if has_arrow {
                node.child_by_field_name("name")
                    .map(|n| ("arrow_fn", node_text(n, src).to_string()))
            } else {
                None
            }
        }
        _ => None,
    };

    if let Some((fn_kind, name)) = fn_info {
        let start_line = node.start_position().row + 1 + line_offset;
        let end_line = node.end_position().row + 1 + line_offset;
        let lines = end_line.saturating_sub(start_line) + 1;

        let param_count = count_parameters(node);
        let mut decisions = 0usize;
        let mut max_nesting = 0usize;
        measure_body_complexity(node, src, lang, 0, &mut decisions, &mut max_nesting);
        let cyclomatic = 1 + decisions;

        let mut suggestions = Vec::new();
        if max_nesting >= 5 {
            suggestions.push(format!(
                "Nesting quá sâu ({} tầng): dùng Guard Clauses (early return / continue) để làm phẳng khối lệnh.",
                max_nesting
            ));
        }
        if cyclomatic >= 15 {
            suggestions.push(format!(
                "Cyclomatic Complexity cao (CC={}): tách nhánh if/switch thành Dictionary/Strategy hoặc helper theo nghiệp vụ.",
                cyclomatic
            ));
        }
        if lines >= 80 {
            suggestions.push(format!(
                "Hàm quá dài ({} dòng): tách thành các hàm con theo từng pha (Validate → Query → Mutate → Map).",
                lines
            ));
        }
        if param_count >= 6 {
            suggestions.push(format!(
                "Quá nhiều tham số ({} params): gom thành Request/Context record DTO.",
                param_count
            ));
        }

        let score = cyclomatic * 3 + max_nesting * 6 + (lines / 5) + param_count * 2;
        let grade = if cyclomatic >= 25 || lines >= 150 || max_nesting >= 6 {
            "CRITICAL"
        } else if cyclomatic >= 15 || lines >= 80 || max_nesting >= 5 {
            "HIGH"
        } else if cyclomatic >= 10 || lines >= 50 || max_nesting >= 4 {
            "MEDIUM"
        } else {
            "OK"
        };

        out.push(FunctionComplexity {
            workspace: file.workspace.clone(),
            file: file.rel_path.clone(),
            name,
            parent: parent.map(|s| s.to_string()),
            kind: fn_kind.to_string(),
            start_line,
            end_line,
            lines,
            cyclomatic,
            max_nesting,
            param_count,
            score,
            grade: grade.to_string(),
            suggestions,
        });
        return;
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        walk_complexity_fns(
            ch,
            src,
            line_offset,
            lang,
            file,
            next_parent.as_deref(),
            out,
        );
    }
}

fn count_parameters(fn_node: Node) -> usize {
    let target = if fn_node.kind() == "variable_declarator" {
        fn_node.child_by_field_name("value").unwrap_or(fn_node)
    } else {
        fn_node
    };
    let mut c = target.walk();
    for ch in target.children(&mut c) {
        if matches!(
            ch.kind(),
            "parameter_list" | "formal_parameters" | "parameters"
        ) {
            let mut pc = ch.walk();
            let cnt = ch
                .children(&mut pc)
                .filter(|p| {
                    p.is_named()
                        && !p.kind().contains("comment")
                        && !matches!(p.kind(), "self_parameter")
                })
                .count();
            return cnt;
        }
    }
    0
}

fn measure_body_complexity(
    node: Node,
    src: &[u8],
    lang: &str,
    depth: usize,
    decisions: &mut usize,
    max_nesting: &mut usize,
) {
    let kind = node.kind();
    let is_nesting_control = matches!(
        kind,
        "if_statement"
            | "for_statement"
            | "for_each_statement"
            | "foreach_statement"
            | "for_in_statement"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "switch_expression"
            | "match_expression"
            | "catch_clause"
            | "except_clause"
    );

    let next_depth = if is_nesting_control {
        *decisions += 1;
        let d = depth + 1;
        if d > *max_nesting {
            *max_nesting = d;
        }
        d
    } else {
        // Non-nesting branch points that still increase cyclomatic complexity
        if matches!(
            kind,
            "switch_section"
                | "switch_case"
                | "case_clause"
                | "switch_expression_arm"
                | "match_arm"
                | "conditional_expression"
                | "ternary_expression"
                | "elif_clause"
        ) {
            *decisions += 1;
        } else if matches!(kind, "binary_expression" | "boolean_operator") {
            let mut bc = node.walk();
            let is_logic = node.children(&mut bc).any(|ch| {
                !ch.is_named()
                    && matches!(
                        node_text(ch, src).trim(),
                        "&&" | "||" | "??" | "and" | "or"
                    )
            });
            if is_logic {
                *decisions += 1;
            }
        }
        depth
    };

    let _ = lang;
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if !ch.kind().contains("comment") {
            measure_body_complexity(ch, src, lang, next_depth, decisions, max_nesting);
        }
    }
}

/// Enforce configurable function complexity budgets (Complexity Ratchet).
pub fn check_file_complexity_issues(
    file: &ScannedFile,
    cfg: &crate::config::ComplexityConfig,
) -> Vec<crate::models::Issue> {
    if !cfg.enabled {
        return Vec::new();
    }
    if let Some(exc) = crate::scanner::build_globset(&cfg.exclude_paths) {
        if exc.is_match(&file.rel_path) {
            return Vec::new();
        }
    }

    let mut issues = Vec::new();
    for f in analyze_file_complexity(file) {
        let mut breaches = Vec::new();
        if f.cyclomatic > cfg.max_cc {
            breaches.push(format!("CC={} > {}", f.cyclomatic, cfg.max_cc));
        }
        if f.max_nesting > cfg.max_nesting {
            breaches.push(format!("nesting={} > {}", f.max_nesting, cfg.max_nesting));
        }
        if f.lines > cfg.max_fn_lines {
            breaches.push(format!("lines={} > {}", f.lines, cfg.max_fn_lines));
        }
        if f.param_count > cfg.max_params {
            breaches.push(format!("params={} > {}", f.param_count, cfg.max_params));
        }
        if breaches.is_empty() {
            continue;
        }

        let full_name = match &f.parent {
            Some(p) => format!("{}.{}", p, f.name),
            None => f.name.clone(),
        };
        let rule_id = "ast.function-complexity";
        let fp = crate::scanner::fingerprint(rule_id, &file.rel_path, &full_name);
        let hint = f.suggestions.first().cloned().unwrap_or_else(|| {
            "Decompose into smaller single-responsibility helper functions or use guard clauses."
                .to_string()
        });

        issues.push(crate::models::Issue {
            id: format!("{}:{}:{}", rule_id, file.rel_path, f.start_line),
            rule_id: rule_id.into(),
            category: crate::models::Category::Convention,
            severity: cfg.severity,
            workspace: file.workspace.clone(),
            file: file.rel_path.clone(),
            line: f.start_line,
            message: format!(
                "Function `{}` exceeds complexity budget ({}).",
                full_name,
                breaches.join(", ")
            ),
            snippet: Some(format!(
                "{} `{}` [L{}-L{}, {}L, CC={}, nesting={}, params={}]",
                f.kind,
                full_name,
                f.start_line,
                f.end_line,
                f.lines,
                f.cyclomatic,
                f.max_nesting,
                f.param_count
            )),
            reuse_hint: Some(hint),
            fingerprint: fp,
            in_baseline: false,
        });
    }

    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ComplexityConfig;

    #[test]
    fn attribute_string_references_prevent_false_unused_private_fn() {
        let file = ScannedFile {
            workspace: "rs".into(),
            rel_path: "src/cfg.rs".into(),
            lang: "rs",
            content: r#"
#[derive(Deserialize)]
pub struct Cfg {
    #[serde(default = "default_mode")]
    pub mode: String,
}
fn default_mode() -> String { "ratchet".into() }
fn truly_unused() -> i32 { 42 }
"#
            .into(),
        };
        let analysis = analyze_file_ast(&file);
        assert!(
            analysis.ident_counts.get("default_mode").copied().unwrap_or(0) >= 2,
            "attribute-referenced fn must have >= 2 counts"
        );
        assert_eq!(
            analysis.ident_counts.get("truly_unused").copied().unwrap_or(0),
            1
        );
    }

    #[test]
    fn complexity_ratchet_flags_exceeding_functions() {
        let file = ScannedFile {
            workspace: "ts".into(),
            rel_path: "src/calc.ts".into(),
            lang: "ts",
            content: r#"
export function heavy(a: number, b: number, c: number, d: number) {
  if (a > 0) {
    if (b > 0) {
      if (c > 0) {
        if (d > 0) {
          return a && b && c || d;
        }
      }
    }
  }
  return 0;
}
"#
            .into(),
        };
        let cfg = ComplexityConfig {
            enabled: true,
            max_cc: 5,
            max_nesting: 3,
            max_fn_lines: 50,
            max_params: 3,
            exclude_paths: vec![],
            severity: crate::models::Severity::Error,
        };
        let issues = check_file_complexity_issues(&file, &cfg);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].rule_id, "ast.function-complexity");
        assert!(issues[0].message.contains("CC="));
        assert!(issues[0].message.contains("nesting="));
        assert!(issues[0].message.contains("params="));
    }
}
