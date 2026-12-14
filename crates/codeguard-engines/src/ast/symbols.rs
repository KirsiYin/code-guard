use crate::parser::{extract_vue_script_blocks, first_line_sig, language_for_file, node_text};
use codeguard_domain::models::{ScannedFile, SymbolInfo};
use codeguard_domain::util::{kebab_to_pascal, truncate_str};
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

    let ctx = AstExtractCtx {
        line_offset: 0,
        lang: file.lang,
        workspace: &file.workspace,
        rel_path: &file.rel_path,
    };
    parse_and_extract(&file.content, language, &ctx, &mut result);

    result
}

struct AstExtractCtx<'a> {
    line_offset: usize,
    lang: &'a str,
    workspace: &'a str,
    rel_path: &'a str,
}

fn register_vue_component_symbol(file: &ScannedFile, out: &mut FileAstAnalysis) {
    let stem = Path::new(&file.rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if stem.is_empty() {
        return;
    }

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

fn insert_template_line_tokens(line: &str, skip_template_tag: bool, out: &mut HashSet<String>) {
    for tok in line.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
        if tok.is_empty() || (skip_template_tag && tok == "template") {
            continue;
        }
        out.insert(tok.to_string());
        if tok.contains('-') {
            let pascal = kebab_to_pascal(tok);
            if !pascal.is_empty() {
                out.insert(pascal);
            }
        }
    }
}

fn collect_vue_template_idents(content: &str, out: &mut HashSet<String>) {
    let mut template_depth: usize = 0;
    for line in content.lines() {
        let opens = line.matches("<template").count();
        let closes = line.matches("</template>").count();
        if template_depth == 0 && opens > 0 {
            template_depth = template_depth.saturating_add(opens).saturating_sub(closes);
            if closes > 0 {
                insert_template_line_tokens(line, true, out);
            }
            continue;
        }
        if template_depth > 0 {
            insert_template_line_tokens(line, false, out);
            template_depth = template_depth.saturating_add(opens).saturating_sub(closes);
        }
    }
}

fn analyze_vue_sfc(file: &ScannedFile, out: &mut FileAstAnalysis) {
    register_vue_component_symbol(file, out);
    collect_vue_template_idents(&file.content, &mut out.template_idents);

    let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
    for (start_line, script_src) in extract_vue_script_blocks(&file.content) {
        let ctx = AstExtractCtx {
            line_offset: start_line,
            lang: "ts",
            workspace: &file.workspace,
            rel_path: &file.rel_path,
        };
        parse_and_extract(&script_src, lang.clone(), &ctx, out);
    }

    for tok in &out.template_idents {
        *out.ident_counts.entry(tok.clone()).or_default() += 1;
    }
}

fn parse_and_extract(
    source: &str,
    language: Language,
    ctx: &AstExtractCtx<'_>,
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

    collect_ast_identifiers(root, src, &mut out.ident_counts);

    match ctx.lang {
        "ts" | "js" => extract_ts_js_ast(root, src, ctx, out),
        "cs" => extract_csharp_ast(root, src, ctx.line_offset, ctx.workspace, ctx.rel_path, out),
        "py" => extract_python_ast(root, src, ctx.line_offset, ctx.workspace, ctx.rel_path, out),
        "go" => extract_go_ast(root, src, ctx.line_offset, ctx.workspace, ctx.rel_path, out),
        "php" => extract_php_ast(root, src, ctx.line_offset, ctx.workspace, ctx.rel_path, out),
        "rs" => extract_rust_ast(root, src, ctx.line_offset, ctx.workspace, ctx.rel_path, out),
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

fn extract_ts_js_ast(
    root: Node,
    src: &[u8],
    ctx: &AstExtractCtx<'_>,
    out: &mut FileAstAnalysis,
) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        let kind = child.kind();
        let line = child.start_position().row + 1 + ctx.line_offset;

        match kind {
            "import_statement" => {
                let stmt_text = first_line_sig(child, src);
                collect_ts_imports(child, src, line, &stmt_text, &mut out.imports);
            }
            "export_statement" => {
                let has_source = child.child_by_field_name("source").is_some();
                let mut ec = child.walk();
                for inner in child.children(&mut ec) {
                    if inner.kind() == "export_clause" {
                        collect_ts_export_clause(inner, src, ctx, has_source, out);
                    } else {
                        extract_ts_decl(inner, src, ctx, true, out);
                    }
                }
            }
            "function_declaration" => {
                extract_ts_decl(child, src, ctx, false, out);
            }
            "lexical_declaration" | "variable_declaration" => {
                collect_ts_private_arrow_fns(child, src, ctx.line_offset, out);
            }
            _ => {}
        }
    }
}

fn collect_ts_export_clause(
    clause: Node,
    src: &[u8],
    ctx: &AstExtractCtx<'_>,
    is_reexport: bool,
    out: &mut FileAstAnalysis,
) {
    let mut c = clause.walk();
    for ch in clause.children(&mut c) {
        if ch.kind() == "export_specifier" {
            let exported = ch
                .child_by_field_name("alias")
                .or_else(|| ch.child_by_field_name("name"));
            if let Some(id_node) = exported {
                let name = node_text(id_node, src).trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let line = ch.start_position().row + 1 + ctx.line_offset;
                let kind = if is_reexport {
                    "re-export".to_string()
                } else {
                    out.private_decls.retain(|d| d.name != name);
                    classify_ts_kind(&name, "export", ctx.rel_path)
                };
                out.exported_symbols.push(SymbolInfo {
                    name,
                    kind,
                    workspace: ctx.workspace.to_string(),
                    language: ctx.lang.to_string(),
                    file: ctx.rel_path.to_string(),
                    line,
                    signature: first_line_sig(clause, src),
                    usage_count: 0,
                    is_exported: true,
                });
            }
        }
    }
}

fn collect_ts_private_arrow_fns(
    decl: Node,
    src: &[u8],
    line_offset: usize,
    out: &mut FileAstAnalysis,
) {
    let mut c = decl.walk();
    for ch in decl.children(&mut c) {
        if ch.kind() != "variable_declarator" {
            continue;
        }
        let is_fn_val = ch
            .child_by_field_name("value")
            .map(|v| matches!(v.kind(), "arrow_function" | "function_expression"))
            .unwrap_or(false);
        if !is_fn_val {
            continue;
        }
        if let Some(n) = ch.child_by_field_name("name") {
            if n.kind() == "identifier" {
                let name = node_text(n, src).trim().to_string();
                if !name.is_empty() && !name.starts_with('_') {
                    out.private_decls.push(LocalDecl {
                        name,
                        kind: "arrow fn".into(),
                        line: ch.start_position().row + 1 + line_offset,
                        signature: first_line_sig(decl, src),
                    });
                }
            }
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

fn extract_ts_decl(
    node: Node,
    src: &[u8],
    ctx: &AstExtractCtx<'_>,
    is_exported: bool,
    out: &mut FileAstAnalysis,
) {
    let line = node.start_position().row + 1 + ctx.line_offset;
    let sig = first_line_sig(node, src);

    match node.kind() {
        "function_declaration" => {
            if let Some(n) = node.child_by_field_name("name") {
                let name = node_text(n, src).to_string();
                if is_exported {
                    let kind = classify_ts_kind(&name, "function", ctx.rel_path);
                    out.exported_symbols.push(SymbolInfo {
                        name,
                        kind,
                        workspace: ctx.workspace.to_string(),
                        language: ctx.lang.to_string(),
                        file: ctx.rel_path.to_string(),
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
                            let kind = classify_ts_kind(&name, "const", ctx.rel_path);
                            out.exported_symbols.push(SymbolInfo {
                                name,
                                kind,
                                workspace: ctx.workspace.to_string(),
                                language: ctx.lang.to_string(),
                                file: ctx.rel_path.to_string(),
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
                    workspace: ctx.workspace.to_string(),
                    language: ctx.lang.to_string(),
                    file: ctx.rel_path.to_string(),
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
                if let Some(n) = node.child_by_field_name("name") {
                    let name = node_text(n, src).to_string();
                    if name.len() >= 3 && !matches!(name.as_str(), "Dispose" | "Main" | "ToString" | "Equals" | "GetHashCode") {
                        if mods.contains(&"private") && !mods.contains(&"override") && !has_attr {
                            out.private_decls.push(LocalDecl {
                                name,
                                kind: "private method".into(),
                                line,
                                signature: first_line_sig(node, src),
                            });
                        } else if mods.contains(&"public")
                            && mods.contains(&"static")
                            && !mods.contains(&"override")
                            && !has_attr
                        {
                            out.exported_symbols.push(SymbolInfo {
                                name,
                                kind: "static method".into(),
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

        if matches!(node.kind(), "import_statement" | "import_from_statement") {
            collect_python_imports(node, src, line, &mut out.imports);
            continue;
        }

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

fn collect_python_imports(
    node: Node,
    src: &[u8],
    line: usize,
    imports: &mut Vec<ImportBinding>,
) {
    let sig = first_line_sig(node, src);
    if sig.contains("__future__") {
        return;
    }
    let mod_id = node.child_by_field_name("module_name").map(|m| m.id());
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if Some(ch.id()) == mod_id {
            continue;
        }
        match ch.kind() {
            "aliased_import" => {
                let bound = ch
                    .child_by_field_name("alias")
                    .or_else(|| ch.child_by_field_name("name"));
                if let Some(n) = bound {
                    let name = node_text(n, src).trim();
                    if !name.is_empty() && !name.starts_with('_') && !name.contains('.') {
                        imports.push(ImportBinding {
                            name: name.to_string(),
                            line,
                            snippet: sig.clone(),
                        });
                    }
                }
            }
            "dotted_name" => {
                let raw = node_text(ch, src).trim();
                let bound = if node.kind() == "import_statement" {
                    raw.split('.').next().unwrap_or("")
                } else {
                    raw
                };
                if !bound.is_empty() && !bound.starts_with('_') {
                    imports.push(ImportBinding {
                        name: bound.to_string(),
                        line,
                        snippet: sig.clone(),
                    });
                }
            }
            _ => {}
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


#[cfg(test)]
mod tests {
    use super::*;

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
}
