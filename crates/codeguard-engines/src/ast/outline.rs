use crate::parser::{extract_vue_script_blocks, language_for_file, node_text};
use codeguard_domain::models::{OutlineEntry, ScannedFile};
use codeguard_domain::util::truncate_str;
use tree_sitter::{Language, Node, Parser};

pub fn extract_outline(file: &ScannedFile) -> Vec<OutlineEntry> {
    let mut entries = Vec::new();
    if file.lang == "vue" {
        let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
        for (start_line, script_src) in extract_vue_script_blocks(&file.content) {
            collect_outline_for_lang(&script_src, start_line, lang.clone(), "ts", &mut entries);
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

fn named_outline(node: Node, src: &[u8], label: &'static str) -> Option<(&'static str, String)> {
    node.child_by_field_name("name")
        .map(|n| (label, node_text(n, src).to_string()))
}

fn match_cs_outline(node: Node, src: &[u8]) -> Option<(&'static str, String)> {
    let label = match node.kind() {
        "class_declaration" => "class",
        "record_declaration" => "record",
        "interface_declaration" => "interface",
        "enum_declaration" => "enum",
        "struct_declaration" => "struct",
        "method_declaration" => "method",
        "constructor_declaration" => "ctor",
        _ => return None,
    };
    named_outline(node, src, label)
}

fn match_ts_outline(node: Node, src: &[u8]) -> Option<(&'static str, String)> {
    let label = match node.kind() {
        "class_declaration" => "class",
        "interface_declaration" => "interface",
        "type_alias_declaration" => "type",
        "enum_declaration" => "enum",
        "function_declaration" => "function",
        "method_definition" => "method",
        "variable_declarator" => {
            let is_top_or_export = node
                .parent()
                .and_then(|p| p.parent())
                .map(|gp| matches!(gp.kind(), "program" | "export_statement"))
                .unwrap_or(false);
            if !is_top_or_export {
                return None;
            }
            return node
                .child_by_field_name("name")
                .filter(|n| n.kind() == "identifier")
                .map(|n| ("const", node_text(n, src).to_string()));
        }
        _ => return None,
    };
    named_outline(node, src, label)
}

fn match_py_go_php_outline(lang: &str, node: Node, src: &[u8]) -> Option<(&'static str, String)> {
    let label = match (lang, node.kind()) {
        ("py", "class_definition") => "class",
        ("py", "function_definition") => "def",
        ("go", "function_declaration") => "func",
        ("go", "method_declaration") => "method",
        ("go", "type_spec") => "type",
        ("php", "class_declaration") => "class",
        ("php", "interface_declaration") => "interface",
        ("php", "trait_declaration") => "trait",
        ("php", "method_declaration") => "method",
        ("php", "function_definition") => "function",
        _ => return None,
    };
    named_outline(node, src, label)
}

fn match_rs_outline(node: Node, src: &[u8]) -> Option<(&'static str, String)> {
    if node.kind() == "impl_item" {
        return node
            .child_by_field_name("type")
            .map(|n| ("impl", node_text(n, src).to_string()));
    }
    let label = match node.kind() {
        "struct_item" => "struct",
        "enum_item" => "enum",
        "trait_item" => "trait",
        "function_item" => "fn",
        _ => return None,
    };
    named_outline(node, src, label)
}

fn match_outline_node(lang: &str, node: Node, src: &[u8]) -> Option<(&'static str, String)> {
    match lang {
        "cs" => match_cs_outline(node, src),
        "ts" | "js" => match_ts_outline(node, src),
        "py" | "go" | "php" => match_py_go_php_outline(lang, node, src),
        "rs" => match_rs_outline(node, src),
        _ => None,
    }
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

    if let Some((entry_kind, name)) = match_outline_node(lang, node, src) {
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
