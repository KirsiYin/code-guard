use super::outline::extract_outline_with_parsed;
use crate::parser::ParsedFile;
use codeguard_domain::models::{OutlineEntry, ReferenceHit, ScannedFile};
use codeguard_domain::util::{to_kebab_case, truncate_str};
use tree_sitter::Tree;

pub fn find_ast_references_in_file(file: &ScannedFile, symbol_name: &str) -> Vec<ReferenceHit> {
    find_ast_references_in_file_with_options(file, symbol_name, false)
}

pub fn find_ast_references_in_file_with_options(
    file: &ScannedFile,
    symbol_name: &str,
    include_enclosing_symbol: bool,
) -> Vec<ReferenceHit> {
    let mut hit_lines: Vec<usize> = Vec::new();
    let has_exact_sub = file.content.contains(symbol_name);

    if file.lang == "vue" {
        let kebab = to_kebab_case(symbol_name);
        if has_exact_sub || (!kebab.is_empty() && file.content.contains(&kebab)) {
            collect_vue_template_ref_lines(&file.content, symbol_name, &kebab, &mut hit_lines);
        }
    }

    // Single-pass Tree-sitter parse: only spin up parser when the target identifier appears in source.
    let parsed = if has_exact_sub {
        let p = ParsedFile::parse(file);
        for block in &p.blocks {
            if block.src.contains(symbol_name) {
                collect_tree_ref_lines(
                    &block.tree,
                    block.src.as_bytes(),
                    block.line_offset,
                    symbol_name,
                    &mut hit_lines,
                );
            }
        }
        Some(p)
    } else {
        None
    };

    hit_lines.sort_unstable();
    hit_lines.dedup();
    if hit_lines.is_empty() {
        return Vec::new();
    }

    let outline_entries = if include_enclosing_symbol {
        match parsed.as_ref() {
            Some(p) => Some(extract_outline_with_parsed(p)),
            None => {
                // Rare Vue template-only kebab-case match where script blocks didn't contain symbol_name
                let p = ParsedFile::parse(file);
                Some(extract_outline_with_parsed(&p))
            }
        }
    } else {
        None
    };

    let all_lines: Vec<&str> = file.content.lines().collect();
    hit_lines
        .into_iter()
        .map(|ln| {
            let enclosing_symbol = outline_entries
                .as_deref()
                .and_then(|entries| resolve_enclosing_symbol(entries, ln));
            ReferenceHit {
                file: file.rel_path.clone(),
                workspace: file.workspace.clone(),
                line: ln,
                code: all_lines
                    .get(ln.saturating_sub(1))
                    .map(|l| truncate_str(l.trim(), 120))
                    .unwrap_or_default(),
                enclosing_symbol,
            }
        })
        .collect()
}

fn collect_vue_template_ref_lines(
    content: &str,
    symbol_name: &str,
    kebab: &str,
    hit_lines: &mut Vec<usize>,
) {
    let mut template_depth: usize = 0;
    for (idx, line) in content.lines().enumerate() {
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
}

fn resolve_enclosing_symbol(entries: &[OutlineEntry], line: usize) -> Option<String> {
    entries
        .iter()
        .filter(|e| e.start_line <= line && line <= e.end_line)
        .min_by_key(|e| (e.end_line.saturating_sub(e.start_line), e.parent.is_none()))
        .map(|e| match &e.parent {
            Some(p) => format!("{p}.{}", e.name),
            None => e.name.clone(),
        })
}

fn collect_tree_ref_lines(
    tree: &Tree,
    src: &[u8],
    line_offset: usize,
    target: &str,
    out: &mut Vec<usize>,
) {
    let root = tree.root_node();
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
        ) && curr.utf8_text(src).ok() == Some(target)
        {
            out.push(curr.start_position().row + 1 + line_offset);
        }
        for ch in curr.children(&mut cursor) {
            stack.push(ch);
        }
    }
}
