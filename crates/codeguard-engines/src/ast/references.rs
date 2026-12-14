use crate::parser::{extract_vue_script_blocks, language_for_file};
use codeguard_domain::models::{ReferenceHit, ScannedFile};
use codeguard_domain::util::{to_kebab_case, truncate_str};
use tree_sitter::{Language, Parser};

pub fn find_ast_references_in_file(file: &ScannedFile, symbol_name: &str) -> Vec<ReferenceHit> {
    let mut hit_lines: Vec<usize> = Vec::new();

    if file.lang == "vue" {
        let lines: Vec<&str> = file.content.lines().collect();
        // Check Vue template tokens
        let mut template_depth: usize = 0;
        let kebab = to_kebab_case(symbol_name);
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
        let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
        for (start_line, script_src) in extract_vue_script_blocks(&file.content) {
            collect_ref_lines(&script_src, start_line, lang.clone(), symbol_name, &mut hit_lines);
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

