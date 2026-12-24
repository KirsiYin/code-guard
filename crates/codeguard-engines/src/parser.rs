use codeguard_domain::models::ScannedFile;
use codeguard_domain::util::truncate_str;
use std::borrow::Cow;
use std::cell::RefCell;
use tree_sitter::{Language, Node, Parser, Tree};

thread_local! {
    static TL_PARSER: RefCell<Parser> = RefCell::new(Parser::new());
}

/// Parse source text with a reusable thread-local Tree-sitter `Parser`, avoiding repeated
/// C-heap parser allocations across thousands of files.
pub fn parse_with_thread_local(src: &str, language: &Language) -> Option<Tree> {
    TL_PARSER.with(|cell| {
        let mut parser = cell.borrow_mut();
        parser.reset();
        parser.set_language(language).ok()?;
        parser.parse(src, None)
    })
}

/// One parsed source block (the whole file for standard languages, or one `<script>` block in Vue SFC).
pub struct ParsedBlock<'a> {
    pub src: Cow<'a, str>,
    pub lang: &'static str,
    pub line_offset: usize,
    pub tree: Tree,
}

/// Single-pass Tree-sitter AST cache reused across all per-file analyzers in `analyze_single_file`.
pub struct ParsedFile<'a> {
    pub blocks: Vec<ParsedBlock<'a>>,
}

impl<'a> ParsedFile<'a> {
    pub fn parse(file: &'a ScannedFile) -> Self {
        let mut blocks = Vec::new();
        if file.lang == "vue" {
            let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
            for (line_offset, script_src) in extract_vue_script_blocks(&file.content) {
                if let Some(tree) = parse_with_thread_local(&script_src, &lang) {
                    blocks.push(ParsedBlock {
                        src: Cow::Owned(script_src),
                        lang: "ts",
                        line_offset,
                        tree,
                    });
                }
            }
            return Self { blocks };
        }

        if let Some(language) = language_for_file(&file.rel_path, file.lang)
            && let Some(tree) = parse_with_thread_local(&file.content, &language)
        {
            blocks.push(ParsedBlock {
                src: Cow::Borrowed(&file.content),
                lang: file.lang,
                line_offset: 0,
                tree,
            });
        }
        Self { blocks }
    }
}

/// Resolve Tree-sitter language grammar from file path and normalized language code.
pub fn language_for_file(rel_path: &str, lang: &str) -> Option<Language> {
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

/// Single canonical Vue SFC `<script ...>...</script>` block extractor shared across all engines.
/// Returns `(zero_based_line_offset, script_source)` pairs.
pub fn extract_vue_script_blocks(content: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = content.lines().collect();
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if t.starts_with("<script") && !t.contains("</script>") {
            let start_line = i + 1;
            let mut j = start_line;
            while j < lines.len() && !lines[j].trim().starts_with("</script>") {
                j += 1;
            }
            blocks.push((start_line, lines[start_line..j].join("\n")));
            i = j + 1;
        } else {
            i += 1;
        }
    }
    blocks
}

pub fn node_text<'a>(node: Node, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

pub fn first_line_sig(node: Node, src: &[u8]) -> String {
    let txt = node_text(node, src);
    let first = txt.lines().next().unwrap_or("").trim();
    truncate_str(first, 100)
}

/// Visits every body line `(zero_based_line_idx, line)` inside `<template>...</template>` blocks of a Vue SFC,
/// including single-line templates (`<template><Comp /></template>`) and closing lines that carry content.
pub fn for_each_vue_template_line(content: &str, mut f: impl FnMut(usize, &str)) {
    let mut depth = 0usize;
    for (idx, line) in content.lines().enumerate() {
        let opens = line.matches("<template").count();
        let closes = line.matches("</template>").count();
        if depth == 0 && opens > 0 {
            if closes > 0 {
                f(idx, line);
            }
            depth = depth.saturating_add(opens).saturating_sub(closes);
            continue;
        }
        if depth > 0 {
            depth = depth.saturating_add(opens).saturating_sub(closes);
            if depth > 0 || closes == 0 || line.trim() != "</template>" {
                f(idx, line);
            }
        }
    }
}

/// Returns true when a trimmed source line is a comment-only line, updating `in_block_comment` across lines.
pub fn is_comment_only_line(
    trimmed: &str,
    in_block_comment: &mut bool,
    hash_is_comment: bool,
) -> bool {
    if *in_block_comment {
        if trimmed.contains("*/") || trimmed.contains("-->") {
            *in_block_comment = false;
        }
        return true;
    }
    if trimmed.starts_with("/*") || trimmed.starts_with("<!--") {
        if !trimmed.contains("*/") && !trimmed.contains("-->") {
            *in_block_comment = true;
        }
        return true;
    }
    trimmed.starts_with("//")
        || (hash_is_comment && trimmed.starts_with('#'))
        || trimmed.starts_with('*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vue_template_line_visitor_covers_multiline_singleline_and_closing_content() {
        let sfc = "<template>\n  <Header />\n  <OrderBadge /></template>\n<script setup>\nconst x = 1\n</script>\n";
        let mut seen = Vec::new();
        for_each_vue_template_line(sfc, |idx, line| {
            seen.push((idx + 1, line.trim().to_string()))
        });
        assert_eq!(
            seen,
            vec![
                (2, "<Header />".to_string()),
                (3, "<OrderBadge /></template>".to_string()),
            ]
        );

        let single = "<template><OrderBadge /></template>\n<script setup></script>\n";
        let mut single_seen = Vec::new();
        for_each_vue_template_line(single, |idx, line| {
            single_seen.push((idx + 1, line.trim().to_string()))
        });
        assert_eq!(
            single_seen,
            vec![(1, "<template><OrderBadge /></template>".to_string())]
        );
    }
}
