use codeguard_domain::models::ScannedFile;
use codeguard_domain::util::truncate_str;
use std::borrow::Cow;
use tree_sitter::{Language, Node, Parser, Tree};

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
            let mut parser = Parser::new();
            if parser.set_language(&lang).is_ok() {
                for (line_offset, script_src) in extract_vue_script_blocks(&file.content) {
                    if let Some(tree) = parser.parse(&script_src, None) {
                        blocks.push(ParsedBlock {
                            src: Cow::Owned(script_src),
                            lang: "ts",
                            line_offset,
                            tree,
                        });
                    }
                }
            }
            return Self { blocks };
        }

        if let Some(language) = language_for_file(&file.rel_path, file.lang) {
            let mut parser = Parser::new();
            if parser.set_language(&language).is_ok()
                && let Some(tree) = parser.parse(&file.content, None)
            {
                blocks.push(ParsedBlock {
                    src: Cow::Borrowed(&file.content),
                    lang: file.lang,
                    line_offset: 0,
                    tree,
                });
            }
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
