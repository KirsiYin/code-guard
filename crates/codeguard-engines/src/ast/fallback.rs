use crate::parser::{extract_vue_script_blocks, first_line_sig, language_for_file, node_text};
use codeguard_domain::models::{Category, Issue, ScannedFile, Severity};
use codeguard_domain::util::fingerprint;
use std::collections::HashSet;
use tree_sitter::{Language, Node, Parser};

pub fn detect_hardcoded_fallbacks(file: &ScannedFile) -> Vec<Issue> {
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
        let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
        for (start_line, script_src) in extract_vue_script_blocks(&file.content) {
            scan_fallbacks_in_source(&script_src, start_line, lang.clone(), "ts", file, &mut issues);
        }
        return issues;
    }

    if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        scan_fallbacks_in_source(&file.content, 0, language, file.lang, file, &mut issues);
    }
    issues
}

struct FallbackCtx<'a> {
    src: &'a [u8],
    line_offset: usize,
    lang: &'a str,
    file: &'a ScannedFile,
    seen_lines: HashSet<(String, usize)>,
    out: &'a mut Vec<Issue>,
}

fn push_fallback_issue(
    ctx: &mut FallbackCtx,
    rule_id: &str,
    severity: Severity,
    line: usize,
    snip: String,
    message: String,
    reuse_hint: &str,
) {
    if ctx.seen_lines.insert((rule_id.to_string(), line)) {
        let fp = fingerprint(rule_id, &ctx.file.rel_path, &snip);
        ctx.out.push(Issue {
            id: format!("{}:{}:{}", rule_id, ctx.file.rel_path, line),
            rule_id: rule_id.into(),
            category: Category::Hardcode,
            severity,
            workspace: ctx.file.workspace.clone(),
            file: ctx.file.rel_path.clone(),
            line,
            message,
            snippet: Some(snip),
            reuse_hint: Some(reuse_hint.into()),
            fingerprint: fp,
            in_baseline: false,
        });
    }
}

fn scan_fallbacks_in_source(
    source: &str,
    line_offset: usize,
    language: Language,
    lang: &str,
    file: &ScannedFile,
    out: &mut Vec<Issue>,
) {
    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let mut ctx = FallbackCtx {
        src: source.as_bytes(),
        line_offset,
        lang,
        file,
        seen_lines: HashSet::new(),
        out,
    };
    walk_fallbacks(tree.root_node(), false, &mut ctx);
}

fn check_binary_fallback(node: Node, line: usize, ctx: &mut FallbackCtx) {
    let is_fallback_op = match ctx.lang {
        "cs" => has_operator_token(node, ctx.src, "??"),
        "ts" | "js" => {
            has_operator_token(node, ctx.src, "??") || has_operator_token(node, ctx.src, "||")
        }
        "py" => has_operator_token(node, ctx.src, "or"),
        _ => false,
    };
    if !is_fallback_op {
        return;
    }
    let Some(rhs) = node
        .child_by_field_name("right")
        .or_else(|| last_named_child(node))
    else {
        return;
    };
    if is_non_empty_hardcoded_collection(rhs, ctx.src) {
        let snip = first_line_sig(node, ctx.src);
        push_fallback_issue(
            ctx,
            "ast.hardcoded-fallback-array",
            Severity::Error,
            line,
            snip,
            "Fallback to a hardcoded non-empty array literal (`?? [...]` / `|| [...]`) hides missing data and causes unpredictable state.".into(),
            "Fallback to empty `[]`, throw/surface explicit error, or read canonical master data from API/config.",
        );
    } else if is_suspicious_fallback_ident(rhs, ctx.src) {
        let snip = first_line_sig(node, ctx.src);
        push_fallback_issue(
            ctx,
            "ast.hardcoded-fallback-array",
            Severity::Warning,
            line,
            snip,
            "Fallback to mock/seed/fallback data constant hides API or data-fetch failure.".into(),
            "Avoid silent fallback to mock/seed/fallback constants — surface error or use explicit empty state.",
        );
    }
}

fn check_catch_fallback(node: Node, line: usize, ctx: &mut FallbackCtx) {
    let kind = node.kind();
    if matches!(
        kind,
        "return_statement" | "assignment_expression" | "augmented_assignment_expression"
    ) && contains_non_empty_hardcoded_collection(node, ctx.src)
    {
        let snip = first_line_sig(node, ctx.src);
        push_fallback_issue(
            ctx,
            "ast.catch-hardcoded-fallback",
            Severity::Error,
            line,
            snip,
            "Silent fallback to hardcoded non-empty array inside catch block masks runtime/API failures.".into(),
            "Log/rethrow error or set explicit empty/error state instead of injecting hardcoded array data.",
        );
    }
    if matches!(kind, "identifier" | "property_identifier")
        && is_suspicious_fallback_ident(node, ctx.src)
    {
        let parent_snip = node
            .parent()
            .map(|p| first_line_sig(p, ctx.src))
            .unwrap_or_else(|| first_line_sig(node, ctx.src));
        let msg = format!(
            "Catch block falls back to suspicious mock/seed/fallback symbol `{}`.",
            node_text(node, ctx.src)
        );
        push_fallback_issue(
            ctx,
            "ast.catch-hardcoded-fallback",
            Severity::Error,
            line,
            parent_snip,
            msg,
            "Do not fall back to mock/seed/fallback data in catch — handle errors explicitly.",
        );
    }
}

fn walk_fallbacks(node: Node, in_catch: bool, ctx: &mut FallbackCtx) {
    let kind = node.kind();
    let line = node.start_position().row + 1 + ctx.line_offset;

    if matches!(kind, "binary_expression" | "boolean_operator") {
        check_binary_fallback(node, line, ctx);
    }

    let now_in_catch = in_catch || matches!(kind, "catch_clause" | "except_clause");
    if in_catch {
        check_catch_fallback(node, line, ctx);
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        walk_fallbacks(ch, now_in_catch, ctx);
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
    const BENIGN: &[&str] = &["error", "msg", "message", "label"];
    const SUSPICIOUS_PREFIXES: &[&str] = &["mock_", "dummy_"];
    const SUSPICIOUS_SUBSTRS: &[&str] = &[
        "_mock",
        "mockdata",
        "mockitems",
        "mocklist",
        "dummydata",
        "fallback_data",
        "fallback_list",
        "fallback_items",
        "fallbackdata",
        "fallbacklist",
        "fallbackitems",
        "seeddata",
        "seed_data",
        "sampledata",
        "sample_data",
        "default_items",
        "default_list",
        "defaultitems",
        "defaultdata",
    ];
    let txt = node_text(node, src).trim();
    if txt.len() < 5 || txt.contains(' ') {
        return false;
    }
    let low = txt.to_lowercase();
    if low == "fallback" || BENIGN.iter().any(|b| low.contains(b)) {
        return false;
    }
    SUSPICIOUS_PREFIXES.iter().any(|p| low.starts_with(p))
        || SUSPICIOUS_SUBSTRS.iter().any(|s| low.contains(s))
}
