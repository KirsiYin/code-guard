use crate::parser::{extract_vue_script_blocks, language_for_file};
use codeguard_domain::config::{is_test_path, RulesConfig};
use codeguard_domain::models::{Category, Issue, ScannedFile, Severity};
use codeguard_domain::util::{fingerprint, truncate_str};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use tree_sitter::{Language, Node, Parser};

const SECRET_SUFFIXES: &[&str] = &[
    "hmac",
    "hmacsignature",
    "webhooksignature",
    "jwtsignature",
    "apisignature",
    "requestsignature",
    "tokensignature",
    "secret",
    "tokenhash",
    "codehash",
    "passwordhash",
    "refreshtoken",
    "otp",
    "csrftoken",
];

const LITERAL_KINDS: &[&str] = &[
    "string",
    "template_string",
    "string_literal",
    "verbatim_string_literal",
    "raw_string_literal",
    "interpolated_string_expression",
    "char_literal",
    "number",
    "integer",
    "float",
    "integer_literal",
    "real_literal",
    "true",
    "false",
    "null",
    "undefined",
    "none",
    "nil",
    "boolean_literal",
    "null_literal",
];

const COMMENT_KINDS: &[&str] = &["comment", "line_comment", "block_comment"];

fn historical_comment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:previously|used to|no longer|replaces the (?:old|legacy)|kept for back-?compat|after the .{1,30} refactor|migration notes|change history|phase [0-9]+|round[- ]?[0-9]+)\b",
        )
        .unwrap()
    })
}

/// Run AST-based AI-hygiene checks (escape hatches, secret equality, historical comments,
/// and anti-fake-test assertions) on a single file.
pub fn check_file_hygiene(file: &ScannedFile, cfg: &RulesConfig) -> Vec<Issue> {
    let run_escape = cfg.enable_anti_escape_hatches;
    let run_hist = cfg.enable_historical_comments;
    let run_test = cfg.enable_anti_test_gaming && is_test_path(&file.rel_path);
    if !run_escape && !run_hist && !run_test {
        return Vec::new();
    }

    let mut out = Vec::new();
    if file.lang == "vue" {
        let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
        for (line_offset, script) in extract_vue_script_blocks(&file.content) {
            analyze_block(file, &script, "ts", lang.clone(), line_offset, cfg, &mut out);
        }
    } else if let Some(lang) = language_for_file(&file.rel_path, file.lang) {
        analyze_block(file, &file.content, file.lang, lang, 0, cfg, &mut out);
    }
    out
}

struct HygieneCtx<'a> {
    file: &'a ScannedFile,
    bytes: &'a [u8],
    lines: Vec<&'a str>,
    comments: Vec<(usize, usize)>,
    lang: &'a str,
    line_offset: usize,
}

fn analyze_block(
    file: &ScannedFile,
    src: &str,
    lang_code: &str,
    lang: Language,
    line_offset: usize,
    cfg: &RulesConfig,
    out: &mut Vec<Issue>,
) {
    let mut parser = Parser::new();
    if parser.set_language(&lang).is_err() {
        return;
    }
    let Some(tree) = parser.parse(src, None) else { return };
    let root = tree.root_node();
    let is_test = is_test_path(&file.rel_path);

    let mut comments = Vec::new();
    collect_comments(root, &mut comments);
    let ctx = HygieneCtx {
        file,
        bytes: src.as_bytes(),
        lines: src.lines().collect(),
        comments,
        lang: lang_code,
        line_offset,
    };

    if cfg.enable_anti_escape_hatches && !is_test {
        scan_escape_hatches(root, &ctx, out);
    }
    if cfg.enable_historical_comments {
        scan_historical_comments(root, &ctx, out);
    }
    if cfg.enable_anti_test_gaming && is_test {
        scan_test_quality(root, &ctx, out);
    }
}

fn collect_comments(node: Node, out: &mut Vec<(usize, usize)>) {
    if COMMENT_KINDS.contains(&node.kind()) {
        out.push((node.start_position().row, node.end_position().row));
        return;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_comments(ch, out);
    }
}

fn has_nearby_comment(
    comments: &[(usize, usize)],
    lines: &[&str],
    start_row: usize,
    end_row: usize,
) -> bool {
    comments.iter().any(|&(cs, ce)| {
        if ce >= start_row && cs <= end_row {
            return true;
        }
        if start_row > 0 && ce == start_row - 1 {
            let prev = lines.get(start_row - 1).copied().unwrap_or("").trim();
            return prev.starts_with("//")
                || prev.starts_with("/*")
                || prev.starts_with('*')
                || prev.starts_with('#');
        }
        false
    })
}

fn make_issue(
    ctx: &HygieneCtx<'_>,
    row: usize,
    rule_id: &str,
    category: Category,
    message: String,
    suggestion: &str,
) -> Issue {
    let line_no = row + ctx.line_offset + 1;
    let snippet = truncate_str(ctx.lines.get(row).copied().unwrap_or("").trim(), 160);
    let fp = fingerprint(rule_id, &ctx.file.rel_path, &snippet);
    Issue {
        id: format!("{rule_id}:{}:{line_no}", ctx.file.rel_path),
        rule_id: rule_id.to_string(),
        category,
        severity: Severity::Warning,
        workspace: ctx.file.workspace.clone(),
        file: ctx.file.rel_path.clone(),
        line: line_no,
        message,
        snippet: Some(snippet),
        reuse_hint: Some(suggestion.to_string()),
        fingerprint: fp,
        in_baseline: false,
    }
}

// ── Escape Hatches (no-swallowed-error, no-double-assertion, no-secret-equality) ──

fn scan_escape_hatches(node: Node, ctx: &HygieneCtx<'_>, out: &mut Vec<Issue>) {
    match node.kind() {
        "catch_clause" | "except_clause" => {
            if is_empty_catch_body(node, ctx.bytes, ctx.lang)
                && !has_nearby_comment(
                    &ctx.comments,
                    &ctx.lines,
                    node.start_position().row,
                    node.end_position().row,
                )
            {
                out.push(make_issue(
                    ctx,
                    node.start_position().row,
                    "builtin.no-swallowed-error",
                    Category::Convention,
                    "Swallowed error: empty catch/except block without a reason comment.".to_string(),
                    "Handle or rethrow the error, or add a comment explaining why ignoring it is safe (e.g. `// best-effort: ...`).",
                ));
            }
        }
        "call_expression" if matches!(ctx.lang, "ts" | "js") => {
            if is_noop_promise_catch(node, ctx.bytes)
                && !has_nearby_comment(
                    &ctx.comments,
                    &ctx.lines,
                    node.start_position().row,
                    node.end_position().row,
                )
            {
                out.push(make_issue(
                    ctx,
                    node.start_position().row,
                    "builtin.no-swallowed-error",
                    Category::Convention,
                    "Swallowed error: no-op `.catch(...)` handler without a reason comment.".to_string(),
                    "Handle or log the rejection, or add a comment explaining why ignoring it is safe.",
                ));
            }
        }
        "as_expression" if ctx.lang == "ts" => {
            if is_double_unknown_assertion(node, ctx.bytes) {
                out.push(make_issue(
                    ctx,
                    node.start_position().row,
                    "builtin.no-double-assertion",
                    Category::Convention,
                    "Double type assertion (`as unknown as T` / `as any as T`) bypasses the type checker."
                        .to_string(),
                    "Validate the value with a type guard or schema parser instead of double-casting.",
                ));
            }
        }
        "binary_expression" | "comparison_operator" => {
            if let Some(op) = secret_equality_op(node, ctx.bytes) {
                out.push(make_issue(
                    ctx,
                    node.start_position().row,
                    "builtin.no-secret-equality",
                    Category::Security,
                    format!(
                        "Secret/hash compared with `{op}` — vulnerable to timing side-channel attacks."
                    ),
                    "Use constant-time comparison (`crypto.timingSafeEqual`, `CryptographicOperations.FixedTimeEquals`, `hmac.compare_digest`, or `subtle::ConstantTimeEq`).",
                ));
            }
        }
        _ => {}
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        scan_escape_hatches(ch, ctx, out);
    }
}

fn non_comment_named_children<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut cur = node.walk();
    for ch in node.named_children(&mut cur) {
        if !COMMENT_KINDS.contains(&ch.kind()) {
            out.push(ch);
        }
    }
    out
}

fn is_empty_catch_body(node: Node, bytes: &[u8], lang: &str) -> bool {
    let body = node.child_by_field_name("body").or_else(|| {
        let mut cur = node.walk();
        node.named_children(&mut cur).find(|c| {
            matches!(c.kind(), "statement_block" | "block" | "compound_statement")
        })
    });
    let Some(body) = body else { return false };
    let stmts = non_comment_named_children(body);
    if stmts.is_empty() {
        return true;
    }
    if lang == "py" && stmts.len() == 1 {
        let k = stmts[0].kind();
        if k == "pass_statement" {
            return true;
        }
        if k == "expression_statement" {
            let t = stmts[0].utf8_text(bytes).unwrap_or("").trim();
            return t == "...";
        }
    }
    false
}

fn is_noop_promise_catch(call: Node, bytes: &[u8]) -> bool {
    let Some(func) = call.child_by_field_name("function") else { return false };
    if func.kind() != "member_expression" {
        return false;
    }
    let prop = func
        .child_by_field_name("property")
        .and_then(|p| p.utf8_text(bytes).ok())
        .unwrap_or("");
    if prop != "catch" {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else { return false };
    let mut cur = args.walk();
    let Some(first) = args.named_children(&mut cur).next() else { return false };
    if !matches!(first.kind(), "arrow_function" | "function_expression") {
        return false;
    }
    let Some(body) = first.child_by_field_name("body") else { return false };
    if body.kind() == "statement_block" {
        return non_comment_named_children(body).is_empty();
    }
    let body_txt = body.utf8_text(bytes).unwrap_or("").trim();
    matches!(body_txt, "undefined" | "null" | "void 0")
}

fn is_double_unknown_assertion(node: Node, bytes: &[u8]) -> bool {
    let mut cur = node.walk();
    let mut children = node.named_children(&mut cur);
    let Some(inner) = children.next() else { return false };
    if inner.kind() != "as_expression" {
        return false;
    }
    let mut icur = inner.walk();
    let inner_children: Vec<Node> = inner.named_children(&mut icur).collect();
    inner_children
        .get(1)
        .and_then(|t| t.utf8_text(bytes).ok())
        .map(|s| matches!(s.trim(), "unknown" | "any"))
        .unwrap_or(false)
}

fn secret_equality_op(node: Node, bytes: &[u8]) -> Option<&'static str> {
    if is_inside_query_lambda(node) {
        return None;
    }
    let mut cur = node.walk();
    let mut op: Option<&'static str> = None;
    let mut operands = Vec::new();
    for ch in node.children(&mut cur) {
        if !ch.is_named() {
            let txt = ch.utf8_text(bytes).unwrap_or("").trim();
            op = match txt {
                "===" => Some("==="),
                "!==" => Some("!=="),
                "==" => Some("=="),
                "!=" => Some("!="),
                _ => op,
            };
        } else {
            operands.push(ch);
        }
    }
    let op = op?;
    if operands.len() != 2 {
        return None;
    }
    if is_constant_operand(operands[0], bytes) || is_constant_operand(operands[1], bytes) {
        return None;
    }
    let left_secret = leaf_ident_name(operands[0], bytes).is_some_and(is_secret_ident);
    let right_secret = leaf_ident_name(operands[1], bytes).is_some_and(is_secret_ident);
    if left_secret || right_secret {
        Some(op)
    } else {
        None
    }
}

fn is_inside_query_lambda(node: Node) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(p.kind(), "lambda_expression" | "simple_lambda_expression") {
            return true;
        }
        if matches!(p.kind(), "block" | "statement_block" | "method_declaration" | "function_declaration") {
            return false;
        }
        cur = p.parent();
    }
    false
}

fn is_constant_operand(node: Node, bytes: &[u8]) -> bool {
    if LITERAL_KINDS.contains(&node.kind()) {
        return true;
    }
    let t = node.utf8_text(bytes).unwrap_or("").trim();
    matches!(t, "null" | "undefined" | "None" | "nil" | "true" | "false" | "\"\"" | "''")
}

fn leaf_ident_name<'a>(node: Node<'a>, bytes: &'a [u8]) -> Option<&'a str> {
    match node.kind() {
        "identifier" | "property_identifier" | "field_identifier" => node.utf8_text(bytes).ok(),
        "member_expression" | "member_access_expression" | "field_expression" | "attribute" => {
            let mut cur = node.walk();
            node.named_children(&mut cur)
                .last()
                .and_then(|c| c.utf8_text(bytes).ok())
        }
        _ => None,
    }
}

fn is_secret_ident(raw: &str) -> bool {
    let normalized: String = raw
        .chars()
        .filter(|c| *c != '_' && *c != '$')
        .flat_map(|c| c.to_lowercase())
        .collect();
    SECRET_SUFFIXES.iter().any(|suf| normalized.ends_with(suf))
}

// ── Historical AI-Narration Comments (opt-in) ────────────────────────────────

fn scan_historical_comments(node: Node, ctx: &HygieneCtx<'_>, out: &mut Vec<Issue>) {
    if COMMENT_KINDS.contains(&node.kind()) {
        let txt = node.utf8_text(ctx.bytes).unwrap_or("");
        if let Some(m) = historical_comment_re().find(txt) {
            out.push(make_issue(
                ctx,
                node.start_position().row,
                "builtin.no-historical-comment",
                Category::Convention,
                format!("Historical/narration comment (`{}`) describes past state instead of current behavior.", m.as_str()),
                "Describe current behavior and invariants only; git history records past refactors.",
            ));
        }
        return;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        scan_historical_comments(ch, ctx, out);
    }
}

// ── AST Anti-Fake-Test Quality (test-no-assertion, test-conditional-assertion) ──

fn scan_test_quality(root: Node, ctx: &HygieneCtx<'_>, out: &mut Vec<Issue>) {
    let helpers = collect_asserting_helpers(root, ctx.bytes, ctx.lang);
    let mut cases = Vec::new();
    collect_test_cases(root, ctx.bytes, ctx.lang, &mut cases);

    for (row, title, body) in cases {
        if !subtree_asserts(body, ctx.bytes, &helpers) {
            out.push(make_issue(
                ctx,
                row,
                "builtin.test-no-assertion",
                Category::Convention,
                format!("Test `{title}` contains no assertion (directly or via same-file helpers)."),
                "Add explicit `expect(...)` / `assert*` / `Assert.*` checks verifying observable behavior.",
            ));
        } else if let Some(cond_row) = find_conditional_assertion_row(body, ctx.bytes, &helpers) {
            out.push(make_issue(
                ctx,
                cond_row,
                "builtin.test-conditional-assertion",
                Category::Convention,
                format!("Test `{title}` places an assertion inside an `if`/`try` branch (may silently pass if skipped)."),
                "Make test assertions unconditional or split scenarios into separate test cases.",
            ));
        }
    }
}

fn collect_asserting_helpers(root: Node, bytes: &[u8], lang: &str) -> HashSet<String> {
    let mut direct_assert: HashMap<String, bool> = HashMap::new();
    let mut calls_map: HashMap<String, HashSet<String>> = HashMap::new();
    gather_helper_bodies(root, bytes, lang, &mut direct_assert, &mut calls_map);

    let mut asserting: HashSet<String> = direct_assert
        .into_iter()
        .filter_map(|(k, v)| v.then_some(k))
        .collect();
    // Propagate up to 3 hops through same-file helper calls
    for _ in 0..3 {
        let mut added = false;
        for (name, callees) in &calls_map {
            if !asserting.contains(name) && callees.iter().any(|c| asserting.contains(c)) {
                asserting.insert(name.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    asserting
}

fn gather_helper_bodies(
    node: Node,
    bytes: &[u8],
    lang: &str,
    direct: &mut HashMap<String, bool>,
    calls: &mut HashMap<String, HashSet<String>>,
) {
    let maybe_fn = match node.kind() {
        "function_declaration" | "method_declaration" | "function_definition" | "function_item" => {
            node.child_by_field_name("name")
                .and_then(|n| n.utf8_text(bytes).ok())
                .zip(node.child_by_field_name("body"))
        }
        "variable_declarator" if matches!(lang, "ts" | "js") => {
            let name = node.child_by_field_name("name").and_then(|n| n.utf8_text(bytes).ok());
            let body = node.child_by_field_name("value").and_then(|v| {
                matches!(v.kind(), "arrow_function" | "function_expression")
                    .then(|| v.child_by_field_name("body"))
                    .flatten()
            });
            name.zip(body)
        }
        _ => None,
    };

    if let Some((name, body)) = maybe_fn {
        let empty = HashSet::new();
        let has_direct = subtree_asserts(body, bytes, &empty);
        let mut called = HashSet::new();
        collect_called_names(body, bytes, &mut called);
        direct.entry(name.to_string()).or_insert(has_direct);
        calls.entry(name.to_string()).or_default().extend(called);
    }

    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        gather_helper_bodies(ch, bytes, lang, direct, calls);
    }
}

fn collect_called_names(node: Node, bytes: &[u8], out: &mut HashSet<String>) {
    if matches!(node.kind(), "call_expression" | "invocation_expression" | "call")
        && let Some(name) = call_root_name(node, bytes)
    {
        out.insert(name.to_string());
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_called_names(ch, bytes, out);
    }
}

fn fn_name_and_body<'a>(node: Node<'a>, bytes: &'a [u8]) -> Option<(String, Node<'a>)> {
    let name = node
        .child_by_field_name("name")
        .and_then(|n| n.utf8_text(bytes).ok())
        .unwrap_or("<test>");
    node.child_by_field_name("body").map(|b| (name.to_string(), b))
}

fn extract_named_test_case<'a>(
    node: Node<'a>,
    bytes: &'a [u8],
    lang: &str,
) -> Option<(String, Node<'a>)> {
    match lang {
        "ts" | "js" if node.kind() == "call_expression" => extract_js_test_case(node, bytes),
        "cs" if node.kind() == "method_declaration" && has_csharp_test_attr(node, bytes) => {
            fn_name_and_body(node, bytes)
        }
        "rs" if node.kind() == "function_item" && has_rust_test_attr(node, bytes) => {
            fn_name_and_body(node, bytes)
        }
        "py" if node.kind() == "function_definition" => {
            fn_name_and_body(node, bytes).filter(|(name, _)| name.starts_with("test_"))
        }
        "go" if node.kind() == "function_declaration" => {
            fn_name_and_body(node, bytes).filter(|(name, _)| name.starts_with("Test"))
        }
        _ => None,
    }
}

fn collect_test_cases<'a>(
    node: Node<'a>,
    bytes: &'a [u8],
    lang: &str,
    out: &mut Vec<(usize, String, Node<'a>)>,
) {
    if let Some((title, body)) = extract_named_test_case(node, bytes, lang) {
        out.push((node.start_position().row, title, body));
        return;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        collect_test_cases(ch, bytes, lang, out);
    }
}

fn extract_js_test_case<'a>(call: Node<'a>, bytes: &'a [u8]) -> Option<(String, Node<'a>)> {
    let func = call.child_by_field_name("function")?;
    let ftxt = func.utf8_text(bytes).ok()?.trim();
    // Skip `it.skip` / `test.skip` (already reported by anti-test-gaming)
    let is_test_call = matches!(ftxt, "it" | "test" | "it.only" | "test.only")
        || ftxt.starts_with("it.each(")
        || ftxt.starts_with("test.each(");
    if !is_test_call {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut cur = args.walk();
    let arg_list: Vec<Node> = args.named_children(&mut cur).collect();
    let cb = arg_list
        .iter()
        .find(|a| matches!(a.kind(), "arrow_function" | "function_expression"))?;
    let body = cb.child_by_field_name("body")?;
    if body.kind() != "statement_block" {
        return None;
    }
    let title = arg_list
        .first()
        .and_then(|a| a.utf8_text(bytes).ok())
        .map(|s| s.trim_matches(|c| c == '"' || c == '\'' || c == '`').to_string())
        .unwrap_or_else(|| "<untitled>".to_string());
    Some((title, body))
}

fn has_csharp_test_attr(node: Node, bytes: &[u8]) -> bool {
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if ch.kind() == "attribute_list" {
            let t = ch.utf8_text(bytes).unwrap_or("");
            if t.contains("Fact") || t.contains("Theory") || t.contains("Test") {
                return true;
            }
        }
    }
    false
}

fn has_rust_test_attr(node: Node, bytes: &[u8]) -> bool {
    let mut has_test = false;
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let t = sib.utf8_text(bytes).unwrap_or("");
            if t.contains("should_panic") {
                return false; // #[should_panic] is itself the assertion
            }
            if t.contains("test") {
                has_test = true;
            }
            prev = sib.prev_sibling();
        } else if COMMENT_KINDS.contains(&sib.kind()) {
            prev = sib.prev_sibling();
        } else {
            break;
        }
    }
    has_test
}

fn subtree_asserts(node: Node, bytes: &[u8], helpers: &HashSet<String>) -> bool {
    if is_assertion_node(node, bytes, helpers) {
        return true;
    }
    let mut cur = node.walk();
    for ch in node.children(&mut cur) {
        if subtree_asserts(ch, bytes, helpers) {
            return true;
        }
    }
    false
}

const ASSERT_NAME_PREFIXES: &[&str] = &["expect", "assert", "should", "verify", "require"];
const ASSERT_RAW_CONTAINS: &[&str] = &[
    ".Should(",
    ".Verify(",
    "EnsureSuccessStatusCode",
    "pytest.raises(",
    "pytest.warns(",
];
const ASSERT_RAW_PREFIXES: &[&str] = &["Assert.", "t.Error", "t.Fatal", "t.Fail"];
const HTTP_ASSERT_HELPERS: &[&str] = &["SendAsync(", "AsAsync(", "RequestAsync("];

fn is_assertion_node(node: Node, bytes: &[u8], helpers: &HashSet<String>) -> bool {
    match node.kind() {
        "assert_statement" => true,
        "macro_invocation" => {
            let txt = node.utf8_text(bytes).unwrap_or("");
            ["assert", "debug_assert", "panic!"]
                .iter()
                .any(|p| txt.starts_with(p))
        }
        "call_expression" | "invocation_expression" | "call" => {
            if let Some(root_name) = call_root_name(node, bytes) {
                let low = root_name.to_lowercase();
                if helpers.contains(root_name)
                    || ASSERT_NAME_PREFIXES.iter().any(|p| low.starts_with(p))
                {
                    return true;
                }
            }
            let raw = node.utf8_text(bytes).unwrap_or("");
            let is_http_status_assert = raw.contains("HttpStatusCode.")
                && HTTP_ASSERT_HELPERS.iter().any(|h| raw.contains(h));
            is_http_status_assert
                || ASSERT_RAW_CONTAINS.iter().any(|k| raw.contains(k))
                || ASSERT_RAW_PREFIXES.iter().any(|p| raw.starts_with(p))
        }
        _ => false,
    }
}

fn call_root_name<'a>(call: Node<'a>, bytes: &'a [u8]) -> Option<&'a str> {
    let func = call.child_by_field_name("function").or_else(|| {
        let mut cur = call.walk();
        call.named_children(&mut cur).next()
    })?;
    match func.kind() {
        "identifier" => func.utf8_text(bytes).ok(),
        "member_expression" | "member_access_expression" | "attribute" | "selector_expression" => {
            let mut cur = func.walk();
            func.named_children(&mut cur).next().and_then(|c| c.utf8_text(bytes).ok())
        }
        _ => None,
    }
}

fn try_has_catch(node: Node) -> bool {
    let mut cur = node.walk();
    node.children(&mut cur)
        .any(|c| matches!(c.kind(), "catch_clause" | "except_clause"))
}

fn find_conditional_assertion_row(
    body: Node,
    bytes: &[u8],
    helpers: &HashSet<String>,
) -> Option<usize> {
    let mut cur = body.walk();
    for ch in body.children(&mut cur) {
        let is_conditional = ch.kind() == "if_statement"
            || (ch.kind() == "try_statement" && try_has_catch(ch));
        if is_conditional && subtree_asserts(ch, bytes, helpers) {
            return Some(ch.start_position().row);
        }
        if !matches!(
            ch.kind(),
            "arrow_function" | "function_expression" | "function_declaration" | "function_definition"
        ) && let Some(row) = find_conditional_assertion_row(ch, bytes, helpers)
        {
            return Some(row);
        }
    }
    None
}
