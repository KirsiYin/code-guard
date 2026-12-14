use crate::parser::{extract_vue_script_blocks, language_for_file, node_text};
use codeguard_domain::config::ComplexityConfig;
use codeguard_domain::models::{Category, FunctionComplexity, Issue, ScannedFile};
use codeguard_domain::util::{build_globset, fingerprint};
use tree_sitter::{Language, Node, Parser};

pub fn analyze_file_complexity(file: &ScannedFile) -> Vec<FunctionComplexity> {
    let p_low = file.rel_path.to_lowercase();
    if p_low.contains(".spec.")
        || p_low.contains(".test.")
        || p_low.contains("/__tests__/")
        || p_low.starts_with("__tests__/")
        || p_low.contains("/tests/")
        || p_low.starts_with("tests/")
        || p_low.contains(".stories.")
        || p_low.contains("/migrations/")
    {
        return Vec::new();
    }

    let mut out = Vec::new();
    if file.lang == "vue" {
        let lang: Language = tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into();
        for (start_line, script_src) in extract_vue_script_blocks(&file.content) {
            collect_complexity_in_source(&script_src, start_line, lang.clone(), "ts", file, &mut out);
        }
        return out;
    }

    if let Some(language) = language_for_file(&file.rel_path, file.lang) {
        collect_complexity_in_source(&file.content, 0, language, file.lang, file, &mut out);
    }
    out
}

struct ComplexityCtx<'a> {
    src: &'a [u8],
    line_offset: usize,
    lang: &'a str,
    file: &'a ScannedFile,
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
    let ctx = ComplexityCtx {
        src: source.as_bytes(),
        line_offset,
        lang,
        file,
    };
    walk_complexity_fns(&ctx, tree.root_node(), None, out);
}

fn extract_parent_name(node: Node, src: &[u8]) -> Option<String> {
    if !matches!(
        node.kind(),
        "class_declaration"
            | "record_declaration"
            | "struct_declaration"
            | "class_definition"
            | "struct_item"
            | "impl_item"
    ) {
        return None;
    }
    node.child_by_field_name("name")
        .or_else(|| node.child_by_field_name("type"))
        .map(|n| node_text(n, src).to_string())
}

fn match_fn_node(node: Node, src: &[u8]) -> Option<(&'static str, String)> {
    match node.kind() {
        "method_declaration" | "method_definition" => node
            .child_by_field_name("name")
            .map(|n| ("method", node_text(n, src).to_string())),
        "function_declaration" => node
            .child_by_field_name("name")
            .map(|n| ("function", node_text(n, src).to_string())),
        "function_definition" => node
            .child_by_field_name("name")
            .map(|n| ("def", node_text(n, src).to_string())),
        "function_item" => node
            .child_by_field_name("name")
            .map(|n| ("fn", node_text(n, src).to_string())),
        "variable_declarator" => {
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
    }
}

fn build_function_complexity(
    ctx: &ComplexityCtx<'_>,
    node: Node,
    fn_kind: &str,
    name: String,
    parent: Option<&str>,
) -> FunctionComplexity {
    let start_line = node.start_position().row + 1 + ctx.line_offset;
    let end_line = node.end_position().row + 1 + ctx.line_offset;
    let lines = end_line.saturating_sub(start_line) + 1;

    let param_count = count_parameters(node);
    let mut decisions = 0usize;
    let mut max_nesting = 0usize;
    measure_body_complexity(node, ctx.src, ctx.lang, 0, &mut decisions, &mut max_nesting);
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

    FunctionComplexity {
        workspace: ctx.file.workspace.clone(),
        file: ctx.file.rel_path.clone(),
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
    }
}

fn walk_complexity_fns(
    ctx: &ComplexityCtx<'_>,
    node: Node,
    parent: Option<&str>,
    out: &mut Vec<FunctionComplexity>,
) {
    let next_parent = extract_parent_name(node, ctx.src).or_else(|| parent.map(|s| s.to_string()));

    if let Some((fn_kind, name)) = match_fn_node(node, ctx.src) {
        out.push(build_function_complexity(ctx, node, fn_kind, name, parent));
        return;
    }

    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        walk_complexity_fns(ctx, ch, next_parent.as_deref(), out);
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

fn check_file_max_lines(file: &ScannedFile, cfg: &ComplexityConfig) -> Option<Issue> {
    let max_file = cfg.max_file_lines?;
    if max_file == 0 || codeguard_domain::config::is_test_path(&file.rel_path) {
        return None;
    }
    let total_lines = file.content.lines().count();
    if total_lines <= max_file {
        return None;
    }
    let rule_id = "ast.file-max-lines";
    let fp = fingerprint(rule_id, &file.rel_path, "file-lines");
    Some(Issue {
        id: format!("{}:{}:1", rule_id, file.rel_path),
        rule_id: rule_id.into(),
        category: Category::Convention,
        severity: cfg.severity,
        workspace: file.workspace.clone(),
        file: file.rel_path.clone(),
        line: 1,
        message: format!(
            "File `{}` has {} lines, exceeding max_file_lines budget ({}).",
            file.rel_path, total_lines, max_file
        ),
        snippet: Some(format!("{} lines > max_file_lines={}", total_lines, max_file)),
        reuse_hint: Some(
            "Split this file into smaller single-responsibility modules/composables/services."
                .into(),
        ),
        fingerprint: fp,
        in_baseline: false,
    })
}

/// Enforce configurable function complexity budgets (Complexity Ratchet).
pub fn check_file_complexity_issues(
    file: &ScannedFile,
    cfg: &ComplexityConfig,
) -> Vec<Issue> {
    if !cfg.enabled {
        return Vec::new();
    }
    if let Some(exc) = build_globset(&cfg.exclude_paths) {
        if exc.is_match(&file.rel_path) {
            return Vec::new();
        }
    }

    let mut issues = Vec::new();
    if let Some(file_issue) = check_file_max_lines(file, cfg) {
        issues.push(file_issue);
    }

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
        let fp = fingerprint(rule_id, &file.rel_path, &full_name);
        let hint = f.suggestions.first().cloned().unwrap_or_else(|| {
            "Decompose into smaller single-responsibility helper functions or use guard clauses."
                .to_string()
        });

        issues.push(Issue {
            id: format!("{}:{}:{}", rule_id, file.rel_path, f.start_line),
            rule_id: rule_id.into(),
            category: Category::Convention,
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
    use codeguard_domain::models::Severity;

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
            max_file_lines: None,
            exclude_paths: vec![],
            severity: Severity::Error,
        };
        let issues = check_file_complexity_issues(&file, &cfg);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].rule_id, "ast.function-complexity");
        assert!(issues[0].message.contains("CC="));
        assert!(issues[0].message.contains("nesting="));
        assert!(issues[0].message.contains("params="));
    }
}
