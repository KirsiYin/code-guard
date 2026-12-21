use codeguard_app::batch_service::audit_report_compact_value_with_options;
use codeguard_app::navigation_service::{ComplexityReportResult, OutlineResult};
use codeguard_domain::models::{AuditReport, Category, Issue, ReferenceHit, Severity};
use serde_json::Value;
use std::collections::BTreeMap;

fn append_workspace_table(out: &mut String, report: &AuditReport) {
    out.push_str("## 1. Tổng Quan Theo Workspace\n\n");
    out.push_str("| Workspace | Stack | Files | Errors | Warnings | Hardcode | Deadcode | Duplicate | New | Baseline |\n");
    out.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for w in &report.workspaces {
        let hc = w.by_category.get("hardcode").copied().unwrap_or(0);
        let dc = w.by_category.get("deadcode").copied().unwrap_or(0);
        let dp = w.by_category.get("duplicate").copied().unwrap_or(0);
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} | {} | {} | {} | {} | **{}** | {} |\n",
            w.name,
            w.stack,
            w.files_scanned,
            w.errors,
            w.warnings,
            hc,
            dc,
            dp,
            w.new_issues,
            w.baseline_issues
        ));
    }
    if !report.top_rules.is_empty() {
        out.push_str("\n## 2. Top Vi Phạm Phổ Biến Nhất\n\n");
        out.push_str("| Rule ID | Số lượng |\n|---|---:|\n");
        for (rule, count) in report.top_rules.iter().take(12) {
            out.push_str(&format!("| `{rule}` | {count} |\n"));
        }
    }
}

pub fn format_human_markdown(report: &AuditReport, max_items_per_cat: usize) -> String {
    let mut out = String::new();
    let status = if report.passed { "PASS" } else { "FAIL" };

    out.push_str(&format!(
        "# CodeGuard Audit Report [{}] ({} ms)\n\n",
        status, report.duration_ms
    ));
    out.push_str(&format!(
        "- **Mode:** `{}` | **Files scanned:** {} | **Total findings:** {} (New: **{}**, Baseline: {})\n",
        report.mode,
        report.total_files,
        report.total_issues,
        report.new_issues,
        report.baseline_issues
    ));
    if report.stale_baseline_count > 0 {
        out.push_str(&format!(
            "- **Baseline shrink hint:** {} resolved baseline entry(ies) can be removed — run `codeguard baseline` to lock in lower debt.\n",
            report.stale_baseline_count
        ));
    }
    out.push('\n');
    append_workspace_table(&mut out, report);

    let categories = [
        (Category::Bypass, "3. Anti-Bypass & Security"),
        (Category::Security, "3b. Security / Secrets"),
        (
            Category::Hardcode,
            "4. Bản Đồ Hardcode (Cần đưa về Constant/Enum/Locale)",
        ),
        (Category::Convention, "5. Lệch Chuẩn Quy Ước (Conventions)"),
        (
            Category::Deadcode,
            "6. Dead Code (Orphan Files / Unused Exports / Commented Code)",
        ),
        (Category::Duplicate, "7. Code Trùng Lặp (Cơ hội Re-use)"),
        (Category::Build, "8. Lỗi Build / Typecheck / Stack Lint"),
    ];

    for (cat, title) in categories {
        let items: Vec<&Issue> = report.issues.iter().filter(|i| i.category == cat).collect();
        if items.is_empty() {
            continue;
        }
        out.push_str(&format!("\n## {} ({} mục)\n\n", title, items.len()));
        for item in items.iter().take(max_items_per_cat) {
            let tag = if item.in_baseline {
                "[BASELINE]"
            } else {
                "[NEW]"
            };
            out.push_str(&format!(
                "- {} **{}** `{}` `{}:{}` — {}\n",
                tag,
                item.severity.to_string().to_uppercase(),
                item.rule_id,
                item.file,
                item.line,
                item.message
            ));
            if let Some(ref snip) = item.snippet {
                out.push_str(&format!("  - Code: `{}`\n", snip.replace('`', "'")));
            }
            if let Some(ref hint) = item.reuse_hint {
                out.push_str(&format!("  - Gợi ý: {hint}\n"));
            }
        }
        if items.len() > max_items_per_cat {
            out.push_str(&format!(
                "\n*... còn {} mục nữa (lọc theo `--path` hoặc `--category` để xem chi tiết).*\n",
                items.len() - max_items_per_cat
            ));
        }
    }

    out
}

pub fn format_compact_llm_json(report: &AuditReport, max_issues: usize) -> String {
    format_compact_llm_json_with_options(report, max_issues, false)
}

pub fn format_compact_llm_json_with_options(
    report: &AuditReport,
    max_issues: usize,
    include_baseline: bool,
) -> String {
    let payload = audit_report_compact_value_with_options(report, max_issues, include_baseline);
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into())
}

pub fn format_context_markdown(ctx: &Value) -> String {
    let target = ctx.get("target").and_then(|v| v.as_str()).unwrap_or("");
    let mode = ctx
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("ratchet");
    let ws_name = ctx
        .pointer("/workspace/name")
        .and_then(|v| v.as_str())
        .unwrap_or("default");
    let ws_stack = ctx
        .pointer("/workspace/stack")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let mut md = format!("# CodeGuard Context: `{target}`\n\n");
    md.push_str(&format!(
        "- **Workspace:** `{ws_name}` (`{ws_stack}`) | **Mode:** `{mode}`\n"
    ));

    append_ctx_list(
        &mut md,
        ctx,
        "matched_templates",
        "Matched Templates",
        usize::MAX,
        |t| {
            let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
            format!("- **{name}**: {desc}\n")
        },
    );
    append_ctx_list(
        &mut md,
        ctx,
        "architecture_boundaries",
        "Architecture Boundaries",
        usize::MAX,
        |b| {
            let id = b.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let msg = b.get("message").and_then(|v| v.as_str()).unwrap_or("");
            format!("- `{id}`: {msg}\n")
        },
    );
    append_ctx_list(
        &mut md,
        ctx,
        "related_reusable_symbols",
        "Related Reusable Symbols",
        usize::MAX,
        |s| {
            let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let kind = s.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let file = s.get("file").and_then(|v| v.as_str()).unwrap_or("");
            let line = s.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
            format!("- `{name}` ({kind}) — `{file}:{line}`\n")
        },
    );
    append_ctx_list(&mut md, ctx, "active_rules", "Active Rules", 15, |r| {
        let id = r.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let sev = r.get("severity").and_then(|v| v.as_str()).unwrap_or("");
        let msg = r.get("message").and_then(|v| v.as_str()).unwrap_or("");
        format!("- [{sev}] `{id}`: {msg}\n")
    });

    md
}

fn append_ctx_list<F: Fn(&Value) -> String>(
    md: &mut String,
    ctx: &Value,
    key: &str,
    heading: &str,
    limit: usize,
    render: F,
) {
    let Some(items) = ctx.get(key).and_then(|v| v.as_array()) else {
        return;
    };
    if items.is_empty() {
        return;
    }
    md.push_str(&format!("\n## {heading} ({})\n", items.len()));
    for item in items.iter().take(limit) {
        md.push_str(&render(item));
    }
    if items.len() > limit {
        md.push_str(&format!(
            "- *... and {} more item(s)*\n",
            items.len() - limit
        ));
    }
}

pub fn format_outline_markdown(res: &OutlineResult) -> String {
    let mut md = format!(
        "# Outline: `{}` ({} lines, {} symbols)\n\n",
        res.file,
        res.total_lines,
        res.entries.len()
    );
    for e in &res.entries {
        let indent = if e.parent.is_some() { "  " } else { "" };
        let span = e.end_line.saturating_sub(e.start_line) + 1;
        md.push_str(&format!(
            "{}- **{}** `{}` `[L{}-L{}, {}L]` — `{}`\n",
            indent, e.kind, e.name, e.start_line, e.end_line, span, e.signature
        ));
    }
    md
}

pub fn format_references_markdown(sym: &str, hits: &[ReferenceHit], limit: usize) -> String {
    let mut by_file: BTreeMap<String, Vec<(usize, String, Option<String>)>> = BTreeMap::new();
    for h in hits {
        by_file.entry(h.file.clone()).or_default().push((
            h.line,
            h.code.clone(),
            h.enclosing_symbol.clone(),
        ));
    }

    let mut md = format!(
        "# AST References for `{}` ({} hits across {} files)\n\n",
        sym,
        hits.len(),
        by_file.len()
    );
    let mut shown = 0usize;
    for (file, lines) in &by_file {
        if shown >= limit {
            break;
        }
        md.push_str(&format!("### `{}` ({} hits)\n", file, lines.len()));
        for (ln, code, enclosing) in lines {
            if shown >= limit {
                break;
            }
            let encl = enclosing
                .as_deref()
                .map(|s| format!(" (in `{s}`)"))
                .unwrap_or_default();
            md.push_str(&format!("- `L{ln}`{encl}: `{}`\n", code.replace('`', "'")));
            shown += 1;
        }
    }
    if hits.len() > shown {
        md.push_str(&format!(
            "\n*... {} more hits truncated (pass `limit` or `workspace` to narrow).* \n",
            hits.len() - shown
        ));
    }
    md
}

pub fn format_complexity_markdown(res: &ComplexityReportResult, top: usize) -> String {
    let mut md = format!(
        "# CodeGuard Function Complexity ({} ms | {} functions | CRITICAL: {}, HIGH: {})\n\n",
        res.duration_ms, res.total_functions, res.critical, res.high
    );
    md.push_str("| Grade | Function | File | Lines | CC | Nesting | Params |\n");
    md.push_str("|---|---|---|---:|---:|---:|---:|\n");
    for f in res.functions.iter().take(top) {
        let full_name = match &f.parent {
            Some(p) => format!("{}.{}", p, f.name),
            None => f.name.clone(),
        };
        md.push_str(&format!(
            "| **{}** | `{}` | `{}:{}` | {} | {} | {} | {} |\n",
            f.grade,
            full_name,
            f.file,
            f.start_line,
            f.lines,
            f.cyclomatic,
            f.max_nesting,
            f.param_count
        ));
    }
    md.push_str("\n## Đề Xuất Cải Thiện Chi Tiết\n\n");
    for f in res.functions.iter().take(top.min(10)) {
        if f.suggestions.is_empty() {
            continue;
        }
        let full_name = match &f.parent {
            Some(p) => format!("{}.{}", p, f.name),
            None => f.name.clone(),
        };
        md.push_str(&format!(
            "- **{}** `{}` (`{}:L{}-L{}`):\n",
            f.grade, full_name, f.file, f.start_line, f.end_line
        ));
        for s in &f.suggestions {
            md.push_str(&format!("  - {s}\n"));
        }
    }
    md
}

pub fn is_blocking_issue(i: &Issue) -> bool {
    i.severity == Severity::Error || i.category == Category::Bypass
}
