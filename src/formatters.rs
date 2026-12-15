use codeguard_app::navigation_service::{ComplexityReportResult, OutlineResult};
use codeguard_domain::models::{AuditReport, Category, Issue, ReferenceHit, Severity};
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
            w.name, w.stack, w.files_scanned, w.errors, w.warnings, hc, dc, dp, w.new_issues, w.baseline_issues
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
            let tag = if item.in_baseline { "[BASELINE]" } else { "[NEW]" };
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
    let blocking: Vec<&Issue> = report
        .issues
        .iter()
        .filter(|i| !i.in_baseline || report.mode == "strict")
        .take(max_issues)
        .collect();

    let payload = serde_json::json!({
        "passed": report.passed,
        "mode": report.mode,
        "duration_ms": report.duration_ms,
        "files_scanned": report.total_files,
        "total_issues": report.total_issues,
        "new_issues": report.new_issues,
        "baseline_issues": report.baseline_issues,
        "stale_baseline_count": report.stale_baseline_count,
        "top_rules": report.top_rules.iter().take(8).collect::<Vec<_>>(),
        "actionable_issues": blocking.iter().map(|i| serde_json::json!({
            "rule": i.rule_id,
            "category": i.category,
            "severity": i.severity,
            "file": i.file,
            "line": i.line,
            "message": i.message,
            "snippet": i.snippet,
            "reuse_hint": i.reuse_hint,
        })).collect::<Vec<_>>(),
    });

    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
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
    let mut by_file: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for h in hits {
        by_file
            .entry(h.file.clone())
            .or_default()
            .push((h.line, h.code.clone()));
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
        for (ln, code) in lines {
            if shown >= limit {
                break;
            }
            md.push_str(&format!("- `L{}`: `{}`\n", ln, code.replace('`', "'")));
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
