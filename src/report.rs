use crate::adapters::run_deep_checks;
use crate::baseline::{apply_ratchet, load_baseline};
use crate::config::CodeguardConfig;
use crate::deadcode::detect_deadcode;
use crate::duplicate::detect_duplicates;
use crate::models::{AuditReport, Category, Issue, Severity, WorkspaceStats};
use crate::reuse::SymbolIndex;
use crate::scanner::{collect_all_files, load_compiled_rules, scan_files, ScannedFile};
use anyhow::Result;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

pub struct AuditOptions<'a> {
    pub path_filter: Option<&'a str>,
    pub category_filter: Option<&'a str>,
    pub only_files: Option<&'a HashSet<String>>,
    pub include_deep: bool,
    pub workspace_filter: Option<&'a str>,
}

impl<'a> Default for AuditOptions<'a> {
    fn default() -> Self {
        Self {
            path_filter: None,
            category_filter: None,
            only_files: None,
            include_deep: false,
            workspace_filter: None,
        }
    }
}

pub fn run_audit(root: &Path, cfg: &CodeguardConfig, opts: &AuditOptions) -> Result<(AuditReport, SymbolIndex)> {
    let start = Instant::now();
    let all_files = collect_all_files(root, cfg);
    let rules = load_compiled_rules(root, cfg)?;

    let sym_index = SymbolIndex::build(&all_files);

    // Determine target files for rule scanning
    let target_files: Vec<ScannedFile> = all_files
        .iter()
        .filter(|f| file_matches_opts(f, opts))
        .cloned()
        .collect();

    let mut issues = scan_files(&target_files, &rules);

    // Tree-sitter AST multi-language hardcoded fallback array / catch-mock + Complexity Ratchet + Constants Engine
    {
        use rayon::prelude::*;
        let const_index = if cfg.constants.enabled && cfg.constants.check_known_literals {
            Some(crate::constants::ConstantIndex::build(&all_files, &cfg.constants))
        } else {
            None
        };
        let empty_const_idx = crate::constants::ConstantIndex::default();
        let active_const_idx = const_index.as_ref().unwrap_or(&empty_const_idx);

        let ast_issues: Vec<Issue> = target_files
            .par_iter()
            .flat_map(|f| {
                let mut v = crate::ast::detect_hardcoded_fallbacks(f);
                v.extend(crate::ast::check_file_complexity_issues(f, &cfg.complexity));
                if cfg.constants.enabled {
                    v.extend(crate::constants::check_file_constants(
                        f,
                        active_const_idx,
                        &cfg.constants,
                    ));
                }
                v
            })
            .collect();
        issues.extend(ast_issues);
    }

    // Template Blueprints, Tree-sitter AST Architecture Boundaries & Naming Conventions
    issues.extend(crate::templates::check_all_files_templates_and_arch(
        &target_files,
        cfg,
    ));
    issues.extend(crate::naming::check_all_files_naming(&target_files, cfg));

    // Dead code detection (needs whole-repo graph, then filters to target scope)
    let mut dead_issues = detect_deadcode(&all_files, &sym_index, &cfg.deadcode);
    dead_issues.retain(|i| issue_matches_opts(i, opts));
    issues.extend(dead_issues);

    // Duplicate detection (whole-repo graph, then filters to target scope)
    let (mut duplicates, mut dup_issues) = detect_duplicates(&all_files, &cfg.duplicate);
    dup_issues.retain(|i| issue_matches_opts(i, opts));
    if let Some(pf) = opts.path_filter {
        duplicates.retain(|g| g.locations.iter().any(|l| l.file.contains(pf)));
    }
    if let Some(only) = opts.only_files {
        duplicates.retain(|g| g.locations.iter().any(|l| only.contains(&l.file)));
    }
    issues.extend(dup_issues);

    // Optional deep compiler/stack checks
    if opts.include_deep {
        let (_deep_results, deep_issues) = run_deep_checks(root, cfg, opts.workspace_filter);
        issues.extend(deep_issues);
    }

    // Category filter if requested
    if let Some(cat) = opts.category_filter {
        if !cat.is_empty() && cat != "all" {
            let cat_l = cat.to_lowercase();
            issues.retain(|i| i.category.to_string() == cat_l);
        }
    }

    // Baseline / Ratchet
    let baseline_path = root.join(&cfg.baseline);
    let baseline = load_baseline(&baseline_path);
    let passed = apply_ratchet(&mut issues, baseline.as_ref(), &cfg.mode);

    // Sort issues: new first, then error -> warning -> info, then file & line
    issues.sort_by(|a, b| {
        a.in_baseline
            .cmp(&b.in_baseline)
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    // Aggregate per workspace
    let mut ws_file_counts: HashMap<String, usize> = HashMap::new();
    for f in &target_files {
        *ws_file_counts.entry(f.workspace.clone()).or_default() += 1;
    }

    let mut ws_stats = Vec::new();
    for ws in &cfg.workspaces {
        let ws_issues: Vec<&Issue> = issues.iter().filter(|i| i.workspace == ws.name).collect();
        let mut by_cat: BTreeMap<String, usize> = BTreeMap::new();
        let mut errors = 0;
        let mut warnings = 0;
        let mut new_cnt = 0;
        let mut base_cnt = 0;

        for i in &ws_issues {
            *by_cat.entry(i.category.to_string()).or_default() += 1;
            match i.severity {
                Severity::Error => errors += 1,
                Severity::Warning => warnings += 1,
                Severity::Info => {}
            }
            if i.in_baseline {
                base_cnt += 1;
            } else {
                new_cnt += 1;
            }
        }

        ws_stats.push(WorkspaceStats {
            name: ws.name.clone(),
            stack: ws.stack.clone(),
            files_scanned: *ws_file_counts.get(&ws.name).unwrap_or(&0),
            errors,
            warnings,
            new_issues: new_cnt,
            baseline_issues: base_cnt,
            by_category: by_cat,
        });
    }

    let mut rule_counts: HashMap<String, usize> = HashMap::new();
    for i in &issues {
        *rule_counts.entry(i.rule_id.clone()).or_default() += 1;
    }
    let mut top_rules: Vec<(String, usize)> = rule_counts.into_iter().collect();
    top_rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let new_issues = issues.iter().filter(|i| !i.in_baseline).count();
    let baseline_issues = issues.iter().filter(|i| i.in_baseline).count();

    let report = AuditReport {
        root: root.to_string_lossy().to_string(),
        mode: cfg.mode.clone(),
        duration_ms: start.elapsed().as_millis(),
        total_files: target_files.len(),
        total_issues: issues.len(),
        new_issues,
        baseline_issues,
        passed,
        workspaces: ws_stats,
        issues,
        duplicates,
        top_rules,
    };

    Ok((report, sym_index))
}

fn file_matches_opts(f: &ScannedFile, opts: &AuditOptions) -> bool {
    if let Some(ws) = opts.workspace_filter {
        if !ws.is_empty() && ws != "all" && !f.workspace.eq_ignore_ascii_case(ws) {
            return false;
        }
    }
    if let Some(pf) = opts.path_filter {
        if !pf.is_empty() && !f.rel_path.contains(pf) {
            return false;
        }
    }
    if let Some(only) = opts.only_files {
        if !only.contains(&f.rel_path) {
            return false;
        }
    }
    true
}

fn issue_matches_opts(i: &Issue, opts: &AuditOptions) -> bool {
    if let Some(ws) = opts.workspace_filter {
        if !ws.is_empty() && ws != "all" && !i.workspace.eq_ignore_ascii_case(ws) {
            return false;
        }
    }
    if let Some(pf) = opts.path_filter {
        if !pf.is_empty() && !i.file.contains(pf) {
            return false;
        }
    }
    if let Some(only) = opts.only_files {
        if !only.contains(&i.file) {
            return false;
        }
    }
    true
}

pub fn format_human_markdown(report: &AuditReport, max_items_per_cat: usize) -> String {
    let mut out = String::new();
    let status = if report.passed { "PASS" } else { "FAIL" };

    out.push_str(&format!(
        "# CodeGuard Audit Report [{}] ({} ms)\n\n",
        status, report.duration_ms
    ));
    out.push_str(&format!(
        "- **Mode:** `{}` | **Files scanned:** {} | **Total findings:** {} (New: **{}**, Baseline: {})\n\n",
        report.mode,
        report.total_files,
        report.total_issues,
        report.new_issues,
        report.baseline_issues
    ));

    // Workspace breakdown table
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

    // Top rules
    if !report.top_rules.is_empty() {
        out.push_str("\n## 2. Top Vi Phạm Phổ Biến Nhất\n\n");
        out.push_str("| Rule ID | Số lượng |\n|---|---:|\n");
        for (rule, count) in report.top_rules.iter().take(12) {
            out.push_str(&format!("| `{}` | {} |\n", rule, count));
        }
    }

    // Detailed sections grouped by category (for human visual inspection)
    let categories = [
        (Category::Bypass, "3. Anti-Bypass & Security"),
        (Category::Security, "3b. Security / Secrets"),
        (Category::Hardcode, "4. Bản Đồ Hardcode (Cần đưa về Constant/Enum/Locale)"),
        (Category::Convention, "5. Lệch Chuẩn Quy Ước (Conventions)"),
        (Category::Deadcode, "6. Dead Code (Orphan Files / Unused Exports / Commented Code)"),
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
                out.push_str(&format!("  - Gợi ý: {}\n", hint));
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
