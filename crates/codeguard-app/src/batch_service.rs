use crate::audit_service::{AuditService, ConstantsAuditResult, SingleFileCheckResult};
use crate::context_service::{ContextOptions, ContextService};
use crate::navigation_service::{
    ComplexityReportResult, NavigationService, OutlineResult, ReadSymbolResult, ReuseSearchResult,
};
use crate::session_cache::WorkspaceSession;
use anyhow::{bail, Result};
use codeguard_domain::config::CodeguardConfig;
use codeguard_domain::models::{AuditOptions, AuditReport, Issue, ReferenceHit};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Deserialize)]
pub struct BatchRequest {
    #[serde(default)]
    pub id: Option<Value>,
    pub op: String,
    #[serde(default)]
    pub args: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub ok: bool,
    pub op: String,
    pub duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub const MAX_MCP_BATCH_REQUESTS: usize = 100;

pub struct BatchService;

impl BatchService {
    /// Execute a single structured batch request against a shared warm `WorkspaceSession`.
    /// Never panics on invalid inputs or path traversal; errors are captured into `BatchResponse`.
    pub fn execute_one(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        req: BatchRequest,
    ) -> BatchResponse {
        Self::execute_one_with_dedup(root, cfg, session, req, false)
    }

    pub fn execute_one_with_dedup(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        req: BatchRequest,
        default_context_dedup: bool,
    ) -> BatchResponse {
        let start = Instant::now();
        let BatchRequest { id, op, args } = req;
        match dispatch_op(root, cfg, session, op.trim(), &args, default_context_dedup) {
            Ok(result) => BatchResponse {
                id,
                ok: true,
                op,
                duration_ms: start.elapsed().as_millis(),
                result: Some(result),
                error: None,
            },
            Err(e) => BatchResponse {
                id,
                ok: false,
                op,
                duration_ms: start.elapsed().as_millis(),
                result: None,
                error: Some(e.to_string()),
            },
        }
    }

    /// Execute a sequence of batch requests sequentially on a shared warm `WorkspaceSession`.
    /// When `fail_fast` is true, stops immediately after the first failing item (including it in the output).
    pub fn execute_many(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        reqs: Vec<BatchRequest>,
        fail_fast: bool,
    ) -> Vec<BatchResponse> {
        let mut responses = Vec::with_capacity(reqs.len());
        for req in reqs {
            let resp = Self::execute_one_with_dedup(root, cfg, session, req, false);
            let failed = !resp.ok;
            responses.push(resp);
            if fail_fast && failed {
                break;
            }
        }
        responses
    }

    /// Execute raw JSON request items with per-item deserialization error isolation and a request cap
    /// (used by MCP `codeguard_batch` so one malformed item never aborts valid items).
    pub fn execute_raw_items(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        raw_items: &[Value],
        fail_fast: bool,
        default_context_dedup: bool,
        max_requests: usize,
    ) -> Result<Vec<BatchResponse>> {
        if raw_items.len() > max_requests {
            bail!(
                "Batch size {} exceeds maximum allowed ({max_requests} requests per call)",
                raw_items.len()
            );
        }
        let mut responses = Vec::with_capacity(raw_items.len());
        for item in raw_items {
            let resp = match serde_json::from_value::<BatchRequest>(item.clone()) {
                Ok(req) => {
                    Self::execute_one_with_dedup(root, cfg, session, req, default_context_dedup)
                }
                Err(e) => BatchResponse {
                    id: item.get("id").cloned(),
                    ok: false,
                    op: item
                        .get("op")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    duration_ms: 0,
                    result: None,
                    error: Some(format!("Invalid batch request item: {e}")),
                },
            };
            let failed = !resp.ok;
            responses.push(resp);
            if fail_fast && failed {
                break;
            }
        }
        Ok(responses)
    }
}

fn dispatch_op(
    root: &Path,
    cfg: &CodeguardConfig,
    session: &mut WorkspaceSession,
    op: &str,
    args: &Value,
    default_context_dedup: bool,
) -> Result<Value> {
    match op {
        "outline" => op_outline(root, cfg, args),
        "read_symbol" | "read" => op_read_symbol(root, cfg, args),
        "references" | "refs" => op_references(root, cfg, session, args),
        "reuse" | "find_reuse" => op_reuse(root, cfg, session, args),
        "context" => op_context(root, cfg, session, args, default_context_dedup),
        "check_file" | "check" => op_check_file(root, cfg, session, args),
        "complexity" => op_complexity(root, cfg, session, args),
        "constants" => op_constants(root, cfg, session, args),
        "audit" => op_audit(root, cfg, args),
        "final_verify" => op_final_verify(root, cfg, args),
        "" => bail!("op is required"),
        other => bail!(
            "Unknown op `{other}`. Supported: outline, read_symbol, references, reuse, context, check_file, complexity, constants, audit, final_verify"
        ),
    }
}

fn opt_str<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = args.get(*k).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn req_str<'a>(args: &'a Value, keys: &[&str], label: &str) -> Result<&'a str> {
    opt_str(args, keys).ok_or_else(|| anyhow::anyhow!("{label} is required"))
}

fn opt_usize(args: &Value, key: &str, default: usize) -> usize {
    args.get(key)
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(default)
}

fn opt_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn op_outline(root: &Path, cfg: &CodeguardConfig, args: &Value) -> Result<Value> {
    let fp = req_str(args, &["file_path", "file"], "file_path")?;
    let filter = opt_str(args, &["filter"]);
    let res = NavigationService::outline(root, cfg, fp, filter)?;
    Ok(outline_to_json(&res))
}

fn op_read_symbol(root: &Path, cfg: &CodeguardConfig, args: &Value) -> Result<Value> {
    let fp = req_str(args, &["file_path", "file"], "file_path")?;
    let sym = req_str(args, &["symbol_name", "symbol"], "symbol_name")?;
    let res = NavigationService::read_symbol(root, cfg, fp, sym)?;
    Ok(read_symbol_to_json(sym, &res))
}

fn op_references(
    root: &Path,
    cfg: &CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<Value> {
    let sym = req_str(args, &["symbol_name", "symbol"], "symbol_name")?;
    let ws_filter = opt_str(args, &["workspace"]);
    let limit = opt_usize(args, "limit", 60);
    let include_enclosing = opt_bool(args, "include_enclosing_symbol", false)
        || opt_bool(args, "enclosing", false);
    let hits = NavigationService::find_references_with_options(
        root,
        cfg,
        Some(session),
        sym,
        ws_filter,
        include_enclosing,
    )?;
    Ok(references_to_json(sym, &hits, limit))
}

fn op_reuse(
    root: &Path,
    cfg: &CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<Value> {
    let query = req_str(args, &["query"], "query")?;
    let kind = opt_str(args, &["kind"]);
    let workspace = opt_str(args, &["workspace"]);
    let limit = opt_usize(args, "limit", 15);
    let res = NavigationService::search_reuse(
        root,
        cfg,
        Some(session),
        query,
        kind,
        workspace,
        limit,
    );
    Ok(reuse_to_json(query, &res, true))
}

fn parse_sections_arg(args: &Value) -> Option<Vec<String>> {
    match args.get("sections") {
        Some(Value::Array(arr)) => {
            let v: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();
            if v.is_empty() { None } else { Some(v) }
        }
        Some(Value::String(s)) => {
            let v: Vec<String> = s
                .split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect();
            if v.is_empty() { None } else { Some(v) }
        }
        _ => None,
    }
}

fn op_context(
    root: &Path,
    cfg: &CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
    default_dedup: bool,
) -> Result<Value> {
    let target = req_str(args, &["target_path", "path", "file_path"], "target_path")?;
    let opts = ContextOptions {
        sections: parse_sections_arg(args),
        deduplicate: opt_bool(args, "deduplicate", default_dedup),
    };
    ContextService::build_context_with_options(root, cfg, session, target, &opts)
}

fn op_check_file(
    root: &Path,
    cfg: &CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<Value> {
    let fp = req_str(args, &["file_path", "file"], "file_path")?;
    let include_baseline = opt_bool(args, "include_baseline", false);
    let max_issues = opt_usize(args, "max_issues", 40);
    let res = AuditService::check_single_file(root, cfg, Some(session), fp, true, false)?;
    Ok(check_file_to_json(&res, include_baseline, max_issues))
}

fn op_complexity(
    root: &Path,
    cfg: &CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<Value> {
    let path = opt_str(args, &["path"]);
    let workspace = opt_str(args, &["workspace"]);
    let top = opt_usize(args, "top", 20);
    let min_cc = opt_usize(args, "min_cc", 10);
    let res =
        NavigationService::analyze_complexity(root, cfg, Some(session), path, workspace, min_cc);
    Ok(complexity_to_json(&res, top))
}

fn op_constants(
    root: &Path,
    cfg: &CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<Value> {
    let path = opt_str(args, &["path"]);
    let workspace = opt_str(args, &["workspace"]);
    let top = opt_usize(args, "top", 50);
    let res = AuditService::audit_constants_with_session(root, cfg, Some(session), path, workspace);
    Ok(constants_to_json(&res, top))
}

fn op_audit(root: &Path, cfg: &CodeguardConfig, args: &Value) -> Result<Value> {
    let path = opt_str(args, &["path"]);
    let workspace = opt_str(args, &["workspace"]);
    let category = opt_str(args, &["category"]);
    let deep = opt_bool(args, "deep", false);
    let strict_baseline = opt_bool(args, "strict_baseline", false);
    let include_baseline = opt_bool(args, "include_baseline", false);
    let max_issues = opt_usize(args, "max_issues", 60);
    let report = AuditService::audit_repo(
        root,
        cfg,
        &AuditOptions {
            path_filter: path,
            workspace_filter: workspace,
            category_filter: category,
            include_deep: deep,
            strict_baseline,
            ..Default::default()
        },
    )?;
    Ok(audit_report_compact_value_with_options(
        &report,
        max_issues,
        include_baseline,
    ))
}

fn op_final_verify(root: &Path, cfg: &CodeguardConfig, args: &Value) -> Result<Value> {
    let scope = opt_str(args, &["scope"]).unwrap_or("changed");
    let deep = opt_bool(args, "deep", false);
    let max_issues = opt_usize(args, "max_issues", 40);
    let report = AuditService::final_verify(root, cfg, scope, deep)?;
    Ok(audit_report_compact_value(&report, max_issues))
}

// ---------------------------------------------------------------------------
// Canonical JSON serializers shared across CLI `--format json`, Batch, & MCP
// ---------------------------------------------------------------------------

pub fn outline_to_json(res: &OutlineResult) -> Value {
    json!({
        "file": res.file,
        "total_lines": res.total_lines,
        "total_symbols": res.entries.len(),
        "entries": res.entries,
    })
}

pub fn read_symbol_to_json(query: &str, res: &ReadSymbolResult) -> Value {
    let slices: Vec<Value> = res
        .slices
        .iter()
        .map(|(entry, code)| {
            json!({
                "kind": entry.kind,
                "name": entry.name,
                "parent": entry.parent,
                "start_line": entry.start_line,
                "end_line": entry.end_line,
                "signature": entry.signature,
                "code": code,
            })
        })
        .collect();
    json!({
        "file": res.file,
        "lang": res.lang,
        "query": query,
        "found": !slices.is_empty(),
        "slices": slices,
    })
}

pub fn references_to_json(symbol: &str, hits: &[ReferenceHit], limit: usize) -> Value {
    let total_hits = hits.len();
    let shown: Vec<&ReferenceHit> = hits.iter().take(limit).collect();
    json!({
        "symbol": symbol,
        "total_hits": total_hits,
        "shown_hits": shown.len(),
        "truncated": total_hits > shown.len(),
        "hits": shown,
    })
}

pub fn reuse_to_json(query: &str, res: &ReuseSearchResult, cached: bool) -> Value {
    json!({
        "query": query,
        "cached": cached,
        "total_indexed": res.total_indexed,
        "total_files": res.total_files,
        "matches": res.matches,
    })
}

pub fn check_file_to_json(
    res: &SingleFileCheckResult,
    include_baseline: bool,
    max_issues: usize,
) -> Value {
    if res.skipped_non_source {
        return json!({
            "file": res.file,
            "passed": true,
            "skipped_non_source": true,
            "message": "Non-source file skipped.",
        });
    }
    let baseline_hidden_count = res.issues.iter().filter(|i| i.in_baseline).count();
    let shown: Vec<Value> = res
        .issues
        .iter()
        .filter(|i| include_baseline || !i.in_baseline || res.mode == "strict")
        .take(max_issues)
        .map(|i| {
            json!({
                "rule": i.rule_id,
                "category": i.category,
                "severity": i.severity,
                "line": i.line,
                "message": i.message,
                "snippet": i.snippet,
                "reuse_hint": i.reuse_hint,
                "in_baseline": i.in_baseline,
            })
        })
        .collect();
    json!({
        "file": res.file,
        "passed": res.passed,
        "mode": res.mode,
        "new_issues_count": res.issues.len().saturating_sub(baseline_hidden_count),
        "baseline_hidden_count": if include_baseline { 0 } else { baseline_hidden_count },
        "issues": shown,
    })
}

pub fn complexity_to_json(res: &ComplexityReportResult, top: usize) -> Value {
    let shown: Vec<_> = res.functions.iter().take(top).collect();
    json!({
        "duration_ms": res.duration_ms,
        "total_functions": res.total_functions,
        "critical": res.critical,
        "high": res.high,
        "top_complex": shown,
    })
}

pub fn constants_to_json(res: &ConstantsAuditResult, top: usize) -> Value {
    let shown: Vec<_> = res.issues.iter().take(top).collect();
    json!({
        "duration_ms": res.duration_ms,
        "indexed_constants": res.indexed_constants,
        "total_issues": res.known_count + res.magic_count,
        "known_constant_literals": res.known_count,
        "magic_domain_literals": res.magic_count,
        "issues": shown,
    })
}

pub fn audit_report_compact_value(report: &AuditReport, max_issues: usize) -> Value {
    audit_report_compact_value_with_options(report, max_issues, false)
}

pub fn audit_report_compact_value_with_options(
    report: &AuditReport,
    max_issues: usize,
    include_baseline: bool,
) -> Value {
    let blocking: Vec<&Issue> = report
        .issues
        .iter()
        .filter(|i| include_baseline || !i.in_baseline || report.mode == "strict")
        .take(max_issues)
        .collect();

    json!({
        "passed": report.passed,
        "mode": report.mode,
        "duration_ms": report.duration_ms,
        "files_scanned": report.total_files,
        "total_issues": report.total_issues,
        "new_issues": report.new_issues,
        "baseline_issues": report.baseline_issues,
        "stale_baseline_count": report.stale_baseline_count,
        "top_rules": report.top_rules.iter().take(8).collect::<Vec<_>>(),
        "actionable_issues": blocking.iter().map(|i| {
            let mut item = json!({
                "rule": i.rule_id,
                "category": i.category,
                "severity": i.severity,
                "file": i.file,
                "line": i.line,
                "message": i.message,
                "snippet": i.snippet,
                "reuse_hint": i.reuse_hint,
            });
            if include_baseline {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("in_baseline".into(), json!(i.in_baseline));
                }
            }
            item
        }).collect::<Vec<_>>(),
    })
}
