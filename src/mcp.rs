use crate::formatters::{
    format_compact_llm_json, format_compact_llm_json_with_options, format_complexity_markdown,
    format_human_markdown, format_outline_markdown, format_references_markdown,
};
use anyhow::Result;
use codeguard_app::audit_service::AuditService;
use codeguard_app::batch_service::{
    check_file_to_json, reuse_to_json, BatchService, MAX_MCP_BATCH_REQUESTS,
};
use codeguard_app::context_service::{ContextOptions, ContextService};
use codeguard_app::governance_service::GovernanceService;
use codeguard_app::navigation_service::NavigationService;
use codeguard_app::session_cache::{configure_mcp_thread_pool, WorkspaceSession};
use codeguard_domain::config::RuleDefinition;
use codeguard_domain::models::{AuditOptions, Category, Severity};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(30);

fn spawn_stdin_reader() -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    rx
}

pub fn serve_stdio(root: &Path) -> Result<()> {
    configure_mcp_thread_pool();
    let rx = spawn_stdin_reader();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut session = WorkspaceSession::new();

    loop {
        let line = match rx.recv_timeout(IDLE_POLL_INTERVAL) {
            Ok(l) => l,
            Err(RecvTimeoutError::Timeout) => {
                session.evict_idle_files();
                continue;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        session.evict_idle_files();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                });
                writeln!(out, "{err_resp}")?;
                out.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));

        if id.is_none() || method.starts_with("notifications/") {
            continue;
        }

        let response = match handle_rpc_method(root, &mut session, method, &params) {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "result": result
            }),
            Err(e) => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "error": { "code": -32603, "message": e.to_string() }
            }),
        };

        writeln!(out, "{response}")?;
        out.flush()?;
    }

    Ok(())
}

const MCP_SERVER_INSTRUCTIONS: &str = "\
CodeGuard provides deterministic Tree-sitter AST navigation, reuse search, and quality gates.\n\
Optimal workflow:\n\
1. Prefer `codeguard_batch` whenever you need 2+ queries (outline, read_symbol, references, reuse, context, check_file, complexity, constants) — executes in one round-trip over the warm RAM cache.\n\
2. On large files (>250 lines), call `codeguard_outline` then `codeguard_read_symbol` (read small files <150 lines directly instead).\n\
3. Before refactoring or renaming, call `codeguard_references` with `include_enclosing_symbol=true` to get callers and containing functions in one call.\n\
4. Before creating new files/helpers, call `codeguard_context` (pass `sections` when you only need specific slices; static sections auto-deduplicate within the session) and `codeguard_find_reuse`.\n\
5. At task end, run `codeguard_final_verify` (`scope='changed'`, `deep=true` for final build/typecheck). Do not call `codeguard_audit_debt` just to verify your diff (for repo debt inspection, `codeguard_audit_debt` defaults to compact `format='json'` returning summary counts + NEW issues only; pass `include_baseline=true` or `format='md'` only when inspecting legacy [BASELINE] debt). Only call `codeguard_promote_rule` when explicitly asked to codify a rule.";

fn read_only_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn write_rule_annotations() -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn handle_rpc_method(
    root: &Path,
    session: &mut WorkspaceSession,
    method: &str,
    params: &Value,
) -> Result<Value> {
    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            Ok(json!({
                "protocolVersion": client_ver,
                "capabilities": {
                    "tools": {},
                    "resources": {}
                },
                "serverInfo": {
                    "name": "codeguard",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": MCP_SERVER_INSTRUCTIONS
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            match dispatch_tool(root, session, name, &args) {
                Ok(text) => Ok(json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                })),
                Err(e) => Ok(json!({
                    "content": [{ "type": "text", "text": format!("Error: {}", e) }],
                    "isError": true
                })),
            }
        }
        "resources/list" => Ok(json!({
            "resources": [
                {
                    "uri": "codeguard://config",
                    "name": "CodeGuard Configuration",
                    "mimeType": "text/yaml",
                    "description": "Active .codeguard.yml configuration and detected workspaces"
                },
                {
                    "uri": "codeguard://summary",
                    "name": "CodeGuard Live Audit Summary",
                    "mimeType": "text/markdown",
                    "description": "Current hardcode, deadcode, and duplicate summary across all workspaces"
                }
            ]
        })),
        "resources/read" => {
            let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            let text = match uri {
                "codeguard://config" => GovernanceService::read_config_yaml(root)?,
                "codeguard://summary" => {
                    let cfg = GovernanceService::load_config(root)?;
                    let report = AuditService::audit_repo(root, &cfg, &AuditOptions::default())?;
                    format_human_markdown(&report, 10)
                }
                _ => anyhow::bail!("Unknown resource URI: {uri}"),
            };
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": if uri.ends_with("config") { "text/yaml" } else { "text/markdown" },
                    "text": text
                }]
            }))
        }
        other => anyhow::bail!("Method not found: {other}"),
    }
}

fn navigation_tool_defs() -> Vec<Value> {
    let ro = read_only_annotations();
    vec![
        json!({
            "name": "codeguard_outline",
            "description": "Zero-RAG AST skeleton of a source file (classes, methods, functions, exports with [Lstart-Lend]). Use FIRST on large files (>250 lines) to cut token usage ~90-97%; skip on tiny files (<150 lines). For 2+ files, bundle inside `codeguard_batch`.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": { "type": "string", "description": "Relative or absolute path to the source file inside repo root" },
                    "filter": { "type": "string", "description": "Optional case-insensitive substring filter on symbol name or signature" }
                },
                "required": ["file_path"]
            }
        }),
        json!({
            "name": "codeguard_read_symbol",
            "description": "Extract ONLY the exact AST body (with line numbers and leading attributes/doc comments) of a specific method, class, function, or record. For reading multiple symbols, bundle inside `codeguard_batch`.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": { "type": "string", "description": "Relative or absolute path to the source file" },
                    "symbol_name": { "type": "string", "description": "Exact or partial name of the method/class/function to extract" }
                },
                "required": ["file_path", "symbol_name"]
            }
        }),
        json!({
            "name": "codeguard_references",
            "description": "100% deterministic Tree-sitter AST caller & blast-radius finder (excludes comments/strings; matches exact identifier, not regex). Always pass `include_enclosing_symbol=true` before refactoring so you get containing functions in one call.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol_name": { "type": "string", "description": "Exact identifier name to find references for (not a regex)" },
                    "workspace": { "type": "string", "description": "Optional workspace filter (e.g. 'backend', 'frontend')" },
                    "limit": { "type": "integer", "description": "Max reference lines to return (default 60)" },
                    "include_enclosing_symbol": { "type": "boolean", "description": "Set true to include the containing function/method/class name for each hit, avoiding extra outline/read turns (default false)" }
                },
                "required": ["symbol_name"]
            }
        }),
        json!({
            "name": "codeguard_context",
            "description": "Get coding rules, Template Blueprints, Architecture Boundaries, Naming Conventions, and related reusable symbols BEFORE writing/creating code. Use `sections` for targeted slices; static workspace sections auto-deduplicate (`unchanged_in_session: true`) on repeat calls.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_path": { "type": "string", "description": "File or directory path you plan to edit or create" },
                    "sections": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["templates", "boundaries", "naming", "rules", "reuse", "golden", "limits"]
                        },
                        "description": "Optional subset of sections to load (omit for all)"
                    },
                    "deduplicate": { "type": "boolean", "description": "Replace static workspace sections already sent unchanged in this session with a compact marker (default true; pass false to force full reload)" }
                },
                "required": ["target_path"]
            }
        }),
        batch_tool_def(),
        json!({
            "name": "codeguard_find_reuse",
            "description": "Search RAM-cached AST symbol registry (<5ms cached) for existing components, composables, services, enums, constants, or helpers BEFORE writing new ones.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Intent or keyword (e.g. 'permission', 'button', 'auth', 'status')" },
                    "kind": {
                        "type": "string",
                        "enum": ["component", "composable", "service", "enum", "constant", "function", "class", "all"],
                        "description": "Optional symbol kind filter (default 'all')"
                    },
                    "workspace": { "type": "string", "description": "Optional workspace name filter" },
                    "limit": { "type": "integer", "description": "Max results (default 15)" }
                },
                "required": ["query"]
            }
        }),
    ]
}

fn batch_tool_def() -> Value {
    json!({
        "name": "codeguard_batch",
        "description": "PREFERRED when running 2+ CodeGuard queries: executes up to 100 read/navigation/check ops in ONE MCP round-trip over the warm RAM session cache with per-item error isolation. Example: {\"requests\":[{\"id\":1,\"op\":\"outline\",\"args\":{\"file_path\":\"src/a.ts\"}},{\"id\":2,\"op\":\"references\",\"args\":{\"symbol_name\":\"foo\",\"include_enclosing_symbol\":true}}]}.",
        "annotations": read_only_annotations(),
        "inputSchema": {
            "type": "object",
            "properties": {
                "requests": {
                    "type": "array",
                    "maxItems": 100,
                    "description": "Ordered list of requests (max 100) executed on the shared warm WorkspaceSession",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": { "description": "Optional correlation id (string or integer) echoed back in the response" },
                            "op": {
                                "type": "string",
                                "enum": [
                                    "outline",
                                    "read_symbol",
                                    "references",
                                    "reuse",
                                    "context",
                                    "check_file",
                                    "complexity",
                                    "constants",
                                    "audit",
                                    "final_verify"
                                ],
                                "description": "Operation to execute"
                            },
                            "args": {
                                "type": "object",
                                "description": "Args per op — outline:{file_path,filter?}; read_symbol:{file_path,symbol_name}; references:{symbol_name,workspace?,limit?,include_enclosing_symbol?}; reuse:{query,kind?,workspace?,limit?}; context:{target_path,sections?,deduplicate?}; check_file:{file_path,include_baseline?,max_issues?}; complexity:{path?,workspace?,top?,min_cc?}; constants:{path?,workspace?,top?}; audit:{path?,workspace?,category?,strict_baseline?,include_baseline?,deep?,max_issues?}; final_verify:{scope?,deep?,max_issues?}"
                            }
                        },
                        "required": ["op"]
                    }
                },
                "fail_fast": { "type": "boolean", "description": "Stop immediately after the first failed request (default false)" }
            },
            "required": ["requests"]
        }
    })
}

fn audit_tool_defs() -> Vec<Value> {
    let ro = read_only_annotations();
    vec![
        json!({
            "name": "codeguard_check_file",
            "description": "Fast (<30ms) single-file rule check returning ONLY new (non-baseline) issues by default. Skip after edits if PostToolUse hooks are already active; use `codeguard_final_verify` for multi-file diff checks.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": { "type": "string", "description": "Relative or absolute path of the file to check" },
                    "include_baseline": { "type": "boolean", "description": "Include legacy baseline issues too (default false)" }
                },
                "required": ["file_path"]
            }
        }),
        json!({
            "name": "codeguard_final_verify",
            "description": "End-of-task verification gate on modified files (`scope='changed'`, default) or a workspace: runs rules + deadcode + duplicates + optional deep build/typecheck respecting Ratchet mode. Prefer this over `codeguard_audit_debt` when verifying your own edits.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "description": "'changed' (default, git diff files), 'all', or a workspace name" },
                    "deep": { "type": "boolean", "description": "Also run configured compiler/stack linters in extra_checks (default false for fast check; set true for final gate)" }
                }
            }
        }),
        json!({
            "name": "codeguard_audit_debt",
            "description": "Full repository or subpath technical-debt audit (hardcode, deadcode, duplicates, conventions, security). Use for repo-wide inspection or debt cleanup — defaults to compact `format='json'` (summary counts + NEW actionable_issues only); use `codeguard_final_verify` instead to check your own diff.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional subpath filter (e.g. 'app/backend', 'app/frontend/src/views')" },
                    "category": { "type": "string", "description": "Optional filter (comma-separated supported): all, hardcode, deadcode, duplicate, convention, security" },
                    "format": { "type": "string", "enum": ["json", "md"], "description": "'json' (default, ~30x smaller — returns summary counts + NEW actionable_issues only unless include_baseline=true) or 'md' (human-readable report including [BASELINE] item listings for legacy debt inspection)" },
                    "include_baseline": { "type": "boolean", "description": "When format='json', also include [BASELINE] legacy debt items in actionable_issues (default false — returns NEW issues only)" },
                    "strict_baseline": { "type": "boolean", "description": "Fail when resolved stale entries exist in .codeguard/baseline.json (shrink-only debt enforcement, default false)" }
                }
            }
        }),
        json!({
            "name": "codeguard_complexity",
            "description": "Measure Tree-sitter AST function complexity (Cyclomatic Complexity, max nesting depth, LOC, param count) and return concrete refactoring suggestions ranked by severity.",
            "annotations": ro,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional file or subpath filter (e.g. 'app/backend/src', 'OrderService.cs')" },
                    "workspace": { "type": "string", "description": "Optional workspace filter ('backend', 'frontend')" },
                    "top": { "type": "integer", "description": "Top N most complex functions to return (default 20)" },
                    "min_cc": { "type": "integer", "description": "Minimum Cyclomatic Complexity threshold (default 10)" }
                }
            }
        }),
        json!({
            "name": "codeguard_promote_rule",
            "description": "WRITES `.codeguard/rules/promoted.yml`: codifies a recurring review mistake into a permanent YAML rule and dry-runs it immediately. ONLY call when the user explicitly asks to add/promote a rule or during PR review rule promotion.",
            "annotations": write_rule_annotations(),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Unique rule id (e.g. 'custom.no-raw-axios')" },
                    "pattern": { "type": "string", "description": "Regex pattern matching the anti-pattern" },
                    "not_pattern": { "type": "string", "description": "Optional negative regex — lines matching this are allowed" },
                    "message": { "type": "string", "description": "Clear actionable error message" },
                    "reuse_hint": { "type": "string", "description": "Canonical helper/constant to use instead" },
                    "languages": { "type": "array", "items": { "type": "string" }, "description": "Target languages, e.g. ['ts','vue'], ['cs'], or ['*']" },
                    "include_paths": { "type": "array", "items": { "type": "string" }, "description": "Optional glob patterns restricting which files the rule applies to" },
                    "exclude_paths": { "type": "array", "items": { "type": "string" }, "description": "Optional glob patterns excluded from this rule (defaults to test files if omitted)" },
                    "vue_section": { "type": "string", "enum": ["template", "script", "style"], "description": "Optional Vue SFC section filter" },
                    "severity": { "type": "string", "enum": ["error", "warning", "info"], "description": "Rule severity (default 'error')" },
                    "category": { "type": "string", "enum": ["hardcode", "convention", "security"], "description": "Rule category (default 'hardcode')" }
                },
                "required": ["id", "pattern", "message"]
            }
        }),
    ]
}

fn tool_definitions() -> Value {
    let mut defs = navigation_tool_defs();
    defs.extend(audit_tool_defs());
    Value::Array(defs)
}

fn dispatch_tool(
    root: &Path,
    session: &mut WorkspaceSession,
    name: &str,
    args: &Value,
) -> Result<String> {
    let cfg = GovernanceService::load_config(root)?;

    match name {
        "codeguard_outline" => {
            let fp = args.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let filter = args.get("filter").and_then(|v| v.as_str());
            let res = NavigationService::outline(root, &cfg, fp, filter)?;
            Ok(format_outline_markdown(&res))
        }
        "codeguard_read_symbol" => tool_read_symbol(root, &cfg, args),
        "codeguard_references" => {
            let sym = args
                .get("symbol_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let ws_filter = args.get("workspace").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(60) as usize;
            let include_enclosing = args
                .get("include_enclosing_symbol")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let hits = NavigationService::find_references_with_options(
                root,
                &cfg,
                Some(session),
                sym,
                ws_filter,
                include_enclosing,
            )?;
            Ok(format_references_markdown(sym, &hits, limit))
        }
        "codeguard_context" => {
            let target = args
                .get("target_path")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sections = args
                .get("sections")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty());
            let deduplicate = args
                .get("deduplicate")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let opts = ContextOptions {
                sections,
                deduplicate,
            };
            let out = ContextService::build_context_with_options(root, &cfg, session, target, &opts)?;
            Ok(serde_json::to_string(&out)?)
        }
        "codeguard_batch" => tool_batch(root, &cfg, session, args),
        "codeguard_find_reuse" => tool_find_reuse(root, &cfg, session, args),
        "codeguard_check_file" => tool_check_file(root, &cfg, session, args),
        "codeguard_final_verify" => tool_final_verify(root, &cfg, args),
        "codeguard_audit_debt" => tool_audit_debt(root, &cfg, args),
        "codeguard_complexity" => tool_complexity(root, &cfg, session, args),
        "codeguard_promote_rule" => tool_promote_rule(root, &cfg, session, args),
        other => anyhow::bail!("Unknown tool: {other}"),
    }
}

fn tool_batch(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<String> {
    let raw_reqs = args
        .get("requests")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow::anyhow!("requests array is required"))?;
    let fail_fast = args
        .get("fail_fast")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let results = BatchService::execute_raw_items(
        root,
        cfg,
        session,
        raw_reqs,
        fail_fast,
        true,
        MAX_MCP_BATCH_REQUESTS,
    )?;
    let succeeded = results.iter().filter(|r| r.ok).count();
    let failed = results.len().saturating_sub(succeeded);
    Ok(serde_json::to_string(&json!({
        "total": results.len(),
        "succeeded": succeeded,
        "failed": failed,
        "results": results,
    }))?)
}

fn tool_read_symbol(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    args: &Value,
) -> Result<String> {
    let fp = args.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
    let sym = args
        .get("symbol_name")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let res = NavigationService::read_symbol(root, cfg, fp, sym)?;
    if res.slices.is_empty() {
        return Ok(format!(
            "Symbol `{}` not found in `{}`. Call `codeguard_outline` first to see available symbols.",
            sym, res.file
        ));
    }
    let mut out = String::new();
    for (entry, code) in res.slices {
        out.push_str(&format!(
            "## {} `{}` (`{}:L{}-L{}`)\n```{}\n{}```\n\n",
            entry.kind, entry.name, res.file, entry.start_line, entry.end_line, res.lang, code
        ));
    }
    Ok(out)
}

fn tool_find_reuse(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<String> {
    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
    let kind = args.get("kind").and_then(|v| v.as_str());
    let workspace = args.get("workspace").and_then(|v| v.as_str());
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(15) as usize;
    let res = NavigationService::search_reuse(
        root,
        cfg,
        Some(session),
        query,
        kind,
        workspace,
        limit,
    );
    Ok(serde_json::to_string(&reuse_to_json(query, &res, true))?)
}

fn tool_check_file(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<String> {
    let fp = args.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
    let include_baseline = args
        .get("include_baseline")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let res = AuditService::check_single_file(root, cfg, Some(session), fp, true, false)?;
    Ok(serde_json::to_string(&check_file_to_json(
        &res,
        include_baseline,
        40,
    ))?)
}

fn tool_final_verify(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    args: &Value,
) -> Result<String> {
    let scope = args
        .get("scope")
        .and_then(|v| v.as_str())
        .unwrap_or("changed");
    let deep = args.get("deep").and_then(|v| v.as_bool()).unwrap_or(false);
    let report = AuditService::final_verify(root, cfg, scope, deep)?;
    Ok(format_compact_llm_json(&report, 40))
}

fn tool_audit_debt(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    args: &Value,
) -> Result<String> {
    let path = args.get("path").and_then(|v| v.as_str());
    let category = args.get("category").and_then(|v| v.as_str());
    let format = args.get("format").and_then(|v| v.as_str()).unwrap_or("json");
    let include_baseline = args
        .get("include_baseline")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let strict_baseline = args
        .get("strict_baseline")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let report = AuditService::audit_repo(
        root,
        cfg,
        &AuditOptions {
            path_filter: path,
            category_filter: category,
            strict_baseline,
            ..Default::default()
        },
    )?;
    if format == "md" {
        Ok(format_human_markdown(&report, 20))
    } else {
        Ok(format_compact_llm_json_with_options(
            &report,
            60,
            include_baseline,
        ))
    }
}

fn tool_complexity(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<String> {
    let path = args.get("path").and_then(|v| v.as_str());
    let ws_filter = args.get("workspace").and_then(|v| v.as_str());
    let top = args.get("top").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
    let min_cc = args.get("min_cc").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
    let res = NavigationService::analyze_complexity(
        root,
        cfg,
        Some(session),
        path,
        ws_filter,
        min_cc,
    );
    Ok(format_complexity_markdown(&res, top))
}

fn tool_promote_rule(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    session: &mut WorkspaceSession,
    args: &Value,
) -> Result<String> {
    let new_rule = parse_promote_rule_args(args);
    let res = GovernanceService::promote_rule(root, cfg, session, new_rule)?;
    Ok(serde_json::to_string(&json!({
        "saved_to": res.saved_to.to_string_lossy(),
        "rule_id": res.rule_id,
        "existing_matches_in_repo": res.existing_matches,
        "sample_hits": res.sample_hits
    }))?)
}

fn parse_promote_rule_args(args: &Value) -> RuleDefinition {
    let str_array = |key: &str| -> Vec<String> {
        args.get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };

    let mut langs = str_array("languages");
    if langs.is_empty() {
        langs.push("*".into());
    }
    let mut exclude_paths = str_array("exclude_paths");
    if exclude_paths.is_empty() {
        exclude_paths = vec![
            "**/*.spec.*".into(),
            "**/*.test.*".into(),
            "**/tests/**".into(),
            "**/Tests/**".into(),
        ];
    }

    let severity = match args.get("severity").and_then(|v| v.as_str()) {
        Some("warning") => Severity::Warning,
        Some("info") => Severity::Info,
        _ => Severity::Error,
    };
    let category = match args.get("category").and_then(|v| v.as_str()) {
        Some("convention") => Category::Convention,
        Some("security") => Category::Security,
        _ => Category::Hardcode,
    };

    RuleDefinition {
        id: args
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string(),
        severity,
        category,
        languages: langs,
        include_paths: str_array("include_paths"),
        exclude_paths,
        pattern: args
            .get("pattern")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        not_pattern: args
            .get("not_pattern")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        vue_section: args
            .get("vue_section")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| matches!(*s, "template" | "script" | "style"))
            .map(|s| s.to_string()),
        message: args
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        reuse_hint: args
            .get("reuse_hint")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    }
}
