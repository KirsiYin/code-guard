use crate::formatters::{
    format_compact_llm_json, format_complexity_markdown, format_human_markdown,
    format_outline_markdown, format_references_markdown,
};
use anyhow::Result;
use codeguard_app::audit_service::AuditService;
use codeguard_app::context_service::ContextService;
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
                }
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
    vec![
        json!({
            "name": "codeguard_outline",
            "description": "Zero-RAG structural skeleton of a source file (classes, records, methods, functions, exports with [Lstart-Lend]). Use this FIRST on large files (>300 lines) instead of reading the whole file — cuts token usage by ~90-97%.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "file_path": { "type": "string", "description": "Relative or absolute path to the source file" },
                    "filter": { "type": "string", "description": "Optional substring filter on symbol name or signature" }
                },
                "required": ["file_path"]
            }
        }),
        json!({
            "name": "codeguard_read_symbol",
            "description": "Read ONLY the exact AST body (with line numbers and leading attributes/doc comments) of a specific method, class, function, or record inside a file.",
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
            "description": "100% deterministic Tree-sitter AST caller & blast-radius finder (excludes comments and strings). Use BEFORE renaming or refactoring any method/class/constant.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol_name": { "type": "string", "description": "Exact identifier name to find references for" },
                    "workspace": { "type": "string", "description": "Optional workspace filter (e.g. 'backend', 'frontend')" },
                    "limit": { "type": "integer", "description": "Max reference lines to return (default 60)" }
                },
                "required": ["symbol_name"]
            }
        }),
        json!({
            "name": "codeguard_context",
            "description": "Get active coding rules, matched Template Blueprints (with required/forbidden checklist + AST outline & preview of golden template), Architecture Boundaries, Naming Conventions, and related reusable symbols for a target file BEFORE writing new code.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_path": { "type": "string", "description": "File or directory path you plan to edit or create" }
                },
                "required": ["target_path"]
            }
        }),
        json!({
            "name": "codeguard_find_reuse",
            "description": "Search cached AST symbol registry (components, composables, services, enums, constants, helpers) across the repository BEFORE writing new ones (<5ms cached).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Intent or keyword (e.g. 'permission', 'button', 'auth', 'status')" },
                    "kind": { "type": "string", "description": "Optional filter: component, composable, service, enum, constant, function, class, all" },
                    "workspace": { "type": "string", "description": "Optional workspace name filter" },
                    "limit": { "type": "integer", "description": "Max results (default 15)" }
                },
                "required": ["query"]
            }
        }),
    ]
}

fn audit_tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "codeguard_check_file",
            "description": "Fast (<30ms), token-compact rule check on a single file. By default returns ONLY new (non-baseline) issues plus baseline_hidden_count to avoid token bloat on legacy files.",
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
            "description": "Run the final verification gate on changed files (or a workspace): rules + deadcode + duplicates + optional deep build/typecheck, respecting Baseline/Ratchet mode.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "description": "'changed' (default, git diff files) or 'all' or a workspace name" },
                    "deep": { "type": "boolean", "description": "Also run compiler/stack lint (vue-tsc, dotnet build, etc.). Default false for fast check." }
                }
            }
        }),
        json!({
            "name": "codeguard_audit_debt",
            "description": "Generate a human-readable technical debt report (hardcode, deadcode, duplicates, conventions, security) for a path or the whole repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional subpath filter (e.g. 'app/backend', 'app/frontend/src/views')" },
                    "category": { "type": "string", "description": "Optional filter (comma-separated supported): all, hardcode, deadcode, duplicate, convention, security" },
                    "format": { "type": "string", "description": "'md' (default, human readable) or 'json' (compact)" },
                    "strict_baseline": { "type": "boolean", "description": "Fail when resolved stale entries exist in .codeguard/baseline.json (shrink-only debt enforcement). Default false." }
                }
            }
        }),
        json!({
            "name": "codeguard_complexity",
            "description": "Measure Tree-sitter AST function complexity (Cyclomatic Complexity, max nesting depth, LOC, param count) and return concrete refactoring suggestions ranked by severity.",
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
            "description": "Compound Engineering: codify a recurring review mistake into a permanent YAML rule in .codeguard/rules/promoted.yml (supporting include_paths, exclude_paths, not_pattern, vue_section) and immediately test it against the codebase.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Unique rule id (e.g. 'custom.no-raw-axios')" },
                    "pattern": { "type": "string", "description": "Regex pattern matching the anti-pattern" },
                    "not_pattern": { "type": "string", "description": "Optional negative regex — lines matching this are allowed" },
                    "message": { "type": "string", "description": "Clear error message" },
                    "reuse_hint": { "type": "string", "description": "What canonical helper/constant to use instead" },
                    "languages": { "type": "array", "items": { "type": "string" }, "description": "e.g. ['ts','vue'] or ['cs'] or ['*']" },
                    "include_paths": { "type": "array", "items": { "type": "string" }, "description": "Optional glob patterns restricting which files the rule applies to" },
                    "exclude_paths": { "type": "array", "items": { "type": "string" }, "description": "Optional glob patterns excluded from this rule (defaults to test files if omitted)" },
                    "vue_section": { "type": "string", "description": "Optional Vue SFC section filter: 'template' | 'script' | 'style'" },
                    "severity": { "type": "string", "description": "'error' or 'warning'" },
                    "category": { "type": "string", "description": "'hardcode' or 'convention' or 'security'" }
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
            let hits =
                NavigationService::find_references(root, &cfg, Some(session), sym, ws_filter)?;
            Ok(format_references_markdown(sym, &hits, limit))
        }
        "codeguard_context" => {
            let target = args
                .get("target_path")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let out = ContextService::build_context(root, &cfg, session, target)?;
            Ok(serde_json::to_string_pretty(&out)?)
        }
        "codeguard_find_reuse" => tool_find_reuse(root, &cfg, session, args),
        "codeguard_check_file" => tool_check_file(root, &cfg, session, args),
        "codeguard_final_verify" => tool_final_verify(root, &cfg, args),
        "codeguard_audit_debt" => tool_audit_debt(root, &cfg, args),
        "codeguard_complexity" => tool_complexity(root, &cfg, session, args),
        "codeguard_promote_rule" => tool_promote_rule(root, &cfg, session, args),
        other => anyhow::bail!("Unknown tool: {other}"),
    }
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
    Ok(serde_json::to_string_pretty(&json!({
        "query": query,
        "cached": true,
        "total_indexed_symbols": res.total_indexed,
        "matches": res.matches
    }))?)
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
    if res.skipped_non_source {
        return Ok(json!({"passed": true, "message": "Non-source file skipped."}).to_string());
    }
    let baseline_hidden_count = res.issues.iter().filter(|i| i.in_baseline).count();
    let shown: Vec<_> = res
        .issues
        .iter()
        .filter(|i| include_baseline || !i.in_baseline || res.mode == "strict")
        .take(40)
        .map(|i| {
            json!({
                "rule": i.rule_id,
                "category": i.category,
                "severity": i.severity,
                "line": i.line,
                "message": i.message,
                "snippet": i.snippet,
                "reuse_hint": i.reuse_hint,
                "in_baseline": i.in_baseline
            })
        })
        .collect();
    Ok(serde_json::to_string_pretty(&json!({
        "file": res.file,
        "passed": res.passed,
        "mode": res.mode,
        "new_issues_count": res.issues.len().saturating_sub(baseline_hidden_count),
        "baseline_hidden_count": if include_baseline { 0 } else { baseline_hidden_count },
        "issues": shown
    }))?)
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

    let report = if scope == "changed" {
        match AuditService::check_changed(root, cfg, false, deep)? {
            Some(r) => r,
            None => AuditService::audit_repo(
                root,
                cfg,
                &AuditOptions {
                    include_deep: deep,
                    ..Default::default()
                },
            )?,
        }
    } else {
        let ws_filter = if scope != "all" { Some(scope) } else { None };
        AuditService::audit_repo(
            root,
            cfg,
            &AuditOptions {
                workspace_filter: ws_filter,
                include_deep: deep,
                ..Default::default()
            },
        )?
    };
    Ok(format_compact_llm_json(&report, 40))
}

fn tool_audit_debt(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    args: &Value,
) -> Result<String> {
    let path = args.get("path").and_then(|v| v.as_str());
    let category = args.get("category").and_then(|v| v.as_str());
    let format = args.get("format").and_then(|v| v.as_str()).unwrap_or("md");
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
    if format == "json" {
        Ok(format_compact_llm_json(&report, 60))
    } else {
        Ok(format_human_markdown(&report, 20))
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
    Ok(serde_json::to_string_pretty(&json!({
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
