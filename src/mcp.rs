use crate::ast::{analyze_file_complexity, extract_outline, find_ast_references_in_file, read_symbol_slice};
use crate::baseline::{apply_ratchet, git_changed_files, load_baseline};
use crate::config::{is_source_file, lang_from_path, CodeguardConfig, RuleDefinition, RulePack};
use crate::constants::{check_file_constants, ConstantIndex};
use crate::models::{Category, Severity};
use crate::report::{format_compact_llm_json, format_human_markdown, run_audit, AuditOptions};
use crate::reuse::SymbolIndex;
use crate::scanner::{collect_all_files, load_compiled_rules, scan_single_file, ScannedFile};
use anyhow::Result;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// In-memory session cache so repeated `codeguard_find_reuse` & `codeguard_references`
/// run in < 5-15 ms instead of re-parsing the entire repository on every call.
struct ServeCache {
    files: Vec<ScannedFile>,
    sym_index: Option<SymbolIndex>,
    const_index: Option<ConstantIndex>,
    last_refresh: Option<Instant>,
    last_git_sig: String,
}

impl ServeCache {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            sym_index: None,
            const_index: None,
            last_refresh: None,
            last_git_sig: String::new(),
        }
    }

    fn ensure_fresh(&mut self, root: &Path, cfg: &CodeguardConfig) {
        let should_check = match self.last_refresh {
            None => true,
            Some(t) => t.elapsed() >= Duration::from_secs(3),
        };
        if !should_check && self.sym_index.is_some() {
            return;
        }

        // Fast git porcelain signature to detect edits without walking all files
        let changed = git_changed_files(root, false);
        let mut sig_parts: Vec<String> = changed
            .iter()
            .map(|rel| {
                let meta = fs::metadata(root.join(rel)).ok();
                let mtime = meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let len = meta.map(|m| m.len()).unwrap_or(0);
                format!("{}:{}:{}", rel, mtime, len)
            })
            .collect();
        sig_parts.sort();
        let sig = sig_parts.join("|");

        if self.sym_index.is_some() && sig == self.last_git_sig {
            self.last_refresh = Some(Instant::now());
            return;
        }

        let files = collect_all_files(root, cfg);
        let idx = SymbolIndex::build(&files);
        let cidx = ConstantIndex::build(&files, &cfg.constants);
        self.files = files;
        self.sym_index = Some(idx);
        self.const_index = Some(cidx);
        self.last_git_sig = sig;
        self.last_refresh = Some(Instant::now());
    }

    fn invalidate(&mut self) {
        self.last_refresh = None;
        self.sym_index = None;
        self.const_index = None;
    }
}

pub fn serve_stdio(root: &Path) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut cache = ServeCache::new();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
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
                writeln!(out, "{}", err_resp)?;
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

        let response = match handle_rpc_method(root, &mut cache, method, &params) {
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

        writeln!(out, "{}", response)?;
        out.flush()?;
    }

    Ok(())
}

fn handle_rpc_method(
    root: &Path,
    cache: &mut ServeCache,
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
            match dispatch_tool(root, cache, name, &args) {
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
            let cfg = CodeguardConfig::load_or_detect(root)?;
            let text = match uri {
                "codeguard://config" => serde_yaml::to_string(&cfg)?,
                "codeguard://summary" => {
                    let (report, _) = run_audit(root, &cfg, &AuditOptions::default())?;
                    format_human_markdown(&report, 10)
                }
                _ => anyhow::bail!("Unknown resource URI: {}", uri),
            };
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": if uri.ends_with("config") { "text/yaml" } else { "text/markdown" },
                    "text": text
                }]
            }))
        }
        other => anyhow::bail!("Method not found: {}", other),
    }
}

fn tool_definitions() -> Value {
    json!([
        {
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
        },
        {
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
        },
        {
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
        },
        {
            "name": "codeguard_context",
            "description": "Get active coding rules, matched Template Blueprints (with required/forbidden checklist + AST outline & preview of golden template), Architecture Boundaries, Naming Conventions, and related reusable symbols for a target file BEFORE writing new code.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_path": { "type": "string", "description": "File or directory path you plan to edit or create" }
                },
                "required": ["target_path"]
            }
        },
        {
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
        },
        {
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
        },
        {
            "name": "codeguard_final_verify",
            "description": "Run the final verification gate on changed files (or a workspace): rules + deadcode + duplicates + optional deep build/typecheck, respecting Baseline/Ratchet mode.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "description": "'changed' (default, git diff files) or 'all' or a workspace name" },
                    "deep": { "type": "boolean", "description": "Also run compiler/stack lint (vue-tsc, dotnet build, etc.). Default false for fast check." }
                }
            }
        },
        {
            "name": "codeguard_audit_debt",
            "description": "Generate a human-readable technical debt report (hardcode, deadcode, duplicates, conventions) for a path or the whole repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional subpath filter (e.g. 'app/backend', 'app/frontend/src/views')" },
                    "category": { "type": "string", "description": "Optional filter: all, hardcode, deadcode, duplicate, convention, security" },
                    "format": { "type": "string", "description": "'md' (default, human readable) or 'json' (compact)" }
                }
            }
        },
        {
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
        },
        {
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
        }
    ])
}

fn resolve_safe_path(root: &Path, fp: &str) -> Result<PathBuf> {
    let raw = if Path::new(fp).is_absolute() {
        PathBuf::from(fp)
    } else {
        root.join(fp)
    };
    if !raw.is_file() {
        anyhow::bail!("File not found: {}", fp);
    }
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let canon_file = fs::canonicalize(&raw)?;
    if !canon_file.starts_with(&canon_root) {
        anyhow::bail!("Access denied: path `{}` is outside repository root.", fp);
    }
    Ok(canon_file)
}

fn load_single_scanned(root: &Path, cfg: &CodeguardConfig, fp: &str) -> Result<ScannedFile> {
    let abs = resolve_safe_path(root, fp)?;
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let rel = abs
        .strip_prefix(&canon_root)
        .unwrap_or(&abs)
        .to_string_lossy()
        .replace('\\', "/");
    let ws_name = cfg
        .workspaces
        .iter()
        .find(|w| w.root == "." || rel.starts_with(&format!("{}/", w.root.trim_end_matches('/'))))
        .map(|w| w.name.clone())
        .unwrap_or_else(|| "default".into());

    Ok(ScannedFile {
        workspace: ws_name,
        rel_path: rel,
        lang: lang_from_path(&abs),
        content: fs::read_to_string(&abs)?,
    })
}

fn dispatch_tool(
    root: &Path,
    cache: &mut ServeCache,
    name: &str,
    args: &Value,
) -> Result<String> {
    let cfg = CodeguardConfig::load_or_detect(root)?;

    match name {
        "codeguard_outline" => {
            let fp = args.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let filter = args
                .get("filter")
                .and_then(|v| v.as_str())
                .map(|s| s.to_lowercase());
            let scanned = load_single_scanned(root, &cfg, fp)?;
            let total_lines = scanned.content.lines().count();
            let mut entries = extract_outline(&scanned);
            if let Some(ref flt) = filter {
                if !flt.is_empty() {
                    entries.retain(|e| {
                        e.name.to_lowercase().contains(flt)
                            || e.signature.to_lowercase().contains(flt)
                    });
                }
            }

            let mut md = format!(
                "# Outline: `{}` ({} lines, {} symbols)\n\n",
                scanned.rel_path,
                total_lines,
                entries.len()
            );
            for e in &entries {
                let indent = if e.parent.is_some() { "  " } else { "" };
                let span = e.end_line.saturating_sub(e.start_line) + 1;
                md.push_str(&format!(
                    "{}- **{}** `{}` `[L{}-L{}, {}L]` — `{}`\n",
                    indent, e.kind, e.name, e.start_line, e.end_line, span, e.signature
                ));
            }
            Ok(md)
        }

        "codeguard_read_symbol" => {
            let fp = args.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let sym = args
                .get("symbol_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if sym.trim().is_empty() {
                anyhow::bail!("symbol_name is required");
            }
            let scanned = load_single_scanned(root, &cfg, fp)?;
            let slices = read_symbol_slice(&scanned, sym);
            if slices.is_empty() {
                return Ok(format!(
                    "Symbol `{}` not found in `{}`. Call `codeguard_outline` first to see available symbols.",
                    sym, scanned.rel_path
                ));
            }
            let mut out = String::new();
            for (entry, code) in slices {
                out.push_str(&format!(
                    "## {} `{}` (`{}:L{}-L{}`)\n```{}\n{}```\n\n",
                    entry.kind,
                    entry.name,
                    scanned.rel_path,
                    entry.start_line,
                    entry.end_line,
                    scanned.lang,
                    code
                ));
            }
            Ok(out)
        }

        "codeguard_references" => {
            let sym = args
                .get("symbol_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if sym.is_empty() {
                anyhow::bail!("symbol_name is required");
            }
            let ws_filter = args.get("workspace").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(60) as usize;

            cache.ensure_fresh(root, &cfg);
            let target_files: Vec<&ScannedFile> = cache
                .files
                .iter()
                .filter(|f| match ws_filter {
                    Some(w) if !w.is_empty() && w != "all" => f.workspace.eq_ignore_ascii_case(w),
                    _ => true,
                })
                .collect();

            let hits: Vec<_> = target_files
                .par_iter()
                .flat_map(|f| find_ast_references_in_file(f, sym))
                .collect();

            let mut by_file: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
            for h in &hits {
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
            Ok(md)
        }

        "codeguard_context" => {
            let target = args.get("target_path").and_then(|v| v.as_str()).unwrap_or("");
            let rel_target = normalize_target_rel(root, target);
            let ws = cfg
                .workspaces
                .iter()
                .find(|w| w.root != "." && rel_target.starts_with(&w.root))
                .or_else(|| cfg.workspaces.first());

            let rules = load_compiled_rules(root, &cfg)?;
            let target_lang = lang_from_path(Path::new(&rel_target));

            let relevant_rules: Vec<Value> = rules
                .iter()
                .filter(|r| {
                    target_lang == "other"
                        || r.def
                            .languages
                            .iter()
                            .any(|l| l == "*" || l == target_lang)
                })
                .map(|r| {
                    json!({
                        "id": r.def.id,
                        "severity": r.def.severity,
                        "category": r.def.category,
                        "message": r.def.message,
                        "reuse_hint": r.def.reuse_hint
                    })
                })
                .collect();

            // 1. Matched Template Blueprints (checklist + AST outline + preview of golden_file)
            let matched_tpls = crate::templates::matching_templates(&rel_target, &cfg.templates);
            let mut template_guides = Vec::new();
            for tpl in matched_tpls {
                let golden_detail = tpl.golden_file.as_deref().and_then(|gf| {
                    let scanned = load_single_scanned(root, &cfg, gf).ok()?;
                    let outline: Vec<String> = extract_outline(&scanned)
                        .into_iter()
                        .take(30)
                        .map(|e| {
                            format!(
                                "{} {} [L{}-L{}] — {}",
                                e.kind, e.name, e.start_line, e.end_line, e.signature
                            )
                        })
                        .collect();
                    let preview: String = scanned
                        .content
                        .lines()
                        .take(60)
                        .collect::<Vec<_>>()
                        .join("\n");
                    Some(json!({
                        "path": scanned.rel_path,
                        "outline": outline,
                        "preview_first_60_lines": preview
                    }))
                });

                template_guides.push(json!({
                    "name": tpl.name,
                    "description": tpl.description,
                    "severity": tpl.severity,
                    "max_lines": tpl.max_lines,
                    "required_patterns": tpl.required_patterns,
                    "forbidden_patterns": tpl.forbidden_patterns,
                    "golden_template": golden_detail
                }));
            }

            // 2. Matched Architecture Boundaries
            let arch_boundaries: Vec<Value> =
                crate::templates::matching_arch_rules(&rel_target, &cfg.architecture)
                    .into_iter()
                    .map(|r| {
                        json!({
                            "id": r.id,
                            "severity": r.severity,
                            "forbid_imports": r.forbid_imports,
                            "message": r.message,
                            "reuse_hint": r.reuse_hint
                        })
                    })
                    .collect();

            // 2b. Matched Naming Conventions (file + AST symbol rules)
            let naming_file_rules: Vec<Value> =
                crate::naming::matching_file_naming_rules(&rel_target, &cfg.naming)
                    .into_iter()
                    .map(|r| {
                        json!({
                            "id": r.id,
                            "severity": r.severity,
                            "pattern": r.pattern,
                            "message": r.message
                        })
                    })
                    .collect();
            let naming_symbol_rules: Vec<Value> =
                crate::naming::matching_symbol_naming_rules(&rel_target, target_lang, &cfg.naming)
                    .into_iter()
                    .map(|r| {
                        json!({
                            "id": r.id,
                            "severity": r.severity,
                            "kinds": r.kinds,
                            "pattern": r.pattern,
                            "message": r.message
                        })
                    })
                    .collect();

            // 3. Workspace golden_examples preview (first 35 lines)
            let mut golden_previews = serde_json::Map::new();
            if let Some(w) = ws {
                for (k, rel) in &w.golden_examples {
                    let candidate = if w.root == "." {
                        rel.clone()
                    } else {
                        format!("{}/{}", w.root.trim_end_matches('/'), rel)
                    };
                    if let Ok(scanned) = load_single_scanned(root, &cfg, &candidate) {
                        let snippet: String = scanned
                            .content
                            .lines()
                            .take(35)
                            .collect::<Vec<_>>()
                            .join("\n");
                        golden_previews.insert(
                            k.clone(),
                            json!({ "path": scanned.rel_path, "preview_first_35_lines": snippet }),
                        );
                    }
                }
            }

            // 4. Auto-suggested reusable symbols & nearby constant classes related to target file
            let mut related_symbols: Vec<Value> = Vec::new();
            cache.ensure_fresh(root, &cfg);
            if let Some(kw) = extract_target_keyword(&rel_target) {
                if let Some(idx) = cache.sym_index.as_ref() {
                    let ws_name = ws.map(|w| w.name.as_str());
                    for s in idx.search(&kw, None, ws_name, 8) {
                        related_symbols.push(json!({
                            "name": s.name,
                            "kind": s.kind,
                            "file": s.file,
                            "line": s.line,
                            "usage_count": s.usage_count,
                            "signature": s.signature
                        }));
                    }
                }
            }
            let nearby_constants: Vec<Value> = match (ws, cache.const_index.as_ref()) {
                (Some(w), Some(cidx)) => cidx.nearby_constant_groups(&w.name, &rel_target, 8),
                _ => Vec::new(),
            };

            let out = json!({
                "mode": cfg.mode,
                "target": rel_target,
                "workspace": ws,
                "matched_templates": template_guides,
                "architecture_boundaries": arch_boundaries,
                "naming_rules": {
                    "file_rules": naming_file_rules,
                    "symbol_rules": naming_symbol_rules
                },
                "complexity_limits": cfg.complexity,
                "constants_policy": cfg.constants,
                "indexed_constants_count": cache.const_index.as_ref().map(|c| c.total_defs).unwrap_or(0),
                "nearby_constant_classes": nearby_constants,
                "related_reusable_symbols": related_symbols,
                "active_rules": relevant_rules,
                "golden_examples": golden_previews,
                "workflow_reminder": "1) Follow matched_templates, architecture_boundaries, and naming_rules strictly (enforced automatically by PreToolUse/PostToolUse hooks). 2) Reuse related_reusable_symbols or call codeguard_find_reuse before creating new helpers/components. 3) Call codeguard_final_verify before finishing."
            });
            Ok(serde_json::to_string_pretty(&out)?)
        }

        "codeguard_find_reuse" => {
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let kind = args.get("kind").and_then(|v| v.as_str());
            let workspace = args.get("workspace").and_then(|v| v.as_str());
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(15) as usize;

            cache.ensure_fresh(root, &cfg);
            let idx = cache.sym_index.as_ref().unwrap();
            let matches = idx.search(query, kind, workspace, limit);

            let out = json!({
                "query": query,
                "cached": true,
                "total_indexed_symbols": idx.symbols.len(),
                "matches": matches
            });
            Ok(serde_json::to_string_pretty(&out)?)
        }

        "codeguard_check_file" => {
            let fp = args.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
            let include_baseline = args
                .get("include_baseline")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let abs = resolve_safe_path(root, fp)?;
            if !is_source_file(&abs) {
                return Ok(json!({"passed": true, "message": "Non-source file skipped."}).to_string());
            }

            let scanned = load_single_scanned(root, &cfg, fp)?;
            let rules = load_compiled_rules(root, &cfg)?;
            let mut issues = scan_single_file(&scanned, &rules);
            issues.extend(crate::templates::check_file_templates(
                &scanned,
                &cfg.templates,
            ));
            issues.extend(crate::templates::check_file_architecture(
                &scanned,
                &cfg.architecture,
            ));
            issues.extend(crate::naming::check_file_naming(&scanned, &cfg.naming));
            issues.extend(crate::ast::detect_hardcoded_fallbacks(&scanned));
            issues.extend(crate::ast::check_file_complexity_issues(
                &scanned,
                &cfg.complexity,
            ));
            if cfg.constants.enabled {
                cache.ensure_fresh(root, &cfg);
                if let Some(cidx) = cache.const_index.as_ref() {
                    issues.extend(check_file_constants(&scanned, cidx, &cfg.constants));
                }
            }
            let baseline = load_baseline(&root.join(&cfg.baseline));
            let passed = apply_ratchet(&mut issues, baseline.as_ref(), &cfg.mode);

            let baseline_hidden_count = issues.iter().filter(|i| i.in_baseline).count();
            let shown: Vec<_> = issues
                .iter()
                .filter(|i| include_baseline || !i.in_baseline || cfg.mode == "strict")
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

            let out = json!({
                "file": scanned.rel_path,
                "passed": passed,
                "mode": cfg.mode,
                "new_issues_count": issues.len().saturating_sub(baseline_hidden_count),
                "baseline_hidden_count": if include_baseline { 0 } else { baseline_hidden_count },
                "issues": shown
            });
            Ok(serde_json::to_string_pretty(&out)?)
        }

        "codeguard_final_verify" => {
            let scope = args.get("scope").and_then(|v| v.as_str()).unwrap_or("changed");
            let deep = args.get("deep").and_then(|v| v.as_bool()).unwrap_or(false);

            let changed = if scope == "changed" {
                Some(git_changed_files(root, false))
            } else {
                None
            };
            let ws_filter = if scope != "changed" && scope != "all" {
                Some(scope)
            } else {
                None
            };

            let opts = AuditOptions {
                only_files: changed.as_ref().filter(|s| !s.is_empty()),
                workspace_filter: ws_filter,
                include_deep: deep,
                ..Default::default()
            };

            let (report, _) = run_audit(root, &cfg, &opts)?;
            Ok(format_compact_llm_json(&report, 40))
        }

        "codeguard_audit_debt" => {
            let path = args.get("path").and_then(|v| v.as_str());
            let category = args.get("category").and_then(|v| v.as_str());
            let format = args.get("format").and_then(|v| v.as_str()).unwrap_or("md");

            let opts = AuditOptions {
                path_filter: path,
                category_filter: category,
                ..Default::default()
            };
            let (report, _) = run_audit(root, &cfg, &opts)?;
            if format == "json" {
                Ok(format_compact_llm_json(&report, 60))
            } else {
                Ok(format_human_markdown(&report, 20))
            }
        }

        "codeguard_complexity" => {
            let path = args.get("path").and_then(|v| v.as_str());
            let ws_filter = args.get("workspace").and_then(|v| v.as_str());
            let top = args.get("top").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let min_cc = args.get("min_cc").and_then(|v| v.as_u64()).unwrap_or(10) as usize;

            cache.ensure_fresh(root, &cfg);
            let target_files: Vec<&ScannedFile> = cache
                .files
                .iter()
                .filter(|f| {
                    if let Some(w) = ws_filter {
                        if !w.is_empty() && w != "all" && !f.workspace.eq_ignore_ascii_case(w) {
                            return false;
                        }
                    }
                    if let Some(p) = path {
                        if !p.is_empty() && !f.rel_path.contains(p) {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let mut fns: Vec<_> = target_files
                .par_iter()
                .flat_map(|f| analyze_file_complexity(f))
                .collect();

            let total_fns = fns.len();
            let critical = fns.iter().filter(|f| f.grade == "CRITICAL").count();
            let high = fns.iter().filter(|f| f.grade == "HIGH").count();

            fns.retain(|f| f.cyclomatic >= min_cc || f.lines >= 80 || f.max_nesting >= 5);
            fns.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| b.cyclomatic.cmp(&a.cyclomatic)));

            let mut md = format!(
                "# CodeGuard Function Complexity Report ({} functions analyzed | CRITICAL: {}, HIGH: {})\n\n",
                total_fns, critical, high
            );
            md.push_str("| Grade | Function | File | Lines | CC | Nesting | Params |\n");
            md.push_str("|---|---|---|---:|---:|---:|---:|\n");
            for f in fns.iter().take(top) {
                let full_name = match &f.parent {
                    Some(p) => format!("{}.{}", p, f.name),
                    None => f.name.clone(),
                };
                md.push_str(&format!(
                    "| **{}** | `{}` | `{}:{}` | {} | {} | {} | {} |\n",
                    f.grade, full_name, f.file, f.start_line, f.lines, f.cyclomatic, f.max_nesting, f.param_count
                ));
            }
            md.push_str("\n## Đề Xuất Cải Thiện Chi Tiết\n\n");
            for f in fns.iter().take(top.min(10)) {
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
                    md.push_str(&format!("  - {}\n", s));
                }
            }
            Ok(md)
        }

        "codeguard_promote_rule" => {
            let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
            let message = args.get("message").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() || pattern.is_empty() || message.is_empty() {
                anyhow::bail!("id, pattern, and message are required");
            }
            regex::Regex::new(pattern)?;
            let not_pattern = args
                .get("not_pattern")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            if let Some(ref np) = not_pattern {
                regex::Regex::new(np)?;
            }

            let langs: Vec<String> = args
                .get("languages")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| vec!["*".into()]);

            let include_paths: Vec<String> = args
                .get("include_paths")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let exclude_paths: Vec<String> = args
                .get("exclude_paths")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| {
                    vec![
                        "**/*.spec.*".into(),
                        "**/*.test.*".into(),
                        "**/tests/**".into(),
                        "**/Tests/**".into(),
                    ]
                });

            let vue_section = args
                .get("vue_section")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| matches!(*s, "template" | "script" | "style"))
                .map(|s| s.to_string());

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

            let new_rule = RuleDefinition {
                id: id.to_string(),
                severity,
                category,
                languages: langs,
                include_paths,
                exclude_paths,
                pattern: pattern.to_string(),
                not_pattern,
                vue_section,
                message: message.to_string(),
                reuse_hint: args
                    .get("reuse_hint")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
            };

            let rules_dir = root.join(&cfg.rules.custom_dir);
            fs::create_dir_all(&rules_dir)?;
            let promoted_path = rules_dir.join("promoted.yml");

            let mut pack = if promoted_path.exists() {
                let txt = fs::read_to_string(&promoted_path)?;
                serde_yaml::from_str::<RulePack>(&txt).unwrap_or(RulePack { rules: vec![] })
            } else {
                RulePack { rules: vec![] }
            };

            pack.rules.retain(|r| r.id != new_rule.id);
            pack.rules.push(new_rule);
            fs::write(&promoted_path, serde_yaml::to_string(&pack)?)?;
            cache.invalidate();

            let (report, _) = run_audit(root, &cfg, &AuditOptions::default())?;
            let hits: Vec<_> = report
                .issues
                .iter()
                .filter(|i| i.rule_id == id)
                .take(15)
                .map(|i| {
                    format!(
                        "{}:{} — {}",
                        i.file,
                        i.line,
                        i.snippet.clone().unwrap_or_default()
                    )
                })
                .collect();

            Ok(serde_json::to_string_pretty(&json!({
                "saved_to": promoted_path.to_string_lossy(),
                "rule_id": id,
                "existing_matches_in_repo": report.issues.iter().filter(|i| i.rule_id == id).count(),
                "sample_hits": hits
            }))?)
        }

        other => anyhow::bail!("Unknown tool: {}", other),
    }
}

fn normalize_target_rel(root: &Path, target: &str) -> String {
    let p = Path::new(target);
    if p.is_absolute() {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        p.strip_prefix(&canon_root)
            .or_else(|_| p.strip_prefix(root))
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        target.trim_start_matches("./").replace('\\', "/")
    }
}

fn extract_target_keyword(rel_path: &str) -> Option<String> {
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())?;
    let mut cleaned = stem.to_string();
    for suffix in [
        "Controller",
        "Service",
        "Repository",
        "Handler",
        "Validator",
        "View",
        "Page",
        "Component",
        "Modal",
        "Drawer",
        "Store",
        "Spec",
        "Test",
    ] {
        if let Some(stripped) = cleaned.strip_suffix(suffix) {
            if stripped.len() >= 3 {
                cleaned = stripped.to_string();
                break;
            }
        }
    }
    if cleaned.ends_with('s') && !cleaned.ends_with("ss") && cleaned.len() >= 4 {
        cleaned.pop();
    }
    if cleaned.len() < 3 || matches!(cleaned.to_lowercase().as_str(), "index" | "main" | "app") {
        None
    } else {
        Some(cleaned)
    }
}
