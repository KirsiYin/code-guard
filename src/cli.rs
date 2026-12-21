use crate::formatters::{
    format_compact_llm_json, format_compact_llm_json_with_options, format_complexity_markdown,
    format_context_markdown, format_human_markdown, format_outline_markdown,
};
use crate::{hooks, mcp};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use codeguard_app::audit_service::AuditService;
use codeguard_app::batch_service::{
    BatchRequest, BatchResponse, BatchService, complexity_to_json, constants_to_json,
    outline_to_json, read_symbol_to_json, references_to_json, reuse_to_json,
};
use codeguard_app::context_service::{ContextOptions, ContextService};
use codeguard_app::governance_service::GovernanceService;
use codeguard_app::navigation_service::NavigationService;
use codeguard_app::session_cache::{WorkspaceSession, configure_thread_pool};
use codeguard_domain::models::AuditOptions;
use codeguard_domain::util::normalize_rel_path;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "codeguard",
    version,
    about = "Plug-and-play multi-IDE, multi-stack MCP server & hook runner for standards, reuse, hardcode & deadcode control"
)]
struct Cli {
    /// Repository root directory (defaults to current working directory)
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Auto-detect stacks and generate .codeguard.yml, rule packs, and IDE/CLI hook+MCP adapters
    Init {
        /// Also generate .githooks/codeguard-pre-commit.sh
        #[arg(long)]
        with_git_hook: bool,
        /// Install native Antigravity plugin (.agents/plugins/codeguard/) with MCP + Hooks + Rules
        #[arg(long)]
        antigravity: bool,
        /// Optional project rule presets (repeatable): vi-i18n, rbac-routes, all
        #[arg(long = "preset")]
        presets: Vec<String>,
        /// Write machine-specific absolute binary & root paths into generated IDE configs (local-only; default is portable PATH-based configs)
        #[arg(long)]
        absolute_paths: bool,
    },
    /// Run as an MCP server over stdio (for Cursor, Claude Code, Antigravity, VS Code, Windsurf, Codex CLI)
    Serve,
    /// Run a lifecycle hook (reads Cursor/Claude Code stdin JSON or --file)
    Hook {
        /// Event: pre-edit | post-edit | post-command | stop | pre-commit
        event: String,
        /// Optional target file path
        #[arg(long)]
        file: Option<String>,
        /// Also run deep stack build/typecheck on stop/pre-commit
        #[arg(long)]
        deep: bool,
    },
    /// Full audit report (hardcode, deadcode, duplicates, conventions) for visual inspection
    Audit {
        /// Filter by subpath (e.g. app/backend or app/frontend)
        #[arg(long)]
        path: Option<String>,
        /// Filter by workspace name
        #[arg(long)]
        workspace: Option<String>,
        /// Filter by category (comma-separated supported): all | hardcode | deadcode | duplicate | convention | security
        #[arg(long, default_value = "all")]
        category: String,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
        /// Max findings shown per category in markdown output
        #[arg(long, default_value_t = 20)]
        max_items: usize,
        /// Also run deep compiler / stack lint checks
        #[arg(long)]
        deep: bool,
        /// Fail if `.codeguard/baseline.json` contains stale resolved entries (enforces shrink-only debt)
        #[arg(long)]
        strict_baseline: bool,
        /// When `--format json`, include [BASELINE] legacy debt items in `actionable_issues` too
        #[arg(long)]
        include_baseline: bool,
    },
    /// Snapshot current issues into .codeguard/baseline.json (enables Ratchet mode)
    Baseline,
    /// Sync resolved external linter/tool configs (ESLint --print-config, Biome, Ruff, Clippy, GolangCI, jscpd, knip) into local cache
    SyncConfig,
    /// Check only modified/staged files (or a single --file) respecting Ratchet mode
    Check {
        /// Check a single file
        #[arg(long)]
        file: Option<String>,
        /// Only check git staged files
        #[arg(long)]
        staged: bool,
        /// Also run deep compiler / stack lint checks
        #[arg(long)]
        deep: bool,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
    },
    /// Search reusable symbols (components, composables, services, enums, constants, helpers)
    Reuse {
        /// Search query (e.g. 'permission', 'button', 'auth')
        query: String,
        /// Optional kind filter
        #[arg(long)]
        kind: Option<String>,
        /// Optional workspace filter
        #[arg(long)]
        workspace: Option<String>,
        /// Max results
        #[arg(long, default_value_t = 15)]
        limit: usize,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
    },
    /// Show AST structural outline (classes/methods/functions with line ranges) of a source file
    Outline {
        /// Target source file path
        file: String,
        /// Optional filter substring
        #[arg(long)]
        filter: Option<String>,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
    },
    /// Extract ONLY the exact AST body of a method/class/function from a source file
    Read {
        /// Target source file path
        file: String,
        /// Exact or partial symbol name
        symbol: String,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
    },
    /// Find 100% AST-verified callers & references (blast radius) across the repository
    Refs {
        /// Exact symbol identifier name
        symbol: String,
        /// Optional workspace filter
        #[arg(long)]
        workspace: Option<String>,
        /// Max lines to display
        #[arg(long, default_value_t = 60)]
        limit: usize,
        /// Include enclosing function/method/class name for each reference hit
        #[arg(long)]
        enclosing: bool,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
    },
    /// Get active coding rules, Template Blueprints, Architecture Boundaries, Naming Conventions, and related reusable symbols for a target path
    Context {
        /// Target file or directory path you plan to edit or create
        target: String,
        /// Optional comma-separated section filter: templates,boundaries,naming,rules,reuse,golden,limits
        #[arg(long)]
        sections: Option<String>,
        /// Output format: json | md
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Execute a batch of CodeGuard queries (JSONL streaming or JSON array) over a single warm RAM session
    Batch {
        /// Explicitly read batch requests from stdin (default when --file is omitted)
        #[arg(long, conflicts_with = "file")]
        stdin: bool,
        /// Read batch requests from a JSONL or JSON array file instead of stdin
        #[arg(long)]
        file: Option<PathBuf>,
        /// Stop immediately after the first failed request and exit with code 1
        #[arg(long)]
        fail_fast: bool,
        /// Emit one JSON object per line even when input is a JSON array
        #[arg(long)]
        jsonl: bool,
    },
    /// Analyze function complexity (Cyclomatic Complexity, nesting, LOC, params) & suggest refactors
    Complexity {
        /// Optional file or subpath filter
        #[arg(long)]
        path: Option<String>,
        /// Optional workspace filter
        #[arg(long)]
        workspace: Option<String>,
        /// Show top N most complex functions
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Minimum Cyclomatic Complexity to show
        #[arg(long, default_value_t = 10)]
        min_cc: usize,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
    },
    /// Audit hardcoded domain literals (matching existing constants or repeated magic strings)
    Constants {
        /// Optional file or subpath filter
        #[arg(long)]
        path: Option<String>,
        /// Optional workspace filter
        #[arg(long)]
        workspace: Option<String>,
        /// Max issues to display
        #[arg(long, default_value_t = 50)]
        top: usize,
        /// Output format: md | json
        #[arg(long, default_value = "md")]
        format: String,
    },
}

fn resolve_root(opt: Option<PathBuf>) -> Result<PathBuf> {
    let p = match opt {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    Ok(std::fs::canonicalize(&p).unwrap_or(p))
}

fn init_runtime_threads(cmd: &Commands) {
    // Only initialize the global Rayon pool for commands that actually run parallel scans.
    // Single-file / lightweight commands (`Init`, `SyncConfig`, `Outline`, `Read`, `pre-edit`, `post-edit`)
    // stay 100% single-threaded with 0 background OS worker threads; `Serve` configures its pool in `mcp::serve_stdio`.
    let uses_parallel_scan = match cmd {
        Commands::Audit { .. }
        | Commands::Baseline
        | Commands::Batch { .. }
        | Commands::Check { .. }
        | Commands::Context { .. }
        | Commands::Reuse { .. }
        | Commands::Refs { .. }
        | Commands::Complexity { .. }
        | Commands::Constants { .. } => true,
        Commands::Hook { event, .. } => {
            !matches!(event.as_str(), "pre-edit" | "post-edit" | "post-command")
        }
        Commands::Init { .. }
        | Commands::Serve
        | Commands::SyncConfig
        | Commands::Outline { .. }
        | Commands::Read { .. } => false,
    };
    if uses_parallel_scan {
        configure_thread_pool(None);
    }
}

pub fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    init_runtime_threads(&cli.command);
    let root = resolve_root(cli.root)?;
    dispatch_command(&root, cli.command)
}

fn dispatch_command(root: &Path, command: Commands) -> Result<ExitCode> {
    match command {
        Commands::Init {
            with_git_hook,
            antigravity,
            presets,
            absolute_paths,
        } => {
            println!(
                "{}",
                GovernanceService::init(
                    root,
                    with_git_hook,
                    antigravity,
                    &presets,
                    absolute_paths
                )?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve => {
            mcp::serve_stdio(root)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Hook { event, file, deep } => {
            let code = hooks::handle_hook(root, &event, file.as_deref(), deep)?;
            Ok(ExitCode::from(code as u8))
        }
        Commands::Audit {
            path,
            workspace,
            category,
            format,
            max_items,
            deep,
            strict_baseline,
            include_baseline,
        } => {
            let opts = AuditOptions {
                path_filter: path.as_deref(),
                workspace_filter: workspace.as_deref(),
                category_filter: Some(&category),
                include_deep: deep,
                strict_baseline,
                ..Default::default()
            };
            cmd_audit(root, opts, &format, max_items, include_baseline)
        }
        Commands::Baseline => cmd_baseline(root),
        Commands::SyncConfig => {
            println!("{}", GovernanceService::sync_tool_configs(root)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            file,
            staged,
            deep,
            format,
        } => cmd_check(root, file.as_deref(), staged, deep, &format),
        other => dispatch_query_command(root, other),
    }
}

fn dispatch_query_command(root: &Path, command: Commands) -> Result<ExitCode> {
    match command {
        Commands::Reuse {
            query,
            kind,
            workspace,
            limit,
            format,
        } => cmd_reuse(
            root,
            &query,
            kind.as_deref(),
            workspace.as_deref(),
            limit,
            &format,
        ),
        Commands::Outline {
            file,
            filter,
            format,
        } => cmd_outline(root, &file, filter.as_deref(), &format),
        Commands::Read {
            file,
            symbol,
            format,
        } => cmd_read(root, &file, &symbol, &format),
        Commands::Refs {
            symbol,
            workspace,
            limit,
            enclosing,
            format,
        } => cmd_refs(
            root,
            &symbol,
            workspace.as_deref(),
            limit,
            enclosing,
            &format,
        ),
        Commands::Context {
            target,
            sections,
            format,
        } => cmd_context(root, &target, sections.as_deref(), &format),
        Commands::Batch {
            stdin: _,
            file,
            fail_fast,
            jsonl,
        } => cmd_batch(root, file.as_deref(), fail_fast, jsonl),
        Commands::Complexity {
            path,
            workspace,
            top,
            min_cc,
            format,
        } => cmd_complexity(
            root,
            path.as_deref(),
            workspace.as_deref(),
            top,
            min_cc,
            &format,
        ),
        Commands::Constants {
            path,
            workspace,
            top,
            format,
        } => cmd_constants(root, path.as_deref(), workspace.as_deref(), top, &format),
        _ => unreachable!("non-query commands handled by dispatch_command"),
    }
}

fn cmd_audit(
    root: &Path,
    opts: AuditOptions<'_>,
    format: &str,
    max_items: usize,
    include_baseline: bool,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let rep = AuditService::audit_repo(root, &cfg, &opts)?;
    if format == "json" {
        println!(
            "{}",
            format_compact_llm_json_with_options(&rep, max_items, include_baseline)
        );
    } else {
        println!("{}", format_human_markdown(&rep, max_items));
    }
    Ok(if rep.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_baseline(root: &Path) -> Result<ExitCode> {
    let snap = GovernanceService::snapshot_baseline(root)?;
    println!(
        "Baseline saved to {} ({} fingerprints across {} files in {} ms).\nRatchet mode is now active: legacy issues are tracked, any NEW hardcode/bypass error will fail checks.",
        snap.path.display(),
        snap.baseline.total_fingerprints,
        snap.total_files,
        snap.duration_ms
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_check(
    root: &Path,
    file: Option<&str>,
    staged: bool,
    deep: bool,
    format: &str,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let rep = if let Some(f) = file {
        let mut s = HashSet::new();
        s.insert(normalize_rel_path(root, f));
        let opts = AuditOptions {
            only_files: Some(&s),
            include_deep: deep,
            ..Default::default()
        };
        AuditService::audit_repo(root, &cfg, &opts)?
    } else {
        match AuditService::check_changed(root, &cfg, staged, deep)? {
            Some(r) => r,
            None => {
                println!("No modified source files to check.");
                return Ok(ExitCode::SUCCESS);
            }
        }
    };
    if format == "json" {
        println!("{}", format_compact_llm_json(&rep, 40));
    } else {
        println!("{}", format_human_markdown(&rep, 20));
    }
    Ok(if rep.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_reuse(
    root: &Path,
    query: &str,
    kind: Option<&str>,
    workspace: Option<&str>,
    limit: usize,
    format: &str,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let res = NavigationService::search_reuse(root, &cfg, None, query, kind, workspace, limit);
    if format == "json" {
        println!(
            "{}",
            serde_json::to_string(&reuse_to_json(query, &res, false))?
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "Found {} reusable symbols (indexed {} total across {} files):\n",
        res.matches.len(),
        res.total_indexed,
        res.total_files
    );
    for s in res.matches {
        println!(
            "- [{}] `{}` ({}, used in {} files) — `{}:{}`\n  {}",
            s.workspace, s.name, s.kind, s.usage_count, s.file, s.line, s.signature
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_outline(root: &Path, file: &str, filter: Option<&str>, format: &str) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let res = NavigationService::outline(root, &cfg, file, filter)?;
    if format == "json" {
        println!("{}", serde_json::to_string(&outline_to_json(&res))?);
    } else {
        print!("{}", format_outline_markdown(&res));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_read(root: &Path, file: &str, symbol: &str, format: &str) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let res = NavigationService::read_symbol(root, &cfg, file, symbol)?;
    if format == "json" {
        println!(
            "{}",
            serde_json::to_string(&read_symbol_to_json(symbol, &res))?
        );
        return Ok(ExitCode::SUCCESS);
    }
    if res.slices.is_empty() {
        println!("Symbol `{symbol}` not found in `{}`.", res.file);
    } else {
        for (entry, code) in res.slices {
            println!(
                "## {} `{}` (`{}:L{}-L{}`)\n{}",
                entry.kind, entry.name, res.file, entry.start_line, entry.end_line, code
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_refs(
    root: &Path,
    symbol: &str,
    workspace: Option<&str>,
    limit: usize,
    enclosing: bool,
    format: &str,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let hits = NavigationService::find_references_with_options(
        root, &cfg, None, symbol, workspace, enclosing,
    )?;
    if format == "json" {
        println!(
            "{}",
            serde_json::to_string(&references_to_json(symbol, &hits, limit))?
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!("Found {} AST references for `{symbol}`:\n", hits.len());
    for h in hits.iter().take(limit) {
        let encl = h
            .enclosing_symbol
            .as_deref()
            .map(|s| format!(" (in `{s}`)"))
            .unwrap_or_default();
        println!("- `{}:{}`{encl} — `{}`", h.file, h.line, h.code);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_context(
    root: &Path,
    target: &str,
    sections: Option<&str>,
    format: &str,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let mut session = WorkspaceSession::new();
    let parsed_sections = sections
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    let opts = ContextOptions {
        sections: parsed_sections,
        deduplicate: false,
    };
    let ctx = ContextService::build_context_with_options(root, &cfg, &mut session, target, &opts)?;
    if format == "md" {
        print!("{}", format_context_markdown(&ctx));
    } else {
        println!("{}", serde_json::to_string(&ctx)?);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_batch(root: &Path, file: Option<&Path>, fail_fast: bool, jsonl: bool) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let mut session = WorkspaceSession::new();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    match file {
        Some(path) => {
            let f = File::open(path)
                .with_context(|| format!("Failed to open batch input file `{}`", path.display()))?;
            let reader = BufReader::new(f);
            run_batch_reader(root, &cfg, &mut session, reader, &mut out, fail_fast, jsonl)
        }
        None => {
            let stdin = io::stdin();
            let reader = BufReader::new(stdin.lock());
            run_batch_reader(root, &cfg, &mut session, reader, &mut out, fail_fast, jsonl)
        }
    }
}

fn run_batch_reader<R: BufRead, W: Write>(
    root: &Path,
    cfg: &codeguard_domain::config::CodeguardConfig,
    session: &mut WorkspaceSession,
    mut reader: R,
    out: &mut W,
    fail_fast: bool,
    force_jsonl: bool,
) -> Result<ExitCode> {
    // Peek lines until the first non-empty line so JSONL streaming flushes line-by-line
    // without blocking on EOF, while JSON array inputs (`[...]`) are auto-detected cleanly.
    let mut first_line = String::new();
    loop {
        first_line.clear();
        let n = reader.read_line(&mut first_line)?;
        if n == 0 {
            return Ok(ExitCode::SUCCESS);
        }
        if !first_line.trim().is_empty() {
            break;
        }
    }

    if first_line.trim_start().starts_with('[') {
        let mut full = first_line;
        reader.read_to_string(&mut full)?;
        let reqs: Vec<BatchRequest> =
            serde_json::from_str(&full).context("Invalid JSON array for batch input")?;
        let responses = BatchService::execute_many(root, cfg, session, reqs, fail_fast);
        let any_failed = responses.iter().any(|r| !r.ok);
        if force_jsonl {
            for resp in &responses {
                writeln!(out, "{}", serde_json::to_string(resp)?)?;
            }
        } else {
            writeln!(out, "{}", serde_json::to_string(&responses)?)?;
        }
        out.flush()?;
        return Ok(if fail_fast && any_failed {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        });
    }

    // JSONL streaming mode: execute and flush each line immediately.
    let mut current = first_line;
    let mut had_failure = false;
    loop {
        session.evict_idle_files();
        let trimmed = current.trim();
        if !trimmed.is_empty() {
            let resp = match serde_json::from_str::<BatchRequest>(trimmed) {
                Ok(req) => BatchService::execute_one(root, cfg, session, req),
                Err(e) => BatchResponse {
                    id: None,
                    ok: false,
                    op: String::new(),
                    duration_ms: 0,
                    result: None,
                    error: Some(format!("Invalid JSON request: {e}")),
                },
            };
            let failed = !resp.ok;
            writeln!(out, "{}", serde_json::to_string(&resp)?)?;
            out.flush()?;
            if failed {
                had_failure = true;
                if fail_fast {
                    break;
                }
            }
        }
        current.clear();
        if reader.read_line(&mut current)? == 0 {
            break;
        }
    }

    Ok(if fail_fast && had_failure {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn cmd_complexity(
    root: &Path,
    path: Option<&str>,
    workspace: Option<&str>,
    top: usize,
    min_cc: usize,
    format: &str,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let res = NavigationService::analyze_complexity(root, &cfg, None, path, workspace, min_cc);
    if format == "json" {
        println!("{}", serde_json::to_string(&complexity_to_json(&res, top))?);
    } else {
        print!("{}", format_complexity_markdown(&res, top));
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_constants(
    root: &Path,
    path: Option<&str>,
    workspace: Option<&str>,
    top: usize,
    format: &str,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let res = AuditService::audit_constants(root, &cfg, path, workspace);
    if format == "json" {
        println!("{}", serde_json::to_string(&constants_to_json(&res, top))?);
    } else {
        println!(
            "# CodeGuard Constants & Magic Literals ({} ms | indexed {} constants | known: {}, magic: {})\n",
            res.duration_ms, res.indexed_constants, res.known_count, res.magic_count
        );
        for i in res.issues.iter().take(top) {
            println!(
                "- `[{}]` `{}:{}` — {}",
                i.rule_id, i.file, i.line, i.message
            );
            if let Some(ref h) = i.reuse_hint {
                println!("  - Hint: {h}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
