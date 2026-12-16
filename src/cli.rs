use crate::formatters::{
    format_compact_llm_json, format_complexity_markdown, format_human_markdown,
    format_outline_markdown,
};
use crate::{hooks, mcp};
use anyhow::Result;
use clap::{Parser, Subcommand};
use codeguard_app::audit_service::AuditService;
use codeguard_app::governance_service::GovernanceService;
use codeguard_app::navigation_service::NavigationService;
use codeguard_app::session_cache::configure_thread_pool;
use codeguard_domain::models::AuditOptions;
use codeguard_domain::util::normalize_rel_path;
use std::collections::HashSet;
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
        /// Event: pre-edit | post-edit | stop | pre-commit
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
    },
    /// Show AST structural outline (classes/methods/functions with line ranges) of a source file
    Outline {
        /// Target source file path
        file: String,
        /// Optional filter substring
        #[arg(long)]
        filter: Option<String>,
    },
    /// Extract ONLY the exact AST body of a method/class/function from a source file
    Read {
        /// Target source file path
        file: String,
        /// Exact or partial symbol name
        symbol: String,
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
        | Commands::Check { .. }
        | Commands::Reuse { .. }
        | Commands::Refs { .. }
        | Commands::Complexity { .. }
        | Commands::Constants { .. } => true,
        Commands::Hook { event, .. } => !matches!(event.as_str(), "pre-edit" | "post-edit"),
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

    match cli.command {
        Commands::Init {
            with_git_hook,
            antigravity,
            presets,
            absolute_paths,
        } => {
            println!(
                "{}",
                GovernanceService::init(&root, with_git_hook, antigravity, &presets, absolute_paths)?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve => {
            mcp::serve_stdio(&root)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Hook { event, file, deep } => {
            let code = hooks::handle_hook(&root, &event, file.as_deref(), deep)?;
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
        } => {
            let opts = AuditOptions {
                path_filter: path.as_deref(),
                workspace_filter: workspace.as_deref(),
                category_filter: Some(&category),
                include_deep: deep,
                strict_baseline,
                ..Default::default()
            };
            cmd_audit(&root, opts, &format, max_items)
        }
        Commands::Baseline => cmd_baseline(&root),
        Commands::SyncConfig => {
            let msg = GovernanceService::sync_tool_configs(&root)?;
            println!("{msg}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            file,
            staged,
            deep,
            format,
        } => cmd_check(&root, file.as_deref(), staged, deep, &format),
        Commands::Reuse {
            query,
            kind,
            workspace,
            limit,
        } => cmd_reuse(&root, &query, kind.as_deref(), workspace.as_deref(), limit),
        Commands::Outline { file, filter } => {
            let cfg = GovernanceService::load_config(&root)?;
            let res = NavigationService::outline(&root, &cfg, &file, filter.as_deref())?;
            print!("{}", format_outline_markdown(&res));
            Ok(ExitCode::SUCCESS)
        }
        Commands::Read { file, symbol } => cmd_read(&root, &file, &symbol),
        Commands::Refs {
            symbol,
            workspace,
            limit,
        } => cmd_refs(&root, &symbol, workspace.as_deref(), limit),
        Commands::Complexity {
            path,
            workspace,
            top,
            min_cc,
            format,
        } => cmd_complexity(
            &root,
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
        } => cmd_constants(&root, path.as_deref(), workspace.as_deref(), top, &format),
    }
}

fn cmd_audit(
    root: &Path,
    opts: AuditOptions<'_>,
    format: &str,
    max_items: usize,
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let rep = AuditService::audit_repo(root, &cfg, &opts)?;
    if format == "json" {
        println!("{}", format_compact_llm_json(&rep, max_items));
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
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let res = NavigationService::search_reuse(root, &cfg, None, query, kind, workspace, limit);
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

fn cmd_read(root: &Path, file: &str, symbol: &str) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let res = NavigationService::read_symbol(root, &cfg, file, symbol)?;
    if res.slices.is_empty() {
        println!("Symbol `{}` not found in `{}`.", symbol, res.file);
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
) -> Result<ExitCode> {
    let cfg = GovernanceService::load_config(root)?;
    let hits = NavigationService::find_references(root, &cfg, None, symbol, workspace)?;
    println!("Found {} AST references for `{}`:\n", hits.len(), symbol);
    for h in hits.iter().take(limit) {
        println!("- `{}:{}` — `{}`", h.file, h.line, h.code);
    }
    Ok(ExitCode::SUCCESS)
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
        let shown: Vec<_> = res.functions.into_iter().take(top).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "duration_ms": res.duration_ms,
                "total_functions": res.total_functions,
                "critical": res.critical,
                "high": res.high,
                "top_complex": shown
            }))?
        );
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
        let shown: Vec<_> = res.issues.into_iter().take(top).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "duration_ms": res.duration_ms,
                "indexed_constants": res.indexed_constants,
                "total_issues": res.known_count + res.magic_count,
                "known_constant_literals": res.known_count,
                "magic_domain_literals": res.magic_count,
                "issues": shown
            }))?
        );
    } else {
        println!(
            "# CodeGuard Constants & Magic Literals ({} ms | indexed {} constants | known: {}, magic: {})\n",
            res.duration_ms, res.indexed_constants, res.known_count, res.magic_count
        );
        for i in res.issues.iter().take(top) {
            println!("- `[{}]` `{}:{}` — {}", i.rule_id, i.file, i.line, i.message);
            if let Some(ref h) = i.reuse_hint {
                println!("  - Hint: {h}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
