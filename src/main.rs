mod adapters;
mod ast;
mod baseline;
mod config;
mod constants;
mod deadcode;
mod duplicate;
mod hooks;
mod init;
mod mcp;
mod models;
mod naming;
mod report;
mod reuse;
mod scanner;
mod templates;

use anyhow::Result;
use clap::{Parser, Subcommand};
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
        /// Filter by category: all | hardcode | deadcode | duplicate | convention | security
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
    },
    /// Snapshot current issues into .codeguard/baseline.json (enables Ratchet mode)
    Baseline,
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

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("codeguard error: {:#}", e);
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let root = resolve_root(cli.root)?;

    match cli.command {
        Commands::Init {
            with_git_hook,
            antigravity,
            presets,
            absolute_paths,
        } => {
            let msg = init::run_init(&root, with_git_hook, antigravity, &presets, absolute_paths)?;
            println!("{}", msg);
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
        } => {
            let cfg = config::CodeguardConfig::load_or_detect(&root)?;
            let opts = report::AuditOptions {
                path_filter: path.as_deref(),
                workspace_filter: workspace.as_deref(),
                category_filter: Some(&category),
                include_deep: deep,
                ..Default::default()
            };
            let (rep, _) = report::run_audit(&root, &cfg, &opts)?;
            if format == "json" {
                println!("{}", report::format_compact_llm_json(&rep, max_items));
            } else {
                println!("{}", report::format_human_markdown(&rep, max_items));
            }
            Ok(if rep.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Baseline => {
            let cfg = config::CodeguardConfig::load_or_detect(&root)?;
            let (rep, _) = report::run_audit(&root, &cfg, &report::AuditOptions::default())?;
            let bpath = root.join(&cfg.baseline);
            let saved = baseline::save_baseline(&bpath, &rep.issues)?;
            println!(
                "Baseline saved to {} ({} fingerprints across {} files in {} ms).\nRatchet mode is now active: legacy issues are tracked, any NEW hardcode/bypass error will fail checks.",
                bpath.display(),
                saved.total_fingerprints,
                rep.total_files,
                rep.duration_ms
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            file,
            staged,
            deep,
            format,
        } => {
            let cfg = config::CodeguardConfig::load_or_detect(&root)?;
            let only_set = if let Some(f) = file {
                let mut s = std::collections::HashSet::new();
                let rel = normalize_input_path(&root, &f);
                s.insert(rel);
                Some(s)
            } else {
                let changed = baseline::git_changed_files(&root, staged);
                if changed.is_empty() {
                    println!("No modified source files to check.");
                    return Ok(ExitCode::SUCCESS);
                }
                Some(changed)
            };

            let opts = report::AuditOptions {
                only_files: only_set.as_ref(),
                include_deep: deep,
                ..Default::default()
            };
            let (rep, _) = report::run_audit(&root, &cfg, &opts)?;
            if format == "json" {
                println!("{}", report::format_compact_llm_json(&rep, 40));
            } else {
                println!("{}", report::format_human_markdown(&rep, 20));
            }
            Ok(if rep.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Reuse {
            query,
            kind,
            workspace,
            limit,
        } => {
            let cfg = config::CodeguardConfig::load_or_detect(&root)?;
            let files = scanner::collect_all_files(&root, &cfg);
            let idx = reuse::SymbolIndex::build(&files);
            let results = idx.search(&query, kind.as_deref(), workspace.as_deref(), limit);
            println!(
                "Found {} reusable symbols (indexed {} total across {} files):\n",
                results.len(),
                idx.symbols.len(),
                files.len()
            );
            for s in results {
                println!(
                    "- [{}] `{}` ({}, used in {} files) — `{}:{}`\n  {}",
                    s.workspace, s.name, s.kind, s.usage_count, s.file, s.line, s.signature
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Outline { file, filter } => {
            let abs = if Path::new(&file).is_absolute() {
                PathBuf::from(&file)
            } else {
                root.join(&file)
            };
            let rel = normalize_input_path(&root, &file);
            let scanned = scanner::ScannedFile {
                workspace: "cli".into(),
                rel_path: rel.clone(),
                lang: config::lang_from_path(&abs),
                content: std::fs::read_to_string(&abs)?,
            };
            let mut entries = ast::extract_outline(&scanned);
            if let Some(ref f) = filter {
                let fl = f.to_lowercase();
                entries.retain(|e| {
                    e.name.to_lowercase().contains(&fl) || e.signature.to_lowercase().contains(&fl)
                });
            }
            println!(
                "# Outline: `{}` ({} lines, {} symbols)\n",
                rel,
                scanned.content.lines().count(),
                entries.len()
            );
            for e in entries {
                let indent = if e.parent.is_some() { "  " } else { "" };
                let span = e.end_line.saturating_sub(e.start_line) + 1;
                println!(
                    "{}- **{}** `{}` `[L{}-L{}, {}L]` — `{}`",
                    indent, e.kind, e.name, e.start_line, e.end_line, span, e.signature
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Read { file, symbol } => {
            let abs = if Path::new(&file).is_absolute() {
                PathBuf::from(&file)
            } else {
                root.join(&file)
            };
            let rel = normalize_input_path(&root, &file);
            let scanned = scanner::ScannedFile {
                workspace: "cli".into(),
                rel_path: rel.clone(),
                lang: config::lang_from_path(&abs),
                content: std::fs::read_to_string(&abs)?,
            };
            let slices = ast::read_symbol_slice(&scanned, &symbol);
            if slices.is_empty() {
                println!("Symbol `{}` not found in `{}`.", symbol, rel);
            } else {
                for (entry, code) in slices {
                    println!(
                        "## {} `{}` (`{}:L{}-L{}`)\n{}",
                        entry.kind, entry.name, rel, entry.start_line, entry.end_line, code
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Refs {
            symbol,
            workspace,
            limit,
        } => {
            use rayon::prelude::*;
            let cfg = config::CodeguardConfig::load_or_detect(&root)?;
            let files = scanner::collect_all_files(&root, &cfg);
            let hits: Vec<_> = files
                .par_iter()
                .filter(|f| match workspace.as_deref() {
                    Some(w) if !w.is_empty() && w != "all" => f.workspace.eq_ignore_ascii_case(w),
                    _ => true,
                })
                .flat_map(|f| ast::find_ast_references_in_file(f, &symbol))
                .collect();
            println!("Found {} AST references for `{}`:\n", hits.len(), symbol);
            for h in hits.iter().take(limit) {
                println!("- `{}:{}` — `{}`", h.file, h.line, h.code);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Complexity {
            path,
            workspace,
            top,
            min_cc,
            format,
        } => {
            use rayon::prelude::*;
            let start = std::time::Instant::now();
            let cfg = config::CodeguardConfig::load_or_detect(&root)?;
            let files = scanner::collect_all_files(&root, &cfg);
            let target_files: Vec<_> = files
                .into_iter()
                .filter(|f| {
                    if let Some(ref w) = workspace {
                        if !w.is_empty() && w != "all" && !f.workspace.eq_ignore_ascii_case(w) {
                            return false;
                        }
                    }
                    if let Some(ref p) = path {
                        if !p.is_empty() && !f.rel_path.contains(p.as_str()) {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let mut fns: Vec<_> = target_files
                .par_iter()
                .flat_map(|f| ast::analyze_file_complexity(f))
                .collect();

            let total = fns.len();
            let critical = fns.iter().filter(|f| f.grade == "CRITICAL").count();
            let high = fns.iter().filter(|f| f.grade == "HIGH").count();
            fns.retain(|f| f.cyclomatic >= min_cc || f.lines >= 80 || f.max_nesting >= 5);
            fns.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| b.cyclomatic.cmp(&a.cyclomatic)));

            if format == "json" {
                let shown: Vec<_> = fns.into_iter().take(top).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "duration_ms": start.elapsed().as_millis(),
                        "total_functions": total,
                        "critical": critical,
                        "high": high,
                        "top_complex": shown
                    }))?
                );
            } else {
                println!(
                    "# CodeGuard Function Complexity ({} ms | {} functions | CRITICAL: {}, HIGH: {})\n",
                    start.elapsed().as_millis(),
                    total,
                    critical,
                    high
                );
                println!("| Grade | Function | Location | Lines | CC | Nesting | Params |");
                println!("|---|---|---|---:|---:|---:|---:|");
                for f in fns.iter().take(top) {
                    let full_name = match &f.parent {
                        Some(p) => format!("{}.{}", p, f.name),
                        None => f.name.clone(),
                    };
                    println!(
                        "| **{}** | `{}` | `{}:{}` | {} | {} | {} | {} |",
                        f.grade, full_name, f.file, f.start_line, f.lines, f.cyclomatic, f.max_nesting, f.param_count
                    );
                }
                println!("\n## Đề Xuất Cải Thiện (Top 8)\n");
                for f in fns.iter().take(top.min(8)) {
                    if f.suggestions.is_empty() {
                        continue;
                    }
                    let full_name = match &f.parent {
                        Some(p) => format!("{}.{}", p, f.name),
                        None => f.name.clone(),
                    };
                    println!(
                        "- **{}** `{}` (`{}:L{}-L{}`):",
                        f.grade, full_name, f.file, f.start_line, f.end_line
                    );
                    for s in &f.suggestions {
                        println!("  - {}", s);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Constants {
            path,
            workspace,
            top,
            format,
        } => {
            use rayon::prelude::*;
            let start = std::time::Instant::now();
            let cfg = config::CodeguardConfig::load_or_detect(&root)?;
            let mut const_cfg = cfg.constants.clone();
            const_cfg.enabled = true;

            let all_files = scanner::collect_all_files(&root, &cfg);
            let idx = constants::ConstantIndex::build(&all_files, &const_cfg);
            let target_files: Vec<_> = all_files
                .iter()
                .filter(|f| {
                    if let Some(ref w) = workspace {
                        if !w.is_empty() && w != "all" && !f.workspace.eq_ignore_ascii_case(w) {
                            return false;
                        }
                    }
                    if let Some(ref p) = path {
                        if !p.is_empty() && !f.rel_path.contains(p.as_str()) {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let mut issues: Vec<_> = target_files
                .par_iter()
                .flat_map(|f| constants::check_file_constants(f, &idx, &const_cfg))
                .collect();
            issues.sort_by(|a, b| a.rule_id.cmp(&b.rule_id).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));

            let known_cnt = issues.iter().filter(|i| i.rule_id == "ast.known-constant-literal").count();
            let magic_cnt = issues.iter().filter(|i| i.rule_id == "ast.magic-domain-literal").count();

            if format == "json" {
                let shown: Vec<_> = issues.into_iter().take(top).collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "duration_ms": start.elapsed().as_millis(),
                        "indexed_constants": idx.total_defs,
                        "total_issues": known_cnt + magic_cnt,
                        "known_constant_literals": known_cnt,
                        "magic_domain_literals": magic_cnt,
                        "issues": shown
                    }))?
                );
            } else {
                println!(
                    "# CodeGuard Constants & Magic Literals ({} ms | indexed {} constants | known: {}, magic: {})\n",
                    start.elapsed().as_millis(),
                    idx.total_defs,
                    known_cnt,
                    magic_cnt
                );
                for i in issues.iter().take(top) {
                    println!("- `[{}]` `{}:{}` — {}", i.rule_id, i.file, i.line, i.message);
                    if let Some(ref h) = i.reuse_hint {
                        println!("  - Hint: {}", h);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn normalize_input_path(root: &Path, input: &str) -> String {
    let p = Path::new(input);
    if p.is_absolute() {
        p.strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        input.trim_start_matches("./").replace('\\', "/")
    }
}
