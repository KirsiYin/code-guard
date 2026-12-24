use crate::session_cache::{WorkspaceSession, configure_thread_pool};
use anyhow::Result;
use codeguard_domain::config::{
    CodeguardConfig, find_workspace_for_rel_path, is_source_file, is_test_path, lang_from_path,
    workspace_relative_path,
};
use codeguard_domain::models::{
    AuditOptions, AuditReport, Issue, ScannedFile, Severity, WorkspaceStats,
};
use codeguard_domain::util::{GlobSet, build_globset, is_excluded_build_path, normalize_rel_path};
use codeguard_engines::ast::{FileAstAnalysis, analyze_file_ast_with_parsed, check_dir_fanout};
use codeguard_engines::constants::{ConstantIndex, check_file_constants};
use codeguard_engines::deadcode::detect_deadcode;
use codeguard_engines::duplicate::{
    DuplicateFilter, FileDuplicateData, detect_duplicates_from_extracted,
    extract_file_duplicate_data_with_parsed,
};
use codeguard_engines::import_graph::{
    FileImportExtraction, ModuleGraph, extract_file_imports_with_parsed,
};
use codeguard_engines::naming::{check_file_name, check_file_symbol_naming};
use codeguard_engines::parser::ParsedFile;
use codeguard_engines::pipeline::{analyze_single_file, analyze_single_file_with_parsed};
use codeguard_engines::ratchet::apply_ratchet;
use codeguard_engines::reuse::SymbolIndex;
use codeguard_engines::rules::{
    CompiledRule, compile_rules, contains_test_gaming_directive, has_disallowed_bypass_line,
};
use codeguard_engines::templates::{check_file_architecture, check_file_templates};
use codeguard_infra::baseline_repo::load_baseline;
use codeguard_infra::entrypoint_harvester::harvest_external_refs;
use codeguard_infra::git_client::git_changed_files;
use codeguard_infra::rule_repo::load_custom_rules;
use codeguard_infra::shell_runner::run_deep_checks;
use codeguard_infra::source_loader::{
    collect_all_files, collect_workspace_files, load_single_scanned, resolve_safe_path,
};
use codeguard_infra::tool_config_loader::{
    apply_tool_policy, load_all_workspace_tool_policies, load_workspace_tool_policy_cached,
};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct SingleFileCheckResult {
    pub file: String,
    pub skipped_non_source: bool,
    pub passed: bool,
    pub mode: String,
    pub issues: Vec<Issue>,
}

pub struct ChangedFastCheckResult {
    pub checked_files: usize,
    pub failed_files: Vec<String>,
    pub actionable_issues: Vec<Issue>,
    pub has_blocking: bool,
}

pub enum PreEditVerdict {
    Allow,
    Deny(String),
}

pub struct ConstantsAuditResult {
    pub duration_ms: u128,
    pub indexed_constants: usize,
    pub known_count: usize,
    pub magic_count: usize,
    pub issues: Vec<Issue>,
}

pub struct AuditService;

impl AuditService {
    pub fn load_compiled_rules(root: &Path, cfg: &CodeguardConfig) -> Result<Vec<CompiledRule>> {
        let custom = load_custom_rules(root, &cfg.rules.custom_dir)?;
        Ok(compile_rules(cfg, custom))
    }

    pub fn audit_repo(
        root: &Path,
        cfg: &CodeguardConfig,
        opts: &AuditOptions,
    ) -> Result<AuditReport> {
        let start = Instant::now();
        let mut plan = CategoryPlan::from_filter(opts.category_filter);
        if opts.skip_repo_graph {
            plan.need_deadcode = false;
            plan.need_duplicate = false;
        }
        let affected_workspaces = resolve_affected_workspaces(cfg, opts);
        let all_files = collect_scoped_files(
            root,
            cfg,
            opts.workspace_filter,
            affected_workspaces.as_ref(),
        );
        let tool_policies = load_all_workspace_tool_policies(root, cfg);

        let target_files: Vec<&ScannedFile> = all_files
            .iter()
            .filter(|f| file_matches_opts(f, opts))
            .collect();

        let mut pass = run_single_pass_audit(root, cfg, &all_files, opts, &plan, &tool_policies)?;
        let mut issues = std::mem::take(&mut pass.single_issues);
        if plan.need_single_file {
            issues.extend(run_dir_fanout_phase(cfg, &all_files, opts, &tool_policies));
        }
        if !opts.skip_repo_graph {
            issues.extend(finalize_graph_phase(
                root,
                cfg,
                &all_files,
                opts,
                &plan,
                &tool_policies,
                &mut pass,
            ));
        }

        let duplicates = if plan.need_duplicate {
            let (dups, dup_issues) = finalize_duplicate_phase(
                cfg,
                &all_files,
                opts,
                &tool_policies,
                pass.duplicate_items,
            );
            issues.extend(dup_issues);
            dups
        } else {
            Vec::new()
        };

        if opts.include_deep {
            let (_deep_results, deep_issues) = run_deep_checks(
                root,
                cfg,
                opts.workspace_filter,
                affected_workspaces.as_ref(),
            );
            issues.extend(deep_issues);
        }

        Ok(finalize_audit_report(
            root,
            cfg,
            opts,
            &target_files,
            issues,
            duplicates,
            start.elapsed().as_millis(),
        ))
    }

    pub fn final_verify(
        root: &Path,
        cfg: &CodeguardConfig,
        scope: &str,
        deep: bool,
    ) -> Result<AuditReport> {
        if scope == "changed" {
            match Self::check_changed(root, cfg, false, deep)? {
                Some(r) => Ok(r),
                None => Self::audit_repo(
                    root,
                    cfg,
                    &AuditOptions {
                        include_deep: deep,
                        ..Default::default()
                    },
                ),
            }
        } else {
            let ws_filter = if scope != "all" { Some(scope) } else { None };
            Self::audit_repo(
                root,
                cfg,
                &AuditOptions {
                    workspace_filter: ws_filter,
                    include_deep: deep,
                    ..Default::default()
                },
            )
        }
    }

    pub fn check_changed(
        root: &Path,
        cfg: &CodeguardConfig,
        staged_only: bool,
        deep: bool,
    ) -> Result<Option<AuditReport>> {
        Self::check_changed_with_mode(root, cfg, staged_only, deep, false)
    }

    /// Fast changed-files gate for IDE `Stop` hooks: checks all per-file rules, AST complexity,
    /// templates, architecture, naming, unused imports, and cross-file `ConstantIndex` only across
    /// workspaces touched by the diff, skipping expensive repo-wide deadcode/duplicate/graph parses.
    pub fn check_changed_stop(
        root: &Path,
        cfg: &CodeguardConfig,
        deep: bool,
    ) -> Result<Option<AuditReport>> {
        Self::check_changed_with_mode(root, cfg, false, deep, true)
    }

    fn check_changed_with_mode(
        root: &Path,
        cfg: &CodeguardConfig,
        staged_only: bool,
        deep: bool,
        skip_repo_graph: bool,
    ) -> Result<Option<AuditReport>> {
        let changed = git_changed_files(root, staged_only);
        if changed.is_empty() && !deep {
            return Ok(None);
        }
        let opts = AuditOptions {
            only_files: if changed.is_empty() {
                None
            } else {
                Some(&changed)
            },
            include_deep: deep,
            skip_repo_graph,
            ..Default::default()
        };
        Ok(Some(Self::audit_repo(root, cfg, &opts)?))
    }

    pub fn check_single_file(
        root: &Path,
        cfg: &CodeguardConfig,
        session: Option<&mut WorkspaceSession>,
        fp: &str,
        enforce_safe_boundary: bool,
        include_unused_imports: bool,
    ) -> Result<SingleFileCheckResult> {
        Self::check_single_file_impl(
            root,
            cfg,
            session,
            fp,
            enforce_safe_boundary,
            include_unused_imports,
            true,
        )
    }

    /// Single-file fast path for `PostToolUse` (`post-edit`) hooks: skips full-workspace
    /// `ConstantIndex` scans so rapid consecutive edits never spike CPU on small machines.
    /// Cross-file `ast.known-constant-literal` checks still run in MCP `codeguard_check_file`,
    /// `stop`, `pre-commit`, and `audit`.
    pub fn check_single_file_fast(
        root: &Path,
        cfg: &CodeguardConfig,
        fp: &str,
        enforce_safe_boundary: bool,
        include_unused_imports: bool,
    ) -> Result<SingleFileCheckResult> {
        Self::check_single_file_impl(
            root,
            cfg,
            None,
            fp,
            enforce_safe_boundary,
            include_unused_imports,
            false,
        )
    }

    fn check_single_file_impl(
        root: &Path,
        cfg: &CodeguardConfig,
        session: Option<&mut WorkspaceSession>,
        fp: &str,
        enforce_safe_boundary: bool,
        include_unused_imports: bool,
        allow_workspace_const_scan: bool,
    ) -> Result<SingleFileCheckResult> {
        let Some(scanned) = load_target_single_file(root, cfg, fp, enforce_safe_boundary)? else {
            return Ok(SingleFileCheckResult {
                file: normalize_rel_path(root, fp),
                skipped_non_source: true,
                passed: true,
                mode: cfg.mode.clone(),
                issues: Vec::new(),
            });
        };

        let rules = Self::load_compiled_rules(root, cfg)?;
        let (eff_cfg, disabled_rules) = resolve_single_ws_policy(root, cfg, &scanned.workspace);
        let mut owned_cidx: Option<ConstantIndex> = None;
        let cidx_ref = resolve_single_file_const_index(
            root,
            &eff_cfg,
            session,
            &scanned.workspace,
            allow_workspace_const_scan,
            &mut owned_cidx,
        );

        let mut issues =
            analyze_single_file(&scanned, &eff_cfg, &rules, cidx_ref, include_unused_imports);
        if !disabled_rules.is_empty() {
            issues.retain(|i| !disabled_rules.contains(&i.rule_id));
        }
        let baseline = load_baseline(&root.join(&cfg.baseline));
        let passed = apply_ratchet(&mut issues, baseline.as_ref(), &cfg.mode);

        Ok(SingleFileCheckResult {
            file: scanned.rel_path,
            skipped_non_source: false,
            passed,
            mode: cfg.mode.clone(),
            issues,
        })
    }

    /// Fast batch single-file check over all dirty git source files (used by `post-command` hook
    /// after shell scripts or bulk refactors). Filters `ws.ignore_paths`, build dirs, 512 KB cap,
    /// and optional `max_age_secs` BEFORE truncating and BEFORE reading/parsing AST.
    pub fn check_changed_fast(
        root: &Path,
        cfg: &CodeguardConfig,
        max_files: usize,
    ) -> Result<ChangedFastCheckResult> {
        Self::check_changed_fast_with_age(root, cfg, max_files, None)
    }

    pub fn check_changed_fast_with_age(
        root: &Path,
        cfg: &CodeguardConfig,
        max_files: usize,
        max_age_secs: Option<u64>,
    ) -> Result<ChangedFastCheckResult> {
        let dirty: Vec<String> = git_changed_files(root, false)
            .into_iter()
            .filter(|rel| is_source_file(Path::new(rel)) && !is_excluded_build_path(rel))
            .collect();
        if dirty.is_empty() {
            return Ok(empty_changed_fast());
        }

        let ws_effective = build_workspace_fast_policies(root, cfg);
        let candidates =
            select_dirty_candidates(root, cfg, &dirty, &ws_effective, max_files, max_age_secs);
        if candidates.is_empty() {
            return Ok(empty_changed_fast());
        }

        let rules = Self::load_compiled_rules(root, cfg)?;
        let baseline = load_baseline(&root.join(&cfg.baseline));

        let load_candidate = |(rel, ws_name): &(String, String)| -> Option<ScannedFile> {
            let abs = root.join(rel);
            let content = std::fs::read_to_string(&abs).ok()?;
            Some(ScannedFile {
                workspace: ws_name.clone(),
                rel_path: rel.clone(),
                lang: lang_from_path(&abs),
                content,
            })
        };

        let analyze_scanned = |scanned: &ScannedFile| -> (String, Vec<Issue>) {
            let (eff_cfg, disabled) = ws_effective
                .get(scanned.workspace.as_str())
                .map(|(e, d, _)| (e, Some(d)))
                .unwrap_or((cfg, None));
            let mut issues = analyze_single_file(scanned, eff_cfg, &rules, None, true);
            if let Some(dis) = disabled
                && !dis.is_empty()
            {
                issues.retain(|i| !dis.contains(&i.rule_id));
            }
            let _ = apply_ratchet(&mut issues, baseline.as_ref(), &cfg.mode);
            (scanned.rel_path.clone(), issues)
        };

        // Keep 1-file post-command 100% single-threaded (0 Rayon worker threads);
        // only initialize the capped Rayon pool and use `.par_iter()` for 2+ files.
        let per_file: Vec<(String, Vec<Issue>)> = if candidates.len() == 1 {
            candidates
                .iter()
                .filter_map(load_candidate)
                .map(|s| analyze_scanned(&s))
                .collect()
        } else {
            configure_thread_pool(None);
            let scanned_files: Vec<ScannedFile> =
                candidates.par_iter().filter_map(load_candidate).collect();
            scanned_files.par_iter().map(analyze_scanned).collect()
        };

        Ok(summarize_changed_fast(per_file, &cfg.mode))
    }

    /// Unified Pre-Edit Guard (protected paths, anti-bypass, anti-test-gaming, pre-write blueprint/arch/naming).
    pub fn validate_pre_edit(
        root: &Path,
        cfg: &CodeguardConfig,
        file_path: Option<&str>,
        edit_texts: &[&str],
        proposed_new_file_content: Option<&str>,
    ) -> PreEditVerdict {
        if let Some(reason) = check_protected_and_bypass(root, cfg, file_path, edit_texts) {
            return PreEditVerdict::Deny(reason);
        }
        if let Some(reason) =
            check_pre_write_new_file(root, cfg, file_path, proposed_new_file_content)
        {
            return PreEditVerdict::Deny(reason);
        }
        PreEditVerdict::Allow
    }

    pub fn audit_constants(
        root: &Path,
        cfg: &CodeguardConfig,
        path_filter: Option<&str>,
        workspace_filter: Option<&str>,
    ) -> ConstantsAuditResult {
        Self::audit_constants_with_session(root, cfg, None, path_filter, workspace_filter)
    }

    pub fn audit_constants_with_session(
        root: &Path,
        cfg: &CodeguardConfig,
        session: Option<&mut WorkspaceSession>,
        path_filter: Option<&str>,
        workspace_filter: Option<&str>,
    ) -> ConstantsAuditResult {
        let start = Instant::now();
        let mut const_cfg = cfg.constants.clone();
        const_cfg.enabled = true;

        let owned_files: Vec<ScannedFile>;
        let owned_idx: ConstantIndex;
        let (all_files, idx): (&[ScannedFile], &ConstantIndex) = match session {
            Some(sess) => {
                let _ = sess.ensure_files_loaded(root, cfg);
                let files_ref = sess.cached_files();
                if cfg.constants.enabled
                    && let Some(cached_idx) = sess.const_index.as_ref()
                {
                    (files_ref, cached_idx)
                } else {
                    owned_idx = ConstantIndex::build(files_ref, &const_cfg);
                    (files_ref, &owned_idx)
                }
            }
            None => {
                owned_files = collect_all_files(root, cfg);
                owned_idx = ConstantIndex::build(&owned_files, &const_cfg);
                (&owned_files, &owned_idx)
            }
        };

        let target_files: Vec<_> = all_files
            .iter()
            .filter(|f| {
                matches_filter(
                    &f.workspace,
                    &f.rel_path,
                    workspace_filter,
                    path_filter,
                    None,
                )
            })
            .collect();

        let mut issues: Vec<_> = target_files
            .par_iter()
            .flat_map(|f| check_file_constants(f, idx, &const_cfg))
            .collect();
        issues.sort_by(|a, b| {
            a.rule_id
                .cmp(&b.rule_id)
                .then(a.file.cmp(&b.file))
                .then(a.line.cmp(&b.line))
        });

        let known_count = issues
            .iter()
            .filter(|i| i.rule_id == "ast.known-constant-literal")
            .count();
        let magic_count = issues
            .iter()
            .filter(|i| i.rule_id == "ast.magic-domain-literal")
            .count();

        ConstantsAuditResult {
            duration_ms: start.elapsed().as_millis(),
            indexed_constants: idx.total_defs,
            known_count,
            magic_count,
            issues,
        }
    }
}

type WsFastPolicy = (CodeguardConfig, HashSet<String>, Option<GlobSet>);

fn build_workspace_fast_policies<'a>(
    root: &Path,
    cfg: &'a CodeguardConfig,
) -> HashMap<&'a str, WsFastPolicy> {
    let tool_policies = load_all_workspace_tool_policies(root, cfg);
    cfg.workspaces
        .iter()
        .map(|w| {
            let pol = tool_policies.get(&w.name).cloned().unwrap_or_default();
            let (eff, disabled) = apply_tool_policy(cfg, &pol);
            let mut ignores = w.ignore_paths.clone();
            ignores.extend(pol.ignore_paths);
            (
                w.name.as_str(),
                (eff, disabled.into_iter().collect(), build_globset(&ignores)),
            )
        })
        .collect()
}

fn summarize_changed_fast(
    per_file: Vec<(String, Vec<Issue>)>,
    mode: &str,
) -> ChangedFastCheckResult {
    let checked_files = per_file.len();
    let mut failed_files = Vec::new();
    let mut actionable_issues = Vec::new();

    for (file, issues) in per_file {
        let mut file_has_actionable = false;
        for issue in issues {
            if !issue.in_baseline || mode == "strict" {
                file_has_actionable = true;
                actionable_issues.push(issue);
            }
        }
        if file_has_actionable {
            failed_files.push(file);
        }
    }

    failed_files.sort();
    actionable_issues.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let has_blocking = actionable_issues.iter().any(|i| {
        i.severity == Severity::Error || i.category == codeguard_domain::models::Category::Bypass
    });

    ChangedFastCheckResult {
        checked_files,
        failed_files,
        actionable_issues,
        has_blocking,
    }
}

fn empty_changed_fast() -> ChangedFastCheckResult {
    ChangedFastCheckResult {
        checked_files: 0,
        failed_files: Vec::new(),
        actionable_issues: Vec::new(),
        has_blocking: false,
    }
}

/// Filter dirty files by existence, 512 KB cap, workspace `ignore_paths`, and optional `max_age_secs`,
/// then sort newest-first by `mtime` before applying `max_files` truncation.
fn select_dirty_candidates(
    root: &Path,
    cfg: &CodeguardConfig,
    dirty: &[String],
    ws_effective: &HashMap<&str, WsFastPolicy>,
    max_files: usize,
    max_age_secs: Option<u64>,
) -> Vec<(String, String)> {
    const MAX_FILE_BYTES: u64 = 512 * 1024;
    let mut items: Vec<(u128, String, String)> = dirty
        .iter()
        .filter_map(|rel| {
            let abs = root.join(rel);
            let meta = std::fs::metadata(&abs).ok()?;
            if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
                return None;
            }
            let mtime = meta.modified().ok()?;
            if let Some(limit_secs) = max_age_secs
                && let Ok(age) = mtime.elapsed()
                && age.as_secs() > limit_secs
            {
                return None;
            }
            let ws = find_workspace_for_rel_path(&cfg.workspaces, rel)?;
            let rel_ws = workspace_relative_path(ws, rel);
            if let Some((_, _, Some(ig))) = ws_effective.get(ws.name.as_str())
                && (ig.is_match(rel_ws) || ig.is_match(rel))
            {
                return None;
            }
            let mtime_nanos = mtime
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            Some((mtime_nanos, rel.clone(), ws.name.clone()))
        })
        .collect();

    // Newest modified files first so truncation never drops freshly edited files behind older debt.
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    items.truncate(max_files.max(1));
    items.into_iter().map(|(_, rel, ws)| (rel, ws)).collect()
}

fn compute_stale_baseline_count(
    baseline: Option<&codeguard_domain::models::BaselineFile>,
    issues: &[Issue],
    opts: &AuditOptions,
) -> usize {
    // Only evaluate stale baseline when the entire repo's files were scanned (no path/workspace/only_files filter).
    // When `--category` is given alone, evaluate staleness strictly within those filtered categories!
    if opts.path_filter.is_some()
        || opts.workspace_filter.is_some()
        || opts.only_files.is_some()
        || opts.skip_repo_graph
    {
        return 0;
    }
    let Some(b) = baseline else { return 0 };
    let allowed_cats = parse_category_filter(opts.category_filter);
    let active_fps: HashSet<&str> = issues.iter().map(|i| i.fingerprint.as_str()).collect();
    b.entries
        .iter()
        .filter(|(fp, entry)| {
            let cat_matches = allowed_cats
                .as_ref()
                .is_none_or(|cats| cats.contains(&entry.category.to_string()));
            cat_matches && !active_fps.contains(fp.as_str())
        })
        .count()
}

fn aggregate_workspace_stats(
    cfg: &CodeguardConfig,
    target_files: &[&ScannedFile],
    issues: &[Issue],
) -> Vec<WorkspaceStats> {
    let mut ws_file_counts: HashMap<String, usize> = HashMap::new();
    for f in target_files {
        *ws_file_counts.entry(f.workspace.clone()).or_default() += 1;
    }

    let mut ws_stats = Vec::new();
    for ws in &cfg.workspaces {
        let mut by_cat: BTreeMap<String, usize> = BTreeMap::new();
        let mut errors = 0;
        let mut warnings = 0;
        let mut new_cnt = 0;
        let mut base_cnt = 0;

        for i in issues.iter().filter(|i| i.workspace == ws.name) {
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
    ws_stats
}

fn finalize_audit_report(
    root: &Path,
    cfg: &CodeguardConfig,
    opts: &AuditOptions,
    target_files: &[&ScannedFile],
    mut issues: Vec<Issue>,
    duplicates: Vec<codeguard_domain::models::DuplicateGroup>,
    duration_ms: u128,
) -> AuditReport {
    if let Some(allowed) = parse_category_filter(opts.category_filter) {
        issues.retain(|i| allowed.contains(&i.category.to_string()));
    }
    let baseline = load_baseline(&root.join(&cfg.baseline));
    let mut passed = apply_ratchet(&mut issues, baseline.as_ref(), &cfg.mode);
    let stale_baseline_count = compute_stale_baseline_count(baseline.as_ref(), &issues, opts);
    if opts.strict_baseline && stale_baseline_count > 0 {
        passed = false;
    }
    issues.sort_by(|a, b| {
        a.in_baseline
            .cmp(&b.in_baseline)
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    let ws_stats = aggregate_workspace_stats(cfg, target_files, &issues);
    let top_rules = aggregate_top_rules(&issues);
    let new_issues = issues.iter().filter(|i| !i.in_baseline).count();
    let baseline_issues = issues.iter().filter(|i| i.in_baseline).count();
    AuditReport {
        root: root.to_string_lossy().to_string(),
        mode: cfg.mode.clone(),
        duration_ms,
        total_files: target_files.len(),
        total_issues: issues.len(),
        new_issues,
        baseline_issues,
        stale_baseline_count,
        passed,
        workspaces: ws_stats,
        issues,
        duplicates,
        top_rules,
    }
}

fn aggregate_top_rules(issues: &[Issue]) -> Vec<(String, usize)> {
    let mut rule_counts: HashMap<String, usize> = HashMap::new();
    for i in issues {
        *rule_counts.entry(i.rule_id.clone()).or_default() += 1;
    }
    let mut top_rules: Vec<(String, usize)> = rule_counts.into_iter().collect();
    top_rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_rules
}

fn load_target_single_file(
    root: &Path,
    cfg: &CodeguardConfig,
    fp: &str,
    enforce_safe_boundary: bool,
) -> Result<Option<ScannedFile>> {
    let abs = if enforce_safe_boundary {
        resolve_safe_path(root, fp)?
    } else {
        let raw = if Path::new(fp).is_absolute() {
            PathBuf::from(fp)
        } else {
            root.join(fp)
        };
        if !raw.is_file() {
            anyhow::bail!("File not found: {fp}");
        }
        raw
    };

    if !is_source_file(&abs) {
        return Ok(None);
    }

    if enforce_safe_boundary {
        return Ok(Some(load_single_scanned(root, cfg, fp)?));
    }

    let rel = normalize_rel_path(root, fp);
    let Some(ws) = find_workspace_for_rel_path(&cfg.workspaces, &rel) else {
        return Ok(None);
    };

    Ok(Some(ScannedFile {
        workspace: ws.name.clone(),
        rel_path: rel,
        lang: lang_from_path(&abs),
        content: std::fs::read_to_string(&abs)?,
    }))
}

fn resolve_single_file_const_index<'a>(
    root: &Path,
    cfg: &CodeguardConfig,
    session: Option<&'a mut WorkspaceSession>,
    workspace: &str,
    allow_workspace_const_scan: bool,
    owned_cidx: &'a mut Option<ConstantIndex>,
) -> Option<&'a ConstantIndex> {
    if !cfg.constants.enabled {
        return None;
    }
    if let Some(sess) = session {
        sess.ensure_fresh(root, cfg);
        return sess.const_index.as_ref();
    }
    if allow_workspace_const_scan && cfg.constants.check_known_literals {
        if let Some(ws) = cfg.workspaces.iter().find(|w| w.name == workspace) {
            let ws_files = collect_workspace_files(root, ws);
            *owned_cidx = Some(ConstantIndex::build(&ws_files, &cfg.constants));
        }
        return owned_cidx.as_ref();
    }
    None
}

fn check_protected_and_bypass(
    root: &Path,
    cfg: &CodeguardConfig,
    file_path: Option<&str>,
    edit_texts: &[&str],
) -> Option<String> {
    let fp = file_path?;
    let rel = normalize_rel_path(root, fp);

    if let Some(protected) = build_globset(&cfg.protected_paths)
        && protected.is_match(&rel)
    {
        return Some(format!(
            "BLOCKED by CodeGuard: `{rel}` is a protected governance/rule/baseline file. Ask the human before modifying rules or baselines."
        ));
    }

    if cfg.rules.enable_anti_bypass && is_source_file(Path::new(fp)) {
        let mut excl = vec![
            "**/*.spec.*".to_string(),
            "**/*.test.*".to_string(),
            "**/tests/**".to_string(),
            "**/Tests/**".to_string(),
        ];
        excl.extend(cfg.rules.bypass_exclude_paths.clone());
        let is_excluded = build_globset(&excl)
            .map(|gs| gs.is_match(&rel))
            .unwrap_or(false);
        if !is_excluded {
            let allow_re = cfg
                .rules
                .bypass_allow_pattern
                .as_deref()
                .and_then(|p| regex::Regex::new(p).ok());
            if edit_texts
                .iter()
                .any(|t| has_disallowed_bypass_line(t, allow_re.as_ref()))
            {
                return Some(
                    "BLOCKED by CodeGuard: Attempting to insert an inline lint/type suppression directive. Fix the root cause instead."
                        .to_string(),
                );
            }
        }
    }

    if cfg.rules.enable_anti_test_gaming
        && is_test_path(&rel)
        && edit_texts.iter().any(|t| contains_test_gaming_directive(t))
    {
        return Some(
            "BLOCKED by CodeGuard Anti-Test-Gaming: Attempting to skip/ignore/narrow tests (`.skip`, `.only`, `Skip=`, `#[ignore]`, etc.). Fix the underlying code or test instead."
                .to_string(),
        );
    }

    None
}

fn check_pre_write_new_file(
    root: &Path,
    cfg: &CodeguardConfig,
    file_path: Option<&str>,
    proposed_new_file_content: Option<&str>,
) -> Option<String> {
    let fp = file_path?;
    if cfg.templates.is_empty() && cfg.architecture.rules.is_empty() && cfg.naming.is_empty() {
        return None;
    }

    let abs = if Path::new(fp).is_absolute() {
        PathBuf::from(fp)
    } else {
        root.join(fp)
    };
    if abs.exists() {
        return None;
    }

    let rel = normalize_rel_path(root, fp);
    let ws_name = cfg
        .workspaces
        .iter()
        .find(|w| w.root == "." || rel.starts_with(&format!("{}/", w.root.trim_end_matches('/'))))
        .map(|w| w.name.clone())
        .unwrap_or_else(|| "default".into());

    let mut pre_issues = check_file_name(&rel, &ws_name, &cfg.naming);
    if is_source_file(Path::new(fp))
        && let Some(content) = proposed_new_file_content
    {
        let virtual_file = ScannedFile {
            workspace: ws_name,
            rel_path: rel.clone(),
            lang: lang_from_path(Path::new(fp)),
            content: content.to_string(),
        };
        pre_issues.extend(check_file_templates(&virtual_file, &cfg.templates));
        pre_issues.extend(check_file_architecture(&virtual_file, &cfg.architecture));
        pre_issues.extend(check_file_symbol_naming(&virtual_file, &cfg.naming));
    }

    let blocking: Vec<_> = pre_issues
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .collect();
    if blocking.is_empty() {
        return None;
    }

    let details: Vec<String> = blocking
        .iter()
        .take(8)
        .map(|i| {
            format!(
                "- [{}] line {}: {} {}",
                i.rule_id,
                i.line,
                i.message,
                i.reuse_hint
                    .as_deref()
                    .map(|h| format!("(Hint: {h})"))
                    .unwrap_or_default()
            )
        })
        .collect();
    Some(format!(
        "BLOCKED by CodeGuard Pre-Write Guard: new file `{}` violates {} template/architecture/naming rule(s). Call `codeguard_context` first and fix:\n{}",
        rel,
        blocking.len(),
        details.join("\n")
    ))
}

fn matches_filter(
    workspace: &str,
    rel_path: &str,
    workspace_filter: Option<&str>,
    path_filter: Option<&str>,
    only_files: Option<&HashSet<String>>,
) -> bool {
    if let Some(ws) = workspace_filter
        && !ws.is_empty()
        && ws != "all"
        && !workspace.eq_ignore_ascii_case(ws)
    {
        return false;
    }
    if let Some(pf) = path_filter
        && !pf.is_empty()
        && !rel_path.contains(pf)
    {
        return false;
    }
    if let Some(only) = only_files
        && !only.contains(rel_path)
    {
        return false;
    }
    true
}

fn file_matches_opts(f: &ScannedFile, opts: &AuditOptions) -> bool {
    matches_filter(
        &f.workspace,
        &f.rel_path,
        opts.workspace_filter,
        opts.path_filter,
        opts.only_files,
    )
}

fn issue_matches_opts(i: &Issue, opts: &AuditOptions) -> bool {
    matches_filter(
        &i.workspace,
        &i.file,
        opts.workspace_filter,
        opts.path_filter,
        opts.only_files,
    )
}

struct CategoryPlan {
    need_single_file: bool,
    need_deadcode: bool,
    need_duplicate: bool,
}

fn parse_category_filter(cat: Option<&str>) -> Option<HashSet<String>> {
    let raw = cat?.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("all") {
        return None;
    }
    let set: HashSet<String> = raw
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty() && s != "all")
        .collect();
    if set.is_empty() { None } else { Some(set) }
}

impl CategoryPlan {
    fn from_filter(cat: Option<&str>) -> Self {
        let Some(cats) = parse_category_filter(cat) else {
            return Self {
                need_single_file: true,
                need_deadcode: true,
                need_duplicate: true,
            };
        };
        let need_deadcode = cats.contains("deadcode");
        let need_duplicate = cats.contains("duplicate");
        let need_single_file = cats
            .iter()
            .any(|c| !matches!(c.as_str(), "deadcode" | "duplicate" | "build"));
        Self {
            need_single_file,
            need_deadcode,
            need_duplicate,
        }
    }
}

fn stack_family(stack: &str) -> String {
    let s = stack.trim().to_lowercase();
    match s.as_str() {
        "ts-vue" | "vue-ts" | "vue" | "ts-react" | "react-ts" | "react" | "js-ts" | "ts" | "js"
        | "typescript" | "javascript" | "nextjs" | "nuxt" | "node" | "svelte" | "angular" => {
            "js-ts".into()
        }
        "dotnet" | "csharp" | "cs" | "aspnet" => "dotnet".into(),
        "python" | "py" => "python".into(),
        "go" | "golang" => "go".into(),
        "php" | "laravel" => "php".into(),
        "rust" | "rs" => "rust".into(),
        _ => s,
    }
}

fn resolve_affected_workspaces(
    cfg: &CodeguardConfig,
    opts: &AuditOptions,
) -> Option<HashSet<String>> {
    if opts
        .workspace_filter
        .is_some_and(|s| !s.is_empty() && s != "all")
    {
        return None;
    }
    let only = opts.only_files?;
    if only.is_empty() {
        return None;
    }
    let mut set = HashSet::new();
    let mut families = HashSet::new();
    for rel in only {
        if let Some(ws) = find_workspace_for_rel_path(&cfg.workspaces, rel) {
            set.insert(ws.name.clone());
            if !opts.skip_repo_graph {
                families.insert(stack_family(&ws.stack));
            }
        }
    }
    // When running full graph/deadcode/duplicate checks on changed files, include sibling
    // workspaces sharing the same language/stack family (e.g. monorepo `packages/shared` + `apps/web`)
    // so cross-workspace consumers are visible to ModuleGraph while still skipping unrelated stacks.
    if !opts.skip_repo_graph && !families.is_empty() {
        for ws in &cfg.workspaces {
            if families.contains(&stack_family(&ws.stack)) {
                set.insert(ws.name.clone());
            }
        }
    }
    // Always return `Some(set)` — even when empty (0 workspace files touched, e.g. only README.md),
    // so callers skip scanning unrelated workspaces instead of falling back to a full-repo scan.
    Some(set)
}

fn collect_scoped_files(
    root: &Path,
    cfg: &CodeguardConfig,
    workspace_filter: Option<&str>,
    only_workspaces: Option<&HashSet<String>>,
) -> Vec<ScannedFile> {
    if let Some(ws_f) = workspace_filter.filter(|s| !s.is_empty() && *s != "all") {
        let mut out = Vec::new();
        for ws in &cfg.workspaces {
            if ws.name.eq_ignore_ascii_case(ws_f) {
                out.extend(collect_workspace_files(root, ws));
            }
        }
        return out;
    }
    if let Some(ws_set) = only_workspaces {
        let mut out = Vec::new();
        for ws in &cfg.workspaces {
            if ws_set.contains(&ws.name) {
                out.extend(collect_workspace_files(root, ws));
            }
        }
        return out;
    }
    collect_all_files(root, cfg)
}

fn resolve_single_ws_policy(
    root: &Path,
    cfg: &CodeguardConfig,
    ws_name: &str,
) -> (CodeguardConfig, Vec<String>) {
    if cfg.inherit_tool_configs.eq_ignore_ascii_case("off") {
        return (cfg.clone(), Vec::new());
    }
    let Some(ws) = cfg.workspaces.iter().find(|w| w.name == ws_name) else {
        return (cfg.clone(), Vec::new());
    };
    let pol = load_workspace_tool_policy_cached(root, ws);
    apply_tool_policy(cfg, &pol)
}

struct WsAuditPolicy {
    eff_cfg: CodeguardConfig,
    disabled: HashSet<String>,
    dup_filter: DuplicateFilter,
}

struct SinglePassOutput {
    single_issues: Vec<Issue>,
    import_extractions: Vec<FileImportExtraction>,
    ast_analyses: Vec<FileAstAnalysis>,
    duplicate_items: Vec<(usize, FileDuplicateData)>,
}

fn build_ws_audit_policies(
    cfg: &CodeguardConfig,
    opts: &AuditOptions,
    tool_policies: &BTreeMap<String, codeguard_domain::models::InheritedToolPolicy>,
) -> (HashMap<String, WsAuditPolicy>, WsAuditPolicy) {
    let split_dup = opts.workspace_filter.is_none()
        && cfg.workspaces.len() > 1
        && has_workspace_duplicate_overrides(cfg, tool_policies);

    let mut fallback_cfg = cfg.clone();
    if !split_dup {
        if let Some(ws_f) = opts.workspace_filter {
            if let Some(pol) = tool_policies.get(ws_f) {
                fallback_cfg.duplicate = apply_tool_policy(cfg, pol).0.duplicate;
            }
        } else if let Some(pol) = tool_policies.values().next() {
            fallback_cfg.duplicate = apply_tool_policy(cfg, pol).0.duplicate;
        }
    }
    let default_pol = WsAuditPolicy {
        dup_filter: DuplicateFilter::new(&fallback_cfg.duplicate.exclude_paths),
        eff_cfg: fallback_cfg,
        disabled: HashSet::new(),
    };

    let mut map = HashMap::new();
    for (ws_name, pol) in tool_policies {
        let (mut eff_cfg, dis) = apply_tool_policy(cfg, pol);
        if !split_dup {
            eff_cfg.duplicate = default_pol.eff_cfg.duplicate.clone();
        }
        let dup_filter = DuplicateFilter::new(&eff_cfg.duplicate.exclude_paths);
        map.insert(
            ws_name.clone(),
            WsAuditPolicy {
                eff_cfg,
                disabled: dis.into_iter().collect(),
                dup_filter,
            },
        );
    }
    (map, default_pol)
}

/// Unified single-pass parallel AST extraction: parses each needed source file **exactly once**
/// and immediately drops its Tree-sitter tree before moving to the next file (keeps peak RAM flat
/// while cutting multi-phase CPU by ~3-4x).
fn run_single_pass_audit(
    root: &Path,
    cfg: &CodeguardConfig,
    all_files: &[ScannedFile],
    opts: &AuditOptions,
    plan: &CategoryPlan,
    tool_policies: &BTreeMap<String, codeguard_domain::models::InheritedToolPolicy>,
) -> Result<SinglePassOutput> {
    let rules = if plan.need_single_file {
        AuditService::load_compiled_rules(root, cfg)?
    } else {
        Vec::new()
    };
    let const_index =
        if plan.need_single_file && cfg.constants.enabled && cfg.constants.check_known_literals {
            Some(ConstantIndex::build(all_files, &cfg.constants))
        } else {
            None
        };

    let need_cycles =
        !opts.skip_repo_graph && plan.need_single_file && cfg.architecture.check_import_cycles;
    let need_graph = !opts.skip_repo_graph && (plan.need_deadcode || need_cycles);
    let need_ast = !opts.skip_repo_graph && plan.need_deadcode;
    let (ws_map, default_pol) = build_ws_audit_policies(cfg, opts, tool_policies);

    let per_file: Vec<_> = all_files
        .par_iter()
        .enumerate()
        .map(|(idx, f)| {
            let pol = ws_map.get(f.workspace.as_str()).unwrap_or(&default_pol);
            let want_single = plan.need_single_file && file_matches_opts(f, opts);
            let want_dup = plan.need_duplicate
                && pol.eff_cfg.duplicate.enabled
                && pol.dup_filter.is_candidate(f);

            if !want_single && !need_graph && !need_ast && !want_dup {
                return (Vec::new(), None, None, None);
            }

            let parsed = ParsedFile::parse(f);
            let single = if want_single {
                let mut iss = analyze_single_file_with_parsed(
                    f,
                    &parsed,
                    &pol.eff_cfg,
                    &rules,
                    const_index.as_ref(),
                    opts.skip_repo_graph && pol.eff_cfg.deadcode.enabled,
                );
                if !pol.disabled.is_empty() {
                    iss.retain(|i| !pol.disabled.contains(&i.rule_id));
                }
                iss
            } else {
                Vec::new()
            };
            let imp = need_graph.then(|| extract_file_imports_with_parsed(f, &parsed));
            let ast = need_ast.then(|| analyze_file_ast_with_parsed(f, &parsed));
            let dup = want_dup.then(|| {
                (
                    idx,
                    extract_file_duplicate_data_with_parsed(
                        idx as u32,
                        f,
                        &parsed,
                        &pol.eff_cfg.duplicate,
                    ),
                )
            });
            (single, imp, ast, dup)
        })
        .collect();

    let mut out = SinglePassOutput {
        single_issues: Vec::new(),
        import_extractions: Vec::new(),
        ast_analyses: Vec::new(),
        duplicate_items: Vec::new(),
    };
    for (s, i, a, d) in per_file {
        out.single_issues.extend(s);
        if let Some(imp) = i {
            out.import_extractions.push(imp);
        }
        if let Some(ast) = a {
            out.ast_analyses.push(ast);
        }
        if let Some(dup) = d {
            out.duplicate_items.push(dup);
        }
    }
    Ok(out)
}

fn run_dir_fanout_phase(
    cfg: &CodeguardConfig,
    all_files: &[ScannedFile],
    opts: &AuditOptions,
    tool_policies: &BTreeMap<String, codeguard_domain::models::InheritedToolPolicy>,
) -> Vec<Issue> {
    if tool_policies.is_empty() {
        return check_dir_fanout(all_files, &cfg.complexity, opts);
    }
    let mut by_ws: HashMap<&str, Vec<&ScannedFile>> = HashMap::new();
    for f in all_files {
        by_ws.entry(f.workspace.as_str()).or_default().push(f);
    }
    let mut out = Vec::new();
    for (ws_name, ws_files) in by_ws {
        let eff_comp = tool_policies
            .get(ws_name)
            .map(|p| apply_tool_policy(cfg, p).0.complexity)
            .unwrap_or_else(|| cfg.complexity.clone());
        out.extend(check_dir_fanout(&ws_files, &eff_comp, opts));
    }
    out
}

fn finalize_graph_phase(
    root: &Path,
    cfg: &CodeguardConfig,
    all_files: &[ScannedFile],
    opts: &AuditOptions,
    plan: &CategoryPlan,
    tool_policies: &BTreeMap<String, codeguard_domain::models::InheritedToolPolicy>,
    pass: &mut SinglePassOutput,
) -> Vec<Issue> {
    let need_cycles = plan.need_single_file && cfg.architecture.check_import_cycles;
    if !plan.need_deadcode && !need_cycles {
        return Vec::new();
    }
    let external_refs = harvest_external_refs(root, cfg);
    let import_extractions = std::mem::take(&mut pass.import_extractions);
    let ast_analyses = std::mem::take(&mut pass.ast_analyses);
    let graph = ModuleGraph::build_from_extractions(all_files, import_extractions, &external_refs);
    let mut out = Vec::new();
    if plan.need_deadcode {
        out.extend(run_deadcode_phase(
            cfg,
            all_files,
            opts,
            tool_policies,
            &external_refs,
            &graph,
            ast_analyses,
        ));
    }
    if need_cycles {
        out.extend(graph.detect_import_cycles(all_files, opts));
    }
    out
}

fn run_deadcode_phase(
    cfg: &CodeguardConfig,
    all_files: &[ScannedFile],
    opts: &AuditOptions,
    tool_policies: &BTreeMap<String, codeguard_domain::models::InheritedToolPolicy>,
    external_refs: &codeguard_domain::models::ExternalRefs,
    graph: &ModuleGraph,
    ast_analyses: Vec<FileAstAnalysis>,
) -> Vec<Issue> {
    let sym_index = SymbolIndex::build_from_analyses(ast_analyses);
    let mut merged_dead = cfg.deadcode.clone();
    let mut disabled_by_ws: HashMap<&str, HashSet<String>> = HashMap::new();
    for (ws_name, pol) in tool_policies {
        let (eff, dis) = apply_tool_policy(cfg, pol);
        for ep in eff.deadcode.entrypoints {
            if !merged_dead.entrypoints.contains(&ep) {
                merged_dead.entrypoints.push(ep);
            }
        }
        for dep in eff.deadcode.ignore_deps {
            if !merged_dead.ignore_deps.contains(&dep) {
                merged_dead.ignore_deps.push(dep);
            }
        }
        if !dis.is_empty() {
            disabled_by_ws.insert(ws_name.as_str(), dis.into_iter().collect());
        }
    }

    let mut dead_issues = detect_deadcode(
        all_files,
        &sym_index,
        &merged_dead,
        external_refs,
        Some(graph),
    );
    dead_issues.retain(|i| {
        let is_disabled = disabled_by_ws
            .get(i.workspace.as_str())
            .map(|set| set.contains(&i.rule_id))
            .unwrap_or(false);
        !is_disabled && issue_matches_opts(i, opts)
    });
    dead_issues
}

fn has_workspace_duplicate_overrides(
    cfg: &CodeguardConfig,
    tool_policies: &BTreeMap<String, codeguard_domain::models::InheritedToolPolicy>,
) -> bool {
    let is_delegate = cfg.inherit_tool_configs.eq_ignore_ascii_case("delegate");
    tool_policies.values().any(|p| {
        (is_delegate && p.native_enforces_duplicate)
            || p.dup_min_lines.is_some()
            || p.dup_min_tokens.is_some()
            || p.dup_mode.is_some()
            || !p.dup_exclude_paths.is_empty()
            || !p.ignore_paths.is_empty()
    })
}

fn finalize_duplicate_phase(
    cfg: &CodeguardConfig,
    all_files: &[ScannedFile],
    opts: &AuditOptions,
    tool_policies: &BTreeMap<String, codeguard_domain::models::InheritedToolPolicy>,
    duplicate_items: Vec<(usize, FileDuplicateData)>,
) -> (Vec<codeguard_domain::models::DuplicateGroup>, Vec<Issue>) {
    let (mut duplicates, dup_issues) = if opts.workspace_filter.is_none()
        && cfg.workspaces.len() > 1
        && has_workspace_duplicate_overrides(cfg, tool_policies)
    {
        let mut by_ws: HashMap<&str, Vec<FileDuplicateData>> = HashMap::new();
        for (idx, item) in duplicate_items {
            by_ws
                .entry(all_files[idx].workspace.as_str())
                .or_default()
                .push(item);
        }
        let mut all_groups = Vec::new();
        let mut all_issues = Vec::new();
        for (ws_name, ws_items) in by_ws {
            let eff_dup = tool_policies
                .get(ws_name)
                .map(|p| apply_tool_policy(cfg, p).0.duplicate)
                .unwrap_or_else(|| cfg.duplicate.clone());
            let (g, i) = detect_duplicates_from_extracted(all_files, ws_items, &eff_dup, opts);
            all_groups.extend(g);
            all_issues.extend(i);
        }
        (all_groups, all_issues)
    } else {
        let mut eff_dup = cfg.duplicate.clone();
        if let Some(ws_f) = opts.workspace_filter {
            if let Some(pol) = tool_policies.get(ws_f) {
                eff_dup = apply_tool_policy(cfg, pol).0.duplicate;
            }
        } else if let Some(pol) = tool_policies.values().next() {
            eff_dup = apply_tool_policy(cfg, pol).0.duplicate;
        }
        let items: Vec<FileDuplicateData> = duplicate_items.into_iter().map(|(_, d)| d).collect();
        detect_duplicates_from_extracted(all_files, items, &eff_dup, opts)
    };

    if let Some(pf) = opts.path_filter {
        duplicates.retain(|g| g.locations.iter().any(|l| l.file.contains(pf)));
    }
    if let Some(only) = opts.only_files {
        duplicates.retain(|g| g.locations.iter().any(|l| only.contains(&l.file)));
    }
    (duplicates, dup_issues)
}
