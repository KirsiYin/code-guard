use crate::audit_service::AuditService;
use crate::session_cache::WorkspaceSession;
use anyhow::Result;
use codeguard_domain::config::{CodeguardConfig, RuleDefinition};
use codeguard_domain::models::{AuditOptions, BaselineFile};
use codeguard_infra::baseline_repo::save_baseline;
use codeguard_infra::config_repo::{auto_detect, load_or_detect};
use codeguard_infra::init_writer::write_init_artifacts;
use codeguard_infra::rule_repo::upsert_promoted_rule;
use codeguard_infra::tool_config_loader::sync_tool_configs;
use std::path::{Path, PathBuf};

pub struct BaselineSnapshotResult {
    pub path: PathBuf,
    pub baseline: BaselineFile,
    pub total_files: usize,
    pub duration_ms: u128,
}

pub struct PromoteRuleResult {
    pub saved_to: PathBuf,
    pub rule_id: String,
    pub existing_matches: usize,
    pub sample_hits: Vec<String>,
}

pub struct GovernanceService;

impl GovernanceService {
    pub fn load_config(root: &Path) -> Result<CodeguardConfig> {
        Ok(load_or_detect(root)?)
    }

    pub fn read_config_yaml(root: &Path) -> Result<String> {
        let cfg = load_or_detect(root)?;
        Ok(yaml_serde::to_string(&cfg)?)
    }

    pub fn init(
        root: &Path,
        with_git_hook: bool,
        with_antigravity: bool,
        presets: &[String],
        absolute_paths: bool,
    ) -> Result<String> {
        let cfg = auto_detect(root);
        Ok(write_init_artifacts(
            root,
            &cfg,
            with_git_hook,
            with_antigravity,
            presets,
            absolute_paths,
        )?)
    }

    pub fn sync_tool_configs(root: &Path) -> Result<String> {
        let cfg = load_or_detect(root)?;
        Ok(sync_tool_configs(root, &cfg)?)
    }

    pub fn snapshot_baseline(root: &Path) -> Result<BaselineSnapshotResult> {
        let cfg = load_or_detect(root)?;
        let report = AuditService::audit_repo(root, &cfg, &AuditOptions::default())?;
        let bpath = root.join(&cfg.baseline);
        let saved = save_baseline(&bpath, &report.issues)?;
        Ok(BaselineSnapshotResult {
            path: bpath,
            baseline: saved,
            total_files: report.total_files,
            duration_ms: report.duration_ms,
        })
    }

    pub fn promote_rule(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        new_rule: RuleDefinition,
    ) -> Result<PromoteRuleResult> {
        if new_rule.id.trim().is_empty()
            || new_rule.pattern.is_empty()
            || new_rule.message.is_empty()
        {
            anyhow::bail!("id, pattern, and message are required");
        }
        regex::Regex::new(&new_rule.pattern)?;
        if let Some(ref np) = new_rule.not_pattern {
            regex::Regex::new(np)?;
        }

        let rule_id = new_rule.id.clone();
        let saved_to = upsert_promoted_rule(root, &cfg.rules.custom_dir, new_rule)?;
        session.invalidate();

        let report = AuditService::audit_repo(root, cfg, &AuditOptions::default())?;
        let existing_matches = report
            .issues
            .iter()
            .filter(|i| i.rule_id == rule_id)
            .count();
        let sample_hits: Vec<String> = report
            .issues
            .iter()
            .filter(|i| i.rule_id == rule_id)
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

        Ok(PromoteRuleResult {
            saved_to,
            rule_id,
            existing_matches,
            sample_hits,
        })
    }
}
