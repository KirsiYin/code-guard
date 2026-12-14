use crate::models::{BaselineEntry, BaselineFile, Category, Issue, Severity};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn load_baseline(path: &Path) -> Option<BaselineFile> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save_baseline(path: &Path, issues: &[Issue]) -> Result<BaselineFile> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut entries = BTreeMap::new();
    for i in issues {
        entries.insert(
            i.fingerprint.clone(),
            BaselineEntry {
                rule_id: i.rule_id.clone(),
                category: i.category,
                file: i.file.clone(),
                line: i.line,
                message: i.message.clone(),
            },
        );
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let baseline = BaselineFile {
        version: 1,
        created_at_epoch: now,
        total_fingerprints: entries.len(),
        entries,
    };

    let json = serde_json::to_string_pretty(&baseline)?;
    fs::write(path, json).with_context(|| format!("Failed to write baseline {}", path.display()))?;
    Ok(baseline)
}

pub fn apply_ratchet(issues: &mut [Issue], baseline: Option<&BaselineFile>, mode: &str) -> bool {
    if let Some(base) = baseline {
        for issue in issues.iter_mut() {
            if base.entries.contains_key(&issue.fingerprint) {
                issue.in_baseline = true;
            }
        }
    }

    // Determine pass/fail:
    // - "strict": fail if ANY Error or Bypass exists
    // - "ratchet": fail if ANY NEW (non-baseline) Error or Bypass exists
    let has_blocking = issues.iter().any(|i| {
        let is_blocking_sev = i.severity == Severity::Error || i.category == Category::Bypass;
        if !is_blocking_sev {
            return false;
        }
        if mode == "strict" {
            true
        } else {
            !i.in_baseline
        }
    });

    !has_blocking
}

pub fn git_changed_files(root: &Path, staged_only: bool) -> HashSet<String> {
    let mut set = HashSet::new();
    let args: Vec<&str> = if staged_only {
        vec!["diff", "--cached", "--name-only", "--diff-filter=ACMR"]
    } else {
        vec!["status", "--porcelain"]
    };

    let output = Command::new("git").current_dir(root).args(&args).output();
    if let Ok(out) = output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if staged_only {
                    let p = line.trim().replace('\\', "/");
                    if !p.is_empty() {
                        set.insert(p);
                    }
                } else if line.len() > 3 {
                    let raw = line[3..].trim();
                    let p = raw.split(" -> ").last().unwrap_or(raw).replace('\\', "/");
                    if !p.is_empty() {
                        set.insert(p);
                    }
                }
            }
        }
    }
    set
}
