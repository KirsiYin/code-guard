use crate::error::{InfraError, Result};
use codeguard_domain::models::{BaselineEntry, BaselineFile, Issue};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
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
    fs::write(path, json).map_err(|source| InfraError::WriteFile {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(baseline)
}
