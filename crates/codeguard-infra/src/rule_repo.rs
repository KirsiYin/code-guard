use anyhow::Result;
use codeguard_domain::config::{RuleDefinition, RulePack};
use std::fs;
use std::path::{Path, PathBuf};

pub fn load_custom_rules(root: &Path, custom_dir: &str) -> Result<Vec<RuleDefinition>> {
    let mut defs = Vec::new();
    let rules_dir = root.join(custom_dir);
    if !rules_dir.is_dir() {
        return Ok(defs);
    }

    let mut rule_files: Vec<PathBuf> = fs::read_dir(&rules_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("yml") | Some("yaml")
            )
        })
        .collect();
    rule_files.sort();

    for rf in rule_files {
        if let Ok(text) = fs::read_to_string(&rf) {
            if let Ok(pack) = serde_yaml::from_str::<RulePack>(&text) {
                defs.extend(pack.rules);
            }
        }
    }

    Ok(defs)
}

pub fn upsert_promoted_rule(
    root: &Path,
    custom_dir: &str,
    new_rule: RuleDefinition,
) -> Result<PathBuf> {
    let rules_dir = root.join(custom_dir);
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
    Ok(promoted_path)
}
