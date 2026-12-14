use codeguard_domain::models::{BaselineFile, Category, Issue, Severity};

pub fn apply_ratchet(issues: &mut [Issue], baseline: Option<&BaselineFile>, mode: &str) -> bool {
    if let Some(base) = baseline {
        for issue in issues.iter_mut() {
            if base.entries.contains_key(&issue.fingerprint) {
                issue.in_baseline = true;
            }
        }
    }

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
