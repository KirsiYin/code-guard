use codeguard_domain::util::is_excluded_build_path;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

const MAX_GIT_SIGNATURE_STAT_FILES: usize = 2000;

pub fn git_changed_files(root: &Path, staged_only: bool) -> HashSet<String> {
    let mut set = HashSet::new();
    let args: Vec<&str> = if staged_only {
        vec!["diff", "--cached", "--name-only", "--diff-filter=ACMR"]
    } else {
        vec!["status", "--porcelain", "-uall"]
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

pub fn compute_workspace_git_signature(root: &Path) -> String {
    let mut changed: Vec<String> = git_changed_files(root, false)
        .into_iter()
        .filter(|rel| !is_excluded_build_path(rel))
        .collect();
    changed.sort();

    // Guard against I/O spikes when an unignored directory contains thousands of untracked files.
    if changed.len() > MAX_GIT_SIGNATURE_STAT_FILES {
        let mut sig = format!("bulk:{}:", changed.len());
        sig.push_str(&changed.join("|"));
        return sig;
    }

    let sig_parts: Vec<String> = changed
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
            format!("{rel}:{mtime}:{len}")
        })
        .collect();
    sig_parts.join("|")
}
