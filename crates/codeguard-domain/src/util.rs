pub use globset::GlobSet;
use globset::{Glob, GlobSetBuilder};
use sha2::{Digest, Sha256};
use std::path::Path;

pub fn build_globset(patterns: &[String]) -> Option<GlobSet> {
    if patterns.is_empty() {
        return None;
    }
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        if let Ok(g) = Glob::new(p) {
            b.add(g);
        }
    }
    b.build().ok()
}

pub fn fingerprint(rule_id: &str, rel_path: &str, normalized_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"|");
    hasher.update(normalized_key.trim().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

pub fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

pub fn normalize_rel_path(root: &Path, input: &str) -> String {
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

pub fn to_kebab_case(input: &str) -> String {
    let mut out = String::new();
    for (i, ch) in input.chars().enumerate() {
        if ch.is_uppercase() {
            if i > 0 {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn is_excluded_build_path(rel: &str) -> bool {
    rel.contains("node_modules/")
        || rel.contains("/bin/")
        || rel.contains("/obj/")
        || rel.starts_with("bin/")
        || rel.starts_with("obj/")
        || rel.contains("/dist/")
        || rel.starts_with("dist/")
        || rel.contains("/target/")
        || rel.starts_with("target/")
        || rel.starts_with(".git/")
        || rel.contains("/.git/")
}

pub fn kebab_to_pascal(s: &str) -> String {
    s.split('-')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect()
}
