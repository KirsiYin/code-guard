use codeguard_domain::config::DuplicateConfig;
use codeguard_domain::models::{Category, DuplicateGroup, DuplicateLocation, Issue, ScannedFile, Severity};
use codeguard_domain::util::{build_globset, fingerprint, truncate_str};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

struct WindowHit {
    hash: String,
    workspace: String,
    file: String,
    start_line: usize,
    end_line: usize,
    preview: String,
}

pub fn detect_duplicates(
    files: &[ScannedFile],
    cfg: &DuplicateConfig,
) -> (Vec<DuplicateGroup>, Vec<Issue>) {
    if !cfg.enabled {
        return (Vec::new(), Vec::new());
    }

    let min_lines = cfg.min_lines.max(5);
    let min_tokens = cfg.min_tokens.max(15);
    let target_files = filter_duplicate_targets(files, &cfg.exclude_paths);

    let hits: Vec<WindowHit> = target_files
        .par_iter()
        .flat_map(|f| extract_windows(f, min_lines, min_tokens))
        .collect();

    let raw_groups = group_duplicate_windows(hits);
    build_duplicate_reports(raw_groups, min_lines)
}

fn filter_duplicate_targets<'a>(
    files: &'a [ScannedFile],
    exclude_paths: &[String],
) -> Vec<&'a ScannedFile> {
    let exclude_set = build_globset(exclude_paths);
    files
        .iter()
        .filter(|f| {
            let p = f.rel_path.to_lowercase();
            if p.contains(".spec.")
                || p.contains(".test.")
                || p.contains("/__tests__/")
                || p.contains("/tests/")
                || p.starts_with("tests/")
                || p.contains("/locales/")
                || p.contains("/migrations/")
                || p.contains(".stories.")
            {
                return false;
            }
            !exclude_set
                .as_ref()
                .map(|exc| exc.is_match(&f.rel_path))
                .unwrap_or(false)
        })
        .collect()
}

fn group_duplicate_windows(hits: Vec<WindowHit>) -> Vec<(String, Vec<WindowHit>)> {
    let mut grouped: HashMap<String, Vec<WindowHit>> = HashMap::new();
    for h in hits {
        grouped.entry(h.hash.clone()).or_default().push(h);
    }
    let mut raw_groups: Vec<(String, Vec<WindowHit>)> = grouped
        .into_iter()
        .filter(|(_, list)| {
            let unique_files: HashSet<&str> = list.iter().map(|h| h.file.as_str()).collect();
            unique_files.len() >= 2
                || (list.len() >= 2
                    && list.last().unwrap().start_line > list.first().unwrap().end_line + 2)
        })
        .collect();
    raw_groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    raw_groups
}

fn build_duplicate_reports(
    raw_groups: Vec<(String, Vec<WindowHit>)>,
    min_lines: usize,
) -> (Vec<DuplicateGroup>, Vec<Issue>) {
    let mut groups = Vec::new();
    let mut issues = Vec::new();
    let mut seen_ranges: HashSet<(String, usize)> = HashSet::new();
    let bucket_div = (min_lines / 2).max(1);

    for (hash, mut list) in raw_groups {
        list.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.start_line.cmp(&b.start_line)));
        let fresh: Vec<&WindowHit> = list
            .iter()
            .filter(|h| !seen_ranges.contains(&(h.file.clone(), h.start_line / bucket_div)))
            .collect();
        if fresh.len() < 2 {
            continue;
        }
        for h in &fresh {
            let bucket = h.start_line / bucket_div;
            seen_ranges.insert((h.file.clone(), bucket));
            seen_ranges.insert((h.file.clone(), bucket + 1));
        }

        let preview = fresh[0].preview.clone();
        let locations: Vec<DuplicateLocation> = fresh
            .iter()
            .map(|h| DuplicateLocation {
                file: h.file.clone(),
                start_line: h.start_line,
                end_line: h.end_line,
            })
            .collect();
        let other_files: Vec<String> = locations
            .iter()
            .skip(1)
            .take(3)
            .map(|l| format!("{}:{}", l.file, l.start_line))
            .collect();
        let primary = fresh[0];
        let fp = fingerprint("builtin.duplicate-block", &primary.file, &hash);

        issues.push(Issue {
            id: format!("builtin.duplicate-block:{}:{}", primary.file, primary.start_line),
            rule_id: "builtin.duplicate-block".into(),
            category: Category::Duplicate,
            severity: Severity::Warning,
            workspace: primary.workspace.clone(),
            file: primary.file.clone(),
            line: primary.start_line,
            message: format!(
                "Duplicated logic block ({} lines) also appears in: {}",
                min_lines,
                other_files.join(", ")
            ),
            snippet: Some(preview.clone()),
            reuse_hint: Some(
                "Extract shared helper/composable/service instead of duplicating code.".into(),
            ),
            fingerprint: fp,
            in_baseline: false,
        });

        groups.push(DuplicateGroup {
            hash,
            line_count: min_lines,
            preview,
            locations,
        });
    }

    (groups, issues)
}

fn extract_windows(file: &ScannedFile, min_lines: usize, min_tokens: usize) -> Vec<WindowHit> {
    let mut norm_lines: Vec<(usize, String, String)> = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw) in file.content.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if in_block_comment {
            if t.contains("*/") || t.contains("-->") {
                in_block_comment = false;
            }
            continue;
        }
        if t.starts_with("/*") || t.starts_with("<!--") {
            if !t.contains("*/") && !t.contains("-->") {
                in_block_comment = true;
            }
            continue;
        }
        if t.starts_with("//") || t.starts_with('#') || t.starts_with('*') {
            continue;
        }
        // Skip trivial imports / using / closing brace lines
        if t.starts_with("import ")
            || t.starts_with("using ")
            || t.starts_with("from ")
            || t == "{"
            || t == "}"
            || t == "});"
            || t == "},"
            || t == ");"
        {
            continue;
        }

        let collapsed: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
        norm_lines.push((idx + 1, collapsed, t.to_string()));
    }

    if norm_lines.len() < min_lines {
        return Vec::new();
    }

    let mut out = Vec::new();
    for i in 0..=(norm_lines.len() - min_lines) {
        let slice = &norm_lines[i..i + min_lines];

        // Skip pure DTO / interface / struct property boilerplate windows (require >= 2 logic lines)
        let logic_lines = slice
            .iter()
            .filter(|(_, norm, _)| !is_declarative_field_line(norm))
            .count();
        if logic_lines < 2 {
            continue;
        }

        let token_count: usize = slice
            .iter()
            .map(|(_, norm, _)| {
                norm.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|s| !s.is_empty())
                    .count()
            })
            .sum();
        if token_count < min_tokens {
            continue;
        }

        let mut hasher = Sha256::new();
        for (_, norm, _) in slice {
            hasher.update(norm.as_bytes());
            hasher.update(b"\n");
        }
        let hash = hex::encode(&hasher.finalize()[..8]);
        let preview = truncate_str(&slice[0].2, 95);

        out.push(WindowHit {
            hash,
            workspace: file.workspace.clone(),
            file: file.rel_path.clone(),
            start_line: slice[0].0,
            end_line: slice[min_lines - 1].0,
            preview,
        });
    }

    out
}

fn is_declarative_field_line(line: &str) -> bool {
    let t = line.trim();
    // C# auto-properties: `public string Name { get; set; } = "";`
    if t.contains("{ get;") && (t.starts_with("public ") || t.starts_with("private ") || t.starts_with("internal ")) {
        return true;
    }
    // Rust struct fields or attributes: `pub foo: String,` / `#[serde(...)]`
    if t.starts_with("#[") || (t.starts_with("pub ") && t.contains(": ") && t.ends_with(',')) {
        return true;
    }
    // TS/JS interface/type properties: `readonly id: string;` or `name?: string;` (no assignment `=` or call `(`)
    if !t.contains('=') && !t.contains('(') && t.contains(':') && (t.ends_with(';') || t.ends_with(',')) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_dto_boilerplate_and_respects_exclude_paths() {
        let dto_body = r#"
export interface OrderDto {
  readonly orderId: string;
  readonly customerId: string;
  readonly statusCode: string;
  readonly totalAmount: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}
"#;
        let files = vec![
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/types/OrderDto.ts".into(),
                lang: "ts",
                content: dto_body.into(),
            },
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/types/OrderCopyDto.ts".into(),
                lang: "ts",
                content: dto_body.into(),
            },
        ];
        let cfg = DuplicateConfig {
            enabled: true,
            min_lines: 5,
            min_tokens: 15,
            exclude_paths: vec![],
        };
        let (groups, issues) = detect_duplicates(&files, &cfg);
        assert!(groups.is_empty() && issues.is_empty(), "pure DTO fields should not be flagged");

        let logic_body = r#"
export function computeDiscount(price: number, tier: string) {
  let factor = 1.0;
  if (tier === 'GOLD') { factor = 0.85; }
  if (tier === 'SILVER') { factor = 0.92; }
  const adjusted = Math.round(price * factor * 100) / 100;
  return adjusted > 0 ? adjusted : 0;
}
"#;
        let logic_files = vec![
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/generated/a.ts".into(),
                lang: "ts",
                content: logic_body.into(),
            },
            ScannedFile {
                workspace: "fe".into(),
                rel_path: "src/generated/b.ts".into(),
                lang: "ts",
                content: logic_body.into(),
            },
        ];
        let cfg_excl = DuplicateConfig {
            enabled: true,
            min_lines: 5,
            min_tokens: 15,
            exclude_paths: vec!["**/generated/**".into()],
        };
        let (g2, i2) = detect_duplicates(&logic_files, &cfg_excl);
        assert!(g2.is_empty() && i2.is_empty(), "exclude_paths must skip matching files");
    }
}
