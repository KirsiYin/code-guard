use codeguard_domain::config::CodeguardConfig;
use codeguard_domain::models::{ExternalRefs, PackageDepManifest};
use ignore::WalkBuilder;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

fn path_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[\s'"`(=,:])(\.?\.?/?[a-z0-9_.\-/]+\.(?:ts|mts|cts|tsx|js|mjs|cjs|jsx|vue|py|go|php|rs|cs|sh))"#)
            .unwrap()
    })
}

fn py_module_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:python3?|uv\s+run\s+python3?|poetry\s+run\s+python3?)\s+(?:-[a-zA-Z]+\s+)*-m\s+([a-zA-Z_][a-zA-Z0-9_.]*)")
            .unwrap()
    })
}

fn go_run_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bgo\s+(?:run|build)\s+(?:-[^\s]+\s+)*(\.?/?[a-zA-Z0-9_./\-]+)").unwrap()
    })
}

fn pyproject_script_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"=\s*["']([a-zA-Z_][a-zA-Z0-9_.]*):[a-zA-Z_][a-zA-Z0-9_]*["']"#).unwrap()
    })
}

fn cargo_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?:path|build)\s*=\s*["']([^"']+\.rs)["']"#).unwrap())
}

/// Scan the entire repository root for Docker, Compose, CI, Makefile, shell scripts,
/// and language manifests (package.json, tsconfig, pyproject.toml, Cargo.toml, composer.json)
/// to harvest external script entrypoints, path aliases, and package dependencies.
pub fn harvest_external_refs(root: &Path, cfg: &CodeguardConfig) -> ExternalRefs {
    let mut out = ExternalRefs::default();
    if !root.exists() {
        return out;
    }

    let walker = WalkBuilder::new(root)
        .max_depth(Some(6))
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|e| !is_skipped_dir(e.file_name().to_str().unwrap_or("")))
        .build();

    for entry in walker.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Ok(meta) = fs::metadata(p) else { continue };
        if meta.len() > 256 * 1024 {
            continue;
        }
        let rel = p
            .strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let dir_rel = Path::new(&rel)
            .parent()
            .and_then(|d| d.to_str())
            .unwrap_or("");

        if name == "package.json" {
            if let Ok(text) = fs::read_to_string(p) {
                harvest_package_json(&text, &rel, dir_rel, cfg, &mut out);
            }
        } else if is_tsconfig_name(name) {
            if let Ok(text) = fs::read_to_string(p) {
                harvest_tsconfig_aliases(&text, dir_rel, &mut out);
            }
        } else if name == "pyproject.toml" {
            if let Ok(text) = fs::read_to_string(p) {
                harvest_pyproject(&text, dir_rel, &mut out.referenced_paths);
            }
        } else if name == "Cargo.toml" {
            if let Ok(text) = fs::read_to_string(p) {
                harvest_cargo_toml(&text, dir_rel, &mut out.referenced_paths);
            }
        } else if name == "composer.json" {
            if let Ok(text) = fs::read_to_string(p) {
                harvest_composer_json(&text, dir_rel, &mut out.referenced_paths);
            }
        } else if is_infra_or_script_file(&rel, name)
            && let Ok(text) = fs::read_to_string(p)
        {
            harvest_text_references(&text, dir_rel, &mut out.referenced_paths);
        }
    }

    out
}

fn is_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        "node_modules"
            | "target"
            | "dist"
            | "bin"
            | "obj"
            | ".git"
            | "vendor"
            | ".venv"
            | "__pycache__"
            | "coverage"
            | "storybook-static"
            | ".output"
            | ".nuxt"
            | ".next"
    )
}

fn is_tsconfig_name(name: &str) -> bool {
    let low = name.to_lowercase();
    (low.starts_with("tsconfig") || low.starts_with("jsconfig")) && low.ends_with(".json")
}

fn is_infra_or_script_file(rel: &str, name: &str) -> bool {
    let low = name.to_lowercase();
    let rel_low = rel.to_lowercase();
    low.starts_with("dockerfile")
        || low.ends_with(".dockerfile")
        || (low.contains("compose") && (low.ends_with(".yml") || low.ends_with(".yaml")))
        || rel_low.contains(".github/workflows/")
        || low == ".gitlab-ci.yml"
        || low == "jenkinsfile"
        || low == "makefile"
        || low == "justfile"
        || low == "procfile"
        || low.starts_with("supervisord")
        || low.starts_with("crontab")
        || low.ends_with(".sh")
        || low.ends_with(".bash")
        || low.ends_with(".zsh")
        || low.ends_with(".ps1")
}

fn record_ref_path(raw: &str, dir_rel: &str, refs: &mut HashSet<String>) {
    let cleaned = raw
        .trim()
        .trim_matches(|c| matches!(c, '\'' | '"' | '`' | ',' | ';'))
        .replace('\\', "/");
    let cleaned = cleaned.trim_start_matches("./").trim_start_matches('/');
    if cleaned.is_empty() || cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        return;
    }

    refs.insert(cleaned.to_string());
    if !dir_rel.is_empty() {
        refs.insert(format!("{}/{}", dir_rel.trim_end_matches('/'), cleaned));
    }

    // Map compiled output references (e.g. `dist/worker.js` or `build/cron.mjs`) back to source files
    for build_prefix in ["dist/", "build/", "out/", ".output/"] {
        if let Some(rest) = cleaned.strip_prefix(build_prefix)
            && let Some(stem) = rest.rsplit_once('.').map(|(s, _)| s)
        {
            for ext in ["ts", "tsx", "mts", "js", "mjs", "cjs"] {
                let src_rel = format!("src/{stem}.{ext}");
                let plain_rel = format!("{stem}.{ext}");
                refs.insert(src_rel.clone());
                refs.insert(plain_rel.clone());
                if !dir_rel.is_empty() {
                    refs.insert(format!("{}/{}", dir_rel.trim_end_matches('/'), src_rel));
                    refs.insert(format!("{}/{}", dir_rel.trim_end_matches('/'), plain_rel));
                }
            }
        }
    }
}

fn harvest_text_references(text: &str, dir_rel: &str, refs: &mut HashSet<String>) {
    for cap in path_token_regex().captures_iter(text) {
        if let Some(m) = cap.get(1) {
            record_ref_path(m.as_str(), dir_rel, refs);
        }
    }
    for cap in py_module_regex().captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let mod_path = m.as_str().replace('.', "/");
            record_ref_path(&format!("{mod_path}.py"), dir_rel, refs);
            record_ref_path(&format!("{mod_path}/__init__.py"), dir_rel, refs);
        }
    }
    for cap in go_run_regex().captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let p = m.as_str().trim_start_matches("./");
            if p.ends_with(".go") {
                record_ref_path(p, dir_rel, refs);
            } else {
                record_ref_path(
                    &format!("{}/main.go", p.trim_end_matches('/')),
                    dir_rel,
                    refs,
                );
            }
        }
    }
}

fn harvest_package_json(
    text: &str,
    rel: &str,
    dir_rel: &str,
    cfg: &CodeguardConfig,
    out: &mut ExternalRefs,
) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return;
    };

    for field in ["main", "module", "types", "typings", "browser"] {
        if let Some(s) = val.get(field).and_then(|v| v.as_str()) {
            record_ref_path(s, dir_rel, &mut out.referenced_paths);
        }
    }

    if let Some(bin) = val.get("bin") {
        collect_json_strings(bin, dir_rel, &mut out.referenced_paths);
    }
    if let Some(exports) = val.get("exports") {
        collect_json_strings(exports, dir_rel, &mut out.referenced_paths);
    }

    let mut script_buf = String::new();
    if let Some(scripts) = val.get("scripts").and_then(|v| v.as_object()) {
        for cmd in scripts.values().filter_map(|v| v.as_str()) {
            harvest_text_references(cmd, dir_rel, &mut out.referenced_paths);
            script_buf.push_str(cmd);
            script_buf.push('\n');
        }
    }

    let ws_name = find_workspace_for_dir(dir_rel, cfg);
    if let Some(ws) = ws_name {
        let deps: Vec<String> = val
            .get("dependencies")
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let mut all_declared: HashSet<String> = HashSet::new();
        for section in [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ] {
            if let Some(m) = val.get(section).and_then(|v| v.as_object()) {
                for k in m.keys() {
                    all_declared.insert(k.clone());
                }
            }
        }
        if !deps.is_empty() || !all_declared.is_empty() {
            out.package_manifests.push(PackageDepManifest {
                workspace: ws,
                manifest_path: rel.to_string(),
                dependencies: deps,
                all_declared_deps: all_declared,
                script_text: script_buf,
            });
        }
    }
}

fn find_workspace_for_dir(dir_rel: &str, cfg: &CodeguardConfig) -> Option<String> {
    let norm_dir = dir_rel.trim_end_matches('/');
    cfg.workspaces
        .iter()
        .find(|w| {
            let wr = w.root.trim_end_matches('/');
            (wr == "." && norm_dir.is_empty())
                || norm_dir == wr
                || norm_dir.starts_with(&format!("{wr}/"))
        })
        .map(|w| w.name.clone())
}

fn collect_json_strings(val: &Value, dir_rel: &str, refs: &mut HashSet<String>) {
    match val {
        Value::String(s) => record_ref_path(s, dir_rel, refs),
        Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, dir_rel, refs);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_json_strings(item, dir_rel, refs);
            }
        }
        _ => {}
    }
}

fn harvest_tsconfig_aliases(text: &str, dir_rel: &str, out: &mut ExternalRefs) {
    // Strip single-line `//` comments and simple trailing commas so JSONC parses reliably
    let cleaned = strip_jsonc(text);
    let Ok(val) = serde_json::from_str::<Value>(&cleaned) else {
        return;
    };
    let Some(paths) = val
        .get("compilerOptions")
        .and_then(|c| c.get("paths"))
        .and_then(|p| p.as_object())
    else {
        return;
    };

    let base_url = val
        .get("compilerOptions")
        .and_then(|c| c.get("baseUrl"))
        .and_then(|b| b.as_str())
        .unwrap_or(".");

    for (alias_key, targets) in paths {
        let Some(first_target) = targets
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let prefix = alias_key.trim_end_matches('*').to_string();
        let target_clean = first_target.trim_end_matches('*').trim_start_matches("./");
        let combined = join_rel_parts(dir_rel, base_url, target_clean);
        if !prefix.is_empty() && !combined.is_empty() {
            let pair = (prefix, combined);
            if !out.path_aliases.contains(&pair) {
                out.path_aliases.push(pair);
            }
        }
    }
}

fn join_rel_parts(dir_rel: &str, base_url: &str, target: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in [dir_rel, base_url, target] {
        for p in seg.split('/') {
            if p.is_empty() || p == "." {
                continue;
            }
            if p == ".." {
                parts.pop();
            } else {
                parts.push(p);
            }
        }
    }
    let mut joined = parts.join("/");
    if !joined.is_empty() && !joined.ends_with('/') {
        joined.push('/');
    }
    joined
}

pub(crate) fn strip_jsonc(text: &str) -> String {
    let mut no_comments = String::with_capacity(text.len());
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        if let Some(idx) = line.find("//") {
            let before = &line[..idx];
            if before.matches('"').count() % 2 == 0 {
                no_comments.push_str(before);
                no_comments.push('\n');
                continue;
            }
        }
        no_comments.push_str(line);
        no_comments.push('\n');
    }
    static TRAILING_COMMA: OnceLock<Regex> = OnceLock::new();
    let re = TRAILING_COMMA.get_or_init(|| Regex::new(r",(\s*[}\]])").unwrap());
    re.replace_all(&no_comments, "$1").to_string()
}

fn harvest_pyproject(text: &str, dir_rel: &str, refs: &mut HashSet<String>) {
    harvest_text_references(text, dir_rel, refs);
    for cap in pyproject_script_regex().captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let p = m.as_str().replace('.', "/");
            record_ref_path(&format!("{p}.py"), dir_rel, refs);
            record_ref_path(&format!("src/{p}.py"), dir_rel, refs);
        }
    }
}

fn harvest_cargo_toml(text: &str, dir_rel: &str, refs: &mut HashSet<String>) {
    for cap in cargo_path_regex().captures_iter(text) {
        if let Some(m) = cap.get(1) {
            record_ref_path(m.as_str(), dir_rel, refs);
        }
    }
}

fn harvest_composer_json(text: &str, dir_rel: &str, refs: &mut HashSet<String>) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return;
    };
    if let Some(bin) = val.get("bin") {
        collect_json_strings(bin, dir_rel, refs);
    }
    if let Some(files) = val.get("autoload").and_then(|a| a.get("files")) {
        collect_json_strings(files, dir_rel, refs);
    }
    if let Some(scripts) = val.get("scripts") {
        let mut raw = String::new();
        collect_raw_script_text(scripts, &mut raw);
        harvest_text_references(&raw, dir_rel, refs);
    }
}

fn collect_raw_script_text(val: &Value, out: &mut String) {
    match val {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(arr) => {
            for v in arr {
                collect_raw_script_text(v, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_raw_script_text(v, out);
            }
        }
        _ => {}
    }
}
