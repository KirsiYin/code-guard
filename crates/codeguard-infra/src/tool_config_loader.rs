use crate::entrypoint_harvester::strip_jsonc;
use crate::error::{create_dir_with_context, write_file_with_context, Result};
use codeguard_domain::config::{CodeguardConfig, WorkspaceConfig};
use codeguard_domain::models::{InheritedToolPolicy, ToolConfigCache, ToolConfigCacheEntry};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

const TOOL_CACHE_REL: &str = ".codeguard/tool-config-cache.json";

/// Load effective inherited policies for every workspace in `cfg`.
pub fn load_all_workspace_tool_policies(
    root: &Path,
    cfg: &CodeguardConfig,
) -> BTreeMap<String, InheritedToolPolicy> {
    let mut map = BTreeMap::new();
    if cfg.inherit_tool_configs.eq_ignore_ascii_case("off") {
        return map;
    }
    let cache = read_tool_cache(root);
    for ws in &cfg.workspaces {
        let pol = load_workspace_tool_policy(root, ws, cache.as_ref());
        if !pol.is_empty() {
            map.insert(ws.name.clone(), pol);
        }
    }
    map
}

/// Convenience helper that automatically loads `.codeguard/tool-config-cache.json` when available.
pub fn load_workspace_tool_policy_cached(root: &Path, ws: &WorkspaceConfig) -> InheritedToolPolicy {
    let cache = read_tool_cache(root);
    load_workspace_tool_policy(root, ws, cache.as_ref())
}

/// Resolve tool policies for a single workspace (cache-first for dynamic ESLint presets, plus fast static parsers).
pub fn load_workspace_tool_policy(
    root: &Path,
    ws: &WorkspaceConfig,
    cache: Option<&ToolConfigCache>,
) -> InheritedToolPolicy {
    let ws_dir = resolve_ws_dir(root, ws);
    let mut policy = InheritedToolPolicy::default();

    // 1. Check cached ESLint `--print-config` snapshot if still fresh
    if let Some(c) = cache {
        if let Some(entry) = c.workspaces.get(&ws.name) {
            let current_fp = compute_eslint_config_fingerprint(&ws_dir, root);
            if !current_fp.is_empty() && current_fp == entry.config_fingerprint {
                merge_policy(&mut policy, &entry.policy);
            }
        }
    }

    // 2. Fast static parsers across all ecosystems (search workspace dir first, then repo root)
    let dirs = unique_search_dirs(&ws_dir, root);
    for dir in &dirs {
        let label_prefix = rel_label(root, dir);
        parse_oxlint(dir, &label_prefix, &mut policy);
        parse_eslint_static(dir, &label_prefix, &mut policy);
        parse_biome(dir, &label_prefix, &mut policy);
        parse_jscpd(dir, &label_prefix, &mut policy);
        parse_knip(dir, &label_prefix, &mut policy);
        parse_ruff_flake8(dir, &label_prefix, &mut policy);
        parse_clippy_toml(dir, &label_prefix, &mut policy);
        parse_golangci_yml(dir, &label_prefix, &mut policy);
        parse_editorconfig(dir, &label_prefix, &mut policy);
    }

    policy
}

/// Apply an `InheritedToolPolicy` onto a cloned `CodeguardConfig` according to `cfg.inherit_tool_configs`
/// ("sync" | "delegate" | "off").
pub fn apply_tool_policy(
    base: &CodeguardConfig,
    policy: &InheritedToolPolicy,
) -> (CodeguardConfig, Vec<String>) {
    let mode = base.inherit_tool_configs.trim().to_lowercase();
    if mode == "off" || policy.is_empty() {
        return (base.clone(), Vec::new());
    }

    let mut eff = base.clone();
    let mut disabled_rules = policy.disabled_rule_ids.clone();

    if mode == "delegate" {
        if policy.native_enforces_complexity {
            eff.complexity.enabled = false;
        }
        if policy.native_enforces_duplicate {
            eff.duplicate.enabled = false;
        }
    } else {
        // "sync" mode: inherit exact thresholds & explicit disables from project native tools
        apply_complexity_limit(&mut eff.complexity.max_cc, policy.max_cc);
        apply_complexity_limit(&mut eff.complexity.max_nesting, policy.max_nesting);
        apply_complexity_limit(&mut eff.complexity.max_fn_lines, policy.max_fn_lines);
        apply_complexity_limit(&mut eff.complexity.max_params, policy.max_params);
        if let Some(file_limit) = policy.max_file_lines
            && eff.complexity.max_file_lines.is_none()
        {
            eff.complexity.max_file_lines = file_limit;
        }
        if let Some(imp_limit) = policy.max_imports
            && eff.complexity.max_imports.is_none()
        {
            eff.complexity.max_imports = imp_limit;
        }
        if let Some(cb_limit) = policy.max_nested_callbacks
            && eff.complexity.max_nested_callbacks.is_none()
        {
            eff.complexity.max_nested_callbacks = cb_limit;
        }
        if let Some(ml) = policy.dup_min_lines {
            eff.duplicate.min_lines = ml;
        }
        if let Some(mt) = policy.dup_min_tokens {
            eff.duplicate.min_tokens = mt;
        }
        if let Some(ref m) = policy.dup_mode {
            eff.duplicate.mode = m.clone();
        }
    }

    for p in &policy.dup_exclude_paths {
        push_unique(&mut eff.duplicate.exclude_paths, p);
    }
    for p in &policy.ignore_paths {
        push_unique(&mut eff.complexity.exclude_paths, p);
        push_unique(&mut eff.duplicate.exclude_paths, p);
    }
    for ep in &policy.deadcode_entrypoints {
        push_unique(&mut eff.deadcode.entrypoints, ep);
    }
    for dep in &policy.deadcode_ignore_deps {
        push_unique(&mut eff.deadcode.ignore_deps, dep);
    }
    disabled_rules.sort();
    disabled_rules.dedup();
    (eff, disabled_rules)
}

/// Run `codeguard sync-config`: resolves dynamic ESLint flat/extends presets via `npx --no-install eslint --print-config`
/// (with safe fallback to static parsers) and persists `.codeguard/tool-config-cache.json`.
pub fn sync_tool_configs(root: &Path, cfg: &CodeguardConfig) -> Result<String> {
    let mut cache = ToolConfigCache {
        version: 1,
        workspaces: BTreeMap::new(),
    };
    let mut lines = vec!["CodeGuard tool config sync summary:".to_string()];

    for ws in &cfg.workspaces {
        let ws_dir = resolve_ws_dir(root, ws);
        let fp = compute_eslint_config_fingerprint(&ws_dir, root);
        let mut synced_eslint = false;

        if !fp.is_empty() {
            if let Some(sample) = find_sample_js_ts_file(&ws_dir) {
                if let Some(pol) = run_eslint_print_config(&ws_dir, &sample) {
                    cache.workspaces.insert(
                        ws.name.clone(),
                        ToolConfigCacheEntry {
                            config_fingerprint: fp,
                            policy: pol.clone(),
                        },
                    );
                    synced_eslint = true;
                    lines.push(format!(
                        "- [{}] Synced resolved ESLint config (max_cc={:?}, max_fn_lines={:?}, max_file_lines={:?}, max_nesting={:?}, max_params={:?})",
                        ws.name,
                        pol.max_cc,
                        pol.max_fn_lines,
                        pol.max_file_lines,
                        pol.max_nesting,
                        pol.max_params
                    ));
                }
            }
        }

        if !synced_eslint {
            let static_pol = load_workspace_tool_policy(root, ws, None);
            if static_pol.is_empty() {
                lines.push(format!(
                    "- [{}] No external linter/tool configs detected (using .codeguard.yml defaults).",
                    ws.name
                ));
            } else {
                lines.push(format!(
                    "- [{}] Loaded static tool configs: {}",
                    ws.name,
                    static_pol.sources.join(", ")
                ));
            }
        }
    }

    if !cache.workspaces.is_empty() {
        let cache_path = root.join(TOOL_CACHE_REL);
        if let Some(parent) = cache_path.parent() {
            create_dir_with_context(parent)?;
        }
        write_file_with_context(&cache_path, serde_json::to_string_pretty(&cache)?)?;
        lines.push(format!("Saved dynamic config cache to {TOOL_CACHE_REL}"));
    }

    Ok(lines.join("\n"))
}

fn apply_complexity_limit(target: &mut usize, inherited: Option<Option<usize>>) {
    match inherited {
        Some(Some(val)) if val > 0 => *target = val,
        Some(None) => *target = usize::MAX, // Explicitly turned "off" in native linter
        _ => {}
    }
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !item.is_empty() && !vec.iter().any(|x| x == item) {
        vec.push(item.to_string());
    }
}

fn resolve_ws_dir(root: &Path, ws: &WorkspaceConfig) -> PathBuf {
    if ws.root == "." {
        root.to_path_buf()
    } else {
        root.join(&ws.root)
    }
}

fn unique_search_dirs(ws_dir: &Path, root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if ws_dir.exists() {
        dirs.push(ws_dir.to_path_buf());
    }
    if root != ws_dir && root.exists() {
        dirs.push(root.to_path_buf());
    }
    dirs
}

fn rel_label(root: &Path, dir: &Path) -> String {
    dir.strip_prefix(root)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

fn fmt_source(prefix: &str, filename: &str) -> String {
    if prefix.is_empty() {
        filename.to_string()
    } else {
        format!("{prefix}/{filename}")
    }
}

fn read_tool_cache(root: &Path) -> Option<ToolConfigCache> {
    let p = root.join(TOOL_CACHE_REL);
    let txt = fs::read_to_string(p).ok()?;
    serde_json::from_str(&txt).ok()
}

fn compute_eslint_config_fingerprint(ws_dir: &Path, root: &Path) -> String {
    let candidates = [
        "eslint.config.mjs",
        "eslint.config.js",
        "eslint.config.cjs",
        "eslint.config.ts",
        ".eslintrc.json",
        ".eslintrc.yml",
        ".eslintrc.yaml",
        ".eslintrc.js",
        ".eslintrc.cjs",
    ];
    let mut parts = Vec::new();
    for dir in unique_search_dirs(ws_dir, root) {
        for c in candidates {
            let p = dir.join(c);
            if let Ok(meta) = fs::metadata(&p) {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                parts.push(format!("{}:{}:{}", c, meta.len(), mtime));
            }
        }
    }
    parts.join("|")
}

fn is_valid_eslint_sample_file(path: &Path, name: &str) -> bool {
    let low = name.to_lowercase();
    if low.ends_with(".d.ts") || low.contains(".stories.") || low.contains(".config.") {
        return false;
    }
    let rel = path.to_string_lossy().replace('\\', "/");
    if codeguard_domain::config::is_test_path(&rel) {
        return false;
    }
    matches!(
        path.extension().and_then(|x| x.to_str()),
        Some("ts" | "tsx" | "js" | "jsx" | "vue")
    )
}

fn find_sample_js_ts_file(ws_dir: &Path) -> Option<PathBuf> {
    let src = ws_dir.join("src");
    let start = if src.is_dir() { src } else { ws_dir.to_path_buf() };
    let mut stack = vec![(start, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 4 {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted.sort();
        for p in sorted {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if p.is_dir() {
                if !matches!(
                    name.to_lowercase().as_str(),
                    "node_modules" | "dist" | ".git" | "coverage" | "tests" | "test" | "__tests__"
                ) {
                    stack.push((p, depth + 1));
                }
            } else if is_valid_eslint_sample_file(&p, name) {
                return Some(p);
            }
        }
    }
    None
}

fn run_eslint_print_config(ws_dir: &Path, sample: &Path) -> Option<InheritedToolPolicy> {
    let sample_arg = sample.strip_prefix(ws_dir).unwrap_or(sample);
    let out = Command::new("npx")
        .args(["--no-install", "eslint", "--print-config"])
        .arg(sample_arg)
        .current_dir(ws_dir)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    let rules = val.get("rules")?.as_object()?;
    let mut pol = InheritedToolPolicy::default();
    pol.sources.push("eslint(--print-config)".to_string());
    extract_eslint_rules_from_json(rules, &mut pol);
    Some(pol)
}

fn merge_policy(dst: &mut InheritedToolPolicy, src: &InheritedToolPolicy) {
    for s in &src.sources {
        push_unique(&mut dst.sources, s);
    }
    dst.max_cc = dst.max_cc.or(src.max_cc);
    dst.max_nesting = dst.max_nesting.or(src.max_nesting);
    dst.max_fn_lines = dst.max_fn_lines.or(src.max_fn_lines);
    dst.max_params = dst.max_params.or(src.max_params);
    dst.max_file_lines = dst.max_file_lines.or(src.max_file_lines);
    dst.max_imports = dst.max_imports.or(src.max_imports);
    dst.max_nested_callbacks = dst.max_nested_callbacks.or(src.max_nested_callbacks);
    dst.dup_min_lines = dst.dup_min_lines.or(src.dup_min_lines);
    dst.dup_min_tokens = dst.dup_min_tokens.or(src.dup_min_tokens);
    if dst.dup_mode.is_none() {
        dst.dup_mode = src.dup_mode.clone();
    }
    dst.native_enforces_complexity |= src.native_enforces_complexity;
    dst.native_enforces_duplicate |= src.native_enforces_duplicate;
    for v in &src.dup_exclude_paths {
        push_unique(&mut dst.dup_exclude_paths, v);
    }
    for v in &src.deadcode_entrypoints {
        push_unique(&mut dst.deadcode_entrypoints, v);
    }
    for v in &src.deadcode_ignore_deps {
        push_unique(&mut dst.deadcode_ignore_deps, v);
    }
    for v in &src.ignore_paths {
        push_unique(&mut dst.ignore_paths, v);
    }
    for v in &src.disabled_rule_ids {
        push_unique(&mut dst.disabled_rule_ids, v);
    }
}

// ── Oxlint Static Parser (.oxlintrc.json / .oxlintrc.jsonc) ──────────────────

fn parse_oxlint(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    for fname in [".oxlintrc.json", ".oxlintrc.jsonc", "oxlint.json"] {
        let Ok(txt) = fs::read_to_string(dir.join(fname)) else { continue };
        let clean = strip_jsonc(&txt);
        let Ok(val) = serde_json::from_str::<Value>(&clean) else { continue };
        push_unique(&mut pol.sources, &fmt_source(prefix, fname));
        if let Some(rules) = val.get("rules").and_then(|r| r.as_object()) {
            extract_eslint_rules_from_json(rules, pol);
        }
        if let Some(ignores) = val.get("ignorePatterns").and_then(|i| i.as_array()) {
            for pat in ignores.iter().filter_map(|v| v.as_str()) {
                push_unique(&mut pol.ignore_paths, pat);
            }
        }
    }
}

// ── ESLint Static Parser (.eslintrc.json/yml, package.json#eslintConfig, eslint.config.*, .eslintignore) ──

fn parse_eslint_static(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    let ignore_p = dir.join(".eslintignore");
    if let Ok(txt) = fs::read_to_string(&ignore_p) {
        push_unique(&mut pol.sources, &fmt_source(prefix, ".eslintignore"));
        for line in txt.lines() {
            let t = line.trim();
            if !t.is_empty() && !t.starts_with('#') && !t.starts_with('!') {
                push_unique(&mut pol.ignore_paths, t);
            }
        }
    }

    for fname in [".eslintrc.json", ".eslintrc"] {
        if let Ok(txt) = fs::read_to_string(dir.join(fname)) {
            if let Ok(val) = serde_json::from_str::<Value>(&strip_jsonc(&txt)) {
                push_unique(&mut pol.sources, &fmt_source(prefix, fname));
                apply_eslint_json_root(&val, pol);
            }
        }
    }
    for fname in [".eslintrc.yml", ".eslintrc.yaml"] {
        if let Ok(txt) = fs::read_to_string(dir.join(fname))
            && let Ok(val) = yaml_serde::from_str::<Value>(&txt)
        {
            push_unique(&mut pol.sources, &fmt_source(prefix, fname));
            apply_eslint_json_root(&val, pol);
        }
    }
    if let Ok(txt) = fs::read_to_string(dir.join("package.json")) {
        if let Ok(val) = serde_json::from_str::<Value>(&txt) {
            if let Some(ec) = val.get("eslintConfig") {
                push_unique(&mut pol.sources, &fmt_source(prefix, "package.json#eslintConfig"));
                apply_eslint_json_root(ec, pol);
            }
        }
    }
    for fname in [
        "eslint.config.mjs",
        "eslint.config.js",
        "eslint.config.cjs",
        "eslint.config.ts",
    ] {
        if let Ok(txt) = fs::read_to_string(dir.join(fname)) {
            push_unique(&mut pol.sources, &fmt_source(prefix, fname));
            parse_eslint_flat_js_text(&txt, pol);
        }
    }
}

fn apply_eslint_json_root(val: &Value, pol: &mut InheritedToolPolicy) {
    if let Some(ignores) = val.get("ignorePatterns").and_then(|v| v.as_array()) {
        for item in ignores.iter().filter_map(|v| v.as_str()) {
            push_unique(&mut pol.ignore_paths, item);
        }
    }
    if let Some(rules) = val.get("rules").and_then(|v| v.as_object()) {
        extract_eslint_rules_from_json(rules, pol);
    }
}

fn parse_eslint_rule_entry(val: &Value) -> Option<Option<usize>> {
    match val {
        Value::String(s) => {
            if s == "off" {
                Some(None)
            } else {
                None
            }
        }
        Value::Number(n) => {
            if n.as_u64() == Some(0) {
                Some(None)
            } else {
                None
            }
        }
        Value::Array(arr) => {
            let sev = arr.first()?;
            let is_off = sev.as_str() == Some("off") || sev.as_u64() == Some(0);
            if is_off {
                return Some(None);
            }
            let opt = arr.get(1)?;
            if let Some(n) = opt.as_u64() {
                return Some(Some(n as usize));
            }
            if let Some(m) = opt.get("max").and_then(|v| v.as_u64()) {
                return Some(Some(m as usize));
            }
            None
        }
        _ => None,
    }
}

fn lookup_rule<'a>(rules: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a Value> {
    rules
        .get(key)
        .or_else(|| rules.get(&format!("eslint/{key}")))
}

fn extract_eslint_rules_from_json(
    rules: &serde_json::Map<String, Value>,
    pol: &mut InheritedToolPolicy,
) {
    if let Some(v) = lookup_rule(rules, "complexity").and_then(parse_eslint_rule_entry) {
        pol.max_cc = pol.max_cc.or(Some(v));
        if v.is_some() {
            pol.native_enforces_complexity = true;
        }
    }
    if let Some(v) = lookup_rule(rules, "max-depth").and_then(parse_eslint_rule_entry) {
        pol.max_nesting = pol.max_nesting.or(Some(v));
        if v.is_some() {
            pol.native_enforces_complexity = true;
        }
    }
    if let Some(v) = lookup_rule(rules, "max-lines-per-function").and_then(parse_eslint_rule_entry)
    {
        pol.max_fn_lines = pol.max_fn_lines.or(Some(v));
        if v.is_some() {
            pol.native_enforces_complexity = true;
        }
    }
    if let Some(v) = lookup_rule(rules, "max-params").and_then(parse_eslint_rule_entry) {
        pol.max_params = pol.max_params.or(Some(v));
        if v.is_some() {
            pol.native_enforces_complexity = true;
        }
    }
    if let Some(v) = lookup_rule(rules, "max-lines").and_then(parse_eslint_rule_entry) {
        pol.max_file_lines = pol.max_file_lines.or(Some(v));
        if v.is_some() {
            pol.native_enforces_complexity = true;
        }
    }
    if let Some(v) = lookup_rule(rules, "max-nested-callbacks").and_then(parse_eslint_rule_entry) {
        pol.max_nested_callbacks = pol.max_nested_callbacks.or(Some(v));
        if v.is_some() {
            pol.native_enforces_complexity = true;
        }
    }
    if let Some(v) = rules
        .get("import/max-dependencies")
        .and_then(parse_eslint_rule_entry)
    {
        pol.max_imports = pol.max_imports.or(Some(v));
        if v.is_some() {
            pol.native_enforces_complexity = true;
        }
    }
    if let Some(None) = lookup_rule(rules, "no-console").and_then(parse_eslint_rule_entry) {
        push_unique(&mut pol.disabled_rule_ids, "js.console-debug-leftover");
    }
}

fn parse_eslint_flat_js_text(txt: &str, pol: &mut InheritedToolPolicy) {
    static IGNORES_RE: OnceLock<Regex> = OnceLock::new();
    let ig_re = IGNORES_RE.get_or_init(|| Regex::new(r"ignores\s*:\s*\[([^\]]*)\]").unwrap());
    for cap in ig_re.captures_iter(txt) {
        if let Some(inner) = cap.get(1) {
            for part in inner.as_str().split(',') {
                let s = part.trim().trim_matches(|c| matches!(c, '\'' | '"' | '`'));
                if !s.is_empty() {
                    push_unique(&mut pol.ignore_paths, s);
                }
            }
        }
    }

    let pairs: &[(&str, &str)] = &[
        ("complexity", "max_cc"),
        ("max-depth", "max_nesting"),
        ("max-lines-per-function", "max_fn_lines"),
        ("max-params", "max_params"),
        ("max-lines", "max_file_lines"),
        ("max-nested-callbacks", "max_nested_callbacks"),
        ("import/max-dependencies", "max_imports"),
        ("no-console", "no_console"),
    ];
    for (rule_name, slot) in pairs {
        if let Some(parsed) = extract_js_rule_setting(txt, rule_name) {
            match *slot {
                "max_cc" => {
                    pol.max_cc = pol.max_cc.or(Some(parsed));
                    if parsed.is_some() {
                        pol.native_enforces_complexity = true;
                    }
                }
                "max_nesting" => {
                    pol.max_nesting = pol.max_nesting.or(Some(parsed));
                    if parsed.is_some() {
                        pol.native_enforces_complexity = true;
                    }
                }
                "max_fn_lines" => {
                    pol.max_fn_lines = pol.max_fn_lines.or(Some(parsed));
                    if parsed.is_some() {
                        pol.native_enforces_complexity = true;
                    }
                }
                "max_params" => {
                    pol.max_params = pol.max_params.or(Some(parsed));
                    if parsed.is_some() {
                        pol.native_enforces_complexity = true;
                    }
                }
                "max_file_lines" => {
                    pol.max_file_lines = pol.max_file_lines.or(Some(parsed));
                    if parsed.is_some() {
                        pol.native_enforces_complexity = true;
                    }
                }
                "max_nested_callbacks" => {
                    pol.max_nested_callbacks = pol.max_nested_callbacks.or(Some(parsed));
                    if parsed.is_some() {
                        pol.native_enforces_complexity = true;
                    }
                }
                "max_imports" => {
                    pol.max_imports = pol.max_imports.or(Some(parsed));
                    if parsed.is_some() {
                        pol.native_enforces_complexity = true;
                    }
                }
                "no_console" if parsed.is_none() => {
                    push_unique(&mut pol.disabled_rule_ids, "js.console-debug-leftover");
                }
                _ => {}
            }
        }
    }
}

fn extract_js_rule_setting(txt: &str, rule_name: &str) -> Option<Option<usize>> {
    let pat = format!(
        r#"['"]?{}['"]?\s*:\s*(\[[^\]]*\]|['"](?:off|warn|error)['"]|[012])"#,
        regex::escape(rule_name)
    );
    let re = Regex::new(&pat).ok()?;
    let cap = re.captures(txt)?;
    let raw = cap.get(1)?.as_str().trim();
    if raw == "'off'" || raw == "\"off\"" || raw == "0" || raw.starts_with("['off'") || raw.starts_with("[\"off\"") || raw.starts_with("[0") {
        return Some(None);
    }
    static MAX_RE: OnceLock<Regex> = OnceLock::new();
    let max_re = MAX_RE.get_or_init(|| Regex::new(r"(?:max\s*:\s*|,\s*)(\d+)").unwrap());
    let num = max_re
        .captures(raw)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<usize>().ok());
    num.map(Some)
}

// ── Biome, JSCPD, Knip ──

fn parse_biome(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    for fname in ["biome.json", "biome.jsonc"] {
        let Ok(txt) = fs::read_to_string(dir.join(fname)) else { continue };
        let Ok(val) = serde_json::from_str::<Value>(&strip_jsonc(&txt)) else { continue };
        push_unique(&mut pol.sources, &fmt_source(prefix, fname));
        if let Some(ignores) = val
            .get("files")
            .and_then(|f| f.get("ignore"))
            .and_then(|i| i.as_array())
        {
            for s in ignores.iter().filter_map(|v| v.as_str()) {
                push_unique(&mut pol.ignore_paths, s);
            }
        }
        let cc_node = val
            .get("linter")
            .and_then(|l| l.get("rules"))
            .and_then(|r| r.get("complexity"))
            .and_then(|c| c.get("noExcessiveCognitiveComplexity"));
        if let Some(node) = cc_node {
            if node.as_str() == Some("off") {
                pol.max_cc = pol.max_cc.or(Some(None));
            } else if let Some(n) = node
                .get("options")
                .and_then(|o| o.get("maxAllowedComplexity"))
                .and_then(|v| v.as_u64())
            {
                pol.max_cc = pol.max_cc.or(Some(Some(n as usize)));
                pol.native_enforces_complexity = true;
            }
        }
    }
}

fn parse_jscpd(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    let from_file = fs::read_to_string(dir.join(".jscpd.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&strip_jsonc(&t)).ok())
        .map(|v| (".jscpd.json", v));
    let from_pkg = if from_file.is_none() {
        fs::read_to_string(dir.join("package.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.get("jscpd").cloned())
            .map(|v| ("package.json#jscpd", v))
    } else {
        None
    };

    let Some((src_name, val)) = from_file.or(from_pkg) else {
        return;
    };
    push_unique(&mut pol.sources, &fmt_source(prefix, src_name));
    pol.native_enforces_duplicate = true;
    if let Some(n) = val.get("minLines").and_then(|v| v.as_u64()) {
        pol.dup_min_lines = pol.dup_min_lines.or(Some(n as usize));
    }
    if let Some(n) = val.get("minTokens").and_then(|v| v.as_u64()) {
        pol.dup_min_tokens = pol.dup_min_tokens.or(Some(n as usize));
    }
    if let Some(m) = val.get("mode").and_then(|v| v.as_str()) {
        if matches!(m, "strict" | "mild" | "weak") && pol.dup_mode.is_none() {
            pol.dup_mode = Some(m.to_string());
        }
    }
    if let Some(arr) = val.get("ignore").and_then(|v| v.as_array()) {
        for s in arr.iter().filter_map(|v| v.as_str()) {
            push_unique(&mut pol.dup_exclude_paths, s);
        }
    }
}

fn parse_knip(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    let mut found: Option<(&str, Value)> = None;
    for fname in ["knip.json", "knip.jsonc"] {
        if let Ok(txt) = fs::read_to_string(dir.join(fname)) {
            if let Ok(val) = serde_json::from_str::<Value>(&strip_jsonc(&txt)) {
                found = Some((fname, val));
                break;
            }
        }
    }
    if found.is_none() {
        if let Ok(txt) = fs::read_to_string(dir.join("package.json")) {
            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                if let Some(k) = val.get("knip") {
                    found = Some(("package.json#knip", k.clone()));
                }
            }
        }
    }
    let Some((src_name, val)) = found else { return };
    push_unique(&mut pol.sources, &fmt_source(prefix, src_name));
    for key in ["entry", "ignore"] {
        if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
            for s in arr.iter().filter_map(|v| v.as_str()) {
                push_unique(&mut pol.deadcode_entrypoints, s);
            }
        }
    }
    if let Some(arr) = val.get("ignoreDependencies").and_then(|v| v.as_array()) {
        for s in arr.iter().filter_map(|v| v.as_str()) {
            push_unique(&mut pol.deadcode_ignore_deps, s);
        }
    }
}

// ── Python (Ruff / Flake8), Rust (Clippy), Go (GolangCI), C# (.editorconfig) ──

fn parse_toml_int(txt: &str, key: &str) -> Option<usize> {
    let pat = format!(r"(?m)^\s*{}\s*=\s*(\d+)", regex::escape(key));
    let re = Regex::new(&pat).ok()?;
    re.captures(txt)?
        .get(1)?
        .as_str()
        .parse::<usize>()
        .ok()
}

fn parse_ruff_flake8(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    if let Ok(txt) = fs::read_to_string(dir.join("pyproject.toml")) {
        if txt.contains("[tool.ruff") {
            push_unique(&mut pol.sources, &fmt_source(prefix, "pyproject.toml(ruff)"));
            if let Some(n) = parse_toml_int(&txt, "max-complexity") {
                pol.max_cc = pol.max_cc.or(Some(Some(n)));
                pol.native_enforces_complexity = true;
            }
            if let Some(n) = parse_toml_int(&txt, "max-args") {
                pol.max_params = pol.max_params.or(Some(Some(n)));
                pol.native_enforces_complexity = true;
            }
            if let Some(n) = parse_toml_int(&txt, "max-statements") {
                pol.max_fn_lines = pol.max_fn_lines.or(Some(Some(n)));
                pol.native_enforces_complexity = true;
            }
        }
    }
    for fname in [".flake8", "setup.cfg"] {
        if let Ok(txt) = fs::read_to_string(dir.join(fname)) {
            if let Some(n) = parse_toml_int(&txt, "max-complexity") {
                push_unique(&mut pol.sources, &fmt_source(prefix, fname));
                pol.max_cc = pol.max_cc.or(Some(Some(n)));
                pol.native_enforces_complexity = true;
            }
        }
    }
}

fn parse_clippy_toml(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    for fname in ["clippy.toml", ".clippy.toml"] {
        let Ok(txt) = fs::read_to_string(dir.join(fname)) else { continue };
        push_unique(&mut pol.sources, &fmt_source(prefix, fname));
        if let Some(n) = parse_toml_int(&txt, "cognitive-complexity-threshold") {
            pol.max_cc = pol.max_cc.or(Some(Some(n)));
            pol.native_enforces_complexity = true;
        }
        if let Some(n) = parse_toml_int(&txt, "too-many-lines-threshold") {
            pol.max_fn_lines = pol.max_fn_lines.or(Some(Some(n)));
            pol.native_enforces_complexity = true;
        }
        if let Some(n) = parse_toml_int(&txt, "too-many-arguments-threshold") {
            pol.max_params = pol.max_params.or(Some(Some(n)));
            pol.native_enforces_complexity = true;
        }
    }
}

fn parse_golangci_yml(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    for fname in [".golangci.yml", ".golangci.yaml"] {
        let Ok(txt) = fs::read_to_string(dir.join(fname)) else { continue };
        let Ok(val) = yaml_serde::from_str::<Value>(&txt) else { continue };
        push_unique(&mut pol.sources, &fmt_source(prefix, fname));
        let settings = val.get("linters-settings");
        if let Some(n) = settings
            .and_then(|s| s.get("gocyclo"))
            .and_then(|g| g.get("min-complexity"))
            .and_then(|v| v.as_u64())
        {
            pol.max_cc = pol.max_cc.or(Some(Some(n as usize)));
            pol.native_enforces_complexity = true;
        }
        if let Some(n) = settings
            .and_then(|s| s.get("funlen"))
            .and_then(|f| f.get("lines"))
            .and_then(|v| v.as_u64())
        {
            pol.max_fn_lines = pol.max_fn_lines.or(Some(Some(n as usize)));
            pol.native_enforces_complexity = true;
        }
        if let Some(n) = settings
            .and_then(|s| s.get("nestif"))
            .and_then(|f| f.get("min-complexity"))
            .and_then(|v| v.as_u64())
        {
            pol.max_nesting = pol.max_nesting.or(Some(Some(n as usize)));
            pol.native_enforces_complexity = true;
        }
        if let Some(skips) = val
            .get("run")
            .and_then(|r| r.get("skip-dirs"))
            .and_then(|a| a.as_array())
        {
            for s in skips.iter().filter_map(|v| v.as_str()) {
                push_unique(&mut pol.ignore_paths, &format!("{}/**", s.trim_end_matches('/')));
            }
        }
    }
}

fn parse_editorconfig(dir: &Path, prefix: &str, pol: &mut InheritedToolPolicy) {
    let Ok(txt) = fs::read_to_string(dir.join(".editorconfig")) else { return };
    let mut found_rule = false;
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("dotnet_diagnostic.CA1502.severity") && t.contains("none") {
            pol.max_cc = pol.max_cc.or(Some(None));
            found_rule = true;
        } else if t.starts_with("dotnet_diagnostic.IDE0005.severity") && t.contains("none") {
            push_unique(&mut pol.disabled_rule_ids, "ast.unused-import");
            found_rule = true;
        }
    }
    if found_rule {
        push_unique(&mut pol.sources, &fmt_source(prefix, ".editorconfig"));
    }
}
