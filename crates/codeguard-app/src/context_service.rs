use crate::audit_service::AuditService;
use crate::session_cache::WorkspaceSession;
use anyhow::Result;
use codeguard_domain::config::{
    CodeguardConfig, WorkspaceConfig, find_workspace_for_rel_path, lang_from_path,
};
use codeguard_domain::util::{fingerprint, normalize_rel_path};
use codeguard_engines::ast::extract_outline;
use codeguard_engines::naming::{matching_file_naming_rules, matching_symbol_naming_rules};
use codeguard_engines::templates::{matching_arch_rules, matching_templates};
use codeguard_infra::source_loader::load_single_scanned;
use codeguard_infra::tool_config_loader::{apply_tool_policy, load_workspace_tool_policy_cached};
use serde_json::{Map, Value, json};
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct ContextOptions {
    /// Optional section filter (`templates`, `boundaries`, `naming`, `rules`, `reuse`, `golden`, `limits`).
    /// When `None` or empty, all sections are returned.
    pub sections: Option<Vec<String>>,
    /// When `true`, static workspace sections already sent unchanged earlier in this `WorkspaceSession`
    /// (`active_rules`, `golden_examples`, `complexity_limits`, `constants_policy`) are replaced by a
    /// compact `{ "unchanged_in_session": true, ... }` marker to prevent repeated context bloat.
    pub deduplicate: bool,
}

struct ResolvedSections {
    templates: bool,
    boundaries: bool,
    naming: bool,
    rules: bool,
    reuse: bool,
    golden: bool,
    limits: bool,
    unknown: Vec<String>,
}

impl ResolvedSections {
    fn from_opt(sections: Option<&[String]>) -> Self {
        let Some(list) = sections.filter(|s| !s.is_empty()) else {
            return Self::all();
        };
        let mut out = Self {
            templates: false,
            boundaries: false,
            naming: false,
            rules: false,
            reuse: false,
            golden: false,
            limits: false,
            unknown: Vec::new(),
        };
        for raw in list {
            let norm = raw.trim().to_lowercase();
            match norm.as_str() {
                "all" => return Self::all(),
                "templates" | "template" | "blueprints" => out.templates = true,
                "boundaries" | "architecture" | "arch" => out.boundaries = true,
                "naming" => out.naming = true,
                "rules" | "active_rules" => out.rules = true,
                "reuse" | "symbols" | "constants" => out.reuse = true,
                "golden" | "golden_examples" => out.golden = true,
                "limits" | "policy" | "complexity" => out.limits = true,
                "" => {}
                _ => out.unknown.push(raw.trim().to_string()),
            }
        }
        out
    }

    fn all() -> Self {
        Self {
            templates: true,
            boundaries: true,
            naming: true,
            rules: true,
            reuse: true,
            golden: true,
            limits: true,
            unknown: Vec::new(),
        }
    }
}

pub struct ContextService;

impl ContextService {
    pub fn build_context(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        target_path: &str,
    ) -> Result<Value> {
        Self::build_context_with_options(
            root,
            cfg,
            session,
            target_path,
            &ContextOptions::default(),
        )
    }

    pub fn build_context_with_options(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        target_path: &str,
        opts: &ContextOptions,
    ) -> Result<Value> {
        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let rel_target = normalize_rel_path(&canon_root, target_path);
        let ws = find_workspace_for_rel_path(&cfg.workspaces, &rel_target)
            .or_else(|| cfg.workspaces.first());
        let ws_key = ws.map(|w| w.name.as_str()).unwrap_or("default");
        let target_lang = lang_from_path(Path::new(&rel_target));
        let want = ResolvedSections::from_opt(opts.sections.as_deref());

        let mut obj = Map::new();
        obj.insert("mode".into(), json!(cfg.mode));
        obj.insert("target".into(), json!(rel_target));
        obj.insert("workspace".into(), json!(ws));
        if !want.unknown.is_empty() {
            obj.insert("unknown_sections".into(), json!(want.unknown));
        }

        if want.limits {
            append_limits_section(&mut obj, root, cfg, ws, ws_key, session, opts.deduplicate);
        }
        if want.templates {
            obj.insert(
                "matched_templates".into(),
                json!(collect_matched_templates(root, cfg, &rel_target)),
            );
        }
        if want.boundaries {
            obj.insert(
                "architecture_boundaries".into(),
                json!(collect_arch_boundaries(&rel_target, cfg)),
            );
        }
        if want.naming {
            let (file_rules, symbol_rules) = collect_naming_rules(&rel_target, target_lang, cfg);
            obj.insert(
                "naming_rules".into(),
                json!({ "file_rules": file_rules, "symbol_rules": symbol_rules }),
            );
        }
        if want.reuse {
            append_reuse_section(&mut obj, root, cfg, &rel_target, ws, session);
        }
        if want.rules {
            let rules = collect_relevant_rules(root, cfg, target_lang)?;
            let count = rules.len();
            obj.insert(
                "active_rules".into(),
                dedup_section(
                    session,
                    opts.deduplicate,
                    &format!("rules:{ws_key}:{target_lang}"),
                    json!(rules),
                    Some(count),
                ),
            );
        }
        if want.golden {
            let previews = collect_workspace_golden_previews(root, cfg, ws);
            let count = previews.len();
            obj.insert(
                "golden_examples".into(),
                dedup_section(
                    session,
                    opts.deduplicate,
                    &format!("golden:{ws_key}"),
                    Value::Object(previews),
                    Some(count),
                ),
            );
        }
        obj.insert(
            "workflow_reminder".into(),
            json!("1) Follow matched_templates, architecture_boundaries, and naming_rules strictly (enforced automatically by PreToolUse/PostToolUse hooks). 2) Bundle 2+ follow-up reads/refs/reuse queries into ONE `codeguard_batch` call (use `include_enclosing_symbol: true` for refs). 3) Skip redundant `codeguard_check_file` when hooks are active; finish with `codeguard_final_verify`."),
        );
        Ok(Value::Object(obj))
    }
}

fn append_limits_section(
    obj: &mut Map<String, Value>,
    root: &Path,
    cfg: &CodeguardConfig,
    ws: Option<&WorkspaceConfig>,
    ws_key: &str,
    session: &mut WorkspaceSession,
    deduplicate: bool,
) {
    let tool_policy = ws
        .filter(|_| !cfg.inherit_tool_configs.eq_ignore_ascii_case("off"))
        .map(|w| load_workspace_tool_policy_cached(root, w))
        .unwrap_or_default();
    let (eff_cfg, _) = apply_tool_policy(cfg, &tool_policy);
    obj.insert(
        "inherit_tool_configs".into(),
        json!(cfg.inherit_tool_configs),
    );
    obj.insert("inherited_tool_sources".into(), json!(tool_policy.sources));
    obj.insert(
        "complexity_limits".into(),
        dedup_section(
            session,
            deduplicate,
            &format!("limits:{ws_key}"),
            json!(eff_cfg.complexity),
            None,
        ),
    );
    obj.insert(
        "constants_policy".into(),
        dedup_section(
            session,
            deduplicate,
            &format!("const_policy:{ws_key}"),
            json!(cfg.constants),
            None,
        ),
    );
}

fn append_reuse_section(
    obj: &mut Map<String, Value>,
    root: &Path,
    cfg: &CodeguardConfig,
    rel_target: &str,
    ws: Option<&WorkspaceConfig>,
    session: &mut WorkspaceSession,
) {
    session.ensure_fresh(root, cfg);
    let related_symbols = collect_related_symbols(rel_target, ws, session);
    let nearby_constants: Vec<Value> = match (ws, session.const_index.as_ref()) {
        (Some(w), Some(cidx)) => cidx.nearby_constant_groups(&w.name, rel_target, 8),
        _ => Vec::new(),
    };
    obj.insert(
        "indexed_constants_count".into(),
        json!(
            session
                .const_index
                .as_ref()
                .map(|c| c.total_defs)
                .unwrap_or(0)
        ),
    );
    obj.insert("nearby_constant_classes".into(), json!(nearby_constants));
    obj.insert("related_reusable_symbols".into(), json!(related_symbols));
}

fn dedup_section(
    session: &mut WorkspaceSession,
    enabled: bool,
    key: &str,
    payload: Value,
    count: Option<usize>,
) -> Value {
    if !enabled {
        return payload;
    }
    let serialized = payload.to_string();
    let fp = fingerprint("ctx", key, &serialized);
    if session.mark_context_section_sent(key, &fp) {
        let mut marker = Map::new();
        marker.insert("unchanged_in_session".into(), json!(true));
        marker.insert("ref".into(), json!(key));
        if let Some(c) = count {
            marker.insert("count".into(), json!(c));
        }
        marker.insert(
            "hint".into(),
            json!("pass deduplicate=false to reload full section"),
        );
        Value::Object(marker)
    } else {
        payload
    }
}

fn collect_relevant_rules(
    root: &Path,
    cfg: &CodeguardConfig,
    target_lang: &str,
) -> Result<Vec<Value>> {
    let rules = AuditService::load_compiled_rules(root, cfg)?;
    Ok(rules
        .iter()
        .filter(|r| {
            target_lang == "other" || r.def.languages.iter().any(|l| l == "*" || l == target_lang)
        })
        .map(|r| {
            json!({
                "id": r.def.id,
                "severity": r.def.severity,
                "category": r.def.category,
                "message": r.def.message,
                "reuse_hint": r.def.reuse_hint
            })
        })
        .collect())
}

fn collect_matched_templates(root: &Path, cfg: &CodeguardConfig, rel_target: &str) -> Vec<Value> {
    matching_templates(rel_target, &cfg.templates)
        .into_iter()
        .map(|tpl| {
            let golden_detail = tpl.golden_file.as_deref().and_then(|gf| {
                let scanned = load_single_scanned(root, cfg, gf).ok()?;
                let outline: Vec<String> = extract_outline(&scanned)
                    .into_iter()
                    .take(30)
                    .map(|e| {
                        format!(
                            "{} {} [L{}-L{}] — {}",
                            e.kind, e.name, e.start_line, e.end_line, e.signature
                        )
                    })
                    .collect();
                let preview: String = scanned
                    .content
                    .lines()
                    .take(60)
                    .collect::<Vec<_>>()
                    .join("\n");
                Some(json!({
                    "path": scanned.rel_path,
                    "outline": outline,
                    "preview_first_60_lines": preview
                }))
            });

            json!({
                "name": tpl.name,
                "description": tpl.description,
                "severity": tpl.severity,
                "max_lines": tpl.max_lines,
                "required_patterns": tpl.required_patterns,
                "forbidden_patterns": tpl.forbidden_patterns,
                "golden_template": golden_detail
            })
        })
        .collect()
}

fn collect_arch_boundaries(rel_target: &str, cfg: &CodeguardConfig) -> Vec<Value> {
    matching_arch_rules(rel_target, &cfg.architecture)
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "severity": r.severity,
                "forbid_imports": r.forbid_imports,
                "message": r.message,
                "reuse_hint": r.reuse_hint
            })
        })
        .collect()
}

fn collect_naming_rules(
    rel_target: &str,
    target_lang: &str,
    cfg: &CodeguardConfig,
) -> (Vec<Value>, Vec<Value>) {
    let file_rules = matching_file_naming_rules(rel_target, &cfg.naming)
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "severity": r.severity,
                "pattern": r.pattern,
                "message": r.message
            })
        })
        .collect();
    let symbol_rules = matching_symbol_naming_rules(rel_target, target_lang, &cfg.naming)
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "severity": r.severity,
                "kinds": r.kinds,
                "pattern": r.pattern,
                "message": r.message
            })
        })
        .collect();
    (file_rules, symbol_rules)
}

fn collect_workspace_golden_previews(
    root: &Path,
    cfg: &CodeguardConfig,
    ws: Option<&WorkspaceConfig>,
) -> serde_json::Map<String, Value> {
    let mut golden_previews = serde_json::Map::new();
    let Some(w) = ws else {
        return golden_previews;
    };
    for (k, rel) in &w.golden_examples {
        let candidate = if w.root == "." {
            rel.clone()
        } else {
            format!("{}/{}", w.root.trim_end_matches('/'), rel)
        };
        if let Ok(scanned) = load_single_scanned(root, cfg, &candidate) {
            let snippet: String = scanned
                .content
                .lines()
                .take(35)
                .collect::<Vec<_>>()
                .join("\n");
            golden_previews.insert(
                k.clone(),
                json!({ "path": scanned.rel_path, "preview_first_35_lines": snippet }),
            );
        }
    }
    golden_previews
}

fn collect_related_symbols(
    rel_target: &str,
    ws: Option<&WorkspaceConfig>,
    session: &WorkspaceSession,
) -> Vec<Value> {
    let Some(kw) = extract_target_keyword(rel_target) else {
        return Vec::new();
    };
    let Some(idx) = session.sym_index.as_ref() else {
        return Vec::new();
    };
    let ws_name = ws.map(|w| w.name.as_str());
    idx.search(&kw, None, ws_name, 8)
        .into_iter()
        .map(|s| {
            json!({
                "name": s.name,
                "kind": s.kind,
                "file": s.file,
                "line": s.line,
                "usage_count": s.usage_count,
                "signature": s.signature
            })
        })
        .collect()
}

fn extract_target_keyword(rel_path: &str) -> Option<String> {
    let stem = Path::new(rel_path).file_stem().and_then(|s| s.to_str())?;
    let mut cleaned = stem.to_string();
    for suffix in [
        "Controller",
        "Service",
        "Repository",
        "Handler",
        "Validator",
        "View",
        "Page",
        "Component",
        "Modal",
        "Drawer",
        "Store",
        "Spec",
        "Test",
    ] {
        if let Some(stripped) = cleaned.strip_suffix(suffix)
            && stripped.len() >= 3
        {
            cleaned = stripped.to_string();
            break;
        }
    }
    if cleaned.ends_with('s') && !cleaned.ends_with("ss") && cleaned.len() >= 4 {
        cleaned.pop();
    }
    if cleaned.len() < 3 || matches!(cleaned.to_lowercase().as_str(), "index" | "main" | "app") {
        None
    } else {
        Some(cleaned)
    }
}
