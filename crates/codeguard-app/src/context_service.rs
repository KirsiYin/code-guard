use crate::audit_service::AuditService;
use crate::session_cache::WorkspaceSession;
use anyhow::Result;
use codeguard_domain::config::{lang_from_path, CodeguardConfig, WorkspaceConfig};
use codeguard_domain::util::normalize_rel_path;
use codeguard_engines::ast::extract_outline;
use codeguard_engines::naming::{matching_file_naming_rules, matching_symbol_naming_rules};
use codeguard_engines::templates::{matching_arch_rules, matching_templates};
use codeguard_infra::source_loader::load_single_scanned;
use codeguard_infra::tool_config_loader::{apply_tool_policy, load_workspace_tool_policy_cached};
use serde_json::{json, Value};
use std::path::Path;

pub struct ContextService;

impl ContextService {
    pub fn build_context(
        root: &Path,
        cfg: &CodeguardConfig,
        session: &mut WorkspaceSession,
        target_path: &str,
    ) -> Result<Value> {
        let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let rel_target = normalize_rel_path(&canon_root, target_path);

        let ws = cfg
            .workspaces
            .iter()
            .find(|w| w.root != "." && rel_target.starts_with(&w.root))
            .or_else(|| cfg.workspaces.first());

        let target_lang = lang_from_path(Path::new(&rel_target));
        let relevant_rules = collect_relevant_rules(root, cfg, target_lang)?;
        let template_guides = collect_matched_templates(root, cfg, &rel_target);
        let arch_boundaries = collect_arch_boundaries(&rel_target, cfg);
        let (naming_file_rules, naming_symbol_rules) =
            collect_naming_rules(&rel_target, target_lang, cfg);
        let golden_previews = collect_workspace_golden_previews(root, cfg, ws);

        session.ensure_fresh(root, cfg);
        let related_symbols = collect_related_symbols(&rel_target, ws, session);
        let nearby_constants: Vec<Value> = match (ws, session.const_index.as_ref()) {
            (Some(w), Some(cidx)) => cidx.nearby_constant_groups(&w.name, &rel_target, 8),
            _ => Vec::new(),
        };
        let tool_policy = ws
            .filter(|_| !cfg.inherit_tool_configs.eq_ignore_ascii_case("off"))
            .map(|w| load_workspace_tool_policy_cached(root, w))
            .unwrap_or_default();
        let (eff_cfg, _) = apply_tool_policy(cfg, &tool_policy);

        Ok(json!({
            "mode": cfg.mode,
            "inherit_tool_configs": cfg.inherit_tool_configs,
            "inherited_tool_sources": tool_policy.sources,
            "target": rel_target,
            "workspace": ws,
            "matched_templates": template_guides,
            "architecture_boundaries": arch_boundaries,
            "naming_rules": {
                "file_rules": naming_file_rules,
                "symbol_rules": naming_symbol_rules
            },
            "complexity_limits": eff_cfg.complexity,
            "constants_policy": cfg.constants,
            "indexed_constants_count": session.const_index.as_ref().map(|c| c.total_defs).unwrap_or(0),
            "nearby_constant_classes": nearby_constants,
            "related_reusable_symbols": related_symbols,
            "active_rules": relevant_rules,
            "golden_examples": golden_previews,
            "workflow_reminder": "1) Follow matched_templates, architecture_boundaries, and naming_rules strictly (enforced automatically by PreToolUse/PostToolUse hooks). 2) Reuse related_reusable_symbols or call codeguard_find_reuse before creating new helpers/components. 3) Call codeguard_final_verify before finishing."
        }))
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
            target_lang == "other"
                || r.def
                    .languages
                    .iter()
                    .any(|l| l == "*" || l == target_lang)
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
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())?;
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
        if let Some(stripped) = cleaned.strip_suffix(suffix) {
            if stripped.len() >= 3 {
                cleaned = stripped.to_string();
                break;
            }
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
