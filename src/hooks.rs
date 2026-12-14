use crate::ast::analyze_file_ast;
use crate::baseline::{apply_ratchet, git_changed_files, load_baseline};
use crate::config::{is_source_file, lang_from_path, CodeguardConfig};
use crate::models::{Category, Issue, Severity};
use crate::report::{format_compact_llm_json, run_audit, AuditOptions};
use crate::scanner::{build_globset, fingerprint, load_compiled_rules, scan_single_file, ScannedFile};
use anyhow::Result;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookClient {
    Antigravity,
    Generic,
}

pub fn handle_hook(root: &Path, event: &str, file_arg: Option<&str>, deep: bool) -> Result<i32> {
    let stdin_json = read_stdin_json_if_piped();
    let client = detect_client(stdin_json.as_ref());

    // Antigravity passes workspace root via `cwd` or `workspacePaths[0]`
    let effective_root = resolve_effective_root(root, stdin_json.as_ref());
    let cfg = CodeguardConfig::load_or_detect(&effective_root)?;

    let target_file = file_arg
        .map(|s| s.to_string())
        .or_else(|| extract_file_from_hook_json(stdin_json.as_ref()));

    match event {
        "pre-edit" => handle_pre_edit(&effective_root, &cfg, client, target_file.as_deref(), stdin_json.as_ref()),
        "post-edit" => handle_post_edit(&effective_root, &cfg, client, target_file.as_deref()),
        "stop" | "pre-commit" => handle_final_gate(&effective_root, &cfg, client, event == "pre-commit", deep, stdin_json.as_ref()),
        other => {
            eprintln!("Unknown hook event: {}. Expected pre-edit | post-edit | stop | pre-commit", other);
            Ok(2)
        }
    }
}

fn detect_client(val: Option<&Value>) -> HookClient {
    if let Some(v) = val {
        if v.get("hookEventName").is_some()
            || v.get("toolCall").is_some()
            || v.get("conversationId").is_some()
        {
            return HookClient::Antigravity;
        }
    }
    HookClient::Generic
}

fn resolve_effective_root(default_root: &Path, val: Option<&Value>) -> PathBuf {
    if let Some(v) = val {
        if let Some(ws) = v
            .pointer("/workspacePaths/0")
            .or_else(|| v.get("cwd"))
            .and_then(|s| s.as_str())
        {
            let p = PathBuf::from(ws);
            if p.is_dir() {
                return p;
            }
        }
    }
    default_root.to_path_buf()
}

fn handle_pre_edit(
    root: &Path,
    cfg: &CodeguardConfig,
    client: HookClient,
    file_path: Option<&str>,
    stdin_json: Option<&Value>,
) -> Result<i32> {
    // 1. Block edits to protected governance/rule/baseline files (anti-test-gaming)
    if let Some(fp) = file_path {
        let rel = normalize_rel(root, fp);
        if let Some(protected) = build_globset(&cfg.protected_paths) {
            if protected.is_match(&rel) {
                let msg = format!(
                    "BLOCKED by CodeGuard: `{}` is a protected governance/rule/baseline file. Ask the human before modifying rules or baselines.",
                    rel
                );
                return emit_pre_edit_block(client, &msg);
            }
        }
    }

    // 2. Reject inline lint/type suppression directives before writing (only on non-excluded source files)
    if cfg.rules.enable_anti_bypass {
        let should_check_bypass = match file_path {
            Some(fp) => {
                if !is_source_file(Path::new(fp)) {
                    false
                } else {
                    let rel = normalize_rel(root, fp);
                    let mut excl = vec![
                        "**/*.spec.*".to_string(),
                        "**/*.test.*".to_string(),
                        "**/tests/**".to_string(),
                        "**/Tests/**".to_string(),
                    ];
                    excl.extend(cfg.rules.bypass_exclude_paths.clone());
                    !build_globset(&excl)
                        .map(|gs| gs.is_match(&rel))
                        .unwrap_or(false)
                }
            }
            None => false,
        };

        if should_check_bypass {
            if let Some(val) = stdin_json {
                let mut texts: Vec<&str> = Vec::new();
                for ptr in [
                    "/toolCall/args/Replacement",
                    "/toolCall/args/Content",
                    "/toolCall/args/ReplacementContent",
                    "/tool_input/new_string",
                    "/tool_input/content",
                ] {
                    if let Some(s) = val.pointer(ptr).and_then(|v| v.as_str()) {
                        texts.push(s);
                    }
                }
                // Also inspect Antigravity `edit_file` Edits array (`toolCall.args.Edits[*].Replacement`)
                if let Some(edits) = val.pointer("/toolCall/args/Edits").and_then(|v| v.as_array()) {
                    for e in edits {
                        if let Some(s) = e.get("Replacement").and_then(|v| v.as_str()) {
                            texts.push(s);
                        }
                    }
                }

                let allow_re = cfg
                    .rules
                    .bypass_allow_pattern
                    .as_deref()
                    .and_then(|p| regex::Regex::new(p).ok());

                let has_disallowed_bypass = texts.iter().any(|t| {
                    has_disallowed_bypass_line(t, allow_re.as_ref())
                });

                if has_disallowed_bypass {
                    let msg = "BLOCKED by CodeGuard: Attempting to insert an inline lint/type suppression directive. Fix the root cause instead.";
                    return emit_pre_edit_block(client, msg);
                }
            }
        }
    }

    // 2b. Reject test-gaming directives (.skip/.only/Skip=/#[ignore]) in test files before writing
    if cfg.rules.enable_anti_test_gaming {
        if let (Some(fp), Some(val)) = (file_path, stdin_json) {
            let rel = normalize_rel(root, fp);
            if is_test_path(&rel) {
                let texts = collect_hook_edit_texts(val);
                if texts.iter().any(|t| contains_test_gaming_directive(t)) {
                    let msg = "BLOCKED by CodeGuard Anti-Test-Gaming: Attempting to skip/ignore/narrow tests (`.skip`, `.only`, `Skip=`, `#[ignore]`, etc.). Fix the underlying code or test instead.";
                    return emit_pre_edit_block(client, msg);
                }
            }
        }
    }

    // 3. Pre-write Blueprint, Architecture Boundary & Naming Guard for brand-new files (`write_file`)
    if let (Some(fp), Some(val)) = (file_path, stdin_json) {
        let has_guards = !cfg.templates.is_empty()
            || !cfg.architecture.rules.is_empty()
            || !cfg.naming.is_empty();
        if has_guards {
            let abs = if Path::new(fp).is_absolute() {
                PathBuf::from(fp)
            } else {
                root.join(fp)
            };
            // Only validate full-file creations (not partial edit_file hunks)
            if !abs.exists() {
                let rel = normalize_rel(root, fp);
                let ws_name = cfg
                    .workspaces
                    .iter()
                    .find(|w| {
                        w.root == "."
                            || rel.starts_with(&format!("{}/", w.root.trim_end_matches('/')))
                    })
                    .map(|w| w.name.clone())
                    .unwrap_or_else(|| "default".into());

                // 3a. Always validate file naming rules even before inspecting content
                let mut pre_issues = crate::naming::check_file_name(&rel, &ws_name, &cfg.naming);

                // 3b. Validate content against template, architecture & AST symbol naming rules
                if is_source_file(Path::new(fp)) {
                    let proposed_content = val
                        .pointer("/toolCall/args/Content")
                        .or_else(|| val.pointer("/tool_input/content"))
                        .and_then(|v| v.as_str());

                    if let Some(content) = proposed_content {
                        let virtual_file = ScannedFile {
                            workspace: ws_name,
                            rel_path: rel.clone(),
                            lang: lang_from_path(Path::new(fp)),
                            content: content.to_string(),
                        };

                        pre_issues.extend(crate::templates::check_file_templates(
                            &virtual_file,
                            &cfg.templates,
                        ));
                        pre_issues.extend(crate::templates::check_file_architecture(
                            &virtual_file,
                            &cfg.architecture,
                        ));
                        pre_issues.extend(crate::naming::check_file_symbol_naming(
                            &virtual_file,
                            &cfg.naming,
                        ));
                    }
                }

                let blocking: Vec<_> = pre_issues
                    .iter()
                    .filter(|i| i.severity == Severity::Error)
                    .collect();

                if !blocking.is_empty() {
                    let details: Vec<String> = blocking
                        .iter()
                        .take(8)
                        .map(|i| {
                            format!(
                                "- [{}] line {}: {} {}",
                                i.rule_id,
                                i.line,
                                i.message,
                                i.reuse_hint
                                    .as_deref()
                                    .map(|h| format!("(Hint: {})", h))
                                    .unwrap_or_default()
                            )
                        })
                        .collect();
                    let msg = format!(
                        "BLOCKED by CodeGuard Pre-Write Guard: new file `{}` violates {} template/architecture/naming rule(s). Call `codeguard_context` first and fix:\n{}",
                        rel,
                        blocking.len(),
                        details.join("\n")
                    );
                    return emit_pre_edit_block(client, &msg);
                }
            }
        }
    }

    if client == HookClient::Antigravity {
        println!("{}", json!({ "decision": "allow" }));
    }
    Ok(0)
}

fn handle_post_edit(
    root: &Path,
    cfg: &CodeguardConfig,
    client: HookClient,
    file_path: Option<&str>,
) -> Result<i32> {
    let Some(fp) = file_path else {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    };
    let abs = if Path::new(fp).is_absolute() {
        Path::new(fp).to_path_buf()
    } else {
        root.join(fp)
    };
    if !abs.is_file() || !is_source_file(&abs) {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    }

    let rel = normalize_rel(root, fp);
    let content = match fs::read_to_string(&abs) {
        Ok(c) => c,
        Err(_) => {
            if client == HookClient::Antigravity {
                println!("{{}}");
            }
            return Ok(0);
        }
    };

    let Some(ws) = cfg
        .workspaces
        .iter()
        .find(|w| w.root == "." || rel.starts_with(&format!("{}/", w.root.trim_end_matches('/'))))
    else {
        // File is outside configured workspaces — skip cleanly
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    };
    let ws_name = ws.name.clone();

    let scanned = ScannedFile {
        workspace: ws_name.clone(),
        rel_path: rel.clone(),
        lang: lang_from_path(Path::new(fp)),
        content,
    };

    let rules = load_compiled_rules(root, cfg)?;
    let mut issues = scan_single_file(&scanned, &rules);

    // Template Blueprints, Tree-sitter AST Architecture Boundaries & Naming Conventions
    issues.extend(crate::templates::check_file_templates(
        &scanned,
        &cfg.templates,
    ));
    issues.extend(crate::templates::check_file_architecture(
        &scanned,
        &cfg.architecture,
    ));
    issues.extend(crate::naming::check_file_naming(&scanned, &cfg.naming));

    // Also run ultra-fast single-file Tree-sitter AST checks (hardcoded fallbacks + complexity ratchet + constants + unused imports!)
    issues.extend(crate::ast::detect_hardcoded_fallbacks(&scanned));
    issues.extend(crate::ast::check_file_complexity_issues(
        &scanned,
        &cfg.complexity,
    ));
    if cfg.constants.enabled {
        let cidx = if cfg.constants.check_known_literals {
            let ws_files = crate::scanner::collect_workspace_files(root, ws);
            crate::constants::ConstantIndex::build(&ws_files, &cfg.constants)
        } else {
            crate::constants::ConstantIndex::default()
        };
        issues.extend(crate::constants::check_file_constants(
            &scanned,
            &cidx,
            &cfg.constants,
        ));
    }
    let ast_info = analyze_file_ast(&scanned);
    for imp in &ast_info.imports {
        let count = ast_info.ident_counts.get(&imp.name).copied().unwrap_or(0);
        if count <= 1 && !ast_info.template_idents.contains(&imp.name) {
            let fp_hash = fingerprint("ast.unused-import", &rel, &imp.name);
            issues.push(Issue {
                id: format!("ast.unused-import:{}:{}", rel, imp.line),
                rule_id: "ast.unused-import".into(),
                category: Category::Deadcode,
                severity: Severity::Warning,
                workspace: ws_name.clone(),
                file: rel.clone(),
                line: imp.line,
                message: format!("Unused import `{}` (AST verified).", imp.name),
                snippet: Some(imp.snippet.clone()),
                reuse_hint: Some("Remove unused import.".into()),
                fingerprint: fp_hash,
                in_baseline: false,
            });
        }
    }

    let baseline = load_baseline(&root.join(&cfg.baseline));
    let passed = apply_ratchet(&mut issues, baseline.as_ref(), &cfg.mode);

    let actionable: Vec<_> = issues
        .iter()
        .filter(|i| !i.in_baseline || cfg.mode == "strict")
        .collect();

    if actionable.is_empty() {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    }

    let summary_lines: Vec<String> = actionable
        .iter()
        .take(10)
        .map(|i| {
            format!(
                "- [{}] `{}` line {}: {} {}",
                i.severity.to_string().to_uppercase(),
                i.rule_id,
                i.line,
                i.message,
                i.reuse_hint
                    .as_ref()
                    .map(|h| format!("(Hint: {})", h))
                    .unwrap_or_default()
            )
        })
        .collect();

    if client == HookClient::Antigravity {
        // Antigravity PostToolUse contract: exit 0 + stdout JSON. Use overwriteResult only when blocking/actionable.
        let notice = format!(
            "File `{}` was updated, BUT CodeGuard detected {} new issue(s) to fix:\n{}",
            scanned.rel_path,
            actionable.len(),
            summary_lines.join("\n")
        );
        println!("{}", json!({ "overwriteResult": notice }));
        return Ok(0);
    }

    let payload = json!({
        "hook": "post-edit",
        "file": scanned.rel_path,
        "passed": passed,
        "new_violations": actionable.iter().map(|i| json!({
            "rule": i.rule_id,
            "severity": i.severity,
            "line": i.line,
            "message": i.message,
            "reuse_hint": i.reuse_hint
        })).collect::<Vec<_>>()
    });
    eprintln!("{}", serde_json::to_string_pretty(&payload)?);

    let has_blocking = actionable
        .iter()
        .any(|i| i.severity == Severity::Error || i.category == Category::Bypass);
    Ok(if has_blocking { 2 } else { 0 })
}

fn handle_final_gate(
    root: &Path,
    cfg: &CodeguardConfig,
    client: HookClient,
    staged_only: bool,
    deep: bool,
    stdin_json: Option<&Value>,
) -> Result<i32> {
    // Antigravity Stop contract: NEVER infinite-loop if continuationActive/stop_hook_active is already true or user canceled
    if client == HookClient::Antigravity {
        if let Some(v) = stdin_json {
            let cont = v
                .get("continuationActive")
                .or_else(|| v.get("continuation_active"))
                .or_else(|| v.get("stop_hook_active"))
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            let reason = v
                .get("terminationReason")
                .or_else(|| v.get("termination_reason"))
                .and_then(|s| s.as_str())
                .unwrap_or("NO_TOOL_CALL");
            if cont || reason != "NO_TOOL_CALL" {
                println!("{{}}");
                return Ok(0);
            }
        }
    }

    let changed = git_changed_files(root, staged_only);
    if changed.is_empty() && !deep {
        if client == HookClient::Antigravity {
            println!("{{}}");
        } else {
            println!(r#"{{"passed":true,"message":"No modified source files to verify."}}"#);
        }
        return Ok(0);
    }

    let opts = AuditOptions {
        only_files: if changed.is_empty() { None } else { Some(&changed) },
        include_deep: deep,
        ..Default::default()
    };

    let (report, _) = run_audit(root, cfg, &opts)?;
    let out = format_compact_llm_json(&report, 25);

    if client == HookClient::Antigravity {
        if report.passed {
            println!("{{}}");
        } else {
            println!(
                "{}",
                json!({
                    "decision": "continue",
                    "reason": format!(
                        "CodeGuard Final Check FAILED ({} new blocking issue(s) in modified files). Fix them before completing:\n{}",
                        report.new_issues, out
                    )
                })
            );
        }
        return Ok(0);
    }

    if report.passed {
        println!("{}", out);
        Ok(0)
    } else {
        eprintln!("{}", out);
        Ok(2)
    }
}

fn emit_pre_edit_block(client: HookClient, msg: &str) -> Result<i32> {
    if client == HookClient::Antigravity {
        // Antigravity PreToolUse contract: exit 0 + stdout `{"decision": "deny", "reason": "..."}`
        println!("{}", json!({ "decision": "deny", "reason": msg }));
        Ok(0)
    } else {
        eprintln!("{}", json!({ "decision": "block", "reason": msg }));
        Ok(2)
    }
}

fn read_stdin_json_if_piped() -> Option<Value> {
    if io::stdin().is_terminal() {
        return None;
    }
    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_ok() && !buf.trim().is_empty() {
        serde_json::from_str::<Value>(&buf).ok()
    } else {
        None
    }
}

fn extract_file_from_hook_json(val: Option<&Value>) -> Option<String> {
    let v = val?;
    for ptr in [
        "/toolCall/args/Path",
        "/toolCall/args/TargetFile",
        "/toolCall/args/path",
        "/file_path",
        "/path",
        "/tool_input/file_path",
        "/tool_input/path",
        "/tool_input/Path",
        "/tool_input/TargetFile",
    ] {
        if let Some(s) = v.pointer(ptr).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn normalize_rel(root: &Path, fp: &str) -> String {
    let p = Path::new(fp);
    if p.is_absolute() {
        p.strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/")
    } else {
        fp.trim_start_matches("./").replace('\\', "/")
    }
}

fn collect_hook_edit_texts(val: &Value) -> Vec<&str> {
    let mut texts = Vec::new();
    for ptr in [
        "/toolCall/args/Replacement",
        "/toolCall/args/Content",
        "/toolCall/args/ReplacementContent",
        "/tool_input/new_string",
        "/tool_input/content",
    ] {
        if let Some(s) = val.pointer(ptr).and_then(|v| v.as_str()) {
            texts.push(s);
        }
    }
    if let Some(edits) = val.pointer("/toolCall/args/Edits").and_then(|v| v.as_array()) {
        for e in edits {
            if let Some(s) = e.get("Replacement").and_then(|v| v.as_str()) {
                texts.push(s);
            }
        }
    }
    texts
}

fn is_test_path(rel: &str) -> bool {
    let low = rel.to_lowercase();
    low.contains(".spec.")
        || low.contains(".test.")
        || low.contains("/__tests__/")
        || low.contains("/tests/")
        || low.ends_with("tests.cs")
        || low.ends_with("test.cs")
        || low.ends_with("_test.py")
        || low.ends_with("_test.go")
        || low.ends_with("_test.rs")
}

fn contains_test_gaming_directive(s: &str) -> bool {
    let Ok(re) = regex::Regex::new(
        r"(\b(it|test|describe|suite)\.(skip|only)\s*\(|\b(xit|xtest|xdescribe)\s*\(|\[(Fact|Theory)\s*\([^)]*Skip\s*=|\[Ignore(\s*\(|\])|@(pytest\.mark|unittest)\.skip\b|\bt\.Skip(f|Now)?\s*\(|#\[ignore\b|markTestSkipped\s*\()",
    ) else {
        return false;
    };
    s.lines().any(|line| {
        let t = line.trim();
        !t.starts_with("//") && !t.starts_with('#') && re.is_match(line)
    })
}

fn has_disallowed_bypass_line(text: &str, allow_re: Option<&regex::Regex>) -> bool {
    text.lines().any(|line| {
        if !contains_bypass_directive(line) {
            return false;
        }
        if let Some(re) = allow_re {
            if re.is_match(line) {
                return false;
            }
        }
        true
    })
}

fn contains_bypass_directive(s: &str) -> bool {
    let patterns = [
        "eslint-disable",
        "@ts-ignore",
        "@ts-nocheck",
        "#pragma warning disable",
        "codeguard-ignore",
    ];
    patterns.iter().any(|p| s.contains(p))
}
