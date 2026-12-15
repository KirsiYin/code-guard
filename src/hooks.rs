use crate::formatters::{format_compact_llm_json, is_blocking_issue};
use anyhow::Result;
use codeguard_app::audit_service::{AuditService, PreEditVerdict};
use codeguard_app::governance_service::GovernanceService;
use codeguard_domain::config::CodeguardConfig;
use serde_json::{json, Value};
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
    let effective_root = resolve_effective_root(root, stdin_json.as_ref());
    let cfg = GovernanceService::load_config(&effective_root)?;

    let target_file = file_arg
        .map(|s| s.to_string())
        .or_else(|| extract_file_from_hook_json(stdin_json.as_ref()));

    match event {
        "pre-edit" => handle_pre_edit(
            &effective_root,
            &cfg,
            client,
            target_file.as_deref(),
            stdin_json.as_ref(),
        ),
        "post-edit" => handle_post_edit(&effective_root, &cfg, client, target_file.as_deref()),
        "stop" | "pre-commit" => handle_final_gate(
            &effective_root,
            &cfg,
            client,
            event == "pre-commit",
            deep,
            stdin_json.as_ref(),
        ),
        other => {
            eprintln!(
                "Unknown hook event: {other}. Expected pre-edit | post-edit | stop | pre-commit"
            );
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
    let edit_texts = stdin_json
        .map(collect_hook_edit_texts)
        .unwrap_or_default();
    let proposed_new_content = stdin_json.and_then(|val| {
        val.pointer("/toolCall/args/Content")
            .or_else(|| val.pointer("/tool_input/content"))
            .and_then(|v| v.as_str())
    });

    match AuditService::validate_pre_edit(
        root,
        cfg,
        file_path,
        &edit_texts,
        proposed_new_content,
    ) {
        PreEditVerdict::Deny(msg) => emit_pre_edit_block(client, &msg),
        PreEditVerdict::Allow => {
            if client == HookClient::Antigravity {
                println!("{}", json!({ "decision": "allow" }));
            }
            Ok(0)
        }
    }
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

    let Ok(res) = AuditService::check_single_file(root, cfg, None, fp, false, true) else {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    };
    if res.skipped_non_source {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    }

    let actionable: Vec<_> = res
        .issues
        .iter()
        .filter(|i| !i.in_baseline || res.mode == "strict")
        .collect();

    if actionable.is_empty() {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    }

    const MAX_HOOK_LINES: usize = 30;

    let raw_lines: Vec<String> = actionable
        .iter()
        .map(|i| {
            format!(
                "- [{}] `{}` line {}: {} {}",
                i.severity.to_string().to_uppercase(),
                i.rule_id,
                i.line,
                i.message,
                i.reuse_hint
                    .as_ref()
                    .map(|h| format!("(Fix: {h})"))
                    .unwrap_or_default()
            )
        })
        .collect();
    let shown = raw_lines.iter().take(MAX_HOOK_LINES).cloned().collect::<Vec<_>>();
    let overflow = if raw_lines.len() > MAX_HOOK_LINES {
        format!("\n... and {} more violation(s)", raw_lines.len() - MAX_HOOK_LINES)
    } else {
        String::new()
    };

    if client == HookClient::Antigravity {
        let notice = format!(
            "File `{}` failed CodeGuard ({} new issue(s)). Fix the code (no disable comments); each item names the fix:\n{}{}",
            res.file,
            actionable.len(),
            shown.join("\n"),
            overflow
        );
        println!("{}", json!({ "overwriteResult": notice }));
        return Ok(0);
    }

    let payload = json!({
        "hook": "post-edit",
        "file": res.file,
        "passed": res.passed,
        "instruction": "Fix the code (no disable comments); follow each reuse_hint.",
        "total_new_violations": actionable.len(),
        "new_violations": actionable.iter().take(MAX_HOOK_LINES).map(|i| json!({
            "rule": i.rule_id,
            "severity": i.severity,
            "line": i.line,
            "message": i.message,
            "reuse_hint": i.reuse_hint
        })).collect::<Vec<_>>()
    });
    eprintln!("{}", serde_json::to_string_pretty(&payload)?);

    let has_blocking = actionable.iter().any(|i| is_blocking_issue(i));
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

    let Some(report) = AuditService::check_changed(root, cfg, staged_only, deep)? else {
        if client == HookClient::Antigravity {
            println!("{{}}");
        } else {
            println!(r#"{{"passed":true,"message":"No modified source files to verify."}}"#);
        }
        return Ok(0);
    };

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
        println!("{out}");
        Ok(0)
    } else {
        eprintln!("{out}");
        Ok(2)
    }
}

fn emit_pre_edit_block(client: HookClient, msg: &str) -> Result<i32> {
    if client == HookClient::Antigravity {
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
