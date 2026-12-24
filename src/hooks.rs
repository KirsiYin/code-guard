use crate::formatters::{format_compact_llm_json, is_blocking_issue};
use anyhow::Result;
use codeguard_app::audit_service::{AuditService, PreEditVerdict};
use codeguard_app::governance_service::GovernanceService;
use codeguard_domain::config::CodeguardConfig;
use serde_json::{Value, json};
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

    // Zero-overhead fast path for `post-command`: bail BEFORE loading `.codeguard.yml` or spinning up
    // Rayon threads whenever the shell command failed (preserve original error) or is strictly read-only.
    if event == "post-command" && should_skip_post_command(client, stdin_json.as_ref()) {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    }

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
        "post-command" => handle_post_command(&effective_root, &cfg, client),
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
                "Unknown hook event: {other}. Expected pre-edit | post-edit | post-command | stop | pre-commit"
            );
            Ok(2)
        }
    }
}

fn detect_client(val: Option<&Value>) -> HookClient {
    if let Some(v) = val
        && (v.get("hookEventName").is_some()
            || v.get("toolCall").is_some()
            || v.get("conversationId").is_some())
    {
        return HookClient::Antigravity;
    }
    HookClient::Generic
}

fn resolve_effective_root(default_root: &Path, val: Option<&Value>) -> PathBuf {
    if let Some(v) = val
        && let Some(ws) = v
            .pointer("/workspacePaths/0")
            .or_else(|| v.get("cwd"))
            .and_then(|s| s.as_str())
    {
        let p = PathBuf::from(ws);
        if p.is_dir() {
            return p;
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
    let edit_texts = stdin_json.map(collect_hook_edit_texts).unwrap_or_default();
    let proposed_new_content = stdin_json.and_then(|val| {
        val.pointer("/toolCall/args/Content")
            .or_else(|| val.pointer("/tool_input/content"))
            .and_then(|v| v.as_str())
    });

    match AuditService::validate_pre_edit(root, cfg, file_path, &edit_texts, proposed_new_content) {
        PreEditVerdict::Deny(msg) => emit_pre_edit_block(client, &msg),
        PreEditVerdict::Allow => {
            if client == HookClient::Antigravity {
                println!("{}", json!({ "decision": "allow" }));
            }
            Ok(0)
        }
    }
}

fn noop_hook_ok(client: HookClient) -> Result<i32> {
    if client == HookClient::Antigravity {
        println!("{{}}");
    }
    Ok(0)
}

fn format_post_edit_notice(
    file: &str,
    actionable: &[&codeguard_domain::models::Issue],
    max_lines: usize,
) -> String {
    let shown: Vec<String> = actionable
        .iter()
        .take(max_lines)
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
    let overflow = if actionable.len() > max_lines {
        format!(
            "\n... and {} more violation(s)",
            actionable.len() - max_lines
        )
    } else {
        String::new()
    };
    format!(
        "File `{file}` failed CodeGuard ({} new issue(s)). Fix the code (no disable comments); each item names the fix:\n{}{overflow}",
        actionable.len(),
        shown.join("\n"),
    )
}

fn handle_post_edit(
    root: &Path,
    cfg: &CodeguardConfig,
    client: HookClient,
    file_path: Option<&str>,
) -> Result<i32> {
    let Some(fp) = file_path else {
        return noop_hook_ok(client);
    };
    let Ok(res) = AuditService::check_single_file_fast(root, cfg, fp, false, true) else {
        return noop_hook_ok(client);
    };
    if res.skipped_non_source {
        return noop_hook_ok(client);
    }

    let actionable: Vec<_> = res
        .issues
        .iter()
        .filter(|i| !i.in_baseline || res.mode == "strict")
        .collect();
    if actionable.is_empty() {
        return noop_hook_ok(client);
    }

    const MAX_HOOK_LINES: usize = 30;
    if client == HookClient::Antigravity {
        let notice = format_post_edit_notice(&res.file, &actionable, MAX_HOOK_LINES);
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
    eprintln!("{}", serde_json::to_string(&payload)?);

    let has_blocking = actionable.iter().any(|i| is_blocking_issue(i));
    Ok(if has_blocking { 2 } else { 0 })
}

fn should_skip_post_command(client: HookClient, stdin_json: Option<&Value>) -> bool {
    // Preserve original command errors in Antigravity rather than overwriting them.
    if client == HookClient::Antigravity
        && stdin_json
            .and_then(|v| v.get("error"))
            .and_then(|e| e.as_str())
            .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    extract_command_from_hook_json(stdin_json).is_some_and(is_readonly_shell_command)
}

fn handle_post_command(root: &Path, cfg: &CodeguardConfig, client: HookClient) -> Result<i32> {
    const MAX_FILES_PER_POST_CMD: usize = 50;
    const MAX_HOOK_LINES: usize = 30;
    const POST_CMD_RECENCY_SECS: u64 = 15;

    let res = AuditService::check_changed_fast_with_age(
        root,
        cfg,
        MAX_FILES_PER_POST_CMD,
        Some(POST_CMD_RECENCY_SECS),
    )?;
    if res.actionable_issues.is_empty() {
        if client == HookClient::Antigravity {
            println!("{{}}");
        }
        return Ok(0);
    }

    if client == HookClient::Antigravity {
        return emit_antigravity_post_command(&res, MAX_HOOK_LINES);
    }

    let payload = json!({
        "hook": "post-command",
        "checked_files": res.checked_files,
        "failed_files": res.failed_files,
        "passed": !res.has_blocking,
        "instruction": "Fix the code modified by your shell command (no disable comments); follow each reuse_hint.",
        "total_new_violations": res.actionable_issues.len(),
        "new_violations": res.actionable_issues.iter().take(MAX_HOOK_LINES).map(|i| json!({
            "file": i.file,
            "rule": i.rule_id,
            "severity": i.severity,
            "line": i.line,
            "message": i.message,
            "reuse_hint": i.reuse_hint
        })).collect::<Vec<_>>()
    });
    eprintln!("{}", serde_json::to_string(&payload)?);

    Ok(if res.has_blocking { 2 } else { 0 })
}

fn emit_antigravity_post_command(
    res: &codeguard_app::audit_service::ChangedFastCheckResult,
    max_lines: usize,
) -> Result<i32> {
    // Only overwrite Antigravity command output when blocking issues exist so minor warnings
    // never clobber stdout. (Recency was already filtered before AST parsing.)
    let blocking: Vec<_> = res
        .actionable_issues
        .iter()
        .filter(|i| is_blocking_issue(i))
        .collect();
    if blocking.is_empty() {
        println!("{{}}");
        return Ok(0);
    }
    let lines: Vec<String> = blocking
        .iter()
        .take(max_lines)
        .map(|i| {
            format!(
                "- [{}] `{}` `{}:{}`: {} {}",
                i.severity.to_string().to_uppercase(),
                i.rule_id,
                i.file,
                i.line,
                i.message,
                i.reuse_hint
                    .as_ref()
                    .map(|h| format!("(Fix: {h})"))
                    .unwrap_or_default()
            )
        })
        .collect();
    let overflow = if blocking.len() > max_lines {
        format!(
            "\n... and {} more blocking violation(s)",
            blocking.len() - max_lines
        )
    } else {
        String::new()
    };
    let notice = format!(
        "Command modified {} file(s) with {} blocking CodeGuard issue(s). Fix the code (no disable comments):\n{}{}",
        res.failed_files.len(),
        blocking.len(),
        lines.join("\n"),
        overflow
    );
    println!("{}", json!({ "overwriteResult": notice }));
    Ok(0)
}

fn extract_command_from_hook_json(val: Option<&Value>) -> Option<&str> {
    let v = val?;
    for ptr in [
        "/toolCall/args/CommandLine",
        "/toolCall/args/command",
        "/tool_input/command",
        "/command",
    ] {
        if let Some(s) = v.pointer(ptr).and_then(|x| x.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

fn is_readonly_shell_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Reject multiline commands, redirections, backgrounding/chaining (`&`, `&&`, `||`, `;`),
    // subshells, and xargs outright.
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    for write_marker in [">", "&", "||", ";", "$(", "`", "xargs"] {
        if trimmed.contains(write_marker) {
            return false;
        }
    }

    // For piped commands, require the source segment to be read-only AND every downstream sink
    // to be a strictly read-only filter (blocks `echo ... | python3 -`, `cat a | sh`, `ls |tee`, `sort -o`).
    let mut segments = trimmed.split('|');
    let Some(first_seg) = segments.next() else {
        return false;
    };
    if !is_readonly_single_segment(first_seg) {
        return false;
    }
    for sink in segments {
        let sink_tokens: Vec<&str> = sink.split_whitespace().collect();
        let sink_bin = sink_tokens.first().copied().unwrap_or("");
        if sink_bin == "sort"
            && sink_tokens
                .iter()
                .any(|t| *t == "-o" || t.starts_with("-o") || t.starts_with("--output"))
        {
            return false;
        }
        if !matches!(
            sink_bin,
            "head"
                | "tail"
                | "wc"
                | "grep"
                | "rg"
                | "sort"
                | "uniq"
                | "cut"
                | "tr"
                | "jq"
                | "less"
                | "cat"
        ) {
            return false;
        }
    }
    true
}

fn is_readonly_single_segment(seg: &str) -> bool {
    let tokens: Vec<&str> = seg.split_whitespace().collect();
    let Some(&first) = tokens.first() else {
        return false;
    };
    let second = tokens.get(1).copied().unwrap_or("");

    match first {
        "ls" | "ll" | "pwd" | "cat" | "head" | "tail" | "less" | "rg" | "grep" | "tree" | "wc"
        | "which" | "printenv" | "echo" | "printf" | "stat" | "file" | "ps" | "uname"
        | "whoami" | "date" | "du" | "df" | "codeguard" | "pytest" => true,
        "find" => !tokens.iter().any(|t| {
            matches!(
                *t,
                "-exec"
                    | "-execdir"
                    | "-ok"
                    | "-okdir"
                    | "-delete"
                    | "-fprint"
                    | "-fls"
                    | "-fprintf"
            )
        }),
        "fd" => !tokens
            .iter()
            .any(|t| matches!(*t, "-x" | "-X" | "--exec" | "--exec-batch")),
        "git" => matches!(
            second,
            "status"
                | "diff"
                | "log"
                | "show"
                | "branch"
                | "rev-parse"
                | "ls-files"
                | "grep"
                | "add"
        ),
        "cargo" => matches!(
            second,
            "test" | "clippy" | "check" | "build" | "metadata" | "tree"
        ),
        "docker" => matches!(
            second,
            "ps" | "logs" | "images" | "inspect" | "info" | "version"
        ),
        "kubectl" => matches!(second, "get" | "describe" | "logs" | "version" | "config"),
        "npm" | "pnpm" | "yarn" => match second {
            "test" | "ls" | "list" => true,
            "run" => {
                let script = tokens.get(2).copied().unwrap_or("");
                matches!(
                    script,
                    "test" | "lint" | "check" | "typecheck" | "type-check"
                )
            }
            _ => false,
        },
        "go" => matches!(second, "test" | "vet" | "list" | "build"),
        "dotnet" => matches!(second, "test" | "build" | "list"),
        _ => false,
    }
}

fn handle_final_gate(
    root: &Path,
    cfg: &CodeguardConfig,
    client: HookClient,
    staged_only: bool,
    deep: bool,
    stdin_json: Option<&Value>,
) -> Result<i32> {
    if client == HookClient::Antigravity
        && let Some(v) = stdin_json
    {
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

    let report_opt = if staged_only {
        AuditService::check_changed(root, cfg, true, deep)?
    } else {
        AuditService::check_changed_stop(root, cfg, deep)?
    };
    let Some(report) = report_opt else {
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
        if let Some(s) = v.pointer(ptr).and_then(|x| x.as_str())
            && !s.is_empty()
        {
            return Some(s.to_string());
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
    if let Some(edits) = val
        .pointer("/toolCall/args/Edits")
        .and_then(|v| v.as_array())
    {
        for e in edits {
            if let Some(s) = e.get("Replacement").and_then(|v| v.as_str()) {
                texts.push(s);
            }
        }
    }
    texts
}
