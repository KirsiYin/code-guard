use crate::config::{CodeguardConfig, WorkspaceConfig};
use crate::models::{Category, Issue, Severity};
use crate::scanner::{fingerprint, truncate_str};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCheckResult {
    pub workspace: String,
    pub command: String,
    pub passed: bool,
    pub duration_ms: u128,
    pub error_lines: Vec<String>,
}

pub fn run_deep_checks(
    root: &Path,
    cfg: &CodeguardConfig,
    workspace_filter: Option<&str>,
) -> (Vec<DeepCheckResult>, Vec<Issue>) {
    let targets: Vec<&WorkspaceConfig> = cfg
        .workspaces
        .iter()
        .filter(|w| match workspace_filter {
            Some(f) if !f.is_empty() && f != "all" => w.name.eq_ignore_ascii_case(f),
            _ => true,
        })
        .collect();

    let results: Vec<DeepCheckResult> = targets
        .par_iter()
        .flat_map(|ws| run_workspace_deep_checks(root, ws))
        .collect();

    let mut issues = Vec::new();
    for r in &results {
        if !r.passed {
            let summary = if r.error_lines.is_empty() {
                format!("Command `{}` failed.", r.command)
            } else {
                r.error_lines.join(" | ")
            };
            let fp = fingerprint("adapter.deep-check", &r.workspace, &r.command);
            issues.push(Issue {
                id: format!("adapter.deep-check:{}:1", r.workspace),
                rule_id: "adapter.deep-check".into(),
                category: Category::Build,
                severity: Severity::Error,
                workspace: r.workspace.clone(),
                file: r.workspace.clone(),
                line: 1,
                message: format!("[{}] {}", r.command, truncate_str(&summary, 280)),
                snippet: r.error_lines.first().cloned(),
                reuse_hint: Some("Fix compiler / type / stack lint errors before finishing.".into()),
                fingerprint: fp,
                in_baseline: false,
            });
        }
    }

    (results, issues)
}

fn run_workspace_deep_checks(root: &Path, ws: &WorkspaceConfig) -> Vec<DeepCheckResult> {
    let ws_dir = if ws.root == "." {
        root.to_path_buf()
    } else {
        root.join(&ws.root)
    };
    if !ws_dir.exists() {
        return Vec::new();
    }

    let mut cmds: Vec<String> = Vec::new();

    if !ws.extra_checks.is_empty() {
        cmds.extend(ws.extra_checks.clone());
    } else {
        match ws.stack.as_str() {
            "ts-vue" | "ts-react" | "js-ts" => {
                cmds.push("npm run lint".into());
            }
            "dotnet" => {
                if let Some(ref sln) = ws.solution {
                    if is_safe_solution_name(sln) {
                        cmds.push(format!("dotnet build \"{}\" --nologo -v q", sln));
                    } else {
                        cmds.push("dotnet build --nologo -v q".into());
                    }
                } else {
                    cmds.push("dotnet build --nologo -v q".into());
                }
            }
            "python" => {
                cmds.push("ruff check .".into());
            }
            "go" => {
                cmds.push("go vet ./...".into());
            }
            "php" => {
                cmds.push("vendor/bin/phpstan analyse --no-progress".into());
            }
            "rust" => {
                cmds.push("cargo check --quiet".into());
            }
            _ => {}
        }
    }

    // For dotnet, always include dotnet build if extra_checks didn't already include it
    if ws.stack == "dotnet" && !cmds.iter().any(|c| c.contains("dotnet build")) {
        if let Some(ref sln) = ws.solution {
            if is_safe_solution_name(sln) {
                cmds.push(format!("dotnet build \"{}\" --nologo -v q", sln));
            } else {
                cmds.push("dotnet build --nologo -v q".into());
            }
        } else {
            cmds.push("dotnet build --nologo -v q".into());
        }
    }

    cmds.into_iter()
        .map(|cmd| exec_shell(&ws_dir, &ws.name, &cmd))
        .collect()
}

fn is_safe_solution_name(sln: &str) -> bool {
    !sln.is_empty()
        && sln
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '\\' | ' '))
}

fn exec_shell(dir: &Path, workspace: &str, cmd: &str) -> DeepCheckResult {
    let start = Instant::now();
    #[cfg(target_os = "windows")]
    let output = Command::new("cmd")
        .args(["/C", cmd])
        .current_dir(dir)
        .output();
    #[cfg(not(target_os = "windows"))]
    let output = Command::new("sh")
        .args(["-c", cmd])
        .current_dir(dir)
        .output();

    let duration_ms = start.elapsed().as_millis();
    match output {
        Ok(out) => {
            let passed = out.status.success();
            let mut error_lines = Vec::new();
            if !passed {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                for line in combined.lines() {
                    let t = line.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let tl = t.to_lowercase();
                    if tl.contains("error")
                        || tl.contains("fail")
                        || tl.contains("ts2")
                        || tl.contains("cs0")
                        || tl.contains("cs1")
                        || tl.contains("✗")
                        || tl.contains("✖")
                    {
                        error_lines.push(truncate_str(t, 160));
                        if error_lines.len() >= 15 {
                            break;
                        }
                    }
                }
                if error_lines.is_empty() {
                    for line in combined.lines().rev().take(8) {
                        let t = line.trim();
                        if !t.is_empty() {
                            error_lines.push(truncate_str(t, 160));
                        }
                    }
                    error_lines.reverse();
                }
            }
            DeepCheckResult {
                workspace: workspace.to_string(),
                command: cmd.to_string(),
                passed,
                duration_ms,
                error_lines,
            }
        }
        Err(e) => DeepCheckResult {
            workspace: workspace.to_string(),
            command: cmd.to_string(),
            passed: false,
            duration_ms,
            error_lines: vec![format!("Failed to execute command: {}", e)],
        },
    }
}
