use crate::error::{Result, create_dir_with_context, write_file_with_context};
use codeguard_domain::config::CodeguardConfig;
use std::env;
use std::path::Path;

fn write_rule_if_missing(
    rules_dir: &Path,
    filename: &str,
    content: &str,
    label: &str,
    actions: &mut Vec<String>,
) -> Result<()> {
    let f = rules_dir.join(filename);
    if !f.exists() {
        write_file_with_context(&f, content)?;
        actions.push(label.to_string());
    }
    Ok(())
}

fn write_starter_rules(
    root: &Path,
    cfg: &CodeguardConfig,
    presets: &[String],
    actions: &mut Vec<String>,
) -> Result<()> {
    let rules_dir = root.join(".codeguard/rules");
    create_dir_with_context(&rules_dir)?;

    let has_js_ts = cfg
        .workspaces
        .iter()
        .any(|w| matches!(w.stack.as_str(), "ts-vue" | "ts-react" | "js-ts"));
    let stack_packs: &[(&str, bool, &str, &str)] = &[
        (
            "universal-js-ts.yml",
            has_js_ts,
            UNIVERSAL_JS_TS_RULES,
            "Created .codeguard/rules/universal-js-ts.yml (generic JS/TS/Vue/React hygiene)",
        ),
        (
            "universal-dotnet.yml",
            cfg.workspaces.iter().any(|w| w.stack == "dotnet"),
            UNIVERSAL_DOTNET_RULES,
            "Created .codeguard/rules/universal-dotnet.yml (generic .NET/C# hygiene)",
        ),
        (
            "universal-python.yml",
            cfg.workspaces.iter().any(|w| w.stack == "python"),
            UNIVERSAL_PYTHON_RULES,
            "Created .codeguard/rules/universal-python.yml",
        ),
        (
            "universal-go.yml",
            cfg.workspaces.iter().any(|w| w.stack == "go"),
            UNIVERSAL_GO_RULES,
            "Created .codeguard/rules/universal-go.yml",
        ),
        (
            "universal-php.yml",
            cfg.workspaces.iter().any(|w| w.stack == "php"),
            UNIVERSAL_PHP_RULES,
            "Created .codeguard/rules/universal-php.yml",
        ),
        (
            "universal-rust.yml",
            cfg.workspaces.iter().any(|w| w.stack == "rust"),
            UNIVERSAL_RUST_RULES,
            "Created .codeguard/rules/universal-rust.yml",
        ),
    ];
    for (file, enabled, body, msg) in stack_packs {
        if *enabled {
            write_rule_if_missing(&rules_dir, file, body, msg, actions)?;
        }
    }

    write_rule_if_missing(
        &rules_dir,
        "common-hygiene.yml",
        STARTER_COMMON_RULES,
        "Created .codeguard/rules/common-hygiene.yml",
        actions,
    )?;

    if presets.iter().any(|p| p == "vi-i18n" || p == "all") {
        write_rule_if_missing(
            &rules_dir,
            "project-vi-i18n.yml",
            PRESET_VI_I18N_RULES,
            "Created .codeguard/rules/project-vi-i18n.yml (preset: vi-i18n)",
            actions,
        )?;
    }
    if presets.iter().any(|p| p == "rbac-routes" || p == "all") {
        write_rule_if_missing(
            &rules_dir,
            "project-rbac-routes.yml",
            PRESET_RBAC_ROUTES_RULES,
            "Created .codeguard/rules/project-rbac-routes.yml (preset: rbac-routes)",
            actions,
        )?;
    }
    Ok(())
}

fn build_mcp_and_agy_configs(
    root: &Path,
    bin_cmd: &str,
    hook_bin: &str,
    absolute_paths: bool,
) -> (serde_json::Value, serde_json::Value) {
    let mcp_args = if absolute_paths {
        vec![
            "serve".to_string(),
            "--root".to_string(),
            root.to_string_lossy().to_string(),
        ]
    } else {
        vec!["serve".to_string()]
    };
    let mcp_json = serde_json::json!({
        "mcpServers": {
            "codeguard": {
                "command": bin_cmd,
                "args": mcp_args
            }
        }
    });
    let agy_hooks = serde_json::json!({
        "codeguard-guardrails": {
            "PreToolUse": [{
                "matcher": "edit_file|write_file",
                "hooks": [{ "type": "command", "command": format!("{} hook pre-edit", hook_bin), "timeout": 10 }]
            }],
            "PostToolUse": [
                {
                    "matcher": "edit_file|write_file",
                    "hooks": [{ "type": "command", "command": format!("{} hook post-edit", hook_bin), "timeout": 10 }]
                },
                {
                    "matcher": "run_command",
                    "hooks": [{ "type": "command", "command": format!("{} hook post-command", hook_bin), "timeout": 15 }]
                }
            ],
            "Stop": [{
                "type": "command",
                "command": format!("{} hook stop", hook_bin),
                "timeout": 20
            }]
        }
    });
    (mcp_json, agy_hooks)
}

fn write_ide_adapters(
    root: &Path,
    bin_cmd: &str,
    hook_bin: &str,
    mcp_json: &serde_json::Value,
    agy_hooks: &serde_json::Value,
    actions: &mut Vec<String>,
) -> Result<()> {
    let adapters_dir = root.join(".codeguard/adapters");
    create_dir_with_context(&adapters_dir)?;

    write_file_with_context(
        &adapters_dir.join("mcp.json"),
        serde_json::to_string_pretty(mcp_json)?,
    )?;
    write_file_with_context(
        &adapters_dir.join("antigravity-hooks.json"),
        serde_json::to_string_pretty(agy_hooks)?,
    )?;

    let cursor_hooks = serde_json::json!({
        "version": 1,
        "hooks": {
            "afterFileEdit": [{ "command": format!("{} hook post-edit", hook_bin) }],
            "beforeShellExecution": [{ "command": format!("{} hook pre-edit", hook_bin) }],
            "afterShellExecution": [{ "command": format!("{} hook post-command", hook_bin) }]
        }
    });
    write_file_with_context(
        &adapters_dir.join("cursor-hooks.json"),
        serde_json::to_string_pretty(&cursor_hooks)?,
    )?;

    let claude_hooks = serde_json::json!({
        "hooks": {
            "PreToolUse": [{
                "matcher": "Edit|Write|MultiEdit",
                "hooks": [{ "type": "command", "command": format!("{} hook pre-edit", hook_bin) }]
            }],
            "PostToolUse": [
                {
                    "matcher": "Edit|Write|MultiEdit",
                    "hooks": [{ "type": "command", "command": format!("{} hook post-edit", hook_bin) }]
                },
                {
                    "matcher": "Bash",
                    "hooks": [{ "type": "command", "command": format!("{} hook post-command", hook_bin) }]
                }
            ],
            "Stop": [{
                "hooks": [{ "type": "command", "command": format!("{} hook stop", hook_bin) }]
            }]
        }
    });
    write_file_with_context(
        &adapters_dir.join("claude-hooks.json"),
        serde_json::to_string_pretty(&claude_hooks)?,
    )?;

    let readme = ADAPTERS_README_TEMPLATE
        .replace("{bin}", bin_cmd)
        .replace("{hook_bin}", hook_bin);
    write_file_with_context(&adapters_dir.join("README.md"), readme)?;
    actions.push("Generated IDE/CLI plug-and-play adapters in .codeguard/adapters/".to_string());
    Ok(())
}

fn write_antigravity_plugin(
    root: &Path,
    mcp_json: &serde_json::Value,
    agy_hooks: &serde_json::Value,
    actions: &mut Vec<String>,
) -> Result<()> {
    let plugin_dir = root.join(".agents/plugins/codeguard");
    let plugin_rules_dir = plugin_dir.join("rules");
    create_dir_with_context(&plugin_rules_dir)?;

    write_file_with_context(
        &plugin_dir.join("plugin.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "name": "codeguard" }))?,
    )?;
    write_file_with_context(
        &plugin_dir.join("mcp_config.json"),
        serde_json::to_string_pretty(mcp_json)?,
    )?;
    write_file_with_context(
        &plugin_dir.join("hooks.json"),
        serde_json::to_string_pretty(agy_hooks)?,
    )?;
    write_file_with_context(&plugin_rules_dir.join("AGENTS.md"), ANTIGRAVITY_PLUGIN_RULE)?;
    actions.push(
        "Installed native Antigravity plugin at .agents/plugins/codeguard/ (plugin.json + mcp_config.json + hooks.json + rules/AGENTS.md)"
            .to_string(),
    );
    Ok(())
}

fn write_executable_hook(path: &Path, content: &str) -> Result<()> {
    write_file_with_context(path, content)?;
    #[cfg(unix)]
    {
        use crate::error::InfraError;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)
            .map_err(|source| InfraError::ReadFile {
                path: path.to_path_buf(),
                source,
            })?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).map_err(|source| InfraError::WriteFile {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn write_git_pre_commit_hook(
    root: &Path,
    bin_cmd: &str,
    absolute_paths: bool,
    actions: &mut Vec<String>,
) -> Result<()> {
    let githooks_dir = root.join(".githooks");
    create_dir_with_context(&githooks_dir)?;

    let pre_commit_file = githooks_dir.join("codeguard-pre-commit.sh");
    let pre_commit_script = if absolute_paths {
        format!("#!/usr/bin/env sh\nset -e\n\"{bin_cmd}\" hook pre-commit\n")
    } else {
        "#!/usr/bin/env sh\nset -e\nexport PATH=\"$HOME/.cargo/bin:$HOME/.local/bin:$PATH\"\ncodeguard hook pre-commit\n"
            .to_string()
    };
    write_executable_hook(&pre_commit_file, &pre_commit_script)?;
    actions.push("Created .githooks/codeguard-pre-commit.sh (executable)".to_string());

    let pre_push_file = githooks_dir.join("codeguard-pre-push.sh");
    let pre_push_script = if absolute_paths {
        format!(
            "#!/usr/bin/env sh\nset -e\n\"{bin_cmd}\" audit --category deadcode,duplicate --format md\n"
        )
    } else {
        "#!/usr/bin/env sh\nset -e\nexport PATH=\"$HOME/.cargo/bin:$HOME/.local/bin:$PATH\"\ncodeguard audit --category deadcode,duplicate --format md\n"
            .to_string()
    };
    write_executable_hook(&pre_push_file, &pre_push_script)?;
    actions.push(
        "Created .githooks/codeguard-pre-push.sh (executable; runs deadcode + duplicate before push)"
            .to_string(),
    );
    Ok(())
}

pub fn write_init_artifacts(
    root: &Path,
    cfg: &CodeguardConfig,
    with_git_hook: bool,
    with_antigravity: bool,
    presets: &[String],
    absolute_paths: bool,
) -> Result<String> {
    let mut actions = Vec::new();

    let bin_cmd = if absolute_paths {
        env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "codeguard".to_string())
    } else {
        "codeguard".to_string()
    };
    let hook_bin = if bin_cmd.contains(' ') {
        format!("\"{bin_cmd}\"")
    } else {
        bin_cmd.clone()
    };

    let cfg_path = root.join(".codeguard.yml");
    if !cfg_path.exists() {
        write_file_with_context(&cfg_path, yaml_serde::to_string(cfg)?)?;
        actions.push("Created .codeguard.yml (auto-detected workspaces & stacks)".to_string());
    } else {
        actions.push("Kept existing .codeguard.yml".to_string());
    }

    write_starter_rules(root, cfg, presets, &mut actions)?;

    let (mcp_json, agy_hooks) =
        build_mcp_and_agy_configs(root, &bin_cmd, &hook_bin, absolute_paths);
    write_ide_adapters(
        root,
        &bin_cmd,
        &hook_bin,
        &mcp_json,
        &agy_hooks,
        &mut actions,
    )?;

    if with_antigravity {
        write_antigravity_plugin(root, &mcp_json, &agy_hooks, &mut actions)?;
    }
    if with_git_hook {
        write_git_pre_commit_hook(root, &bin_cmd, absolute_paths, &mut actions)?;
    }

    let mut summary = String::from("CodeGuard initialized successfully:\n");
    for a in actions {
        summary.push_str(&format!("- {a}\n"));
    }
    summary.push_str("\nDetected workspaces:\n");
    for w in &cfg.workspaces {
        summary.push_str(&format!(
            "- {} (stack: {}, root: {})\n",
            w.name, w.stack, w.root
        ));
    }
    Ok(summary)
}

const ADAPTERS_README_TEMPLATE: &str = r#"# CodeGuard Plug-and-Play Adapters (Tree-sitter AST Powered)

Binary command: `{bin}`

## 1. Antigravity (Recommended: 1-command Plugin Bundle)
Run:
```sh
{hook_bin} init --antigravity
```
*(If your GUI IDE does not inherit `~/.cargo/bin` in `PATH`, pass `--absolute-paths` for local use — do not commit machine-specific paths.)*

This installs `.agents/plugins/codeguard/` containing:
- `plugin.json` — plugin manifest (auto-discovered by Antigravity)
- `mcp_config.json` — registers all 11 CodeGuard MCP tools (including `codeguard_batch`)
- `hooks.json` — wires `PreToolUse`, `PostToolUse` (`edit_file|write_file` + `run_command`), and `Stop` hooks natively
- `rules/AGENTS.md` — compact workflow reminder

## 2. Cursor / Claude Code / VS Code / Windsurf / Codex CLI
- **MCP:** copy `.codeguard/adapters/mcp.json` into `.cursor/mcp.json` or `.mcp.json`
- **Cursor hooks:** copy `.codeguard/adapters/cursor-hooks.json` -> `.cursor/hooks.json`
- **Claude Code hooks:** merge `.codeguard/adapters/claude-hooks.json` -> `.claude/settings.json`

## 3. Universal Git Pre-Commit Hook
Add to `.githooks/pre-commit`:
```sh
{hook_bin} hook pre-commit
```

## 4. Human Visual Inspection Commands
```sh
{hook_bin} audit --format md      # Inspect full hardcode / deadcode (AST) / duplicate map
{hook_bin} baseline               # Snapshot baseline (enables Ratchet mode)
{hook_bin} check                  # Check modified files only (git diff)
{hook_bin} reuse Permission       # Search reusable symbols/components
```
"#;

const ANTIGRAVITY_PLUGIN_RULE: &str = r#"# CodeGuard Workflow (Auto-Enforced)

1. Bundle 2+ read/explore queries (`outline`, `read_symbol`, `references`, `reuse`, `context`) into ONE `codeguard_batch` call (or pipe JSONL into `codeguard batch --stdin` when filtering large results via script) instead of sequential turns.
2. On large files (>250 lines), use `codeguard_outline` then `codeguard_read_symbol` (read small files <150 lines directly).
3. Before refactoring or renaming any symbol, call `codeguard_references` with `include_enclosing_symbol: true` to get AST-verified callers & containing functions in one call.
4. Before creating new components, helpers, composables, services, enums, or constants, call `codeguard_context` (use `sections` for targeted slices; static sections auto-deduplicate per session) and `codeguard_find_reuse`.
5. Never hardcode routes, permission codes, inline user-facing strings, or insert inline lint/type suppression directives — `PreToolUse` / `PostToolUse` (`edit_file|write_file` + `run_command`) hooks catch them automatically, so skip manual `codeguard_check_file` after small edits.
6. Before finishing any code change, run `codeguard_final_verify` (`scope: 'changed'`, `deep: true` for final build/typecheck). Do not call `codeguard_audit_debt` just to verify your own diff (for repo debt inspection, `codeguard_audit_debt` defaults to compact `format: 'json'` returning summary counts + NEW issues only; pass `include_baseline: true` or `format: 'md'` only when inspecting legacy `[BASELINE]` items).
"#;

const UNIVERSAL_JS_TS_RULES: &str = r#"rules:
  - id: js.hardcoded-api-url
    severity: warning
    category: hardcode
    languages: ["ts", "js", "vue"]
    exclude_paths: ["**/*.spec.*", "**/*.test.*", "**/__tests__/**", "**/*.config.*", "**/env*"]
    pattern: '["''`]https?://(localhost|127\.0\.0\.1|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    message: "Hardcoded localhost or IP URL detected."
    reuse_hint: "Read base URL from import.meta.env / process.env or centralized API client."

  - id: js.console-debug-leftover
    severity: warning
    category: convention
    languages: ["ts", "js", "vue"]
    exclude_paths: ["**/*.spec.*", "**/*.test.*", "**/__tests__/**", "**/scripts/**"]
    pattern: '\bconsole\.(log|debug)\s*\('
    message: "Leftover console.log/console.debug statement."
    reuse_hint: "Remove debug logs or use structured logger."
"#;

const UNIVERSAL_DOTNET_RULES: &str = r#"rules:
  - id: dotnet.magic-status-comparison
    severity: warning
    category: hardcode
    languages: ["cs"]
    exclude_paths: ["**/Tests/**", "**/tests/**", "**/Migrations/**", "**/Seed/**"]
    pattern: '(Status|State|Role|Level|Scope)\s*(==|!=)\s*"[a-zA-Z0-9_\-]+"'
    message: "Magic string comparison on domain Status/State/Role/Level/Scope."
    reuse_hint: "Define and compare strongly-typed Domain Enums instead of string literals."

  - id: dotnet.console-writeline
    severity: warning
    category: convention
    languages: ["cs"]
    exclude_paths: ["**/Tests/**", "**/tests/**", "**/Program.cs"]
    pattern: '\bConsole\.Write(Line)?\s*\('
    message: "Direct Console.WriteLine in production backend code."
    reuse_hint: "Inject ILogger<T> for structured logging."
"#;

const UNIVERSAL_PYTHON_RULES: &str = r#"rules:
  - id: py.print-debug-leftover
    severity: warning
    category: convention
    languages: ["py"]
    exclude_paths: ["**/tests/**", "**/*_test.py", "**/scripts/**", "**/manage.py"]
    pattern: '^\s*print\s*\('
    message: "Leftover print() statement in production Python code."
    reuse_hint: "Use logging.getLogger(__name__) instead of print()."
"#;

const UNIVERSAL_GO_RULES: &str = r#"rules:
  - id: go.fmt-print-leftover
    severity: warning
    category: convention
    languages: ["go"]
    exclude_paths: ["**/*_test.go", "**/cmd/**"]
    pattern: '\bfmt\.Print(ln|f)?\s*\('
    message: "Direct fmt.Print in package code."
    reuse_hint: "Use slog / structured logger instead of fmt.Print."
"#;

const UNIVERSAL_PHP_RULES: &str = r#"rules:
  - id: php.debug-dump-leftover
    severity: error
    category: convention
    languages: ["php"]
    exclude_paths: ["**/tests/**"]
    pattern: '\b(dd|dump|var_dump|print_r)\s*\('
    message: "Debug dump call (dd/dump/var_dump) left in PHP code."
    reuse_hint: "Remove debug calls or use Log::debug()."
"#;

const UNIVERSAL_RUST_RULES: &str = r#"rules:
  - id: rust.dbg-macro-leftover
    severity: warning
    category: convention
    languages: ["rs"]
    exclude_paths: ["**/tests/**", "**/*_test.rs"]
    pattern: '\bdbg!\s*\('
    message: "Leftover dbg!() macro in production Rust code."
    reuse_hint: "Remove debug macro or use tracing/log macros."
"#;

const PRESET_VI_I18N_RULES: &str = r#"# Project-specific preset: Vietnamese i18n enforcement (customize exclude_paths / catalog names per project)
rules:
  - id: project.fe.hardcoded-vi-text
    severity: warning
    category: hardcode
    languages: ["ts", "vue"]
    vue_section: script
    exclude_paths: ["**/locales/**", "**/constants/**", "**/i18n/**", "**/*.spec.*", "**/*.test.*", "**/__tests__/**", "**/*.stories.*"]
    pattern: '["''][^"'']*[ăâđêôơưĂÂĐÊÔƠƯáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểễệíìỉĩịóòỏõọốồổỗộớờởỡợúùủũụứừửữựýỳỷỹỵ][^"'']*["'']'
    not_pattern: '(t\(|console\.|//|@|description:|label:|placeholder:)'
    message: "Inline Vietnamese string literal in script/logic — should come from locale/message catalog."
    reuse_hint: "Move text to locales/vi/<feature>.ts and resolve via t('...')."

  - id: project.be.hardcoded-vi-exception
    severity: error
    category: hardcode
    languages: ["cs"]
    exclude_paths: ["**/Tests/**", "**/tests/**", "**/Seed/**", "**/Migrations/**", "**/Messages/**", "**/Constants/**", "**/Catalog/**"]
    pattern: 'throw\s+new\s+\w*Exception\s*\([^)]*"[^"]*[ăâđêôơưĂÂĐÊÔƠƯáàảãạấầẩẫậắằẳẵặéèẻẽẹếềểễệíìỉĩịóòỏõọốồổỗộớờởỡợúùủũụứừửữựýỳỷỹỵ][^"]*"'
    not_pattern: 'MessageCodes\.'
    message: "Hardcoded Vietnamese error message directly inside throw Exception."
    reuse_hint: "Use MessageCodes.* + MessageCatalog lookup instead of inline Vietnamese strings."
"#;

const PRESET_RBAC_ROUTES_RULES: &str = r#"# Project-specific preset: Centralized Route Paths & Permission Codes (edit constant names per project)
rules:
  - id: project.fe.hardcoded-route-push
    severity: error
    category: hardcode
    languages: ["ts", "js", "vue"]
    exclude_paths: ["**/router/paths.ts", "**/router/routes/**", "**/*.spec.*", "**/*.test.*", "**/__tests__/**"]
    pattern: '(router\.(push|replace)\s*\(\s*["''`]/|:\s*to\s*=\s*["'']/[a-zA-Z])'
    not_pattern: '(AppPaths\.|PATHS\.)'
    message: "Hardcoded route path string detected in navigation."
    reuse_hint: "Import and use centralized route registry (e.g. AppPaths.*)."

  - id: project.fe.hardcoded-permission-code
    severity: error
    category: hardcode
    languages: ["ts", "js", "vue"]
    exclude_paths: ["**/constants/permissions*", "**/locales/**", "**/*.spec.*", "**/*.test.*", "**/__tests__/**"]
    pattern: '(can|hasPermission|requirePermission)\s*\(\s*["''][a-z0-9_]+\.[a-z0-9_]+(\.[a-z0-9_]+)?["'']'
    not_pattern: 'PermissionCodes\.'
    message: "Hardcoded raw permission code string in guard/check."
    reuse_hint: "Use PermissionCodes.* constant instead of raw string literals."

  - id: project.be.hardcoded-permission-attr
    severity: error
    category: hardcode
    languages: ["cs"]
    exclude_paths: ["**/Tests/**", "**/tests/**", "**/*Tests.cs", "**/Constants/**"]
    pattern: '\[RequirePermission\s*\(\s*"[^"]+"\s*\)'
    not_pattern: 'PermissionCodes\.'
    message: "Hardcoded string literal inside [RequirePermission(...)]."
    reuse_hint: "Use PermissionCodes.* constant class so BE and FE stay in sync."
"#;

const STARTER_COMMON_RULES: &str = r#"rules:
  - id: common.todo-fixme-hack
    severity: info
    category: convention
    languages: ["*"]
    exclude_paths: ["**/*.spec.*", "**/*.test.*", "**/tests/**"]
    pattern: '\b(HACK|XXX)\b'
    message: "Temporary HACK/XXX marker left in code."
    reuse_hint: "Resolve or link to tracked issue before merging."
"#;
