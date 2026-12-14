use crate::config::CodeguardConfig;
use anyhow::Result;
use std::env;
use std::fs;
use std::path::Path;

pub fn run_init(
    root: &Path,
    with_git_hook: bool,
    with_antigravity: bool,
    presets: &[String],
    absolute_paths: bool,
) -> Result<String> {
    let mut actions = Vec::new();
    let cfg = CodeguardConfig::auto_detect(root);

    let bin_cmd = if absolute_paths {
        env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "codeguard".to_string())
    } else {
        "codeguard".to_string()
    };

    // Quote binary path in shell hook commands if it contains spaces
    let hook_bin = if bin_cmd.contains(' ') {
        format!("\"{}\"", bin_cmd)
    } else {
        bin_cmd.clone()
    };

    // 1. Write .codeguard.yml if missing
    let cfg_path = root.join(".codeguard.yml");
    if !cfg_path.exists() {
        let yaml = serde_yaml::to_string(&cfg)?;
        fs::write(&cfg_path, yaml)?;
        actions.push("Created .codeguard.yml (auto-detected workspaces & stacks)".to_string());
    } else {
        actions.push("Kept existing .codeguard.yml".to_string());
    }

    // 2. Write UNIVERSAL starter rule packs (100% generic across projects/teams)
    let rules_dir = root.join(".codeguard/rules");
    fs::create_dir_all(&rules_dir)?;

    let has_js_ts = cfg
        .workspaces
        .iter()
        .any(|w| matches!(w.stack.as_str(), "ts-vue" | "ts-react" | "js-ts"));
    let has_dotnet = cfg.workspaces.iter().any(|w| w.stack == "dotnet");
    let has_python = cfg.workspaces.iter().any(|w| w.stack == "python");
    let has_go = cfg.workspaces.iter().any(|w| w.stack == "go");
    let has_php = cfg.workspaces.iter().any(|w| w.stack == "php");
    let has_rust = cfg.workspaces.iter().any(|w| w.stack == "rust");

    if has_js_ts {
        let f = rules_dir.join("universal-js-ts.yml");
        if !f.exists() {
            fs::write(&f, UNIVERSAL_JS_TS_RULES)?;
            actions.push("Created .codeguard/rules/universal-js-ts.yml (generic JS/TS/Vue/React hygiene)".to_string());
        }
    }
    if has_dotnet {
        let f = rules_dir.join("universal-dotnet.yml");
        if !f.exists() {
            fs::write(&f, UNIVERSAL_DOTNET_RULES)?;
            actions.push("Created .codeguard/rules/universal-dotnet.yml (generic .NET/C# hygiene)".to_string());
        }
    }
    if has_python {
        let f = rules_dir.join("universal-python.yml");
        if !f.exists() {
            fs::write(&f, UNIVERSAL_PYTHON_RULES)?;
            actions.push("Created .codeguard/rules/universal-python.yml".to_string());
        }
    }
    if has_go {
        let f = rules_dir.join("universal-go.yml");
        if !f.exists() {
            fs::write(&f, UNIVERSAL_GO_RULES)?;
            actions.push("Created .codeguard/rules/universal-go.yml".to_string());
        }
    }
    if has_php {
        let f = rules_dir.join("universal-php.yml");
        if !f.exists() {
            fs::write(&f, UNIVERSAL_PHP_RULES)?;
            actions.push("Created .codeguard/rules/universal-php.yml".to_string());
        }
    }
    if has_rust {
        let f = rules_dir.join("universal-rust.yml");
        if !f.exists() {
            fs::write(&f, UNIVERSAL_RUST_RULES)?;
            actions.push("Created .codeguard/rules/universal-rust.yml".to_string());
        }
    }

    let common_rules = rules_dir.join("common-hygiene.yml");
    if !common_rules.exists() {
        fs::write(&common_rules, STARTER_COMMON_RULES)?;
        actions.push("Created .codeguard/rules/common-hygiene.yml".to_string());
    }

    // Optional project/team presets (opt-in via `--preset vi-i18n`, `--preset rbac-routes`, `--preset all`)
    let want_vi = presets.iter().any(|p| p == "vi-i18n" || p == "all");
    let want_rbac = presets.iter().any(|p| p == "rbac-routes" || p == "all");

    if want_vi {
        let f = rules_dir.join("project-vi-i18n.yml");
        if !f.exists() {
            fs::write(&f, PRESET_VI_I18N_RULES)?;
            actions.push("Created .codeguard/rules/project-vi-i18n.yml (preset: vi-i18n)".to_string());
        }
    }
    if want_rbac {
        let f = rules_dir.join("project-rbac-routes.yml");
        if !f.exists() {
            fs::write(&f, PRESET_RBAC_ROUTES_RULES)?;
            actions.push("Created .codeguard/rules/project-rbac-routes.yml (preset: rbac-routes)".to_string());
        }
    }

    // 3. Generate Plug-and-Play IDE/CLI Adapter configs under .codeguard/adapters/
    let adapters_dir = root.join(".codeguard/adapters");
    fs::create_dir_all(&adapters_dir)?;

    // Universal MCP config (works with Antigravity mcp_config.json, Cursor, Claude Code, VS Code, Windsurf, Codex CLI)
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
    fs::write(
        adapters_dir.join("mcp.json"),
        serde_json::to_string_pretty(&mcp_json)?,
    )?;

    // Antigravity native hooks.json (spec-compliant: PreToolUse / PostToolUse / Stop)
    let agy_hooks = serde_json::json!({
        "codeguard-guardrails": {
            "PreToolUse": [
                {
                    "matcher": "edit_file|write_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{} hook pre-edit", hook_bin),
                            "timeout": 10
                        }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "edit_file|write_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": format!("{} hook post-edit", hook_bin),
                            "timeout": 10
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": format!("{} hook stop", hook_bin),
                    "timeout": 20
                }
            ]
        }
    });
    fs::write(
        adapters_dir.join("antigravity-hooks.json"),
        serde_json::to_string_pretty(&agy_hooks)?,
    )?;

    // Cursor native hooks adapter
    let cursor_hooks = serde_json::json!({
        "version": 1,
        "hooks": {
            "afterFileEdit": [
                { "command": format!("{} hook post-edit", hook_bin) }
            ],
            "beforeShellExecution": [
                { "command": format!("{} hook pre-edit", hook_bin) }
            ]
        }
    });
    fs::write(
        adapters_dir.join("cursor-hooks.json"),
        serde_json::to_string_pretty(&cursor_hooks)?,
    )?;

    // Claude Code native hooks adapter
    let claude_hooks = serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Edit|Write|MultiEdit",
                    "hooks": [
                        { "type": "command", "command": format!("{} hook pre-edit", hook_bin) }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "Edit|Write|MultiEdit",
                    "hooks": [
                        { "type": "command", "command": format!("{} hook post-edit", hook_bin) }
                    ]
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        { "type": "command", "command": format!("{} hook stop", hook_bin) }
                    ]
                }
            ]
        }
    });
    fs::write(
        adapters_dir.join("claude-hooks.json"),
        serde_json::to_string_pretty(&claude_hooks)?,
    )?;

    // 4. Native Antigravity Plugin bundle (.agents/plugins/codeguard/)
    if with_antigravity {
        let plugin_dir = root.join(".agents/plugins/codeguard");
        let plugin_rules_dir = plugin_dir.join("rules");
        fs::create_dir_all(&plugin_rules_dir)?;

        let plugin_manifest = serde_json::json!({
            "name": "codeguard"
        });
        fs::write(
            plugin_dir.join("plugin.json"),
            serde_json::to_string_pretty(&plugin_manifest)?,
        )?;
        fs::write(
            plugin_dir.join("mcp_config.json"),
            serde_json::to_string_pretty(&mcp_json)?,
        )?;
        fs::write(
            plugin_dir.join("hooks.json"),
            serde_json::to_string_pretty(&agy_hooks)?,
        )?;
        fs::write(
            plugin_rules_dir.join("AGENTS.md"),
            ANTIGRAVITY_PLUGIN_RULE,
        )?;
        actions.push(
            "Installed native Antigravity plugin at .agents/plugins/codeguard/ (plugin.json + mcp_config.json + hooks.json + rules/AGENTS.md)".to_string(),
        );
    }

    let readme = format!(
        r#"# CodeGuard Plug-and-Play Adapters (Tree-sitter AST Powered)

Binary command: `{bin}`

## 1. Antigravity (Recommended: 1-command Plugin Bundle)
Run:
```sh
{hook_bin} init --antigravity
```
*(If your GUI IDE does not inherit `~/.cargo/bin` in `PATH`, pass `--absolute-paths` for local use — do not commit machine-specific paths.)*

This installs `.agents/plugins/codeguard/` containing:
- `plugin.json` — plugin manifest (auto-discovered by Antigravity)
- `mcp_config.json` — registers all 10 CodeGuard MCP tools
- `hooks.json` — wires `PreToolUse`, `PostToolUse`, and `Stop` hooks natively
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
"#,
        bin = bin_cmd,
        hook_bin = hook_bin
    );
    fs::write(adapters_dir.join("README.md"), readme)?;
    actions.push("Generated IDE/CLI plug-and-play adapters in .codeguard/adapters/".to_string());

    if with_git_hook {
        let githooks_dir = root.join(".githooks");
        fs::create_dir_all(&githooks_dir)?;
        let hook_file = githooks_dir.join("codeguard-pre-commit.sh");
        let script = if absolute_paths {
            format!(
                "#!/usr/bin/env sh\nset -e\n\"{}\" hook pre-commit\n",
                bin_cmd
            )
        } else {
            "#!/usr/bin/env sh\nset -e\nexport PATH=\"$HOME/.cargo/bin:$HOME/.local/bin:$PATH\"\ncodeguard hook pre-commit\n".to_string()
        };
        fs::write(&hook_file, script)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&hook_file)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&hook_file, perms)?;
        }
        actions.push("Created .githooks/codeguard-pre-commit.sh (executable)".to_string());
    }

    let mut summary = String::from("CodeGuard initialized successfully:\n");
    for a in actions {
        summary.push_str(&format!("- {}\n", a));
    }
    summary.push_str("\nDetected workspaces:\n");
    for w in &cfg.workspaces {
        summary.push_str(&format!("- {} (stack: {}, root: {})\n", w.name, w.stack, w.root));
    }
    Ok(summary)
}

const ANTIGRAVITY_PLUGIN_RULE: &str = r#"# CodeGuard Workflow (Auto-Enforced)

1. On large files (>300 lines), call `codeguard_outline` first and then `codeguard_read_symbol` for only the needed method/class instead of reading the entire file.
2. Before refactoring or renaming any symbol, call `codeguard_references` to compute 100% AST-verified callers (blast radius).
3. Before creating new components, helpers, composables, services, enums, or constants, call `codeguard_context` and `codeguard_find_reuse`.
4. Never hardcode routes, permission codes, inline user-facing strings, or insert inline lint/type suppression directives — `PreToolUse` / `PostToolUse` hooks will catch and block them.
5. Before finishing any code change, call `codeguard_final_verify` (use `deep: true` for final build/typecheck).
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
