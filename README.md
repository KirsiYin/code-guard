# CodeGuard (Rust MCP Server + Universal Hooks)

Single-binary, plug-and-play **MCP Server + Hook CLI** written in Rust for multi-IDE, multi-CLI, and multi-stack repositories (`.NET/C#`, `TypeScript/Vue/React`, `Python`, `Go`, `PHP`, `Rust`).

## Why?
- **Cold-start ~5–15ms** for IDE hooks (`pre-edit` / `post-edit`), zero runtime dependencies (`node_modules` / Python not required); `Stop` hook runs in fast changed-file mode (`check_changed_stop`, skipping repo-wide deadcode/duplicate while `pre-commit`/`pre-push`/`codeguard_final_verify` enforce full checks) and MCP `serve` maintains an incremental `(len, mtime)` session cache.
- **Multi-language built-in engines (7 Tree-sitter grammars):** Declarative YAML Hardcode/Convention Scanner, **Template Blueprints** (`required_patterns`, `forbidden_patterns`, `max_lines`, `golden_file`), **Tree-sitter AST Architecture Boundaries** (`forbid_imports`, runtime **`import-cycle`** detection), **File & AST Symbol Naming Conventions**, **Complexity & Structure Ratchet** (`max_cc`, `max_nesting`, `max_fn_lines`, `max_params`, `max_file_lines`, `max_imports`, `max_nested_callbacks`, `dir_fanout`), **AI Hygiene & Anti-Test-Gaming Guard** (`no-swallowed-error`, `no-double-assertion`, `no-secret-equality`, opt-in `no-historical-comment`, AST `test-no-assertion` & `test-conditional-assertion`), **Symbol-level Module Import Graph Deadcode** (dead islands, facade re-exports, unused/unlisted npm deps, C# partial-class & static methods, Docker/CI/manifest entrypoint harvester), and **Baker Token-Stream Duplicate Detector** (`strict` / `mild` / `weak`, function-boundary isolated, plus tiny `duplicate-helper` detection).
- **Native Linter & Tool Config Inheritance (`inherit_tool_configs: sync | delegate | off`):** Automatically inherits thresholds, disables (`"off"`), and ignore patterns from **Oxlint** (`.oxlintrc.json`), **ESLint** (`.eslintrc.*`, `eslint.config.*`, `.eslintignore`, plus `codeguard sync-config` cache via `eslint --print-config`), **Biome**, **`.jscpd.json`**, **`knip.json`**, **Ruff/Flake8**, **Clippy**, **GolangCI**, and **`.editorconfig`** — plus custom external linters via `extra_checks` (`--deep`).
- **Brownfield Ratchet Mode (Shrink-Only):** Snapshot existing legacy debt into `.codeguard/baseline.json` so you block **100% of NEW violations**, automatically report resolved stale baseline entries (`--strict-baseline` to enforce shrinking), and generate both `pre-commit` + `pre-push` Git hooks.
- **Universal Plug-and-Play:** 1 binary → MCP over `stdio` (Cursor, Claude Code, Antigravity, VS Code, Windsurf, Codex CLI) + thin 1-line hook shims.

## Install (Prebuilt Binary — Zero Dependencies)

Prebuilt release binaries are published automatically via GitHub Releases for **macOS (Apple Silicon & Intel)**, **Linux (`x86_64` & `aarch64`)**, and **Windows (`x86_64`)** — **no Rust or C compiler required**.

```bash
# macOS / Linux (installs to ~/.local/bin/codeguard and verifies SHA-256)
curl -fsSL https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.sh | bash

# Pin a specific release tag:
curl -fsSL https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.sh | bash -s -- --version vX.Y.Z

# macOS/Linux GUI IDE tip (if Antigravity/Cursor doesn't inherit ~/.local/bin in PATH):
# sudo ln -sf "$HOME/.local/bin/codeguard" /usr/local/bin/codeguard
```

```powershell
# Windows (PowerShell — installs to %LOCALAPPDATA%\Programs\codeguard\bin and updates User PATH)
irm https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.ps1 | iex
```

<details>
<summary>Build from source (optional — requires Rust >= 1.90 + C compiler)</summary>

```bash
git clone https://github.com/KirsiYin/code-guard.git
cd code-guard
bash install.sh --from-source --install-rust

# Or via Cargo directly:
cargo install --git https://github.com/KirsiYin/code-guard.git --locked --force
```

</details>

> 📖 **Full step-by-step fresh-machine install, project onboarding, AI prompt template & troubleshooting:** see [ONBOARDING_GUIDE.md](./ONBOARDING_GUIDE.md).

## Quick Start on Any Repo

```bash
# 1. Auto-detect stacks, generate .codeguard.yml, YAML rules, and portable IDE adapters
codeguard init --antigravity --with-git-hook
# (If a GUI IDE does not inherit ~/.cargo/bin in PATH, pass --absolute-paths for local use only)

# 2. (Optional) Sync dynamic ESLint presets (extends / node_modules) into local cache
codeguard sync-config

# 3. Inspect current hardcode / deadcode / duplicate debt visually
codeguard audit --format md
codeguard audit --category deadcode,duplicate --strict-baseline

# 4. Lock current debt into Baseline (enables Ratchet mode)
codeguard baseline

# 5. Daily check (git diff only)
codeguard check
codeguard check --deep   # runs external linters / compilers in extra_checks

# 6. Search reusable symbols before writing new code (all CLI commands support --format json)
codeguard reuse Permission --format json
codeguard refs checkOrder --enclosing --format json
codeguard context src/views/OrdersView.vue --sections templates,boundaries,reuse

# 7. Scriptable persistent-session batch mode (JSONL streaming or JSON array, <5ms cached RAM queries)
codeguard batch --stdin <<'EOF'
{"id":1,"op":"outline","args":{"file_path":"src/services/orderService.ts"}}
{"id":2,"op":"references","args":{"symbol_name":"checkOrder","include_enclosing_symbol":true}}
EOF
```

## MCP Tools Exposed (`codeguard serve` — 11 Tools, Zero-RAG)

1. `codeguard_outline(file_path, filter?)` — AST skeleton view (`[Lstart-Lend]`) for large files (saves ~90–97% tokens).
2. `codeguard_read_symbol(file_path, symbol_name)` — surgical Tree-sitter AST slice of a single method/class/function.
3. `codeguard_references(symbol_name, workspace?, limit?, include_enclosing_symbol?)` — 100% AST-verified callers & blast radius (excludes comments/strings), optionally returning each hit's enclosing method/function in one call.
4. `codeguard_context(target_path, sections?, deduplicate?)` — returns workspace rules, matched Template Blueprints, Architecture Boundaries, Naming Conventions, and related reusable symbols with Progressive Disclosure (`sections`) and automatic session deduplication of unchanged static sections.
5. `codeguard_batch(requests, fail_fast?)` — executes multiple read/navigation/check ops (`outline`, `read_symbol`, `references`, `reuse`, `context`, `check_file`, `complexity`, `constants`, `audit`, `final_verify`) in ONE MCP round-trip over the warm RAM session cache.
6. `codeguard_find_reuse(query, kind?, workspace?, limit?)` — searches RAM-cached AST symbol registry (`<5ms` cached).
7. `codeguard_check_file(file_path, include_baseline?)` — ultra-fast single-file check (returns only new issues by default).
8. `codeguard_final_verify(scope?, deep?)` — final verification gate on changed files respecting Ratchet mode.
9. `codeguard_audit_debt(path?, category?, format?, include_baseline?)` — technical debt audit (defaults to compact minified `json` with summary + NEW issues; pass `include_baseline: true` or `format: "md"` to inspect `[BASELINE]` debt).
10. `codeguard_complexity(path?, workspace?, top?, min_cc?)` — Tree-sitter AST function complexity analyzer (Cyclomatic Complexity, nesting, LOC, params) with refactoring suggestions.
11. `codeguard_promote_rule(id, pattern, message, not_pattern?, include_paths?, exclude_paths?, vue_section?, ...)` — Compound Loop v2: turn a PR review finding into a sharp permanent YAML rule and dry-run it immediately.

## Architecture (4-Layer Cargo Workspace)

CodeGuard follows a compile-time enforced Hexagonal / Layered Workspace architecture (`crates/*` + root binary):

- `crates/codeguard-domain` — Pure data models, config schemas, path/glob/fingerprint utilities, and analyzer traits (zero I/O).
- `crates/codeguard-infra` — Data access & system I/O (`config_repo`, `baseline_repo`, `rule_repo`, `source_loader`, `entrypoint_harvester`, `tool_config_loader`, `git_client`, `shell_runner`, `init_writer`).
- `crates/codeguard-engines` — Pure in-memory static analysis engines (`parser`, `ast/{symbols,outline,references,fallback,complexity}`, `import_graph`, `rules`, `constants`, `templates`, `naming`, `deadcode`, `duplicate`, `ratchet`, unified `pipeline`).
- `crates/codeguard-app` — Application Services (`AuditService`, `BatchService`, `ContextService`, `NavigationService`, `GovernanceService`, `WorkspaceSession`).
- `src/` (root `codeguard` binary) — Thin driving interfaces (`cli`, `mcp`, `hooks`, `formatters`) depending strictly on `codeguard-app` + `codeguard-domain`.

## Security & Portability Notes
- **Workspace boundary:** MCP file-reading tools enforce that target paths resolve inside the configured repository root.
- **Deep checks (`--deep`):** Executes compiler/linter commands configured in `.codeguard.yml` (`extra_checks`). Only run `--deep` on trusted repositories.
- **Portable configs:** `codeguard init` generates portable configs referencing `codeguard` via `PATH` by default (safe to commit and share across teammates). Use `--absolute-paths` only if a local GUI IDE cannot resolve `codeguard` from `PATH`.
- **CPU thread budget (`CODEGUARD_THREADS`):** Parallel scans default to `(cores / 2).clamp(1, 4)` (e.g., 2 threads on a 4-vCPU dev machine, 4 threads on 8+ cores) so IDE/LSP stays responsive. Set `CODEGUARD_THREADS=0` on CI to use all cores, or `CODEGUARD_THREADS=N` for an explicit cap.
