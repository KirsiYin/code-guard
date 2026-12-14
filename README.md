# CodeGuard (Rust MCP Server + Universal Hooks)

Single-binary, plug-and-play **MCP Server + Hook CLI** written in Rust for multi-IDE, multi-CLI, and multi-stack repositories (`.NET/C#`, `TypeScript/Vue/React`, `Python`, `Go`, `PHP`, `Rust`).

## Why?
- **Cold-start ~5–15ms** for IDE hooks (`pre-edit` / `post-edit`), zero runtime dependencies (`node_modules` / Python not required).
- **Multi-language built-in engines:** Declarative YAML Hardcode/Convention Scanner, **Template Blueprints** (`required_patterns`, `forbidden_patterns`, `max_lines`, `golden_file`), **Tree-sitter AST Architecture Boundaries** (`forbid_imports`), **File & AST Symbol Naming Conventions**, **Complexity Ratchet** (`max_cc`, `max_nesting`, `max_fn_lines`, `max_params`), **Anti-Test-Gaming Guard** (blocks `.skip`/`.only`/`Skip=`/`#[ignore]`), AST Symbol Reuse Index, Dead Code Detector, DTO-aware Duplicate Detector.
- **Brownfield Ratchet Mode:** Snapshot existing legacy debt into `.codeguard/baseline.json` so you block **100% of NEW hardcode/bypass/deadcode** without breaking ongoing feature work.
- **Universal Plug-and-Play:** 1 binary → MCP over `stdio` (Cursor, Claude Code, Antigravity, VS Code, Windsurf, Codex CLI) + thin 1-line hook shims.

## Build & Install

Prerequisites: `git` and a C compiler (`xcode-select --install` on macOS, `build-essential` on Ubuntu/Debian, or Visual Studio C++ Build Tools on Windows).

```bash
# 1-command global install (auto-installs Rust if needed)
git clone https://github.com/KirsiYin/code-guard.git
cd code-guard
bash install.sh --install-rust

# Or install/upgrade directly via Cargo (local or GitHub URL)
cargo install --path .
# cargo install --git https://github.com/KirsiYin/code-guard.git --force

# macOS/Linux GUI IDE tip (if Antigravity/Cursor doesn't inherit ~/.cargo/bin in PATH):
# sudo ln -sf "$HOME/.cargo/bin/codeguard" /usr/local/bin/codeguard
```

> 📖 **Full step-by-step fresh-machine install, project onboarding, AI prompt template & troubleshooting:** see [ONBOARDING_GUIDE.md](./ONBOARDING_GUIDE.md).

## Quick Start on Any Repo

```bash
# 1. Auto-detect stacks, generate .codeguard.yml, YAML rules, and portable IDE adapters
codeguard init --antigravity --with-git-hook
# (If a GUI IDE does not inherit ~/.cargo/bin in PATH, pass --absolute-paths for local use only)

# 2. Inspect current hardcode / deadcode / duplicate debt visually
codeguard audit --format md

# 3. Lock current debt into Baseline (enables Ratchet mode)
codeguard baseline

# 4. Daily check (git diff only)
codeguard check
codeguard check --deep   # includes vue-tsc / dotnet build / stack linters

# 5. Search reusable symbols before writing new code
codeguard reuse Permission
```

## MCP Tools Exposed (`codeguard serve` — 10 Tools, Zero-RAG)

1. `codeguard_outline(file_path, filter?)` — AST skeleton view (`[Lstart-Lend]`) for large files (saves ~90–97% tokens).
2. `codeguard_read_symbol(file_path, symbol_name)` — surgical Tree-sitter AST slice of a single method/class/function.
3. `codeguard_references(symbol_name, workspace?, limit?)` — 100% AST-verified callers & blast radius (excludes comments/strings).
4. `codeguard_context(target_path)` — returns workspace rules, matched Template Blueprints (checklist + AST outline & preview of `golden_file`), Architecture Boundaries, Naming Conventions, and related reusable symbols.
5. `codeguard_find_reuse(query, kind?, workspace?, limit?)` — searches RAM-cached AST symbol registry (`<5ms` cached).
6. `codeguard_check_file(file_path, include_baseline?)` — ultra-fast single-file check (returns only new issues by default).
7. `codeguard_final_verify(scope?, deep?)` — final verification gate on changed files respecting Ratchet mode.
8. `codeguard_audit_debt(path?, category?, format?)` — full technical debt report for visual inspection.
9. `codeguard_complexity(path?, workspace?, top?, min_cc?)` — Tree-sitter AST function complexity analyzer (Cyclomatic Complexity, nesting, LOC, params) with refactoring suggestions.
10. `codeguard_promote_rule(id, pattern, message, not_pattern?, include_paths?, exclude_paths?, vue_section?, ...)` — Compound Loop v2: turn a PR review finding into a sharp permanent YAML rule and dry-run it immediately.

## Architecture (4-Layer Cargo Workspace)

CodeGuard follows a compile-time enforced Hexagonal / Layered Workspace architecture (`crates/*` + root binary):

- `crates/codeguard-domain` — Pure data models, config schemas, path/glob/fingerprint utilities, and analyzer traits (zero I/O).
- `crates/codeguard-infra` — Data access & system I/O (`config_repo`, `baseline_repo`, `rule_repo`, `source_loader`, `git_client`, `shell_runner`, `init_writer`).
- `crates/codeguard-engines` — Pure in-memory static analysis engines (`parser`, `ast/{symbols,outline,references,fallback,complexity}`, `rules`, `constants`, `templates`, `naming`, `deadcode`, `duplicate`, `ratchet`, unified `pipeline`).
- `crates/codeguard-app` — Application Services (`AuditService`, `ContextService`, `NavigationService`, `GovernanceService`, `WorkspaceSession`).
- `src/` (root `codeguard` binary) — Thin driving interfaces (`cli`, `mcp`, `hooks`, `formatters`) depending strictly on `codeguard-app` + `codeguard-domain`.

## Security & Portability Notes
- **Workspace boundary:** MCP file-reading tools enforce that target paths resolve inside the configured repository root.
- **Deep checks (`--deep`):** Executes compiler/linter commands configured in `.codeguard.yml` (`extra_checks`). Only run `--deep` on trusted repositories.
- **Portable configs:** `codeguard init` generates portable configs referencing `codeguard` via `PATH` by default (safe to commit and share across teammates). Use `--absolute-paths` only if a local GUI IDE cannot resolve `codeguard` from `PATH`.
