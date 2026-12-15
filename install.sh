#!/usr/bin/env bash
# CodeGuard — 1-Command Installer & Project Onboarder
# Usage:
#   1) Install binary globally on this machine:
#        bash install.sh
#   2) Install binary + onboard a project (Antigravity / Cursor / Claude Code + Git hook + Baseline):
#        bash install.sh --project /path/to/repo --antigravity --with-git-hook
#        bash install.sh --project /path/to/repo --antigravity --preset vi-i18n --preset rbac-routes
#   3) Onboard another project quickly when binary is already installed:
#        bash install.sh --skip-build --project /path/to/repo --antigravity

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${CODEGUARD_INSTALL_DIR:-$HOME/.cargo/bin}"
PROJECT_DIR=""
IDE_ANTIGRAVITY=0
IDE_CURSOR=0
IDE_CLAUDE=0
WITH_GIT_HOOK=0
SKIP_BUILD=0
AUTO_INSTALL_RUST=0
ABSOLUTE_PATHS=0
PRESETS=()

usage() {
  cat <<'EOF'
CodeGuard — 1-Command Installer & Plug-and-Play Project Setup

Usage:
  bash install.sh [OPTIONS]

Options:
  --project <DIR>      Also initialize CodeGuard + snapshot Baseline inside <DIR>
  --antigravity        Install native Antigravity plugin (.agents/plugins/codeguard/)
  --cursor             Install Cursor configs (.cursor/mcp.json + .cursor/hooks.json)
  --claude             Install Claude Code configs (.mcp.json + .claude/settings.local.json)
  --with-git-hook      Create .githooks/codeguard-pre-commit.sh & codeguard-pre-push.sh
  --preset <NAME>      Add project rule preset (repeatable): vi-i18n, rbac-routes, all
  --absolute-paths     Write local absolute binary/root paths into IDE configs (do not commit)
  --skip-build         Skip cargo build if `codeguard` binary is already installed
  --install-rust       Automatically install Rust via rustup if cargo is missing
  --install-dir <DIR>  Install directory (default: ~/.cargo/bin)
  -h, --help           Show this help

Examples:
  # Install binary globally (1 time per machine)
  bash install.sh --install-rust

  # Plug into any new Antigravity project in 1 command
  bash install.sh --skip-build --project ~/workspace/my-app --antigravity --with-git-hook

  # Plug into a Vietnamese .NET/Vue project with i18n + RBAC presets
  bash install.sh --skip-build --project ~/workspace/my-app --antigravity --preset vi-i18n --preset rbac-routes
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT_DIR="${2:-}"
      shift 2
      ;;
    --antigravity)
      IDE_ANTIGRAVITY=1
      shift
      ;;
    --cursor)
      IDE_CURSOR=1
      shift
      ;;
    --claude)
      IDE_CLAUDE=1
      shift
      ;;
    --with-git-hook)
      WITH_GIT_HOOK=1
      shift
      ;;
    --preset)
      PRESETS+=("${2:-}")
      shift 2
      ;;
    --absolute-paths)
      ABSOLUTE_PATHS=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --install-rust)
      AUTO_INSTALL_RUST=1
      shift
      ;;
    --install-dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$INSTALL_DIR:$PATH"

# 1. Build & install binary (unless --skip-build and binary already exists)
if [[ "$SKIP_BUILD" -eq 1 ]] && command -v codeguard >/dev/null 2>&1; then
  BIN_PATH="$(command -v codeguard)"
  echo "==> Reusing installed binary: $BIN_PATH ($("$BIN_PATH" --version))"
else
  if ! command -v cargo >/dev/null 2>&1; then
    if [[ "$AUTO_INSTALL_RUST" -eq 1 ]]; then
      echo "==> Installing Rust stable via rustup..."
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
      export PATH="$HOME/.cargo/bin:$PATH"
    else
      echo "ERROR: 'cargo' not found. Re-run with --install-rust or install Rust 1.85+ from https://rustup.rs" >&2
      exit 1
    fi
  fi

  # Verify rustc >= 1.85 (required for Rust Edition 2024)
  if command -v rustc >/dev/null 2>&1; then
    RUSTC_VER="$(rustc --version | awk '{print $2}')"
    RUSTC_MAJOR="$(echo "$RUSTC_VER" | cut -d. -f1)"
    RUSTC_MINOR="$(echo "$RUSTC_VER" | cut -d. -f2)"
    if [[ "$RUSTC_MAJOR" -lt 1 ]] || { [[ "$RUSTC_MAJOR" -eq 1 ]] && [[ "$RUSTC_MINOR" -lt 85 ]]; }; then
      echo "ERROR: Rust $RUSTC_VER detected, but CodeGuard requires Rust >= 1.85 (Edition 2024). Run: rustup update stable" >&2
      exit 1
    fi
  fi

  echo "==> Building CodeGuard release binary (Rust + 7 Tree-sitter grammars)..."
  (cd "$SCRIPT_DIR" && cargo build --release)

  BIN_EXT=""
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) BIN_EXT=".exe" ;;
  esac

  mkdir -p "$INSTALL_DIR"
  cp "$SCRIPT_DIR/target/release/codeguard${BIN_EXT}" "$INSTALL_DIR/codeguard${BIN_EXT}"
  chmod +x "$INSTALL_DIR/codeguard${BIN_EXT}"
  BIN_PATH="$INSTALL_DIR/codeguard${BIN_EXT}"
  echo "==> Installed: $BIN_PATH ($("$BIN_PATH" --version))"

  if [[ ":$PATH:" != *":$INSTALL_DIR:"* ]]; then
    echo ""
    echo "NOTE: Add this line to your ~/.zshrc or ~/.bashrc:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
  fi
fi

# 2. Optional 1-shot project onboarding
if [[ -n "$PROJECT_DIR" ]]; then
  if [[ ! -d "$PROJECT_DIR" ]]; then
    echo "ERROR: Project directory not found: $PROJECT_DIR" >&2
    exit 1
  fi
  PROJECT_ABS="$(cd "$PROJECT_DIR" && pwd)"
  echo ""
  echo "==> Onboarding project: $PROJECT_ABS"

  INIT_ARGS=(init --root "$PROJECT_ABS")
  [[ "$IDE_ANTIGRAVITY" -eq 1 ]] && INIT_ARGS+=(--antigravity)
  [[ "$WITH_GIT_HOOK" -eq 1 ]] && INIT_ARGS+=(--with-git-hook)
  [[ "$ABSOLUTE_PATHS" -eq 1 ]] && INIT_ARGS+=(--absolute-paths)
  if [[ ${#PRESETS[@]} -gt 0 ]]; then
    for p in "${PRESETS[@]}"; do
      INIT_ARGS+=(--preset "$p")
    done
  fi

  "$BIN_PATH" "${INIT_ARGS[@]}"

  # Wire Cursor adapters if requested
  if [[ "$IDE_CURSOR" -eq 1 ]]; then
    mkdir -p "$PROJECT_ABS/.cursor"
    cp "$PROJECT_ABS/.codeguard/adapters/mcp.json" "$PROJECT_ABS/.cursor/mcp.json"
    cp "$PROJECT_ABS/.codeguard/adapters/cursor-hooks.json" "$PROJECT_ABS/.cursor/hooks.json"
    echo "- Installed Cursor MCP + Hooks at .cursor/mcp.json & .cursor/hooks.json"
  fi

  # Wire Claude Code adapters if requested
  if [[ "$IDE_CLAUDE" -eq 1 ]]; then
    mkdir -p "$PROJECT_ABS/.claude"
    cp "$PROJECT_ABS/.codeguard/adapters/mcp.json" "$PROJECT_ABS/.mcp.json"
    cp "$PROJECT_ABS/.codeguard/adapters/claude-hooks.json" "$PROJECT_ABS/.claude/settings.local.json"
    echo "- Installed Claude Code MCP + Hooks at .mcp.json & .claude/settings.local.json"
  fi

  echo ""
  echo "==> Creating initial Baseline (enabling Ratchet mode)..."
  "$BIN_PATH" baseline --root "$PROJECT_ABS"

  echo ""
  echo "Done! Next steps:"
  echo "  1. Inspect debt:  codeguard audit --root \"$PROJECT_ABS\""
  echo "  2. Customize 20% project-specific config in: $PROJECT_ABS/.codeguard.yml & .codeguard/rules/"
  echo "  3. Reload your IDE/Antigravity session to activate the MCP server & hooks."
fi
