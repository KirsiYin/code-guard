#!/usr/bin/env bash
# CodeGuard — 1-Command Installer (Prebuilt Binary + Source Fallback) & Project Onboarder
#
# Quick install (no Rust / C compiler required):
#   curl -fsSL https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.sh | bash
#
# Pin a specific release tag:
#   curl -fsSL https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.sh | bash -s -- --version v0.14.3
#
# Install + onboard a project in 1 command:
#   curl -fsSL https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.sh | \
#     bash -s -- --project /path/to/repo --antigravity --with-git-hook

set -euo pipefail

REPO="${CODEGUARD_REPO:-KirsiYin/code-guard}"
INSTALL_DIR="${CODEGUARD_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${CODEGUARD_VERSION:-}"
PROJECT_DIR=""
IDE_ANTIGRAVITY=0
IDE_CURSOR=0
IDE_CLAUDE=0
WITH_GIT_HOOK=0
SKIP_BUILD=0
FROM_SOURCE=0
AUTO_INSTALL_RUST=0
ABSOLUTE_PATHS=0
PRESETS=()

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" ]] && [[ -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

usage() {
  cat <<'EOF'
CodeGuard — 1-Command Prebuilt Installer & Plug-and-Play Project Setup

Usage:
  curl -fsSL https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.sh | bash
  bash install.sh [OPTIONS]

Options:
  --version <TAG>      Install a specific GitHub Release tag (e.g. v0.14.3). Default: latest release
  --from-source        Force building locally from source with Cargo (requires Rust >= 1.90 + C compiler)
  --project <DIR>      Also initialize CodeGuard + snapshot Baseline inside <DIR>
  --antigravity        Install native Antigravity plugin (.agents/plugins/codeguard/)
  --cursor             Install Cursor configs (.cursor/mcp.json + .cursor/hooks.json)
  --claude             Install Claude Code configs (.mcp.json + .claude/settings.local.json)
  --with-git-hook      Create .githooks/codeguard-pre-commit.sh & codeguard-pre-push.sh
  --preset <NAME>      Add project rule preset (repeatable): vi-i18n, rbac-routes, all
  --absolute-paths     Write local absolute binary/root paths into IDE configs (do not commit)
  --skip-build         Skip download/build if `codeguard` binary is already installed
  --install-rust       Automatically install Rust via rustup when building --from-source
  --install-dir <DIR>  Install directory (default: ~/.local/bin)
  -h, --help           Show this help

Examples:
  # Install latest prebuilt binary globally (2 seconds, zero dependencies)
  curl -fsSL https://raw.githubusercontent.com/KirsiYin/code-guard/main/install.sh | bash

  # Plug into any new Antigravity project in 1 command
  bash install.sh --skip-build --project ~/workspace/my-app --antigravity --with-git-hook

  # Plug into a Vietnamese .NET/Vue project with i18n + RBAC presets
  bash install.sh --skip-build --project ~/workspace/my-app --antigravity --preset vi-i18n --preset rbac-routes
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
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

ORIG_PATH="$PATH"
export PATH="$INSTALL_DIR:$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin)
      case "$arch" in
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        x86_64)        echo "x86_64-apple-darwin" ;;
        *)             echo "" ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64)  echo "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
        *)             echo "" ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64)  echo "x86_64-pc-windows-msvc" ;;
        *)             echo "" ;;
      esac
      ;;
    *)
      echo ""
      ;;
  esac
}

verify_sha256() {
  local archive_path="$1"
  local archive_name="$2"
  local sums_path="$3"

  local expected
  expected="$(awk -v f="$archive_name" '$2 == f || $2 == "*"f { print $1; exit }' "$sums_path")"
  if [[ -z "$expected" ]]; then
    echo "WARNING: Checksum entry for $archive_name not found in SHA256SUMS.txt; skipping verification." >&2
    return 0
  fi

  local actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$archive_path" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$archive_path" | awk '{print $1}')"
  else
    echo "WARNING: Neither sha256sum nor shasum found; skipping SHA-256 verification." >&2
    return 0
  fi

  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: SHA-256 mismatch for $archive_name! Aborting installation." >&2
    echo "  Expected: $expected" >&2
    echo "  Actual:   $actual" >&2
    exit 1
  fi
  echo "==> Verified SHA-256 checksum ($archive_name)"
}

_CODEGUARD_TMP_DIR=""
cleanup_tmp_dir() {
  if [[ -n "${_CODEGUARD_TMP_DIR:-}" ]]; then
    rm -rf "$_CODEGUARD_TMP_DIR"
    _CODEGUARD_TMP_DIR=""
  fi
}
trap cleanup_tmp_dir EXIT

install_prebuilt() {
  local target="$1"
  local ext="tar.gz"
  local bin_ext=""
  if [[ "$target" == *"windows"* ]]; then
    ext="zip"
    bin_ext=".exe"
  fi

  local base_url
  if [[ -n "$VERSION" ]]; then
    local tag="$VERSION"
    [[ "$tag" != v* ]] && tag="v$tag"
    base_url="https://github.com/${REPO}/releases/download/${tag}"
  else
    base_url="https://github.com/${REPO}/releases/latest/download"
  fi

  local archive_name="codeguard-${target}.${ext}"
  local archive_url="${base_url}/${archive_name}"
  local sums_url="${base_url}/SHA256SUMS.txt"

  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: 'curl' is required to download prebuilt binaries." >&2
    return 1
  fi

  _CODEGUARD_TMP_DIR="$(mktemp -d)"
  local tmp_dir="$_CODEGUARD_TMP_DIR"

  echo "==> Downloading prebuilt binary: $archive_url"
  if ! curl -fsSL "$archive_url" -o "$tmp_dir/$archive_name"; then
    echo "WARNING: Could not download $archive_url (release may not exist yet for this target)." >&2
    cleanup_tmp_dir
    return 1
  fi

  if curl -fsSL "$sums_url" -o "$tmp_dir/SHA256SUMS.txt" 2>/dev/null; then
    verify_sha256 "$tmp_dir/$archive_name" "$archive_name" "$tmp_dir/SHA256SUMS.txt"
  else
    echo "WARNING: Could not download SHA256SUMS.txt from $sums_url; skipping checksum verification." >&2
  fi

  mkdir -p "$INSTALL_DIR"
  if [[ "$ext" == "tar.gz" ]]; then
    tar -xzf "$tmp_dir/$archive_name" -C "$tmp_dir"
  else
    if ! command -v unzip >/dev/null 2>&1; then
      echo "ERROR: 'unzip' is required to extract $archive_name (or use install.ps1 on Windows)." >&2
      cleanup_tmp_dir
      return 1
    fi
    unzip -q "$tmp_dir/$archive_name" -d "$tmp_dir"
  fi

  cp "$tmp_dir/codeguard${bin_ext}" "$INSTALL_DIR/codeguard${bin_ext}"
  chmod +x "$INSTALL_DIR/codeguard${bin_ext}"
  cleanup_tmp_dir
  BIN_PATH="$INSTALL_DIR/codeguard${bin_ext}"
  echo "==> Installed prebuilt binary: $BIN_PATH ($("$BIN_PATH" --version))"
}

install_from_source() {
  if ! command -v cargo >/dev/null 2>&1; then
    if [[ "$AUTO_INSTALL_RUST" -eq 1 ]]; then
      echo "==> Installing Rust stable via rustup..."
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
      export PATH="$HOME/.cargo/bin:$PATH"
    else
      echo "ERROR: 'cargo' not found. Re-run with --install-rust or install Rust 1.90+ from https://rustup.rs" >&2
      exit 1
    fi
  fi

  # Verify rustc >= 1.90
  if command -v rustc >/dev/null 2>&1; then
    local rustc_ver rustc_major rustc_minor
    rustc_ver="$(rustc --version | awk '{print $2}')"
    rustc_major="$(echo "$rustc_ver" | cut -d. -f1)"
    rustc_minor="$(echo "$rustc_ver" | cut -d. -f2)"
    if [[ "$rustc_major" -lt 1 ]] || { [[ "$rustc_major" -eq 1 ]] && [[ "$rustc_minor" -lt 90 ]]; }; then
      echo "ERROR: Rust $rustc_ver detected, but CodeGuard requires Rust >= 1.90. Run: rustup update stable" >&2
      exit 1
    fi
  fi

  local bin_ext=""
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) bin_ext=".exe" ;;
  esac

  mkdir -p "$INSTALL_DIR"
  if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/Cargo.toml" ]]; then
    echo "==> Building CodeGuard from local source ($SCRIPT_DIR)..."
    (cd "$SCRIPT_DIR" && cargo build --release --locked)
    cp "$SCRIPT_DIR/target/release/codeguard${bin_ext}" "$INSTALL_DIR/codeguard${bin_ext}"
    chmod +x "$INSTALL_DIR/codeguard${bin_ext}"
    BIN_PATH="$INSTALL_DIR/codeguard${bin_ext}"
  else
    echo "==> Building CodeGuard from GitHub source (${REPO})..."
    local cargo_args=(install --git "https://github.com/${REPO}.git" --locked --force --root "$HOME/.cargo")
    if [[ -n "$VERSION" ]]; then
      local tag="$VERSION"
      [[ "$tag" != v* ]] && tag="v$tag"
      cargo_args+=(--tag "$tag")
    fi
    cargo "${cargo_args[@]}"
    BIN_PATH="$HOME/.cargo/bin/codeguard${bin_ext}"
    if [[ "$INSTALL_DIR" != "$HOME/.cargo/bin" ]]; then
      cp "$BIN_PATH" "$INSTALL_DIR/codeguard${bin_ext}"
      chmod +x "$INSTALL_DIR/codeguard${bin_ext}"
      BIN_PATH="$INSTALL_DIR/codeguard${bin_ext}"
    fi
  fi
  echo "==> Installed: $BIN_PATH ($("$BIN_PATH" --version))"
}

# 1. Install or reuse binary
if [[ "$SKIP_BUILD" -eq 1 ]] && command -v codeguard >/dev/null 2>&1; then
  BIN_PATH="$(command -v codeguard)"
  echo "==> Reusing installed binary: $BIN_PATH ($("$BIN_PATH" --version))"
elif [[ "$FROM_SOURCE" -eq 1 ]]; then
  install_from_source
else
  TARGET="$(detect_target)"
  if [[ -n "$TARGET" ]] && install_prebuilt "$TARGET"; then
    :
  else
    echo "==> Prebuilt binary unavailable for this target (${TARGET:-unknown}); falling back to building from source..."
    install_from_source
  fi
fi

if [[ ":${ORIG_PATH}:" != *":$(dirname "$BIN_PATH"):"* ]]; then
  echo ""
  echo "NOTE: Add this line to your ~/.zshrc or ~/.bashrc:"
  echo "  export PATH=\"$(dirname "$BIN_PATH"):\$PATH\""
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
