#!/usr/bin/env bash
# One-time setup for sgdemo on macOS. No sudo anywhere: Rust and the Tauri CLI go into user dirs,
# sgdemo becomes a `uv tool` (editable, pointing at this checkout). Idempotent.
set -euo pipefail
cd "$(dirname "$0")/.."

export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.cache/rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.local}"
export PATH="$CARGO_HOME/bin:$HOME/.local/bin:$PATH"

step() { printf '\n==> %s\n' "$*"; }

step "Xcode command line tools (cc, which Rust needs)"
if ! xcode-select -p >/dev/null 2>&1; then
  xcode-select --install
  echo "re-run scripts/setup.sh after the installer finishes"; exit 1
fi

step "Homebrew packages: pkg-config (Tauri prerequisite on macOS)"
if ! command -v brew >/dev/null; then
  echo "Homebrew not found. Install it (https://brew.sh) or `brew install pkgconf` by other means."; exit 1
fi
command -v pkg-config >/dev/null || brew install pkgconf

step "Rust toolchain"
if ! command -v rustc >/dev/null; then
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path
fi
rustc --version

step "Tauri CLI v2 (compiles for a few minutes the first time)"
if ! command -v cargo-tauri >/dev/null; then
  cargo install tauri-cli --version '^2' --locked
fi
cargo tauri --version

step "uv"
if ! command -v uv >/dev/null; then
  curl -sSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi
uv --version

step "Python env + sgdemo command"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$HOME/.cache/uv}"
uv sync
UV_TOOL_DIR="${UV_TOOL_DIR:-$HOME/.local/share/uv/tools}" UV_TOOL_BIN_DIR="${UV_TOOL_BIN_DIR:-$HOME/.local/bin}" \
  uv tool install --editable . --python 3.12 --force

step "frontend"
if command -v pnpm >/dev/null; then
  pnpm --dir ui install && pnpm --dir ui build
elif command -v npm >/dev/null; then
  npm --prefix ui install && npm --prefix ui run build
else
  echo "Node 18+ not found (npm/pnpm). Install with `brew install node` or nvm."; exit 1
fi

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo; echo "add to your shell profile:  export PATH=\"\$HOME/.local/bin:\$CARGO_HOME/bin:\$PATH\"" ;;
esac

echo
echo "ready: sgdemo $(sgdemo --version)"
echo "next:  sgdemo agents && sgdemo install && sgdemo web"
echo "desktop window: scripts/build-desktop.sh   (then: sgdemo web --tauri)"
