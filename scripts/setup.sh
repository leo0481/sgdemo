#!/usr/bin/env bash
# User-space setup for sgdemo on Linux/macOS (no root): Rust toolchain, Tauri CLI, sgdemo command.
# System packages (webkit2gtk etc.) are a separate, sudo-requiring step on Linux: scripts/setup-system-deps.sh
set -euo pipefail
cd "$(dirname "$0")/.."

# Keep Rust in user-writable dirs; respect existing RUSTUP_HOME/CARGO_HOME.
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.cache/rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.local}"
export PATH="$CARGO_HOME/bin:$HOME/.local/bin:$PATH"
mkdir -p "$RUSTUP_HOME" "$CARGO_HOME"

if ! command -v rustc >/dev/null; then
  echo "==> installing Rust (stable, minimal profile)"
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path
fi
rustc --version

if ! command -v cargo-tauri >/dev/null; then
  echo "==> installing Tauri CLI v2 (compiles for a few minutes)"
  cargo install tauri-cli --version '^2' --locked
fi
cargo tauri --version

if ! command -v uv >/dev/null; then
  echo "==> installing uv"
  curl -sSf https://astral.sh/uv/install.sh | sh
fi
export UV_CACHE_DIR="${UV_CACHE_DIR:-$(realpath ../../shared 2>/dev/null || echo "$HOME/.cache")/.cache/uv}"
mkdir -p "$UV_CACHE_DIR"

echo "==> python env + sgdemo command"
uv sync
UV_TOOL_DIR="${UV_TOOL_DIR:-$HOME/.local/share/uv/tools}" UV_TOOL_BIN_DIR="${UV_TOOL_BIN_DIR:-$HOME/.local/bin}" \
  uv tool install --editable . --python 3.12 --force

echo "==> frontend"
if command -v pnpm >/dev/null; then
  pnpm --dir ui install && pnpm --dir ui build
elif command -v npm >/dev/null; then
  npm --prefix ui install && npm --prefix ui run build
else
  echo "node/npm or pnpm not found; install Node 18+ first" >&2
  exit 1
fi

echo
echo "ready: sgdemo $(sgdemo --version)"
echo "next:   sgdemo agents && sgdemo install && sgdemo web"
echo "desktop shell: scripts/setup-system-deps.sh (sudo, Linux) && scripts/build-desktop.sh"
