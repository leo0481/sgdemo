#!/usr/bin/env bash
# One-time setup for sgdemo on macOS. Everything installs into your user directory: no sudo, no
# Homebrew required. Idempotent — re-run any time.
#
#   scripts/setup.sh              full setup
#   scripts/setup.sh --no-tauri  skip the Tauri CLI (browser-only use)
#
# What it installs (only what is missing):
#   Xcode Command Line Tools  — checked, not installed (macOS prompts for it if missing)
#   uv                        → ~/.local/bin            (Python env + the `sgdemo` command)
#   Node 24 (arm64/x64)       → ~/.local/node           (frontend build)
#   pnpm 10                   → ~/.local/bin            (npm global prefix set to ~/.local)
#   Rust stable               → ~/.cargo / ~/.rustup    (desktop shell)
#   @tauri-apps/cli v2        → ui/node_modules         (prebuilt binary; no cargo compile)
set -euo pipefail
cd "$(dirname "$0")/.."

export PATH="$HOME/.local/node/bin:$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
WANT_TAURI=1
for arg in "$@"; do
  case "$arg" in
    --no-tauri) WANT_TAURI=0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
step() { printf '\n==> %s\n' "$*"; }

step "Xcode Command Line Tools"
if ! xcode-select -p >/dev/null 2>&1; then
  echo "missing. Run: xcode-select --install   (then re-run this script)"
  exit 1
fi
cc --version | head -1

step "uv"
command -v uv >/dev/null || curl -LsSf https://astral.sh/uv/install.sh | sh
uv --version

step "Node"
if ! command -v node >/dev/null; then
  case "$(uname -m)" in
    arm64) ARCH=arm64 ;;
    *)     ARCH=x64 ;;
  esac
  TB=$(curl -s -m 30 https://nodejs.org/dist/latest-v24.x/ | grep -o "node-v[0-9.]*-darwin-$ARCH.tar.gz" | head -1)
  [ -n "$TB" ] || { echo "could not resolve a Node tarball for darwin-$ARCH" >&2; exit 1; }
  echo "    downloading $TB"
  mkdir -p "$HOME/.local/node"
  curl -sL -m 300 "https://nodejs.org/dist/latest-v24.x/$TB" -o /tmp/sgdemo-node.tar.gz
  tar -xzf /tmp/sgdemo-node.tar.gz -C "$HOME/.local/node" --strip-components=1
  rm -f /tmp/sgdemo-node.tar.gz
  hash -r
fi
node --version
npm --version

step "pnpm"
if ! command -v pnpm >/dev/null; then
  npm config set prefix "$HOME/.local" >/dev/null
  npm i -g pnpm@10 >/dev/null
  hash -r
fi
pnpm --version

step "Python env + the sgdemo command"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$HOME/.cache/uv}"
uv sync
UV_TOOL_DIR="${UV_TOOL_DIR:-$HOME/.local/share/uv/tools}" UV_TOOL_BIN_DIR="${UV_TOOL_BIN_DIR:-$HOME/.local/bin}" \
  uv tool install --editable . --python 3.12 --force
sgdemo --version

step "frontend"
pnpm --dir ui install
pnpm --dir ui build

if [ "$WANT_TAURI" = 1 ]; then
  step "Rust"
  if ! command -v rustc >/dev/null; then
    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path
    hash -r
  fi
  rustc --version

  step "Tauri CLI (npm package, prebuilt)"
  pnpm --dir ui add -D "@tauri-apps/cli@^2" >/dev/null
  ui/node_modules/.bin/tauri --version
fi

echo
cat <<EOF
ready: sgdemo $(sgdemo --version)
next:  sgdemo agents && sgdemo install && sgdemo web
desktop window: scripts/build-desktop.sh   then: sgdemo web --tauri
EOF

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo
     echo "add this to ~/.zshrc so sgdemo stays on PATH:"
     echo '  export PATH="$HOME/.local/node/bin:$HOME/.local/bin:$HOME/.cargo/bin:$PATH"' ;;
esac
