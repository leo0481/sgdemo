#!/usr/bin/env bash
# Build the desktop shell. Linux needs scripts/setup-system-deps.sh first (sudo, one time).
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.cache/rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.local}"
export PATH="$CARGO_HOME/bin:$HOME/.local/bin:$PATH"

echo "==> frontend"
if command -v pnpm >/dev/null; then pnpm --dir ui install && pnpm --dir ui build; else npm --prefix ui install && npm --prefix ui run build; fi

echo "==> icons (icns / ico from ui/public/icon.png)"
if [ ! -f src-tauri/icons/icon.icns ] || [ ui/public/icon.png -nt src-tauri/icons/icon.icns ]; then
  cargo tauri icon ui/public/icon.png --output src-tauri/icons
fi

echo "==> cargo tauri build"
# beforeBuildCommand runs pnpm again; we already built, so skip it via config override on PATH-less shells.
cargo tauri build --config '{"build":{"beforeBuildCommand":""}}'

echo
case "$(uname -s)" in
  Linux)  echo "bundle: $(ls -d src-tauri/target/release/bundle/*/* 2>/dev/null | tr '\n' ' ')";;
  Darwin) echo "app:    src-tauri/target/release/bundle/macos/SpecGraph Monitor.app";;
esac
echo "run it with the daemon up:  sgdemo web --tauri"
