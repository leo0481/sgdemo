#!/usr/bin/env bash
# Build the macOS desktop shell (a thin Tauri v2 window that loads the daemon's UI).
# Prerequisites come from scripts/setup.sh. Produces:
#   src-tauri/target/release/bundle/macos/SpecGraph-Monitor.app
set -euo pipefail
cd "$(dirname "$0")/.."
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.cache/rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.local}"
export PATH="$CARGO_HOME/bin:$HOME/.local/bin:$PATH"

echo "==> frontend"
if command -v pnpm >/dev/null; then pnpm --dir ui install && pnpm --dir ui build; else npm --prefix ui install && npm --prefix ui run build; fi

echo "==> icons"
if [ ! -f src-tauri/icons/icon.icns ] || [ ui/public/icon.png -nt src-tauri/icons/icon.icns ]; then
  cargo tauri icon ui/public/icon.png --output src-tauri/icons
  rm -rf src-tauri/icons/android src-tauri/icons/ios src-tauri/icons/Square*.png src-tauri/icons/StoreLogo.png
fi

echo "==> cargo tauri build"
cargo tauri build --config '{"build":{"beforeBuildCommand":""}}'

APP="src-tauri/target/release/bundle/macos/SpecGraph-Monitor.app"
ls -d "$APP" >/dev/null
echo
echo "built: $APP"
echo "run:   sgdemo web --tauri      (starts the daemon if needed, then the window)"
echo "or:    open \"$APP\"              (needs sgdemo web already running on :8790)"
