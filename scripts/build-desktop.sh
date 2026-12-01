#!/usr/bin/env bash
# Build the macOS desktop shell (a thin Tauri v2 window that loads the daemon's UI).
# Prerequisites come from scripts/setup.sh. Produces:
#   src-tauri/target/release/bundle/macos/SpecGraph-Monitor.app
#
# Usage: scripts/build-desktop.sh [--dmg]
#   --dmg  also build a .dmg. Needs a graphical login session: the DMG step drives Finder through
#          AppleScript, which times out over plain ssh ("AppleEvent timed out" / -1712). The .app is
#          complete without it.
set -euo pipefail
cd "$(dirname "$0")/.."
# rustup defaults: toolchains in ~/.rustup, cargo in ~/.cargo (what rustup-init installs into)
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export PATH="$HOME/.local/node/bin:$CARGO_HOME/bin:$HOME/.local/bin:$PATH"

BUNDLES="app"
for arg in "$@"; do
  case "$arg" in
    --dmg) BUNDLES="app,dmg" ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

# Tauri CLI: prefer the npm package (prebuilt binary, seconds) over `cargo install` (compiles minutes).
TAURI=""
if [ -x ui/node_modules/.bin/tauri ]; then
  TAURI="ui/node_modules/.bin/tauri"
elif command -v tauri >/dev/null; then
  TAURI="tauri"
elif command -v cargo-tauri >/dev/null; then
  TAURI="cargo tauri"
else
  echo "no Tauri CLI found; run scripts/setup.sh (installs @tauri-apps/cli into ui/)" >&2
  exit 1
fi

echo "==> frontend"
if command -v pnpm >/dev/null; then pnpm --dir ui install && pnpm --dir ui build; else npm --prefix ui install && npm --prefix ui run build; fi

echo "==> icons"
if [ ! -f src-tauri/icons/icon.icns ] || [ ui/public/icon.png -nt src-tauri/icons/icon.icns ]; then
  $TAURI icon ui/public/icon.png --output src-tauri/icons
  rm -rf src-tauri/icons/android src-tauri/icons/ios src-tauri/icons/Square*.png src-tauri/icons/StoreLogo.png
fi

echo "==> tauri build (bundles: $BUNDLES)"
$TAURI build --bundles "$BUNDLES" --config '{"build":{"beforeBuildCommand":""}}'

APP="src-tauri/target/release/bundle/macos/SpecGraph-Monitor.app"
ls -d "$APP" >/dev/null
echo
echo "built: $APP"
echo "run:   sgdemo web --tauri      (starts the daemon if needed, then the window)"
echo "or:    open \"$APP\"              (needs sgdemo web already listening on :8790)"
