#!/usr/bin/env bash
# System dependencies for `cargo tauri build` on Debian/Ubuntu (run in YOUR WSL terminal, needs sudo).
# Everything else (Rust, Tauri CLI, sgdemo) installs into your user directory without root:
# see scripts/setup.sh.
set -euo pipefail

PKGS=(
  build-essential     # cc, ld
  pkg-config          # locating webkit/gtk/ssl build flags
  libssl-dev          # openssl-sys
  libgtk-3-dev        # tauri's GTK3 window
  libwebkit2gtk-4.1-dev
  libayatana-appindicator3-dev
  librsvg2-dev        # tauri's svg icon handling
  patchelf            # AppImage bundling
)

missing=()
for p in "${PKGS[@]}"; do
  dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p")
done

if [ ${#missing[@]} -eq 0 ]; then
  echo "all Tauri build dependencies already installed"
  exit 0
fi

echo "installing: ${missing[*]}"
sudo apt-get update -y
sudo apt-get install -y "${missing[@]}"
echo "done. now run: scripts/build-desktop.sh"
