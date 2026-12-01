#!/usr/bin/env bash
# Build a user-space sysroot for Tauri's Linux build WITHOUT root, on Debian/Ubuntu.
#
# Downloads the Depends-only closure of the Tauri build packages with `apt-get download`, extracts
# them with `dpkg -x` into $SGDEMO_SYSROOT, and prints how to use it (scripts/sysroot-env.sh).
# Runtime libraries are plain shared objects, so this works; only the build needs them in a
# non-standard place. ~160 packages / ~320 MB; takes a few minutes.
#
# If you have sudo, prefer scripts/setup-system-deps.sh instead.
set -euo pipefail

SYSROOT="${SGDEMO_SYSROOT:-$HOME/.cache/sgdemo-sysroot}"
WORK="$(mktemp -d /tmp/sgdemo-sysroot.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

ROOTS=(libwebkit2gtk-4.1-dev pkg-config libssl-dev libayatana-appindicator3-dev librsvg2-dev patchelf
       libffi-dev zlib1g-dev libexpat1-dev shared-mime-info
       # runtimes whose dev link targets are relative and resolve only when present in the sysroot
       libcairo2 libgssapi-krb5-2 libk5crypto3 libkrb5-3 libkrb5support0)
export DEBIAN_FRONTEND=noninteractive

echo "==> installed packages"
dpkg-query -W -f '${Package} ${Status}\n' | awk '$4=="installed"{print $1}' | sort > "$WORK/installed.txt"

echo "==> resolving Depends-only closure of: ${ROOTS[*]}"
python3 - "$WORK" "${ROOTS[@]}" <<'PY'
import re, subprocess, sys
from collections import deque
from pathlib import Path
work, roots = Path(sys.argv[1]), sys.argv[2:]
installed = set((work / "installed.txt").read_text().split())

def real(name):
    if subprocess.run(["apt-cache", "show", name], capture_output=True).returncode == 0:
        return name
    out = subprocess.run(["apt-cache", "showpkg", name], capture_output=True, text=True).stdout
    m = re.search(r"Reverse Provides:\s*\n\s*(\S+)", out)
    return m.group(1) if m else None

def depends(pkg):
    out = subprocess.run(["apt-cache", "depends", "--no-recommends", "--no-suggests", "--no-conflicts",
                          "--no-breaks", "--no-replaces", "--no-enhances", pkg], capture_output=True, text=True).stdout
    for m in re.finditer(r"^\s*Depends:\s*(\S+)", out, re.M):
        d = m.group(1).split(":")[0]
        if d.startswith("<"):
            d = real(d)
        if d:
            yield d

queue, seen, missing = deque(roots), set(), []
while queue:
    p = queue.popleft()
    if p in seen or p in installed:
        continue
    seen.add(p)
    r = real(p)
    if not r or r in installed:
        continue
    missing.append(r)
    queue.extend(depends(r))
(work / "missing.txt").write_text("\n".join(sorted(set(missing))) + "\n")
print(f"    {len(set(missing))} packages to fetch")
PY

echo "==> downloading .debs (no root)"
cd "$WORK"
xargs -a missing.txt apt-get download 2>&1 | grep -E "^(Get|Err|E:)" | tail -3
count=$(ls ./*.deb 2>/dev/null | wc -l)
echo "    $count .deb files"

echo "==> extracting into $SYSROOT"
mkdir -p "$SYSROOT"
for d in ./*.deb; do dpkg -x "$d" "$SYSROOT"; done
du -sh "$SYSROOT" | awk '{print "    "$1}'

# Dev packages ship `libfoo.so -> libfoo.so.N` with a RELATIVE target; the runtime `libfoo.so.N`
# usually lives in the *system* (already installed), so inside the sysroot the link dangles and the
# linker cannot resolve -lfoo. Re-point every dangling link at the system copy.
echo "==> repairing dangling .so links"
SYSDIR="$SYSROOT/usr/lib/x86_64-linux-gnu"; SYSDIR="/usr/lib/x86_64-linux-gnu"; fixed=0
for l in "$SYSDIR"/*.so; do
  [ -L "$l" ] || continue
  [ -e "$l" ] && continue
  tgt=$(readlink "$l")
  if [ -e "$SYSDIR/$tgt" ]; then ln -sfn "$SYSDIR/$tgt" "$l"; fixed=$((fixed+1)); fi
done
echo "    $fixed links re-pointed to system runtimes"

# sanity: the one .pc that matters
if [ -f "$SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig/webkit2gtk-4.1.pc" ]; then
  echo "==> ok. build with:"
  echo "    export SGDEMO_SYSROOT=$SYSROOT"
  echo "    source scripts/sysroot-env.sh && scripts/build-desktop.sh"
else
  echo "!! webkit2gtk-4.1.pc not found in sysroot" >&2
  exit 1
fi
