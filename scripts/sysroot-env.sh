# Source this to build Tauri without root on Debian/Ubuntu: a user-space sysroot built from
# `apt-get download` + `dpkg -x` (scripts/build-user-sysroot.sh). No-op if the sysroot is absent.
#
# Why: Tauri's Linux build needs libwebkit2gtk-4.1-dev and friends, which normally need sudo apt.
# Extracting the .debs into a user directory and pointing pkg-config / the linker there works
# because the runtime libraries are ordinary shared objects with no setuid or kernel requirement.
SYSROOT="${SGDEMO_SYSROOT:-/tmp/sysroot/root}"
if [ -d "$SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig" ]; then
  export SGDEMO_SYSROOT="$SYSROOT"
  export PKG_CONFIG="$SYSROOT/usr/bin/pkg-config"
  export PKG_CONFIG_PATH="$SYSROOT/usr/lib/x86_64-linux-gnu/pkgconfig:/usr/lib/x86_64-linux-gnu/pkgconfig:$SYSROOT/usr/share/pkgconfig:/usr/share/pkgconfig"
  # make .pc files' ${prefix} resolve inside the sysroot so -I/-L point at extracted headers/libs
  export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
  export PKG_CONFIG_LIBDIR="$PKG_CONFIG_PATH"
  export LD_LIBRARY_PATH="$SYSROOT/usr/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"
  # build-time binaries the crates invoke (glib-compile-resources, gdbus-codegen)
  export PATH="$SYSROOT/usr/bin:$PATH"
  # Rust linking: let cc/ld find the sysroot's libs and headers too
  export BINDGEN_EXTRA_CLANG_ARGS="--sysroot=$SYSROOT -I$SYSROOT/usr/include"
  export CFLAGS="-I$SYSROOT/usr/include ${CFLAGS:-}"
  # dev links (.so) live in the sysroot, their runtime targets (.so.N) in the system: give both to ld
  export LDFLAGS="-L$SYSROOT/usr/lib/x86_64-linux-gnu -L/usr/lib/x86_64-linux-gnu -Wl,-rpath,$SYSROOT/usr/lib/x86_64-linux-gnu ${LDFLAGS:-}"
  export RUSTFLAGS="-L $SYSROOT/usr/lib/x86_64-linux-gnu -L /usr/lib/x86_64-linux-gnu ${RUSTFLAGS:-}"
else
  echo "sgdemo: no user sysroot at $SYSROOT (run scripts/build-user-sysroot.sh, or use sudo: scripts/setup-system-deps.sh)" >&2
fi

# Runtime (not just build): the binary links webkit2gtk-4.1 / soup / javascriptcore from the sysroot.
# WebKitGTK also spawns helper processes from a path hardcoded at ITS compile time
# (/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1/); without root those helpers cannot be placed there, so
# a sysroot-built binary will start (GTK + window OK) but abort when WebKit spawns its Web process.
# Installing the .deb with apt (which pulls libwebkit2gtk-4.1-0 into /usr) avoids this entirely.
