#!/bin/zsh
set -u

finish() {
  if [[ -t 0 || -f /dev/stdin || -p /dev/stdin ]]; then
    read -r "?按回车键关闭这个窗口…" _ || true
  fi
  exit "$1"
}

SRC_DIR="${0:A:h}"
SRC_APP="$SRC_DIR/SpecGraph-Monitor.app"
INSTALL_DIR="${SGDEMO_INSTALL_DIR:-/Applications}"

if [[ ! -x "$SRC_APP/Contents/MacOS/sgdemo" ]]; then
  print -u2 -- "找不到完整的 SpecGraph-Monitor.app。请在打开的 DMG 窗口里双击安装脚本。"
  finish 1
fi

if { [[ ! -d "$INSTALL_DIR" ]] && ! mkdir -p "$INSTALL_DIR" 2>/dev/null; } || [[ ! -w "$INSTALL_DIR" ]]; then
  INSTALL_DIR="$HOME/Applications"
  print -- "系统应用程序目录需要权限，已改为安装到你的个人应用程序文件夹。"
  if ! mkdir -p "$INSTALL_DIR" || [[ ! -w "$INSTALL_DIR" ]]; then
    print -u2 -- "无法写入你的个人应用程序文件夹：$INSTALL_DIR"
    finish 1
  fi
fi

DEST_APP="$INSTALL_DIR/SpecGraph-Monitor.app"

install_app() (
  if ! TMP_DIR=$(mktemp -d "$INSTALL_DIR/.sgdemo-install.XXXXXXXX"); then
    print -u2 -- "无法创建安装暂存目录。请检查应用程序文件夹的权限和可用空间。"
    return 1
  fi

  LOCK_DIR="$INSTALL_DIR/.sgdemo-install.lock"
  if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    rmdir "$TMP_DIR"
    print -u2 -- "无法开始安装。请等其他安装窗口关闭后重试。"
    return 1
  fi

  STAGED_APP="$TMP_DIR/SpecGraph-Monitor.app"
  PREVIOUS_APP="$TMP_DIR/previous.app"
  installed=0

  cleanup() {
    if (( ! installed )) && [[ -e "$PREVIOUS_APP" || -L "$PREVIOUS_APP" ]]; then
      if [[ -e "$DEST_APP" || -L "$DEST_APP" ]] || ! mv "$PREVIOUS_APP" "$DEST_APP"; then
        print -u2 -- "无法自动恢复旧版本。旧版本保存在：$PREVIOUS_APP"
        rmdir "$LOCK_DIR"
        return
      fi
    fi
    rm -rf -- "$TMP_DIR"
    rmdir "$LOCK_DIR"
  }
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM

  if ! ditto "$SRC_APP" "$STAGED_APP"; then
    print -u2 -- "复制软件失败。请检查可用磁盘空间，然后重新运行安装脚本。"
    return 1
  fi
  if [[ -e "$DEST_APP" || -L "$DEST_APP" ]] && ! mv "$DEST_APP" "$PREVIOUS_APP"; then
    print -u2 -- "无法备份已安装的版本。请退出 SpecGraph-Monitor 后重试。"
    return 1
  fi
  if ! mv "$STAGED_APP" "$DEST_APP"; then
    print -u2 -- "无法把软件移入应用程序文件夹。请检查文件夹权限后重试。"
    return 1
  fi
  installed=1

  xattr -dr com.apple.quarantine "$DEST_APP" 2>/dev/null || true
  if xattr -p com.apple.quarantine "$DEST_APP" >/dev/null 2>&1; then
    print -u2 -- "软件已安装，但未能解除首次拦截。请重新运行安装脚本。"
    return 1
  fi
  if ! open "$DEST_APP"; then
    print -u2 -- "软件已安装，但暂时无法打开。请到应用程序文件夹里重试。"
    return 1
  fi
)

if ! install_app; then
  finish 1
fi

cat <<'MESSAGE'
========================================
  SpecGraph 安全守护 已安装并启动！
========================================

以后不用再点这个脚本了：
直接在「启动台」或「应用程序」里双击 SpecGraph-Monitor 就能打开。

想马上看看效果？
打开界面后，点左下方的「一键观看拦截演示」，不用安装任何 AI 助手，也不用填密钥。

现在应用应该已经弹出来了（如果被终端窗口挡住，点一下 Dock 上的盾牌图标）。
MESSAGE
finish 0
