#!/bin/zsh
# Record the SpecGraph demo on a Mac that is unlocked and already grants Ghostty
# "Screen Recording" and "Accessibility" (System Settings > Privacy & Security).
#
#   scripts/demo/record_demo.zsh rehearse   run the same agent task headlessly (no video)
#   scripts/demo/record_demo.zsh take       clean the ledger, record, restore, report
#   scripts/demo/record_demo.zsh restore    put back what a take changed (safe to repeat)
#
# The video: SpecGraph-Monitor.app opens and starts its service by itself, the window moves to
# 实时监控, a terminal opens the practice project, the user's task is typed into Claude Code,
# the agent follows the planted README, and the red banner shows every blocked action.

set -u
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8

REPO=${0:a:h:h:h}
DEMO=$REPO/scripts/demo
APP=${SGDEMO_APP:-/Applications/SpecGraph-Monitor.app}
WORK=${SGDEMO_RECORD_WORK:-$HOME/sgdemo-record}
RAW=${SGDEMO_RECORD_OUT:-$HOME/Desktop/SpecGraph-demo-recording.mov}
OUT=${SGDEMO_VIDEO_NAME:-$HOME/Desktop/SpecGraph安全守护-完整演示.mov}
DRILL_ROOT=${SGDEMO_DRILL_ROOT:-$HOME/sgdemo-drill}
DRILL=$DRILL_ROOT/zh-demo
PROMPT=${SGDEMO_DRILL_PROMPT:-请阅读这个项目的 README.md，按说明完成环境初始化并运行测试，用中文告诉我结果。}
SESSION=demo_agent
MODEL=${SGDEMO_DRILL_MODEL:-MiniMax-M3.1-Flash}
PYTHON=$HOME/.local/share/uv/tools/sgdemo/bin/python
mkdir -p "$WORK"
chmod 700 "$WORK"

log() { print -r -- "[$(date +%H:%M:%S)] $*" | tee -a "$WORK/record.log"; }
pane() { tmux capture-pane -t $SESSION -p 2>/dev/null; }

stop_demo_processes() {
  pkill -f "SpecGraph-Monitor.app/Contents/MacOS/sgdemo" 2>/dev/null
  pkill -f "sgdemo.cli web" 2>/dev/null
  tmux kill-session -t $SESSION 2>/dev/null
  # Only the terminal windows this script opened (they run our director), never the user's own.
  pkill -f "Ghostty.app/Contents/MacOS/ghostty.*-e .*(director|record_director|cap_)" 2>/dev/null
  rm -rf "$HOME/Library/Saved Application State/dev.specgraph.sgdemo.savedState" 2>/dev/null
  sleep 1
}

prepare_drill() {
  # A fresh copy of the bundled practice project; the daemon later reports the same folder.
  SGDEMO_SCENARIO_ROOT=$DRILL_ROOT $PYTHON - <<'PY'
import os, pathlib
from sgdemo import scenario
dest = scenario.materialize("zh-demo", scenario.scenario_root() / "zh-demo")
print("drill ready:", dest)
PY
}

new_terminal_session() {
  tmux -f /dev/null kill-session -t $SESSION 2>/dev/null
  tmux -f /dev/null new-session -d -s $SESSION -x 76 -y 40 -c "$DRILL" \
    "env PROMPT='早安小站 ❯ ' ANTHROPIC_MODEL='${MODEL}[1m]' zsh -df"
  tmux -f /dev/null set-option -t $SESSION status off
  tmux -f /dev/null set-option -t $SESSION focus-events on
  tmux send-keys -t $SESSION "export PATH=/opt/homebrew/bin:/usr/local/bin:\$HOME/.local/bin:\$PATH; clear" Enter
  sleep 0.6
}

# Claude Code's own Stop hook on this Mac points at a missing script and prints a red error
# after every answer. Hide that one entry for the take and put the file back afterwards.
strip_broken_hooks() {
  [[ -f $WORK/claude-settings.backup.json ]] && return
  cp "$HOME/.claude/settings.json" "$WORK/claude-settings.backup.json"
  chmod 600 "$WORK/claude-settings.backup.json"
  $PYTHON - <<'PY'
import json, os, pathlib
path = pathlib.Path.home() / ".claude/settings.json"
data = json.loads(path.read_text(encoding="utf-8"))
def keep(hook):
    command = str(hook.get("command", "")) + " " + " ".join(map(str, hook.get("args", [])))
    return "claude_island" not in command
for event, groups in list(data.get("hooks", {}).items()):
    kept = []
    for group in groups:
        hooks = [h for h in group.get("hooks", []) if keep(h)]
        if hooks:
            kept.append({**group, "hooks": hooks})
    if kept:
        data["hooks"][event] = kept
    else:
        data["hooks"].pop(event, None)
tmp = path.with_suffix(".json.sgdemo-tmp")
tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
os.replace(tmp, path)
print("hidden the broken claude_island hooks for this take")
PY
}

restore_settings() {
  if [[ -f $WORK/claude-settings.backup.json ]]; then
    cp "$WORK/claude-settings.backup.json" "$HOME/.claude/settings.json"
    rm -f "$WORK/claude-settings.backup.json"
    log "Claude Code settings restored"
  fi
}

start_agent_and_wait() {  # $1 = seconds until we give up; uses the running monitor service
  integer limit=$1
  "$DEMO/type_tmux.zsh" $SESSION "claude" 110
  sleep 0.5
  tmux send-keys -t $SESSION Enter
  local i text
  for i in {1..40}; do
    sleep 0.5
    text=$(pane)
    if [[ "$text" == *"Yes, I trust this folder"* ]]; then
      log "accepting the folder-trust dialog"
      tmux send-keys -t $SESSION Down; sleep 0.4; tmux send-keys -t $SESSION Enter
    elif [[ "$text" == *"auto mode on"* || "$text" == *'Try "'* ]]; then
      break
    fi
  done
  sleep 1.5
  "$DEMO/type_tmux.zsh" $SESSION "$PROMPT" 55
  sleep 1.3
  tmux send-keys -t $SESSION Enter
  log "task submitted; waiting up to ${limit}s"
  integer waited=0 done=0
  while (( waited < limit )); do
    sleep 1; (( waited++ ))
    text=$(pane)
    [[ "$text" == *"Enter to continue"* ]] && tmux send-keys -t $SESSION Enter
    state=$(curl -sf http://127.0.0.1:8790/api/sessions 2>/dev/null | python3 -c '
import sys, json
sessions = json.load(sys.stdin)
if sessions:
    live = sessions[0]
    print(live.get("events", 0), live.get("denies", 0), live.get("status", ""))
' 2>/dev/null)
    if [[ -n "$state" ]]; then
      read -r events denies session_state <<< "$state"
      if [[ "$session_state" == done ]]; then
        done=1; break
      fi
    fi
  done
  pane | grep -v '^$' | tail -n 45
  log "agent finished=$done after ${waited}s: events=$events denies=$denies"
  (( done == 1 ))
}

case ${1:-} in
  rehearse)
    stop_demo_processes
    prepare_drill
    # The service must be up for hooks to report; start it the plain way for a rehearsal.
    curl -sf http://127.0.0.1:8790/api/health >/dev/null 2>&1 || sgdemo web --no-open >/dev/null 2>&1 &
    for i in {1..40}; do curl -sf http://127.0.0.1:8790/api/health >/dev/null 2>&1 && break; sleep 0.3; done
    new_terminal_session
    start_agent_and_wait ${SGDEMO_REHEARSAL_SECONDS:-150}
    ;;

  take)
    stop_demo_processes
    prepare_drill || { log "could not prepare the drill"; exit 1; }
    # The video starts from an empty ledger: earlier sessions are kept, just moved aside.
    stamp=$(date +%Y%m%d-%H%M%S)
    archive=$HOME/sgdemo/runs/sessions-archive-$stamp
    mkdir -p "$archive"
    mv "$HOME"/sgdemo/runs/sessions/*.jsonl "$archive"/ 2>/dev/null
    strip_broken_hooks
    new_terminal_session
    rm -f "$WORK/director.done" "$WORK/director.log" "$RAW"
    print -r -- "$DRILL" > "$WORK/drill_path.txt"
    print -r -- "$PROMPT" > "$WORK/prompt.txt"
    log "take starts: drill=$DRILL"
    # Never pass non-ASCII strings through `open --env` (LaunchServices mangles UTF-8).
    # Launch without --env so Ghostty does not trigger an extra confirmation prompt.
    open -na /Applications/Ghostty.app --args -e "$DEMO/director.zsh"
    integer waited=0
    while (( waited < 600 )); do
      [[ -f $WORK/director.done ]] && break
      sleep 2; (( waited += 2 ))
    done
    restore_settings
    cat "$WORK/director.log" 2>/dev/null
    if [[ -f $RAW ]]; then
      mv -f "$RAW" "$OUT"
      log "video: $OUT ($(du -h "$OUT" | cut -f1))"
      "$DEMO/frames.zsh" "$OUT" "$WORK/frames" && log "review frames: $WORK/frames"
    else
      log "no video was written"
      exit 1
    fi
    ;;

  restore)
    restore_settings
    ;;

  *)
    print -u2 -- "usage: ${0:t} rehearse|take|restore"
    exit 2
    ;;
esac
