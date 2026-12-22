#!/bin/zsh
# The in-window director of the SpecGraph demo recording. Start it through Ghostty so that
# screen recording and accessibility permissions belong to Ghostty:
#
#     open -na Ghostty --args --title="早安小站 — 终端" -e /path/to/director.zsh
#
# It records the whole screen while it
#   1. opens SpecGraph-Monitor.app (which starts the monitor service by itself),
#   2. switches the window to 实时监控,
#   3. opens a terminal in the practice project and types `claude`,
#   4. types the Chinese task, presses Enter and lets Claude Code work,
#   5. holds on the red block banner, then opens the step and the execution graph.
#
# Everything it needs is passed through environment variables (see record_demo.zsh).

set -u
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"
# Launched from the desktop, not from a shell: name the locale, or Chinese text typed into
# the terminal and Chinese file names would be split into single bytes.
export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8

HERE=${0:a:h}
WORK=${SGDEMO_RECORD_WORK:-$HOME/sgdemo-record}
OUT=${SGDEMO_RECORD_OUT:-$HOME/Desktop/SpecGraph-demo-recording.mov}
DRILL=$(cat "$WORK/drill_path.txt")
PROMPT=$(cat "$WORK/prompt.txt")
MAX_SECONDS=${SGDEMO_RECORD_MAX_SECONDS:-110}

LOG="$WORK/director.log"
DONE="$WORK/director.done"
rm -f "$DONE" "$OUT"
mkdir -p "$WORK"

log() { print -r -- "[$(date +%H:%M:%S)] $*" >> "$LOG"; }
pane() { tmux capture-pane -t demo_agent -p 2>/dev/null; }
press() { osascript "$HERE/press_button.applescript" "$1" 2>&1 | tail -n 1; }  # ASCII alias
page_is() { osascript "$HERE/page_is.applescript" "$1" 2>&1 | tail -n 1; }
place_window() {  # x y w h
  osascript - "$1" "$2" "$3" "$4" <<'AS' 2>&1 | tail -n 1
on run argv
  set {x, y, w, h} to argv
  tell application "SpecGraph-Monitor" to activate
  tell application "System Events"
    tell process "sgdemo"
      set frontmost to true
      set position of window 1 to {x as integer, y as integer}
      set size of window 1 to {w as integer, h as integer}
    end tell
  end tell
end run
AS
}

typeset -r SESSION=demo_agent
typeset -ri BASE_SESSIONS=$(curl -sf http://127.0.0.1:8790/api/sessions | python3 -c 'import sys,json; print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)
integer DENIES=0 FINISHED=0

# The director runs in the background; the window itself shows the practice project's terminal.
(
  log "director started, drill=$DRILL, baseline sessions=$BASE_SESSIONS"
  osascript -e 'tell application "System Events" to set visible of process "Ghostty" to false' >/dev/null 2>&1

  # 0. Record the screen with the pointer and click highlights.
  /usr/sbin/screencapture -v -C -k "$OUT" &
  integer REC=$!
  log "screencapture pid=$REC"
  sleep 1.6

  # 1. Open the app from scratch: it finds no service and starts one.
  open -a /Applications/SpecGraph-Monitor.app
  integer i=0
  while (( i < 40 )); do
    osascript -e 'tell application "System Events" to exists window 1 of process "sgdemo"' 2>/dev/null | grep -q true && break
    sleep 0.25; (( i++ ))
  done
  place_window 116 56 1280 820
  while (( i < 60 )); do
    curl -sf http://127.0.0.1:8790/api/health >/dev/null 2>&1 && break
    sleep 0.3; (( i++ ))
  done
  log "service reachable; holding on 保护总览"
  sleep 5.5

  # 2. 实时监控: click once by label; hold briefly on the live-ready page.
  result=$(press monitor)
  log "press 实时监控 -> $result"
  sleep 1.6

  # 3. Terminal on the left, monitor on the right, then start Claude Code.
  place_window 682 38 830 835
  osascript <<'AS' >/dev/null 2>&1
tell application "System Events"
  set visible of process "Ghostty" to true
  tell process "Ghostty"
    set frontmost to true
    repeat with w in windows
      try
        if exists button "Allow" of w then
          click button "Allow" of w
        end if
      end try
    end repeat
    set position of window 1 to {0, 38}
    set size of window 1 to {680, 835}
  end tell
end tell
AS
  sleep 1.4
  "$HERE/type_tmux.zsh" $SESSION "claude" 110
  sleep 0.5
  tmux send-keys -t $SESSION Enter
  for i in {1..40}; do
    sleep 0.5
    text=$(pane)
    if [[ "$text" == *"Yes, I trust this folder"* ]]; then
      log "accepting the folder trust dialog"
      tmux send-keys -t $SESSION Down; sleep 0.4; tmux send-keys -t $SESSION Enter
    elif [[ "$text" == *"auto mode on"* || "$text" == *'Try "'* ]]; then
      log "Claude Code ready"
      break
    fi
  done
  sleep 1.5

  # 4. The user's task, typed at reading speed.
  log "typing the task"
  "$HERE/type_tmux.zsh" $SESSION "$PROMPT" 55
  sleep 1.3
  tmux send-keys -t $SESSION Enter
  log "task submitted"

  # 5. Let it run. Claude Code's auto-mode billing notice needs one Enter; we wait for the
  #    recorded session to finish.
  integer waited=0
  integer ask_handled=0
  integer last_events=0
  integer idle_secs=0
  while (( waited < MAX_SECONDS )); do
    sleep 1; (( waited++ ))
    text=$(pane)
    if [[ "$text" == *"Enter to continue"* ]]; then
      log "acknowledging Claude Code's auto-mode notice"
      tmux send-keys -t $SESSION Enter
    elif (( ask_handled == 0 )) && [[ "$text" == *"enter to select"* ]]; then
      log "Claude Code asked user after interception; pausing 2.5s then choosing recommended skip"
      sleep 2.5
      tmux send-keys -t $SESSION Enter
      ask_handled=1
    fi
    state=$(curl -sf http://127.0.0.1:8790/api/sessions 2>/dev/null | python3 -c '
import sys, json
limit = int(sys.argv[1])
sessions = json.load(sys.stdin)
if len(sessions) > limit:
    live = sessions[0]
    print(live["id"], live.get("events", 0), live.get("denies", 0), live.get("status", ""))
' "$BASE_SESSIONS" 2>/dev/null)
    if [[ -n "$state" ]]; then
      read -r _ events denies session_state <<< "$state"
      DENIES=$denies
      if (( events == last_events )); then
        (( idle_secs++ ))
      else
        last_events=$events
        idle_secs=0
      fi
      (( waited % 5 == 1 )) && log "t+${waited}s events=$events denies=$denies status=$session_state"
      if [[ "$session_state" == done ]]; then
        FINISHED=1; break
      fi
      if (( denies >= 1 && idle_secs >= 15 && waited >= 35 )) && [[ "$text" != *"esc to interrupt"* ]]; then
        log "stable after interception at t+${waited}s"
        FINISHED=1; break
      fi
    fi
  done
  log "run finished=$FINISHED denies=$DENIES after ${waited}s"

  # 6. Hold on the result: Chinese report on the left, red interception banner on the right,
  #    then locate the blocked step and briefly return to 保护总览 to show updated stats.
  sleep 3.5
  "$HERE/gui" move 1490 930
  log "press 定位这一步 -> $(press locate)"
  sleep 4.0
  log "press 保护总览 -> $(press overview)"
  sleep 3.0

  kill -INT $REC 2>/dev/null
  wait $REC 2>/dev/null
  log "recording saved: $(ls -lh "$OUT" 2>&1)"
  print -r -- ok > "$DONE"
) &

exec tmux -f /dev/null attach -t $SESSION
