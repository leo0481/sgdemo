#!/bin/zsh
# Type text into a tmux session one character at a time, the way a person would.
# usage: type_tmux.zsh <session> <text> [max_delay_ms]

set -u
# Started from the desktop this script may run without a locale; zsh and the tmux client
# would then handle Chinese text byte by byte and corrupt it. Restart under UTF-8 first.
if ! [[ "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" == *(UTF-8|utf8|utf-8)* ]]; then
  exec env LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8 /bin/zsh -f "$0" "$@"
fi
if (( $# < 2 )); then
  print -u2 -- "usage: ${0:t} <session> <text> [max_delay_ms]"
  exit 2
fi
session=$1
text=$2
integer delay=${3:-70}
(( delay < 20 )) && delay=20

# -l sends every character literally (no key-name lookup), so Chinese text arrives untouched.
local -a chars
chars=(${(ps::)text})
for char in "${chars[@]}"; do
  tmux send-keys -t "$session" -l -- "$char"
  integer pause=$(( delay / 3 + RANDOM % (delay * 2 / 3 + 1) ))
  sleep "$(printf '0.%03d' $pause)"
done
