#!/usr/bin/env bash
# Drives the Linux desktop app on the current X display like a person
# would: add a proxy and a rule, save, quit, open it again. Buttons are
# found by their labels, which the app lists in $ZIGPROXY_APP_DUMP after
# every paint. Checks the saved configuration and that it is still there
# after reopening. No core, no root. Run under xvfb-run in CI.
set -euo pipefail
app=$(realpath "${APP:-bundle/bin/zigproxy-app}")
scratch=$(mktemp -d)
pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$scratch"' EXIT
export HOME="$scratch/home" XDG_CONFIG_HOME="" XDG_STATE_HOME="" GTK_THEME=""
export ZIGPROXY_APP_DUMP="$scratch/dump.txt"
config="$HOME/.config/zigproxy/config.json"
mkdir -p "$HOME"

fail() {
  echo "FAIL: $*" >&2
  [ -f "$ZIGPROXY_APP_DUMP" ] && { echo "--- texts on screen:" >&2; cut -f5 "$ZIGPROXY_APP_DUMP" >&2; }
  exit 1
}

# A point on the first text exactly equal to $1, as "x y". Field text is
# drawn into a box wider than the field, so stay near its left end.
where() {
  [ -f "$ZIGPROXY_APP_DUMP" ] || return 1
  awk -F'\t' -v want="$1" '$5 == want { dx = $3 / 2; if (dx > 16) dx = 16; printf "%d %d\n", $1 + dx, $2 + $4 / 2; found = 1; exit } END { exit !found }' "$ZIGPROXY_APP_DUMP"
}

wait_for() {
  for _ in $(seq 1 50); do
    where "$1" >/dev/null && return 0
    sleep 0.1
  done
  fail "\"$1\" never appeared"
}

click() {
  wait_for "$1"
  # shellcheck disable=SC2046
  xdotool mousemove $(where "$1") click 1
  sleep 0.3
}

type_text() {
  xdotool type --delay 30 "$1"
  sleep 0.3
}

open_app() {
  rm -f "$ZIGPROXY_APP_DUMP"
  "$app" &
  pid=$!
  wait_for "连接"
}

close_app() {
  kill "$pid"
  wait "$pid" || true
  pid=
}

open_app
echo "opened"

click "代理  0"
click "添加代理"
click "如 office"
type_text "office"
click "1080"
xdotool key ctrl+a
type_text "1081"
echo "proxy added"

click "规则链  0"
click "添加规则"
click "如 chrome.exe"
type_text "curl"
click "阻断"
echo "rule added"

click "保存"
for _ in $(seq 1 30); do [ -f "$config" ] && break; sleep 0.1; done
[ -f "$config" ] || fail "no configuration was saved"
echo "--- saved configuration:"
cat "$config"
grep -q '"office"' "$config" || fail "the proxy's name was not saved"
grep -q '1081' "$config" || fail "the proxy's port was not saved"
grep -q '"curl"' "$config" || fail "the rule's program was not saved"
grep -q '"block"' "$config" || fail "the rule's action was not saved"
close_app

open_app
wait_for "规则链  1"
wait_for "代理  1"
click "规则链  1"
wait_for "curl"
echo "reopened with the rule and the proxy"
close_app
