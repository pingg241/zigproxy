#!/usr/bin/env bash
# Shows the Linux desktop app with content: a stand-in control interface
# (ci/sample/core.py) serves made-up connections, and the app reads the
# sample configuration. Saves the connections, rules and proxies pages in
# both looks to $1, and checks that the side panel and figures appear.
# Needs a build made with -Dui-dump, to find tabs by their labels. Nothing
# is intercepted; no core, no root. Run under xvfb-run in CI.
set -euo pipefail
app=$(realpath "${APP:-ui-test/bin/zigproxy-app}")
out=$(realpath -m "${1:?usage: linux-desktop-sample.sh <screenshot dir>}")
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
scratch=$(mktemp -d)
pid=
core=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; [ -n "$core" ] && kill "$core" 2>/dev/null; rm -rf "$scratch"' EXIT
export ZIGPROXY_APP_DUMP="$scratch/dump.txt" GTK_THEME=""
unset XDG_CONFIG_HOME XDG_STATE_HOME

head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 32 > "$scratch/token"
port=47123
python3 -I "$here/sample/core.py" "$port" "$scratch/token" &
core=$!
for _ in $(seq 1 50); do
  curl -fs -o /dev/null -H "Authorization: Bearer $(cat "$scratch/token")" "http://127.0.0.1:$port/api/state" && break
  sleep 0.1
done

fail() {
  echo "FAIL: $*" >&2
  [ -f "$ZIGPROXY_APP_DUMP" ] && { echo "--- texts on screen:" >&2; cut -f5 "$ZIGPROXY_APP_DUMP" >&2; }
  exit 1
}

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
  sleep 0.6
}

shoot() {
  sleep 0.4
  import -window root -crop 1240x820+0+0 +repage "$out/$1.png"
  echo "saved $1.png"
}

for look in light dark; do
  export HOME="$scratch/home-$look"
  mkdir -p "$HOME/.config/zigproxy" "$HOME/.local/state/zigproxy"
  cp "$here/sample/config.json" "$HOME/.config/zigproxy/config.json"
  echo "$look" > "$HOME/.config/zigproxy/desktop.txt"
  cp "$scratch/token" "$HOME/.local/state/zigproxy/control-token"
  echo "$port" > "$HOME/.local/state/zigproxy/control-port"
  rm -f "$ZIGPROXY_APP_DUMP"
  "$app" &
  pid=$!
  wait_for "连接"
  # Connected: the figures, a connection and the side panel are drawn.
  wait_for "吞吐"
  wait_for "firefox"
  wait_for "其余流量"
  sleep 1.5 # two state reads, so the throughput has a value
  shoot "$look-connections"
  click "规则链  4"
  wait_for "其余流量"
  shoot "$look-rules"
  click "代理  3"
  wait_for "默认代理"
  shoot "$look-proxies"
  kill "$pid"
  wait "$pid" || true
  pid=
done
