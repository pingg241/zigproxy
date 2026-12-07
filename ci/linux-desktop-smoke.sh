#!/usr/bin/env bash
# Opens the Linux desktop app on the current X display in both looks and
# saves a screenshot of each in $1. Fails if no window called "zigproxy"
# appears or the app exits first. Run under xvfb-run in CI.
set -euo pipefail
app=$(realpath "${APP:-bundle/bin/zigproxy-app}")
out=$(realpath -m "${1:?usage: linux-desktop-smoke.sh <screenshot dir>}")
mkdir -p "$out"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

window_up() { xwininfo -root -tree | grep -q '"zigproxy"'; }

shot() {
  local look=$1 theme=$2
  rm -rf "$scratch/home"
  mkdir -p "$scratch/home"
  HOME="$scratch/home" XDG_CONFIG_HOME="" XDG_STATE_HOME="" GTK_THEME="$theme" "$app" &
  local pid=$!
  for _ in $(seq 1 100); do
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" || true
      echo "the app exited before showing a window" >&2
      exit 1
    fi
    window_up && break
    sleep 0.2
  done
  if ! window_up; then
    echo "no zigproxy window appeared" >&2
    kill "$pid"
    exit 1
  fi
  sleep 1
  import -window root "$out/$look.png"
  kill "$pid"
  wait "$pid" || true
  echo "$look: window shown"
}

shot light ""
shot dark "Adwaita:dark"
