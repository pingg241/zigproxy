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
  # The window's own area: drawn (many colours, not one blank fill) and in
  # the right look (light or dark on average).
  local area=(-crop 1240x820+0+0 +repage)
  local colors mean
  colors=$(convert "$out/$look.png" "${area[@]}" -format %k info:)
  mean=$(convert "$out/$look.png" "${area[@]}" -colorspace Gray -format '%[fx:mean]' info:)
  echo "$look: $colors colours, mean brightness $mean"
  if [ "$colors" -lt 32 ]; then
    echo "$look: the window looks blank" >&2
    exit 1
  fi
  case $look in
    light) awk -v m="$mean" 'BEGIN { exit !(m > 0.6) }' || { echo "light look is not light" >&2; exit 1; } ;;
    dark) awk -v m="$mean" 'BEGIN { exit !(m < 0.4) }' || { echo "dark look is not dark" >&2; exit 1; } ;;
  esac
  kill "$pid"
  wait "$pid" || true
}

shot light ""
shot dark "Adwaita:dark"
