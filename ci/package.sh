#!/usr/bin/env bash
# Builds the release archives into $1 (default release-dist): one per platform, each
# a folder with the program, README.md and LICENSE, plus SHA256SUMS. The
# version is build.zig.zon's. Archives are reproducible: entries sorted,
# owners and times fixed (to the last commit's, or SOURCE_DATE_EPOCH).
# The Windows package includes the native app, but not WinDivert.
# Linux keeps its portable musl CLI and offers a separate glibc desktop bundle.
set -euo pipefail
export LC_ALL=C TZ=UTC
out=${1:-release-dist}
version=$(sed -n 's/^ *\.version = "\(.*\)",$/\1/p' build.zig.zon)
[ -n "$version" ] || { echo "no version in build.zig.zon" >&2; exit 1; }
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
stamp="@$SOURCE_DATE_EPOCH"

# Zig target, then the name in the archive. Windows ARM64 is left out:
# WinDivert has no ARM64 build.
targets=(
  x86_64-linux-musl:x86_64-linux
  aarch64-linux-musl:aarch64-linux
  x86_64-macos:x86_64-macos
  aarch64-macos:aarch64-macos
  x86_64-windows:x86_64-windows
  x86_64-linux-gnu:x86_64-linux-desktop
)

mkdir -p -- "$out"
if [[ -n "$(find "$out" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
  echo "output directory must be empty: $out" >&2
  exit 1
fi
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for pair in "${targets[@]}"; do
  target=${pair%%:*}
  name=zigproxy-$version-${pair##*:}
  build_args=(-Doptimize=ReleaseSafe -Dstrip=true --prefix "$work/$target")
  if [[ "$target" == x86_64-linux-gnu ]]; then
    # A native target discovers the host's glibc and desktop library paths.
    # A fully specified target is treated as cross-compiling even on x64 Linux.
    if [[ "$(uname -sm)" != "Linux x86_64" ]] || ! getconf GNU_LIBC_VERSION >/dev/null; then
      echo "The desktop package needs an x86_64 glibc Linux build host" >&2
      exit 1
    fi
    build_args+=(-Dcpu=baseline)
  else
    build_args+=("-Dtarget=$target")
  fi
  zig build "${build_args[@]}"
  mkdir "$work/$name"
  case $target in
    *windows*) exe=zigproxy.exe ;;
    *) exe=zigproxy ;;
  esac
  cp "$work/$target/bin/$exe" README.md LICENSE "$work/$name/"
  case $target in
    *windows*) cp "$work/$target/bin/zigproxy-app.exe" src/desktop/fonts/OFL-*.txt "$work/$name/" ;;
    *linux-gnu)
      cp "$work/$target/bin/zigproxy-app" src/desktop/fonts/OFL-*.txt "$work/$name/"
      cp "$work/$target/share/applications/zigproxy.desktop" "$work/$name/"
      ;;
  esac
  touch -d "$stamp" "$work/$name" "$work/$name"/*
  case $target in
    *windows*) (cd "$work" && zip -qrX "$out/$name.zip" "$name") ;;
    *) tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$stamp" -cf - "$name" | gzip -9n > "$out/$name.tar.gz" ;;
  esac
done

(cd "$out" && sha256sum -- *.tar.gz *.zip > SHA256SUMS)
echo "zigproxy $version:"
cat "$out/SHA256SUMS"
