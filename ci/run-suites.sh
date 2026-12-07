#!/usr/bin/env bash
# Runs every build step whose name starts with "$1-" (test, e2e) as its own
# `zig build` invocation, so a failing or crashing suite never stops the ones
# after it. Prints a summary (also to the GitHub job summary) and exits 1 if
# any suite failed. Extra arguments go to every `zig build`. A single test
# that hangs is ended after $TEST_TIMEOUT (default 60s) and counts as failed.
set -u
prefix=${1:?usage: run-suites.sh <prefix> [zig build args...]}
shift

mapfile -t suites < <(zig build -l "$@" | awk -v p="$prefix-" 'index($1, p) == 1 { print $1 }')
if [ ${#suites[@]} -eq 0 ]; then echo "no $prefix-* steps" >&2; exit 1; fi

passed=() failed=()
for suite in "${suites[@]}"; do
  echo "::group::$suite"
  if zig build "$suite" --summary all --test-timeout "${TEST_TIMEOUT:-60s}" "$@"; then passed+=("$suite"); else failed+=("$suite"); fi
  echo "::endgroup::"
done

report() {
  echo "| suite | result |"
  echo "|---|---|"
  for s in "${passed[@]}"; do echo "| $s | ✅ pass |"; done
  for s in "${failed[@]}"; do echo "| $s | ❌ FAIL |"; done
}
report
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && { echo "### $prefix suites on $(uname -s)"; report; } >> "$GITHUB_STEP_SUMMARY"
echo "${#passed[@]} passed, ${#failed[@]} failed"
[ ${#failed[@]} -eq 0 ]
