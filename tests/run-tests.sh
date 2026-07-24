#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
failed=0
shopt -s nullglob
for t in "$ROOT"/tests/test_*.sh; do
  echo "=== $(basename "$t") ==="
  if bash "$t"; then
    echo
  else
    failed=1
    echo
  fi
done
shopt -u nullglob
[[ $failed -eq 0 ]] || exit 1
echo "ALL TESTS PASSED"
