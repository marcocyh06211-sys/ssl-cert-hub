#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

[[ -x "$ROOT/cert-hub.sh" || -f "$ROOT/cert-hub.sh" ]] || fail "cert-hub.sh missing"

out="$(bash "$ROOT/cert-hub.sh" help)"
echo "$out" | grep -qi "Generate CSR\|csr" || fail "help missing csr"
echo "$out" | grep -qi "import" || fail "help missing import"
echo "$out" | grep -qi "purge" || fail "help missing purge"
pass "help subcommand"

# purge-logs should run without error
bash "$ROOT/cert-hub.sh" purge-logs >/dev/null
pass "purge-logs subcommand"

# unknown command exits non-zero
if bash "$ROOT/cert-hub.sh" not-a-command >/dev/null 2>&1; then
  fail "unknown command should fail"
fi
pass "unknown command rejected"

echo "All help/dispatch tests passed"
