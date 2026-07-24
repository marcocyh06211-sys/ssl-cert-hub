#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

# CSR via library path already covered; smoke: help exits 0
bash "$ROOT/cert-hub.sh" help >/dev/null
pass "help"

# Generate CSR using sourced noninteractive after loading via root
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/log.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/csr.sh"
out="$(generate_csr_noninteractive "e2e.example.com" "RSA" "2048")"
[[ -f "$out/e2e.example.com.csr" ]] || fail "e2e csr missing"
pass "e2e csr"

bash "$ROOT/cert-hub.sh" purge-logs >/dev/null
pass "e2e purge"

echo "All e2e tests passed"
