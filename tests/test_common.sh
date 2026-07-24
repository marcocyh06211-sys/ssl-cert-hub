#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

# sanitize_domain
got="$(sanitize_domain 'www.Example.com')"
[[ "$got" == "www.Example.com" ]] || fail "sanitize kept dots/letters, got=$got"
got="$(sanitize_domain 'bad/name space')"
[[ "$got" != *"/"* ]] || fail "slash not removed"
[[ "$got" != *" "* ]] || fail "space not removed"
pass "sanitize_domain"

# timestamps format
ts="$(timestamp_compact)"
[[ ${#ts} -eq 12 ]] || fail "timestamp_compact length=${#ts}"
[[ "$ts" =~ ^[0-9]{12}$ ]] || fail "timestamp_compact not digits"
tsl="$(timestamp_log)"
[[ ${#tsl} -eq 14 ]] || fail "timestamp_log length=${#tsl}"
pass "timestamps"

# dirs
cert_hub_init_dirs
[[ -d "$IMPORT_DIR" && -d "$OUTPUT_DIR" && -d "$LOG_DIR" ]] || fail "dirs missing"
pass "cert_hub_init_dirs"

# openssl required function exists
type require_openssl >/dev/null || fail "require_openssl missing"
type has_keytool >/dev/null || fail "has_keytool missing"
pass "deps helpers exist"

echo "All common tests passed"
