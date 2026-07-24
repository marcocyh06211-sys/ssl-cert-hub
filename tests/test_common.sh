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
[[ "$got" == "bad_name_space" ]] || fail "expected bad_name_space, got=$got"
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
for d in "$IMPORT_DIR" "$OUTPUT_DIR" "$LOG_DIR"; do
  mode="$(stat -f '%OLp' "$d" 2>/dev/null || stat -c '%a' "$d")"
  [[ "$mode" == "700" ]] || fail "expected mode 700 on $d, got $mode"
done
pass "cert_hub_init_dirs"

# helpers exist
type require_openssl >/dev/null || fail "require_openssl missing"
type has_keytool >/dev/null || fail "has_keytool missing"
type check_prerequisites >/dev/null || fail "check_prerequisites missing"
type make_output_dir >/dev/null || fail "make_output_dir missing"
pass "deps helpers exist"

# collision-safe output dir
d1="$(make_output_dir "collide.example")"
d2="$(make_output_dir "collide.example")"
[[ "$d1" != "$d2" ]] || fail "make_output_dir should avoid collisions"
[[ -d "$d1" && -d "$d2" ]] || fail "collision dirs missing"
pass "make_output_dir collision"

# prerequisites soft path (bash only)
check_prerequisites 1
pass "check_prerequisites soft"

# safe config loader rejects expansions
bad="$ROOT/tests/fixtures-tmp-conf-bad"
mkdir -p "$(dirname "$bad")"
printf 'DEFAULT_KEY_SIZE=$(whoami)\n' > "$bad"
if load_cert_hub_conf "$bad" 2>/dev/null; then
  fail "load_cert_hub_conf should reject command substitution"
fi
rm -f "$bad"
pass "load_cert_hub_conf rejects expansions"

# openssl config value validation
if validate_openssl_config_value $'a\nb' "CN" 2>/dev/null; then
  fail "newline should be rejected"
fi
if validate_openssl_config_value 'x$(y)' "CN" 2>/dev/null; then
  fail "metachar should be rejected"
fi
validate_openssl_config_value "www.example.com" "CN" || fail "normal CN should pass"
pass "validate_openssl_config_value"

echo "All common tests passed"
