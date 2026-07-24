#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/log.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/csr.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

require_openssl
cert_hub_init_dirs

# empty domain fails
if generate_csr_noninteractive "" "RSA" "2048" >/dev/null 2>&1; then
  fail "empty domain should fail"
fi
pass "empty domain rejected"

domain="test.example.com"
out_dir="$(generate_csr_noninteractive "$domain" "RSA" "2048" "www.example.com")"
[[ -d "$out_dir" ]] || fail "missing out dir $out_dir"
base="$(basename "$out_dir")"
[[ "$base" =~ ^${domain}_[0-9]{12}(_[0-9]+)?$ ]] || fail "bad folder name $base"

[[ -f "$out_dir/${domain}.key" ]] || fail "missing key"
[[ -f "$out_dir/${domain}.csr" ]] || fail "missing csr"
[[ -f "$out_dir/${domain}.csr.pem" ]] || fail "missing csr.pem"
[[ -f "$out_dir/request.txt" ]] || fail "missing request.txt"

openssl req -in "$out_dir/${domain}.csr" -noout -verify >/dev/null || fail "csr invalid"
grep -q "CN=${domain}" "$out_dir/request.txt" || fail "request.txt missing CN"
grep -q "SANs=${domain},www.example.com" "$out_dir/request.txt" || fail "request.txt SANs should include CN+extras"

# no on-disk active log pointer
[[ ! -e "$LOG_DIR/.cert_hub_active_log" ]] || fail "active log pointer file should not exist"

# log created
shopt -s nullglob
logs=("$LOG_DIR"/csr_*.log)
[[ ${#logs[@]} -gt 0 ]] || fail "no csr log"
pass "generate_csr_noninteractive RSA"

# ECDSA path
ec_out="$(generate_csr_noninteractive "ec.example.com" "ECDSA" "$DEFAULT_EC_CURVE")"
[[ -f "$ec_out/ec.example.com.csr" ]] || fail "missing ecdsa csr"
openssl req -in "$ec_out/ec.example.com.csr" -noout -verify >/dev/null || fail "ecdsa csr invalid"
pass "generate_csr_noninteractive ECDSA"

# menu mode re-prompts empty CN then succeeds (defaults for remaining prompts)
# prompts: empty CN, CN, key type, size, O, OU, C, ST, L, SANs?, encrypt?
menu_out="$(
  printf '\nmenu.example.com\n\n\n\n\n\n\n\nn\nn\n' | CERT_HUB_MENU_MODE=1 generate_csr 2>/dev/null | sed -n 's/^CSR written to: //p'
)"
[[ -n "$menu_out" && -d "$menu_out" ]] || fail "menu re-prompt CSR failed"
pass "menu empty CN re-prompt"

echo "All csr tests passed"
