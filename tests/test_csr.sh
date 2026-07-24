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

domain="test.example.com"
out_dir="$(generate_csr_noninteractive "$domain" "RSA" "2048" "www.example.com")"
[[ -d "$out_dir" ]] || fail "missing out dir $out_dir"
base="$(basename "$out_dir")"
[[ "$base" == ${domain}_* ]] || fail "bad folder name $base"
[[ ${#base} -eq $((${#domain} + 1 + 12)) ]] || fail "timestamp not yyyymmddHHmm in $base"

[[ -f "$out_dir/${domain}.key" ]] || fail "missing key"
[[ -f "$out_dir/${domain}.csr" ]] || fail "missing csr"
[[ -f "$out_dir/${domain}.csr.pem" ]] || fail "missing csr.pem"
[[ -f "$out_dir/request.txt" ]] || fail "missing request.txt"

openssl req -in "$out_dir/${domain}.csr" -noout -verify >/dev/null || fail "csr invalid"
grep -q "CN=${domain}" "$out_dir/request.txt" || fail "request.txt missing CN"
grep -q "www.example.com" "$out_dir/request.txt" || fail "request.txt missing SAN"

# log created
shopt -s nullglob
logs=("$LOG_DIR"/csr_*.log)
[[ ${#logs[@]} -gt 0 ]] || fail "no csr log"
pass "generate_csr_noninteractive"

echo "All csr tests passed"
