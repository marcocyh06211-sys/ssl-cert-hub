#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/log.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/import.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

require_openssl
cert_hub_init_dirs

tmp="$ROOT/tests/fixtures-tmp"
rm -rf "$tmp"
mkdir -p "$tmp"

# self-signed leaf for conversion tests
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/leaf.key" -out "$tmp/leaf.pem" \
  -days 1 -subj "/CN=import.test.local" >/dev/null 2>&1

out_dir="$(import_convert_noninteractive "$tmp/leaf.pem" "$tmp/leaf.key" "" "import.test.local" "changeit")"

[[ -f "$out_dir/cert.pem" ]] || fail "missing cert.pem"
[[ -f "$out_dir/cert.der" ]] || fail "missing cert.der"
[[ -f "$out_dir/fullchain.pem" ]] || fail "missing fullchain.pem"
[[ -f "$out_dir/cert.p12" ]] || fail "missing cert.p12"
[[ -f "$out_dir/summary.txt" ]] || fail "missing summary.txt"

if has_keytool; then
  [[ -f "$out_dir/cert.jks" ]] || fail "keytool present but cert.jks missing"
  grep -q "jks=ok" "$out_dir/summary.txt" || fail "summary missing jks=ok"
else
  grep -q "jks=skipped" "$out_dir/summary.txt" || fail "summary missing jks=skipped"
fi

# no-key path skips p12/jks
out2="$(import_convert_noninteractive "$tmp/leaf.pem" "" "" "import.test.local.nokey" "")"
[[ -f "$out2/cert.pem" ]] || fail "no-key missing pem"
[[ ! -f "$out2/cert.p12" ]] || fail "p12 should be skipped without key"
grep -q "p12=skipped" "$out2/summary.txt" || fail "summary should note p12 skipped"

# mismatched key must fail before usable p12
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/other.key" -out "$tmp/other.pem" \
  -days 1 -subj "/CN=other.test.local" >/dev/null 2>&1
if import_convert_noninteractive "$tmp/leaf.pem" "$tmp/other.key" "" "import.test.local" "changeit" >/dev/null 2>&1; then
  fail "mismatched key should fail import"
fi

rm -rf "$tmp"
pass "import_convert_noninteractive"
echo "All import tests passed"
