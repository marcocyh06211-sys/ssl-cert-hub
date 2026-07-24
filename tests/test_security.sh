#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/log.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/csr.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/import.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

require_openssl
cert_hub_init_dirs

tmp="$ROOT/tests/fixtures-tmp-security"
rm -rf "$tmp"
mkdir -p "$tmp"

# M1: sensitive dirs mode 700
for d in "$IMPORT_DIR" "$OUTPUT_DIR" "$LOG_DIR"; do
  mode="$(stat -f '%OLp' "$d" 2>/dev/null || stat -c '%a' "$d")"
  [[ "$mode" == "700" ]] || fail "expected mode 700 on $d, got $mode"
done
pass "dirs mode 700"

# H2: reject openssl config injection in CN
if generate_csr_noninteractive $'evil.com\n.include /etc/passwd' "RSA" "2048" >/dev/null 2>&1; then
  fail "newline CN should be rejected"
fi
if generate_csr_noninteractive 'evil$(id).com' "RSA" "2048" >/dev/null 2>&1; then
  fail "metachar CN should be rejected"
fi
pass "CN injection rejected"

# M3: reject weak RSA / unknown curve
if generate_csr_noninteractive "weak.example.com" "RSA" "1024" >/dev/null 2>&1; then
  fail "RSA 1024 should be rejected"
fi
if generate_csr_noninteractive "badcurve.example.com" "ECDSA" "secp112r1" >/dev/null 2>&1; then
  fail "disallowed EC curve should be rejected"
fi
pass "key strength enforced"

# L3: no active-log state file on disk
out_csr="$(generate_csr_noninteractive "sec.example.com" "RSA" "2048")"
[[ ! -e "$LOG_DIR/.cert_hub_active_log" ]] || fail "active log pointer file should not exist"
[[ -f "$out_csr/sec.example.com.key" ]] || fail "csr key missing"
key_mode="$(stat -f '%OLp' "$out_csr/sec.example.com.key" 2>/dev/null || stat -c '%a' "$out_csr/sec.example.com.key")"
[[ "$key_mode" == "600" ]] || fail "key mode should be 600, got $key_mode"
pass "no active-log file; key 600"

# H1/L1: passwords via files, not raw argv; M2: p12 mode 600; I1: basename in log
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/leaf.key" -out "$tmp/leaf.pem" \
  -days 1 -subj "/CN=sec.import.local" >/dev/null 2>&1
printf 'changeit1' > "$tmp/p12.pass"
chmod 600 "$tmp/p12.pass"
out_imp="$(import_convert_noninteractive "$tmp/leaf.pem" "$tmp/leaf.key" "" "sec.import.local" "$tmp/p12.pass")"
[[ -f "$out_imp/cert.p12" ]] || fail "missing p12"
p12_mode="$(stat -f '%OLp' "$out_imp/cert.p12" 2>/dev/null || stat -c '%a' "$out_imp/cert.p12")"
[[ "$p12_mode" == "600" ]] || fail "p12 mode should be 600, got $p12_mode"
if has_keytool && [[ -f "$out_imp/cert.jks" ]]; then
  jks_mode="$(stat -f '%OLp' "$out_imp/cert.jks" 2>/dev/null || stat -c '%a' "$out_imp/cert.jks")"
  [[ "$jks_mode" == "600" ]] || fail "jks mode should be 600, got $jks_mode"
fi
# I1: log should not contain absolute key path
shopt -s nullglob
imp_logs=("$LOG_DIR"/import_sec.import.local_*.log)
[[ ${#imp_logs[@]} -gt 0 ]] || fail "no import log"
if grep -F "$tmp/leaf.key" "${imp_logs[@]}" 2>/dev/null; then
  fail "log should not contain absolute key path"
fi
grep -q 'key=leaf.key' "${imp_logs[@]}" || fail "log should record key basename"
pass "pass-file import; p12 600; key basename logged"

# raw password string as 5th arg must fail (API is pass-file only)
if import_convert_noninteractive "$tmp/leaf.pem" "$tmp/leaf.key" "" "sec.import.rawpass" "changeit1" >/dev/null 2>&1; then
  fail "raw password argv should be rejected (expect pass file)"
fi
pass "raw password argv rejected"

# L2: unrelated chain notes verify failure but still builds fullchain
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/chain.key" -out "$tmp/chain.pem" \
  -days 1 -subj "/CN=other.chain.local" >/dev/null 2>&1
out_ch="$(import_convert_noninteractive "$tmp/leaf.pem" "" "$tmp/chain.pem" "sec.import.chain" "")"
grep -q 'chain_verify=fail' "$out_ch/summary.txt" || fail "expected chain_verify=fail"
grep -c "BEGIN CERTIFICATE" "$out_ch/fullchain.pem" | grep -q '^2$' || fail "fullchain should still have 2 certs"
pass "chain verify reported"

# L4: safe config rejects command substitution / unknown exec
bad_conf="$tmp/bad.conf"
printf 'DEFAULT_KEY_SIZE=$(echo pwned)\n' > "$bad_conf"
if load_cert_hub_conf "$bad_conf" 2>/dev/null; then
  fail "config with command substitution should be rejected"
fi
pass "safe config parse"

# I2: short p12 password rejected
printf 'short' > "$tmp/short.pass"
chmod 600 "$tmp/short.pass"
if import_convert_noninteractive "$tmp/leaf.pem" "$tmp/leaf.key" "" "sec.import.shortpass" "$tmp/short.pass" >/dev/null 2>&1; then
  fail "short p12 password should be rejected"
fi
pass "short p12 password rejected"

# M4: encrypted key generation via pass file
printf 'encrypt-me-ok' > "$tmp/key.pass"
chmod 600 "$tmp/key.pass"
enc_out="$(generate_csr_noninteractive "enckey.example.com" "RSA" "2048" "" "$tmp/key.pass")"
[[ -f "$enc_out/enckey.example.com.key" ]] || fail "encrypted key missing"
if openssl pkey -in "$enc_out/enckey.example.com.key" -noout >/dev/null 2>&1; then
  fail "key should require passphrase"
fi
openssl pkey -in "$enc_out/enckey.example.com.key" -passin "file:$tmp/key.pass" -noout >/dev/null \
  || fail "encrypted key should open with pass file"
pass "optional encrypted private key"

rm -rf "$tmp"
echo "All security tests passed"
