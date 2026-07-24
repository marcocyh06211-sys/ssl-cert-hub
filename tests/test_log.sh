#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/log.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

cert_hub_init_dirs

# start / info / finish
logfile="$(log_start "csr" "example.com")"
[[ -f "$logfile" ]] || fail "log file not created: $logfile"
log_info "generated files in output"
log_finish "ok" "output/example.com_test"
grep -q "action=csr" "$logfile" || fail "missing action"
grep -q "result=ok" "$logfile" || fail "missing result"
! grep -qi "BEGIN PRIVATE" "$logfile" || fail "private key leaked"
pass "log_start/info/finish"

# retention: old file deleted, new kept
old="$LOG_DIR/old_dummy.log"
new="$LOG_DIR/new_dummy.log"
echo "old" > "$old"
echo "new" > "$new"
# Set mtime to 40 days ago (macOS and Linux)
if touch -A -40000000 "$old" 2>/dev/null; then
  :
elif touch -d "40 days ago" "$old" 2>/dev/null; then
  :
else
  # fallback: use find -mtime by adjusting via perl/python if needed
  perl -e 'utime time-40*86400, time-40*86400, $ARGV[0]' "$old"
fi
deleted="$(purge_old_logs)"
[[ -f "$new" ]] || fail "new log was deleted"
[[ ! -f "$old" ]] || fail "old log not purged"
pass "purge_old_logs ($deleted)"

echo "All log tests passed"
