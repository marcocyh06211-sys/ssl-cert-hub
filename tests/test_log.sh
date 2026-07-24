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

# start / info / finish (do not capture log_start in a subshell — path lives in CERT_HUB_LOG_FILE)
log_start "csr" "example.com" >/dev/null
logfile="${CERT_HUB_LOG_FILE:-}"
[[ -n "$logfile" && -f "$logfile" ]] || fail "log file not created: $logfile"
log_info "generated files in output"
log_finish "ok" "output/example.com_test"
grep -q "action=csr" "$logfile" || fail "missing action"
grep -q "result=ok" "$logfile" || fail "missing result"
! grep -qi "BEGIN PRIVATE" "$logfile" || fail "private key leaked"
[[ ! -e "$LOG_DIR/.cert_hub_active_log" ]] || fail "active log pointer file should not exist"
[[ -z "${CERT_HUB_LOG_FILE:-}" ]] || fail "CERT_HUB_LOG_FILE should be unset after finish"
pass "log_start/info/finish"

# retention: keep only newest LOG_RETENTION_COUNT executions
rm -f "$LOG_DIR"/*.log
LOG_RETENTION_COUNT=3
echo "old1" > "$LOG_DIR/a_oldest.log"
echo "old2" > "$LOG_DIR/b_mid.log"
echo "old3" > "$LOG_DIR/c_newer.log"
echo "old4" > "$LOG_DIR/d_newer2.log"
echo "old5" > "$LOG_DIR/e_latest.log"
touch -t 202001010101.00 "$LOG_DIR/a_oldest.log"
touch -t 202001020101.00 "$LOG_DIR/b_mid.log"
touch -t 202001030101.00 "$LOG_DIR/c_newer.log"
touch -t 202001040101.00 "$LOG_DIR/d_newer2.log"
touch -t 202001050101.00 "$LOG_DIR/e_latest.log"

deleted="$(purge_old_logs)"
shopt -s nullglob
remaining=("$LOG_DIR"/*.log)
shopt -u nullglob
[[ ${#remaining[@]} -eq 3 ]] || fail "expected 3 logs kept, got ${#remaining[@]}"
[[ -f "$LOG_DIR/e_latest.log" ]] || fail "newest log was deleted"
[[ -f "$LOG_DIR/d_newer2.log" ]] || fail "2nd newest log was deleted"
[[ -f "$LOG_DIR/c_newer.log" ]] || fail "3rd newest log was deleted"
[[ ! -f "$LOG_DIR/a_oldest.log" ]] || fail "oldest log not purged"
[[ ! -f "$LOG_DIR/b_mid.log" ]] || fail "2nd oldest log not purged"
[[ "$deleted" -eq 2 ]] || fail "expected 2 deleted, got $deleted"
pass "purge_old_logs ($deleted deleted, 3 kept)"

echo "All log tests passed"
