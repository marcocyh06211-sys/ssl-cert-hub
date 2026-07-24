#!/usr/bin/env bash
# Logging and retention. Requires common.sh sourced first.
# Log path is kept in CERT_HUB_LOG_FILE (process env only — no on-disk pointer).

_file_mtime_epoch() {
  local f="$1"
  if stat -f '%m' "$f" >/dev/null 2>&1; then
    stat -f '%m' "$f"
  else
    stat -c '%Y' "$f"
  fi
}

_logs_newest_first() {
  local f
  shopt -s nullglob
  for f in "$LOG_DIR"/*.log; do
    [[ -f "$f" ]] || continue
    printf '%s\t%s\n' "$(_file_mtime_epoch "$f")" "$f"
  done
  shopt -u nullglob
}

log_start() {
  local action="$1"
  local label="$2"
  local safe
  safe="$(sanitize_domain "$label")"
  [[ -n "$safe" ]] || safe="unknown"
  mkdir -m 700 -p "$LOG_DIR"
  chmod 700 "$LOG_DIR"
  local ts
  ts="$(timestamp_log)"
  CERT_HUB_LOG_FILE="${LOG_DIR}/${action}_${safe}_${ts}.log"
  {
    printf 'timestamp=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    printf 'action=%s\n' "$action"
    printf 'label=%s\n' "$label"
    printf 'status=started\n'
  } > "$CERT_HUB_LOG_FILE"
  printf '%s\n' "$CERT_HUB_LOG_FILE"
}

log_info() {
  local msg="$1"
  [[ -n "${CERT_HUB_LOG_FILE:-}" ]] || return 0
  printf '%s INFO %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$msg" >> "$CERT_HUB_LOG_FILE"
}

log_finish() {
  local result="$1"
  local detail="${2:-}"
  [[ -n "${CERT_HUB_LOG_FILE:-}" ]] || return 0
  printf '%s result=%s detail=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$result" "$detail" >> "$CERT_HUB_LOG_FILE"
  unset CERT_HUB_LOG_FILE
}

purge_old_logs() {
  mkdir -m 700 -p "$LOG_DIR"
  chmod 700 "$LOG_DIR"
  local keep="${LOG_RETENTION_COUNT:-3}"
  local count=0
  local idx=0
  local f
  # Newest first via mtime (stat), keep only the last N executions
  while IFS=$'\t' read -r _ f; do
    [[ -z "$f" || ! -f "$f" ]] && continue
    idx=$((idx + 1))
    if (( idx > keep )); then
      rm -f "$f"
      count=$((count + 1))
    fi
  done < <(_logs_newest_first | sort -rn -k1,1)
  printf '%s\n' "$count"
}
