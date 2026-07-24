#!/usr/bin/env bash
# Logging and retention. Requires common.sh sourced first.

_cert_hub_active_log_state="${LOG_DIR}/.cert_hub_active_log"

_cert_hub_resolve_log_file() {
  if [[ -n "${CERT_HUB_LOG_FILE:-}" ]]; then
    return 0
  fi
  if [[ -f "$_cert_hub_active_log_state" ]]; then
    CERT_HUB_LOG_FILE="$(< "$_cert_hub_active_log_state")"
  fi
}

log_start() {
  local action="$1"
  local label="$2"
  local safe
  safe="$(sanitize_domain "$label")"
  [[ -n "$safe" ]] || safe="unknown"
  mkdir -p "$LOG_DIR"
  local ts
  ts="$(timestamp_log)"
  CERT_HUB_LOG_FILE="${LOG_DIR}/${action}_${safe}_${ts}.log"
  printf '%s' "$CERT_HUB_LOG_FILE" > "$_cert_hub_active_log_state"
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
  _cert_hub_resolve_log_file
  [[ -n "${CERT_HUB_LOG_FILE:-}" ]] || return 0
  printf '%s INFO %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$msg" >> "$CERT_HUB_LOG_FILE"
}

log_finish() {
  local result="$1"
  local detail="${2:-}"
  _cert_hub_resolve_log_file
  [[ -n "${CERT_HUB_LOG_FILE:-}" ]] || return 0
  printf '%s result=%s detail=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$result" "$detail" >> "$CERT_HUB_LOG_FILE"
}

purge_old_logs() {
  mkdir -p "$LOG_DIR"
  local days="${LOG_RETENTION_DAYS:-30}"
  local count=0
  local f
  # Portable: iterate and use find -mtime
  while IFS= read -r -d '' f; do
    rm -f "$f"
    count=$((count + 1))
  done < <(find "$LOG_DIR" -type f -name '*.log' -mtime +"$days" -print0 2>/dev/null)
  printf '%s\n' "$count"
}
