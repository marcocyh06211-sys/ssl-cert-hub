#!/usr/bin/env bash
# Common helpers for cert-hub. Expects PROJECT_ROOT set by entrypoint,
# or derives it from this file location when sourced directly.

if [[ -z "${PROJECT_ROOT:-}" ]]; then
  PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi

CONF="$PROJECT_ROOT/config/cert-hub.conf"
if [[ -f "$CONF" ]]; then
  # shellcheck source=/dev/null
  source "$CONF"
fi

IMPORT_DIR="${PROJECT_ROOT}/${IMPORT_DIR_NAME:-import}"
OUTPUT_DIR="${PROJECT_ROOT}/${OUTPUT_DIR_NAME:-output}"
LOG_DIR="${PROJECT_ROOT}/${LOG_DIR_NAME:-logs}"
DEFAULT_KEY_TYPE="${DEFAULT_KEY_TYPE:-RSA}"
DEFAULT_KEY_SIZE="${DEFAULT_KEY_SIZE:-2048}"
DEFAULT_EC_CURVE="${DEFAULT_EC_CURVE:-prime256v1}"
LOG_RETENTION_DAYS="${LOG_RETENTION_DAYS:-30}"

cert_hub_init_dirs() {
  mkdir -p "$IMPORT_DIR" "$OUTPUT_DIR" "$LOG_DIR"
}

require_openssl() {
  if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl is required but not found on PATH." >&2
    exit 1
  fi
}

has_keytool() {
  command -v keytool >/dev/null 2>&1 || return 1
  keytool -help >/dev/null 2>&1
}

sanitize_domain() {
  local raw="$1"
  # Keep alnum, dot, hyphen, underscore; replace others with underscore
  printf '%s' "$raw" | tr -c 'A-Za-z0-9._-' '_'
}

timestamp_compact() {
  date '+%Y%m%d%H%M'
}

timestamp_log() {
  date '+%Y%m%d%H%M%S'
}

prompt_with_default() {
  local prompt="$1"
  local default="$2"
  local answer=""
  if [[ -n "$default" ]]; then
    read -r -p "$prompt [$default]: " answer
    printf '%s' "${answer:-$default}"
  else
    read -r -p "$prompt: " answer
    printf '%s' "$answer"
  fi
}

prompt_yes_no() {
  local prompt="$1"
  local default="${2:-n}"
  local hint="y/N"
  [[ "$default" == "y" ]] && hint="Y/n"
  local answer=""
  read -r -p "$prompt ($hint): " answer
  answer="${answer:-$default}"
  case "$answer" in
    y|Y|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}
