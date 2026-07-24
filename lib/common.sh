#!/usr/bin/env bash
# Common helpers for cert-hub. Expects PROJECT_ROOT set by entrypoint,
# or derives it from this file location when sourced directly.

if [[ -z "${PROJECT_ROOT:-}" ]]; then
  PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi

# Known config keys only (no arbitrary shell from conf files).
_CERT_HUB_CONF_KEYS="DEFAULT_KEY_TYPE DEFAULT_KEY_SIZE DEFAULT_EC_CURVE IMPORT_DIR_NAME OUTPUT_DIR_NAME LOG_DIR_NAME LOG_RETENTION_COUNT MIN_RSA_KEY_SIZE ALLOWED_EC_CURVES MIN_P12_PASSWORD_LEN"

# Load KEY=VALUE conf safely. Rejects command substitution and unknown keys.
load_cert_hub_conf() {
  local conf_path="$1"
  local line key val
  [[ -f "$conf_path" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    # trim CR, skip blank/comments
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    if [[ ! "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      echo "ERROR: invalid config line in $conf_path: $line" >&2
      return 1
    fi
    key="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    # strip optional matching quotes
    if [[ "$val" =~ ^\"(.*)\"$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    fi
    case " $_CERT_HUB_CONF_KEYS " in
      *" $key "*) ;;
      *)
        echo "ERROR: unknown config key: $key" >&2
        return 1
        ;;
    esac
    if [[ "$val" == *'$('* || "$val" == *'`'* || "$val" == *'$'* ]]; then
      echo "ERROR: config value for $key contains forbidden expansion syntax" >&2
      return 1
    fi
    printf -v "$key" '%s' "$val"
  done < "$conf_path"
}

CONF="$PROJECT_ROOT/config/cert-hub.conf"
if [[ -f "$CONF" ]]; then
  load_cert_hub_conf "$CONF" || exit 1
fi

IMPORT_DIR="${PROJECT_ROOT}/${IMPORT_DIR_NAME:-import}"
OUTPUT_DIR="${PROJECT_ROOT}/${OUTPUT_DIR_NAME:-output}"
LOG_DIR="${PROJECT_ROOT}/${LOG_DIR_NAME:-logs}"
DEFAULT_KEY_TYPE="${DEFAULT_KEY_TYPE:-RSA}"
DEFAULT_KEY_SIZE="${DEFAULT_KEY_SIZE:-2048}"
DEFAULT_EC_CURVE="${DEFAULT_EC_CURVE:-prime256v1}"
LOG_RETENTION_COUNT="${LOG_RETENTION_COUNT:-3}"
MIN_RSA_KEY_SIZE="${MIN_RSA_KEY_SIZE:-2048}"
ALLOWED_EC_CURVES="${ALLOWED_EC_CURVES:-prime256v1 secp384r1 secp521r1}"
MIN_P12_PASSWORD_LEN="${MIN_P12_PASSWORD_LEN:-8}"

cert_hub_init_dirs() {
  mkdir -m 700 -p "$IMPORT_DIR" "$OUTPUT_DIR" "$LOG_DIR"
  chmod 700 "$IMPORT_DIR" "$OUTPUT_DIR" "$LOG_DIR"
}

require_bash() {
  if [[ -z "${BASH_VERSINFO:-}" ]]; then
    echo "ERROR: Bash 3.2+ is required (not plain sh)." >&2
    exit 1
  fi
  if (( BASH_VERSINFO[0] < 3 )) || { (( BASH_VERSINFO[0] == 3 )) && (( BASH_VERSINFO[1] < 2 )); }; then
    echo "ERROR: Bash 3.2+ is required (found ${BASH_VERSION:-unknown})." >&2
    exit 1
  fi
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

# Startup checks. soft=1 skips OpenSSL (for help).
check_prerequisites() {
  local soft="${1:-0}"
  require_bash
  if [[ "$soft" == "1" ]]; then
    return 0
  fi
  require_openssl
  if has_keytool; then
    echo "OK: openssl=$(command -v openssl); keytool available (JKS enabled)" >&2
  else
    echo "OK: openssl=$(command -v openssl); keytool missing or stub (JKS will be skipped)" >&2
  fi
}

sanitize_domain() {
  local raw="$1"
  # Keep alnum, dot, hyphen, underscore; replace others with underscore
  printf '%s' "$raw" | tr -c 'A-Za-z0-9._-' '_'
}

# Reject newlines and OpenSSL config metacharacters in DN/SAN values.
validate_openssl_config_value() {
  local v="$1"
  local label="${2:-value}"
  [[ -z "$v" ]] && return 0
  if [[ "$v" == *$'\n'* || "$v" == *$'\r'* ]]; then
    echo "ERROR: $label contains a newline" >&2
    return 1
  fi
  case "$v" in
    *'['*| *']'*| *'$'*| *'`'*| *'='*)
      echo "ERROR: $label contains forbidden characters for OpenSSL config" >&2
      return 1
      ;;
  esac
  return 0
}

validate_key_params() {
  local key_type="$1"
  local size_or_curve="$2"
  if [[ "$key_type" == "ECDSA" || "$key_type" == "EC" ]]; then
    local c
    for c in $ALLOWED_EC_CURVES; do
      if [[ "$size_or_curve" == "$c" ]]; then
        return 0
      fi
    done
    echo "ERROR: EC curve not allowed: $size_or_curve (allowed: $ALLOWED_EC_CURVES)" >&2
    return 1
  fi
  if [[ ! "$size_or_curve" =~ ^[0-9]+$ ]]; then
    echo "ERROR: RSA key size must be an integer" >&2
    return 1
  fi
  if (( size_or_curve < MIN_RSA_KEY_SIZE )); then
    echo "ERROR: RSA key size must be >= $MIN_RSA_KEY_SIZE (got $size_or_curve)" >&2
    return 1
  fi
  return 0
}

# Write secret to mode-600 temp file; prints path. Tracked for cleanup.
CERT_HUB_PASS_FILES=()
cert_hub_write_pass_file() {
  local content="$1"
  local f
  f="$(mktemp)"
  chmod 600 "$f"
  printf '%s' "$content" > "$f"
  CERT_HUB_PASS_FILES+=("$f")
  printf '%s\n' "$f"
}

cert_hub_clear_pass_files() {
  local f
  for f in "${CERT_HUB_PASS_FILES[@]+"${CERT_HUB_PASS_FILES[@]}"}"; do
    rm -f "$f"
  done
  CERT_HUB_PASS_FILES=()
}

require_pass_file() {
  local path="$1"
  local label="${2:-password file}"
  if [[ -z "$path" || ! -f "$path" ]]; then
    echo "ERROR: $label not found (pass a file path containing the secret, not the secret itself)" >&2
    return 1
  fi
  return 0
}

read_pass_file() {
  local path="$1"
  # Read file contents without adding newline interpretation beyond what's stored
  cat "$path"
}

password_meets_min_length() {
  local pass="$1"
  local min="${MIN_P12_PASSWORD_LEN:-8}"
  local len=${#pass}
  if (( len < min )); then
    echo "ERROR: password must be at least $min characters" >&2
    return 1
  fi
  return 0
}

timestamp_compact() {
  date '+%Y%m%d%H%M'
}

timestamp_log() {
  date '+%Y%m%d%H%M%S'
}

# Unique output dir: <safe>_yyyymmddHHmm, with _N suffix on collision.
make_output_dir() {
  local safe="$1"
  local ts base out_dir n=0
  ts="$(timestamp_compact)"
  base="${OUTPUT_DIR}/${safe}_${ts}"
  out_dir="$base"
  while [[ -e "$out_dir" ]]; do
    n=$((n + 1))
    out_dir="${base}_${n}"
  done
  mkdir -m 700 -p "$out_dir"
  chmod 700 "$out_dir"
  printf '%s\n' "$out_dir"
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

# Prompt for a password with confirmation and min-length check. Prints to stdout.
prompt_password_confirmed() {
  local prompt="$1"
  local p1="" p2=""
  while true; do
    read -r -s -p "$prompt: " p1
    printf '\n'
    read -r -s -p "Confirm password: " p2
    printf '\n'
    if [[ "$p1" != "$p2" ]]; then
      echo "ERROR: passwords do not match" >&2
      continue
    fi
    if ! password_meets_min_length "$p1"; then
      continue
    fi
    printf '%s' "$p1"
    return 0
  done
}
