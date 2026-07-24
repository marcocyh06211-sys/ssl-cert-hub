# SSL Cert Hub Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Bash SSL certificate hub that generates CSRs and converts provider certs into PEM/DER/PKCS#12/JKS/fullchain, with an interactive menu plus subcommands, process logging, and 30-day log retention.

**Architecture:** Single entrypoint `cert-hub.sh` sources modular libs under `lib/`. Users drop provider files in `import/`; results go to `output/<domain>_yyyymmddHHmm/`. Logging and retention live in `lib/log.sh`. OpenSSL is required; `keytool` is optional for JKS.

**Tech Stack:** Bash 3.2+ (macOS-compatible), OpenSSL, optional Java `keytool`, shell-based tests under `tests/`.

**Spec:** `docs/superpowers/specs/2026-07-24-ssl-cert-hub-design.md`

## Global Constraints

- Shell only (no Python/Node for core tooling)
- Do not use heredocs (`<<EOF`) in shell scripts — use `printf` / line appends instead
- Never log private keys or passwords
- OpenSSL required; missing `keytool` → skip JKS with warning
- Output folder name: `<domain>_yyyymmddHHmm` (no seconds)
- Log retention: 30 days (`LOG_RETENTION_DAYS=30`)
- Default key settings live in config; CSR always prompts (showing defaults)
- Paths relative to project root resolved by `cert-hub.sh`

---

## File structure

| Path | Responsibility |
|------|----------------|
| `cert-hub.sh` | Entrypoint: load config/libs, ensure dirs, menu or subcommand dispatch |
| `config/cert-hub.conf` | Defaults: key type/size, paths, retention |
| `lib/common.sh` | Root paths, mkdir, sanitize, deps check, prompt helpers, timestamp |
| `lib/log.sh` | Start/append/finish logs; purge old logs |
| `lib/csr.sh` | Interactive CSR generation via OpenSSL |
| `lib/import.sh` | Import + convert to PEM/DER/P12/JKS/fullchain |
| `lib/help.sh` | Manual / usage text |
| `import/.gitkeep` | Drop zone for provider certs |
| `output/.gitkeep` | Generated artifacts |
| `logs/.gitkeep` | Action logs |
| `tests/run-tests.sh` | Test runner |
| `tests/test_common.sh` | Unit tests for common helpers |
| `tests/test_log.sh` | Unit tests for logging/retention |
| `tests/test_csr.sh` | CSR generation test |
| `tests/test_import.sh` | Import/convert test |
| `README.md` | User-facing usage |

---

### Task 1: Scaffold, config, and common helpers

**Files:**
- Create: `config/cert-hub.conf`
- Create: `lib/common.sh`
- Create: `import/.gitkeep`, `output/.gitkeep`, `logs/.gitkeep`
- Create: `tests/run-tests.sh`, `tests/test_common.sh`
- Create: `.gitignore`

**Interfaces:**
- Consumes: nothing
- Produces:
  - Globals after sourcing conf + common: `PROJECT_ROOT`, `IMPORT_DIR`, `OUTPUT_DIR`, `LOG_DIR`, `DEFAULT_KEY_TYPE`, `DEFAULT_KEY_SIZE`, `DEFAULT_EC_CURVE`, `LOG_RETENTION_DAYS`
  - `cert_hub_init_dirs` — ensure import/output/logs exist
  - `require_openssl` — exit 1 if openssl missing
  - `has_keytool` — returns 0 if keytool on PATH
  - `sanitize_domain <name>` — stdout filesystem-safe label
  - `timestamp_compact` — stdout `yyyymmddHHmm`
  - `timestamp_log` — stdout `yyyymmddHHmmss`
  - `prompt_with_default <prompt> <default>` — stdout answer
  - `prompt_yes_no <prompt> <default_y_or_n>` — returns 0 for yes

- [ ] **Step 1: Write failing common tests**

Create `tests/test_common.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

# sanitize_domain
got="$(sanitize_domain 'www.Example.com')"
[[ "$got" == "www.Example.com" ]] || fail "sanitize kept dots/letters, got=$got"
got="$(sanitize_domain 'bad/name space')"
[[ "$got" != *"/"* ]] || fail "slash not removed"
[[ "$got" != *" "* ]] || fail "space not removed"
pass "sanitize_domain"

# timestamps format
ts="$(timestamp_compact)"
[[ ${#ts} -eq 12 ]] || fail "timestamp_compact length=${#ts}"
[[ "$ts" =~ ^[0-9]{12}$ ]] || fail "timestamp_compact not digits"
tsl="$(timestamp_log)"
[[ ${#tsl} -eq 14 ]] || fail "timestamp_log length=${#tsl}"
pass "timestamps"

# dirs
cert_hub_init_dirs
[[ -d "$IMPORT_DIR" && -d "$OUTPUT_DIR" && -d "$LOG_DIR" ]] || fail "dirs missing"
pass "cert_hub_init_dirs"

# openssl required function exists
type require_openssl >/dev/null || fail "require_openssl missing"
type has_keytool >/dev/null || fail "has_keytool missing"
pass "deps helpers exist"

echo "All common tests passed"
```

Create `tests/run-tests.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
failed=0
for t in "$ROOT"/tests/test_*.sh; do
  echo "=== $(basename "$t") ==="
  if bash "$t"; then
    echo
  else
    failed=1
    echo
  fi
done
[[ $failed -eq 0 ]] || exit 1
echo "ALL TESTS PASSED"
```

- [ ] **Step 2: Run tests — expect fail (common.sh missing)**

Run: `bash tests/run-tests.sh`  
Expected: FAIL sourcing `lib/common.sh` (No such file or directory)

- [ ] **Step 3: Implement config, gitignore, dirs, common.sh**

Create `config/cert-hub.conf`:

```bash
# Default key settings (CSR still prompts; these are shown as defaults)
DEFAULT_KEY_TYPE="RSA"
DEFAULT_KEY_SIZE="2048"
DEFAULT_EC_CURVE="prime256v1"

# Relative to project root
IMPORT_DIR_NAME="import"
OUTPUT_DIR_NAME="output"
LOG_DIR_NAME="logs"

LOG_RETENTION_DAYS=30
```

Create `.gitignore`:

```
output/*
!output/.gitkeep
logs/*
!logs/.gitkeep
import/*
!import/.gitkeep
*.key
*.p12
*.jks
.DS_Store
```

Create empty keepers: `import/.gitkeep`, `output/.gitkeep`, `logs/.gitkeep`

Create `lib/common.sh`:

```bash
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
  command -v keytool >/dev/null 2>&1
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
```

- [ ] **Step 4: Make tests executable and run**

Run:

```bash
chmod +x tests/run-tests.sh tests/test_common.sh
bash tests/run-tests.sh
```

Expected: `ALL TESTS PASSED` (only `test_common.sh` present)

- [ ] **Step 5: Commit**

```bash
git init
git add config/cert-hub.conf lib/common.sh import/.gitkeep output/.gitkeep logs/.gitkeep tests/ .gitignore docs/
git commit -m "feat: scaffold cert-hub config and common helpers"
```

---

### Task 2: Logging and 30-day retention

**Files:**
- Create: `lib/log.sh`
- Create: `tests/test_log.sh`
- Modify: (none required beyond tests)

**Interfaces:**
- Consumes: `LOG_DIR`, `LOG_RETENTION_DAYS`, `sanitize_domain`, `timestamp_log` from common
- Produces:
  - `log_start <action> <label>` — creates log file; sets `CERT_HUB_LOG_FILE`; echoes path
  - `log_info <message>` — append timestamped line
  - `log_finish <ok|fail> <detail>` — append result line
  - `purge_old_logs` — delete `*.log` in `LOG_DIR` older than `LOG_RETENTION_DAYS`; echo count deleted

- [ ] **Step 1: Write failing log tests**

Create `tests/test_log.sh`:

```bash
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
```

- [ ] **Step 2: Run test — expect fail**

Run: `bash tests/test_log.sh`  
Expected: FAIL sourcing `lib/log.sh`

- [ ] **Step 3: Implement `lib/log.sh`**

```bash
#!/usr/bin/env bash
# Logging and retention. Requires common.sh sourced first.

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
```

- [ ] **Step 4: Run log tests**

Run: `bash tests/test_log.sh`  
Expected: `All log tests passed`

- [ ] **Step 5: Commit**

```bash
git add lib/log.sh tests/test_log.sh
git commit -m "feat: add process logging and 30-day log retention"
```

---

### Task 3: CSR generation

**Files:**
- Create: `lib/csr.sh`
- Create: `tests/test_csr.sh`

**Interfaces:**
- Consumes: common helpers, `log_start`/`log_info`/`log_finish`/`purge_old_logs`, OpenSSL
- Produces:
  - `generate_csr` — interactive prompts; writes `output/<domain>_yyyymmddHHmm/{domain.key,domain.csr,domain.csr.pem,request.txt}`; returns 0 on success
  - `generate_csr_noninteractive` — for tests/automation: args `domain key_type key_size_or_curve [san1,san2,...]`; same outputs

Noninteractive signature (tests use this to avoid prompts):

```bash
generate_csr_noninteractive <domain> <RSA|ECDSA> <size_or_curve> [comma_separated_sans]
```

- [ ] **Step 1: Write failing CSR test**

Create `tests/test_csr.sh`:

```bash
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
```

- [ ] **Step 2: Run test — expect fail**

Run: `bash tests/test_csr.sh`  
Expected: FAIL sourcing `lib/csr.sh`

- [ ] **Step 3: Implement `lib/csr.sh`**

Implement both interactive and noninteractive paths. Write OpenSSL config with `printf` (no heredoc). Core logic:

```bash
#!/usr/bin/env bash
# CSR generation. Requires common.sh and log.sh.

_write_openssl_csr_config() {
  local conf_path="$1"
  local cn="$2"
  local sans_csv="$3"
  local idx=1
  : > "$conf_path"
  printf '%s\n' "[ req ]" >> "$conf_path"
  printf '%s\n' "default_bits = 2048" >> "$conf_path"
  printf '%s\n' "prompt = no" >> "$conf_path"
  printf '%s\n' "distinguished_name = dn" >> "$conf_path"
  printf '%s\n' "req_extensions = req_ext" >> "$conf_path"
  printf '%s\n' "[ dn ]" >> "$conf_path"
  printf 'CN = %s\n' "$cn" >> "$conf_path"
  [[ -n "${CSR_O:-}" ]] && printf 'O = %s\n' "$CSR_O" >> "$conf_path"
  [[ -n "${CSR_OU:-}" ]] && printf 'OU = %s\n' "$CSR_OU" >> "$conf_path"
  [[ -n "${CSR_C:-}" ]] && printf 'C = %s\n' "$CSR_C" >> "$conf_path"
  [[ -n "${CSR_ST:-}" ]] && printf 'ST = %s\n' "$CSR_ST" >> "$conf_path"
  [[ -n "${CSR_L:-}" ]] && printf 'L = %s\n' "$CSR_L" >> "$conf_path"
  printf '%s\n' "[ req_ext ]" >> "$conf_path"
  printf '%s\n' "subjectAltName = @alt_names" >> "$conf_path"
  printf '%s\n' "[ alt_names ]" >> "$conf_path"
  printf 'DNS.%d = %s\n' "$idx" "$cn" >> "$conf_path"
  idx=$((idx + 1))
  if [[ -n "$sans_csv" ]]; then
    local IFS=','
    local san
    for san in $sans_csv; do
      san="$(printf '%s' "$san" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
      [[ -z "$san" || "$san" == "$cn" ]] && continue
      printf 'DNS.%d = %s\n' "$idx" "$san" >> "$conf_path"
      idx=$((idx + 1))
    done
  fi
}

generate_csr_noninteractive() {
  local domain="$1"
  local key_type="$2"
  local size_or_curve="$3"
  local sans_csv="${4:-}"

  require_openssl
  cert_hub_init_dirs

  if [[ -z "$domain" ]]; then
    echo "ERROR: domain is required" >&2
    return 1
  fi

  local safe ts out_dir key_file csr_file csr_pem req_txt conf_path
  safe="$(sanitize_domain "$domain")"
  ts="$(timestamp_compact)"
  out_dir="${OUTPUT_DIR}/${safe}_${ts}"
  mkdir -p "$out_dir"

  local logfile
  logfile="$(log_start "csr" "$domain")"
  log_info "output_dir=$out_dir"
  log_info "key_type=$key_type size_or_curve=$size_or_curve"
  log_info "sans=${sans_csv:-none}"

  key_file="${out_dir}/${safe}.key"
  csr_file="${out_dir}/${safe}.csr"
  csr_pem="${out_dir}/${safe}.csr.pem"
  req_txt="${out_dir}/request.txt"
  conf_path="${out_dir}/openssl-csr.cnf"

  _write_openssl_csr_config "$conf_path" "$domain" "$sans_csv"

  if [[ "$key_type" == "ECDSA" || "$key_type" == "EC" ]]; then
    if ! openssl ecparam -name "$size_or_curve" -genkey -noout -out "$key_file"; then
      log_finish "fail" "ec keygen failed"
      return 1
    fi
  else
    if ! openssl genrsa -out "$key_file" "$size_or_curve"; then
      log_finish "fail" "rsa keygen failed"
      return 1
    fi
  fi
  chmod 600 "$key_file"

  if ! openssl req -new -key "$key_file" -out "$csr_file" -config "$conf_path"; then
    log_finish "fail" "csr generation failed"
    return 1
  fi
  cp "$csr_file" "$csr_pem"

  {
    printf 'CN=%s\n' "$domain"
    printf 'key_type=%s\n' "$key_type"
    printf 'size_or_curve=%s\n' "$size_or_curve"
    printf 'SANs=%s\n' "${sans_csv:-$domain}"
    printf 'O=%s\n' "${CSR_O:-}"
    printf 'OU=%s\n' "${CSR_OU:-}"
    printf 'C=%s\n' "${CSR_C:-}"
    printf 'ST=%s\n' "${CSR_ST:-}"
    printf 'L=%s\n' "${CSR_L:-}"
  } > "$req_txt"

  log_info "created key, csr, csr.pem, request.txt"
  log_finish "ok" "$out_dir"
  purge_old_logs >/dev/null
  printf '%s\n' "$out_dir"
}

generate_csr() {
  require_openssl
  cert_hub_init_dirs

  local domain key_type size_or_curve sans_csv=""
  domain="$(prompt_with_default "Domain (CN)" "")"
  if [[ -z "$domain" ]]; then
    echo "ERROR: domain is required" >&2
    return 1
  fi

  key_type="$(prompt_with_default "Key type (RSA/ECDSA)" "$DEFAULT_KEY_TYPE")"
  if [[ "$key_type" == "ECDSA" || "$key_type" == "EC" ]]; then
    size_or_curve="$(prompt_with_default "EC curve" "$DEFAULT_EC_CURVE")"
  else
    size_or_curve="$(prompt_with_default "RSA key size" "$DEFAULT_KEY_SIZE")"
  fi

  CSR_O="$(prompt_with_default "Organization (O)" "")"
  CSR_OU="$(prompt_with_default "Organizational Unit (OU)" "")"
  CSR_C="$(prompt_with_default "Country (C)" "")"
  CSR_ST="$(prompt_with_default "State/Province (ST)" "")"
  CSR_L="$(prompt_with_default "Locality (L)" "")"
  export CSR_O CSR_OU CSR_C CSR_ST CSR_L

  if prompt_yes_no "Add SANs?" "n"; then
    sans_csv="$(prompt_with_default "Comma-separated SANs" "")"
  fi

  local out
  out="$(generate_csr_noninteractive "$domain" "$key_type" "$size_or_curve" "$sans_csv")"
  echo "CSR written to: $out"
}
```

- [ ] **Step 4: Run CSR tests**

Run: `bash tests/test_csr.sh`  
Expected: `All csr tests passed`  
Also confirm files under `output/test.example.com_*`

- [ ] **Step 5: Commit**

```bash
git add lib/csr.sh tests/test_csr.sh
git commit -m "feat: add CSR generation with optional SANs"
```

---

### Task 4: Import and convert certificates

**Files:**
- Create: `lib/import.sh`
- Create: `tests/test_import.sh`

**Interfaces:**
- Consumes: common, log, openssl, optional keytool
- Produces:
  - `import_convert_noninteractive <cert_path> [key_path] [chain_path] [domain_label] [p12_password]`
  - `import_convert` — interactive picker from `import/`
  - Outputs under `output/<domain>_yyyymmddHHmm/`: `cert.pem`, `cert.der`, `fullchain.pem`, optional `cert.p12` / `cert.jks`, `summary.txt`

- [ ] **Step 1: Write failing import test**

Create `tests/test_import.sh` that generates a self-signed cert+key with OpenSSL into a temp dir, then converts:

```bash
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
out2="$(import_convert_noninteractive "$tmp/leaf.pem" "" "" "import.test.local" "")"
[[ -f "$out2/cert.pem" ]] || fail "no-key missing pem"
[[ ! -f "$out2/cert.p12" ]] || fail "p12 should be skipped without key"
grep -q "p12=skipped" "$out2/summary.txt" || fail "summary should note p12 skipped"

rm -rf "$tmp"
pass "import_convert_noninteractive"
echo "All import tests passed"
```

- [ ] **Step 2: Run test — expect fail**

Run: `bash tests/test_import.sh`  
Expected: FAIL sourcing `lib/import.sh`

- [ ] **Step 3: Implement `lib/import.sh`**

```bash
#!/usr/bin/env bash
# Import provider cert and convert formats. Requires common.sh and log.sh.

_cert_to_pem() {
  local src="$1"
  local dest="$2"
  if grep -q "BEGIN CERTIFICATE" "$src" 2>/dev/null; then
    cp "$src" "$dest"
  else
    openssl x509 -inform DER -in "$src" -out "$dest"
  fi
}

_cn_from_cert() {
  local pem="$1"
  openssl x509 -in "$pem" -noout -subject 2>/dev/null \
    | sed -n 's/.*CN *= *\([^,/]*\).*/\1/p' \
    | head -n1
}

import_convert_noninteractive() {
  local cert_path="$1"
  local key_path="${2:-}"
  local chain_path="${3:-}"
  local domain_label="${4:-}"
  local p12_pass="${5:-}"

  require_openssl
  cert_hub_init_dirs

  if [[ ! -f "$cert_path" ]]; then
    echo "ERROR: cert not found: $cert_path" >&2
    return 1
  fi

  local ts safe out_dir
  ts="$(timestamp_compact)"
  local tmp_pem
  tmp_pem="$(mktemp)"
  if ! _cert_to_pem "$cert_path" "$tmp_pem"; then
    rm -f "$tmp_pem"
    echo "ERROR: cannot parse certificate" >&2
    return 1
  fi

  if [[ -z "$domain_label" ]]; then
    domain_label="$(_cn_from_cert "$tmp_pem")"
  fi
  [[ -n "$domain_label" ]] || domain_label="cert"
  safe="$(sanitize_domain "$domain_label")"
  out_dir="${OUTPUT_DIR}/${safe}_${ts}"
  mkdir -p "$out_dir"

  log_start "import" "$domain_label" >/dev/null
  log_info "cert=$cert_path"
  [[ -n "$key_path" ]] && log_info "key=$key_path"
  [[ -n "$chain_path" ]] && log_info "chain=$chain_path"
  log_info "output_dir=$out_dir"

  local summary="${out_dir}/summary.txt"
  : > "$summary"
  printf 'domain=%s\n' "$domain_label" >> "$summary"

  # PEM
  cp "$tmp_pem" "${out_dir}/cert.pem"
  printf 'pem=ok\n' >> "$summary"

  # DER
  if openssl x509 -in "${out_dir}/cert.pem" -outform DER -out "${out_dir}/cert.der"; then
    printf 'der=ok\n' >> "$summary"
  else
    printf 'der=fail\n' >> "$summary"
    log_finish "fail" "der conversion"
    rm -f "$tmp_pem"
    return 1
  fi

  # fullchain
  cat "${out_dir}/cert.pem" > "${out_dir}/fullchain.pem"
  if [[ -n "$chain_path" && -f "$chain_path" ]]; then
    printf '\n' >> "${out_dir}/fullchain.pem"
    cat "$chain_path" >> "${out_dir}/fullchain.pem"
  fi
  printf 'fullchain=ok\n' >> "$summary"

  # PKCS#12
  if [[ -n "$key_path" && -f "$key_path" ]]; then
    if [[ -z "$p12_pass" ]]; then
      echo "ERROR: password required for PKCS#12" >&2
      printf 'p12=fail\n' >> "$summary"
      log_finish "fail" "missing p12 password"
      rm -f "$tmp_pem"
      return 1
    fi
    if openssl pkcs12 -export -inkey "$key_path" -in "${out_dir}/cert.pem" \
      -out "${out_dir}/cert.p12" -password "pass:${p12_pass}" >/dev/null 2>&1; then
      printf 'p12=ok\n' >> "$summary"
      # verify key matches cert
      local mod_cert mod_key
      mod_cert="$(openssl x509 -noout -modulus -in "${out_dir}/cert.pem" 2>/dev/null | openssl md5)"
      mod_key="$(openssl rsa -noout -modulus -in "$key_path" 2>/dev/null | openssl md5 || true)"
      if [[ -n "$mod_key" && "$mod_cert" != "$mod_key" ]]; then
        # try EC
        :
      fi
    else
      printf 'p12=fail\n' >> "$summary"
      log_info "pkcs12 export failed (key/cert mismatch?)"
      log_finish "fail" "pkcs12"
      rm -f "$tmp_pem"
      return 1
    fi

    # JKS via keytool (optional)
    if has_keytool; then
      if keytool -importkeystore \
        -srckeystore "${out_dir}/cert.p12" -srcstoretype PKCS12 -srcstorepass "$p12_pass" \
        -destkeystore "${out_dir}/cert.jks" -deststoretype JKS -deststorepass "$p12_pass" \
        -noprompt >/dev/null 2>&1; then
        printf 'jks=ok\n' >> "$summary"
      else
        printf 'jks=fail\n' >> "$summary"
        log_info "keytool importkeystore failed"
      fi
    else
      printf 'jks=skipped\n' >> "$summary"
      echo "WARN: keytool not found; skipping JKS" >&2
      log_info "jks skipped (no keytool)"
    fi
  else
    printf 'p12=skipped\n' >> "$summary"
    printf 'jks=skipped\n' >> "$summary"
    log_info "no private key; skipped p12/jks"
  fi

  rm -f "$tmp_pem"
  log_finish "ok" "$out_dir"
  purge_old_logs >/dev/null
  printf '%s\n' "$out_dir"
}

_list_import_files() {
  local f
  shopt -s nullglob
  for f in "$IMPORT_DIR"/*; do
    [[ -f "$f" ]] || continue
    [[ "$(basename "$f")" == .gitkeep ]] && continue
    printf '%s\n' "$f"
  done
}

import_convert() {
  require_openssl
  cert_hub_init_dirs

  local files=()
  local line
  while IFS= read -r line; do
    [[ -n "$line" ]] && files+=("$line")
  done < <(_list_import_files)

  local cert_path key_path="" chain_path="" domain_label p12_pass=""

  if [[ ${#files[@]} -eq 0 ]]; then
    cert_path="$(prompt_with_default "Path to certificate file" "")"
  else
    echo "Files in import/:"
    local i=1
    for f in "${files[@]}"; do
      printf '  %d) %s\n' "$i" "$(basename "$f")"
      i=$((i + 1))
    done
    local choice
    choice="$(prompt_with_default "Select cert number (or enter full path)" "1")"
    if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#files[@]} )); then
      cert_path="${files[$((choice - 1))]}"
    else
      cert_path="$choice"
    fi
  fi

  if [[ ! -f "$cert_path" ]]; then
    echo "ERROR: cert not found: $cert_path" >&2
    return 1
  fi

  key_path="$(prompt_with_default "Private key path (optional, Enter to skip)" "")"
  chain_path="$(prompt_with_default "Chain/intermediate path (optional)" "")"
  domain_label="$(prompt_with_default "Domain label for output folder" "")"

  if [[ -n "$key_path" ]]; then
    read -r -s -p "PKCS#12/JKS password: " p12_pass
    printf '\n'
    if [[ -z "$p12_pass" ]]; then
      echo "ERROR: password required when key is provided" >&2
      return 1
    fi
  fi

  local out
  out="$(import_convert_noninteractive "$cert_path" "$key_path" "$chain_path" "$domain_label" "$p12_pass")"
  echo "Converted files written to: $out"
}
```

- [ ] **Step 4: Run import tests**

Run: `bash tests/test_import.sh`  
Expected: `All import tests passed`

- [ ] **Step 5: Commit**

```bash
git add lib/import.sh tests/test_import.sh
git commit -m "feat: import provider certs and convert to multiple formats"
```

---

### Task 5: Entrypoint, help/manual, and README

**Files:**
- Create: `cert-hub.sh`
- Create: `lib/help.sh`
- Create: `README.md`
- Create: `tests/test_help.sh`

**Interfaces:**
- Consumes: all libs
- Produces:
  - `./cert-hub.sh` with no args → menu
  - `./cert-hub.sh help|csr|import|purge-logs`
  - `show_help` prints manual

- [ ] **Step 1: Write failing help/dispatch test**

Create `tests/test_help.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

[[ -x "$ROOT/cert-hub.sh" || -f "$ROOT/cert-hub.sh" ]] || fail "cert-hub.sh missing"

out="$(bash "$ROOT/cert-hub.sh" help)"
echo "$out" | grep -qi "Generate CSR\|csr" || fail "help missing csr"
echo "$out" | grep -qi "import" || fail "help missing import"
echo "$out" | grep -qi "purge" || fail "help missing purge"
pass "help subcommand"

# purge-logs should run without error
bash "$ROOT/cert-hub.sh" purge-logs >/dev/null
pass "purge-logs subcommand"

# unknown command exits non-zero
if bash "$ROOT/cert-hub.sh" not-a-command >/dev/null 2>&1; then
  fail "unknown command should fail"
fi
pass "unknown command rejected"

echo "All help/dispatch tests passed"
```

- [ ] **Step 2: Run test — expect fail**

Run: `bash tests/test_help.sh`  
Expected: FAIL `cert-hub.sh missing`

- [ ] **Step 3: Implement help + entrypoint + README**

Create `lib/help.sh` (printf only — no heredocs):

```bash
#!/usr/bin/env bash

show_help() {
  printf '%s\n' "Public SSL Cert Hub — Manual"
  printf '%s\n' ""
  printf '%s\n' "USAGE"
  printf '%s\n' "  ./cert-hub.sh                 Interactive menu"
  printf '%s\n' "  ./cert-hub.sh help            Show this manual"
  printf '%s\n' "  ./cert-hub.sh csr             Generate CSR (prompts)"
  printf '%s\n' "  ./cert-hub.sh import          Import provider cert and convert formats"
  printf '%s\n' "  ./cert-hub.sh purge-logs      Delete logs older than 30 days"
  printf '%s\n' ""
  printf '%s\n' "ACTIONS"
  printf '%s\n' "  1) Generate CSR"
  printf '%s\n' "     - Prompts for domain, key type/size (defaults from config), subject, optional SANs"
  printf '%s\n' "     - Writes output/<domain>_yyyymmddHHmm/ with .key, .csr, .csr.pem, request.txt"
  printf '%s\n' ""
  printf '%s\n' "  2) Import & convert"
  printf '%s\n' "     - Place provider files in import/ (or enter a path)"
  printf '%s\n' "     - Produces cert.pem, cert.der, fullchain.pem"
  printf '%s\n' "     - With private key + password: also cert.p12 and cert.jks (JKS needs keytool)"
  printf '%s\n' "     - Writes summary.txt of formats produced/skipped"
  printf '%s\n' ""
  printf '%s\n' "  3) Purge old logs"
  printf '%s\n' "     - Removes logs/*.log older than LOG_RETENTION_DAYS (default 30)"
  printf '%s\n' ""
  printf '%s\n' "DEPENDENCIES"
  printf '%s\n' "  - openssl (required)"
  printf '%s\n' "  - keytool (optional; JKS skipped with warning if missing)"
  printf '%s\n' ""
  printf '%s\n' "PATHS"
  printf '%s\n' "  import/   Drop zone for provider certificates"
  printf '%s\n' "  output/   Generated CSRs and converted certs"
  printf '%s\n' "  logs/     Per-action process logs"
  printf '%s\n' "  config/cert-hub.conf   Defaults"
  printf '%s\n' ""
  printf '%s\n' "SECURITY"
  printf '%s\n' "  Private keys and passwords are never written to logs."
}
```

Create `cert-hub.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$PROJECT_ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$PROJECT_ROOT/lib/log.sh"
# shellcheck source=/dev/null
source "$PROJECT_ROOT/lib/csr.sh"
# shellcheck source=/dev/null
source "$PROJECT_ROOT/lib/import.sh"
# shellcheck source=/dev/null
source "$PROJECT_ROOT/lib/help.sh"

cert_hub_init_dirs

show_menu() {
  while true; do
    printf '\n'
    printf '%s\n' "=== Public SSL Cert Hub ==="
    printf '%s\n' "1) Generate CSR"
    printf '%s\n' "2) Import & convert"
    printf '%s\n' "3) Purge old logs"
    printf '%s\n' "4) Show help / manual"
    printf '%s\n' "5) Exit"
    local choice
    read -r -p "Select [1-5]: " choice
    case "$choice" in
      1) generate_csr ;;
      2) import_convert ;;
      3)
        local n
        n="$(purge_old_logs)"
        echo "Purged $n old log file(s)."
        ;;
      4) show_help ;;
      5) exit 0 ;;
      *) echo "Invalid choice" ;;
    esac
  done
}

main() {
  local cmd="${1:-}"
  case "$cmd" in
    "") show_menu ;;
    help|-h|--help) show_help ;;
    csr) generate_csr ;;
    import) import_convert ;;
    purge-logs)
      n="$(purge_old_logs)"
      echo "Purged $n old log file(s)."
      ;;
    *)
      echo "Unknown command: $cmd" >&2
      echo "Run: ./cert-hub.sh help" >&2
      exit 1
      ;;
  esac
}

main "$@"
```

Create `README.md` covering: purpose, dependencies, quick start (`./cert-hub.sh`), folder layout, menu actions, config defaults, security note about keys/passwords.

- [ ] **Step 4: Run tests**

```bash
chmod +x cert-hub.sh
bash tests/run-tests.sh
```

Expected: `ALL TESTS PASSED`

- [ ] **Step 5: Commit**

```bash
git add cert-hub.sh lib/help.sh README.md tests/test_help.sh
git commit -m "feat: add menu entrypoint, help manual, and README"
```

---

### Task 6: End-to-end smoke verification

**Files:**
- Modify: none (verification only); optionally add `tests/test_e2e.sh` if useful

**Interfaces:**
- Consumes: full toolkit
- Produces: confirmation that menu help and CSR/import paths work from entrypoint

- [ ] **Step 1: Write e2e smoke test**

Create `tests/test_e2e.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

# CSR via library path already covered; smoke: help exits 0
bash "$ROOT/cert-hub.sh" help >/dev/null
pass "help"

# Generate CSR using sourced noninteractive after loading via root
# shellcheck source=/dev/null
source "$ROOT/lib/common.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/log.sh"
# shellcheck source=/dev/null
source "$ROOT/lib/csr.sh"
out="$(generate_csr_noninteractive "e2e.example.com" "RSA" "2048")"
[[ -f "$out/e2e.example.com.csr" ]] || fail "e2e csr missing"
pass "e2e csr"

bash "$ROOT/cert-hub.sh" purge-logs >/dev/null
pass "e2e purge"

echo "All e2e tests passed"
```

- [ ] **Step 2: Run full suite**

Run: `bash tests/run-tests.sh`  
Expected: `ALL TESTS PASSED`

- [ ] **Step 3: Manual sanity (if interactive terminal available)**

Run: `./cert-hub.sh help` and confirm manual text.  
Optional: `./cert-hub.sh` and exit with option 5.

- [ ] **Step 4: Commit**

```bash
git add tests/test_e2e.sh
git commit -m "test: add end-to-end smoke coverage for cert-hub"
```

---

## Spec coverage checklist (self-review)

| Spec item | Task |
|-----------|------|
| Shell toolkit + modular libs | 1–5 |
| Interactive menu + subcommands + help | 5 |
| CSR → `output/<domain>_yyyymmddHHmm` | 3 |
| Optional SANs; prompt key type with config default | 3 |
| `import/` drop zone | 1, 4 |
| Convert PEM/DER/P12/JKS/fullchain | 4 |
| Skip JKS if no keytool | 4 |
| Skip P12/JKS without private key | 4 |
| Process logging | 2, 3, 4 |
| 30-day log retention / purge | 2, 5 |
| Never log secrets | 2, 4 |
| README | 5 |
| Tests for deps/CSR/import/retention | 1–4, 6 |

## Placeholder / consistency notes

- Function names used across tasks: `generate_csr`, `generate_csr_noninteractive`, `import_convert`, `import_convert_noninteractive`, `log_start`, `log_info`, `log_finish`, `purge_old_logs`, `show_help`
- All shell scripts use `printf` / redirection — no heredocs
- Git may need `git init` on first commit (Task 1) since the repo starts empty
