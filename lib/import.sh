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

# key_pass_file optional — path to file with passphrase (never the secret itself).
_key_matches_cert() {
  local cert_pem="$1"
  local key_path="$2"
  local key_pass_file="${3:-}"
  local cert_pub key_pub
  cert_pub="$(mktemp)"
  key_pub="$(mktemp)"
  chmod 600 "$cert_pub" "$key_pub"
  if ! openssl x509 -in "$cert_pem" -pubkey -noout > "$cert_pub" 2>/dev/null; then
    rm -f "$cert_pub" "$key_pub"
    return 1
  fi
  if [[ -n "$key_pass_file" ]]; then
    if ! openssl pkey -in "$key_path" -pubout -passin "file:${key_pass_file}" -out "$key_pub" 2>/dev/null; then
      rm -f "$cert_pub" "$key_pub"
      return 1
    fi
  else
    if ! openssl pkey -in "$key_path" -pubout -out "$key_pub" 2>/dev/null; then
      rm -f "$cert_pub" "$key_pub"
      return 1
    fi
  fi
  if cmp -s "$cert_pub" "$key_pub"; then
    rm -f "$cert_pub" "$key_pub"
    return 0
  fi
  rm -f "$cert_pub" "$key_pub"
  return 1
}

_verify_chain_against_leaf() {
  local leaf_pem="$1"
  local chain_pem="$2"
  # Best-effort: treat chain as untrusted intermediates. Self-signed leaves with
  # unrelated intermediates will fail — caller records chain_verify=fail.
  openssl verify -untrusted "$chain_pem" "$leaf_pem" >/dev/null 2>&1
}

# Args: cert_path [key_path] [chain_path] [domain_label] [p12_pass_file] [key_pass_file]
# Password args are FILE PATHS containing secrets — never the secrets themselves.
import_convert_noninteractive() {
  local cert_path="$1"
  local key_path="${2:-}"
  local chain_path="${3:-}"
  local domain_label="${4:-}"
  local p12_pass_file="${5:-}"
  local key_pass_file="${6:-}"

  require_openssl
  cert_hub_init_dirs

  if [[ ! -f "$cert_path" ]]; then
    echo "ERROR: cert not found: $cert_path" >&2
    return 1
  fi

  local safe out_dir
  local tmp_pem
  tmp_pem="$(mktemp)"
  chmod 600 "$tmp_pem"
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
  out_dir="$(make_output_dir "$safe")"

  log_start "import" "$domain_label" >/dev/null
  log_info "cert=$(basename "$cert_path")"
  [[ -n "$key_path" ]] && log_info "key=$(basename "$key_path")"
  [[ -n "$chain_path" ]] && log_info "chain=$(basename "$chain_path")"
  log_info "output_dir=$out_dir"

  local summary="${out_dir}/summary.txt"
  : > "$summary"
  printf 'domain=%s\n' "$domain_label" >> "$summary"

  cp "$tmp_pem" "${out_dir}/cert.pem"
  chmod 600 "${out_dir}/cert.pem" 2>/dev/null || true
  printf 'pem=ok\n' >> "$summary"

  if openssl x509 -in "${out_dir}/cert.pem" -outform DER -out "${out_dir}/cert.der"; then
    printf 'der=ok\n' >> "$summary"
  else
    printf 'der=fail\n' >> "$summary"
    log_finish "fail" "der conversion"
    rm -f "$tmp_pem"
    return 1
  fi

  cat "${out_dir}/cert.pem" > "${out_dir}/fullchain.pem"
  if [[ -n "$chain_path" && -f "$chain_path" ]]; then
    local tmp_chain
    tmp_chain="$(mktemp)"
    chmod 600 "$tmp_chain"
    if ! _cert_to_pem "$chain_path" "$tmp_chain"; then
      rm -f "$tmp_pem" "$tmp_chain"
      echo "ERROR: cannot parse chain certificate" >&2
      log_finish "fail" "chain pem conversion"
      return 1
    fi
    printf '\n' >> "${out_dir}/fullchain.pem"
    cat "$tmp_chain" >> "${out_dir}/fullchain.pem"
    if _verify_chain_against_leaf "${out_dir}/cert.pem" "$tmp_chain"; then
      printf 'chain_verify=ok\n' >> "$summary"
      log_info "chain_verify=ok"
    else
      printf 'chain_verify=fail\n' >> "$summary"
      echo "WARN: chain does not validate against leaf; fullchain written anyway" >&2
      log_info "chain_verify=fail"
    fi
    rm -f "$tmp_chain"
  else
    printf 'chain_verify=skipped\n' >> "$summary"
  fi
  printf 'fullchain=ok\n' >> "$summary"

  if [[ -n "$key_path" && -f "$key_path" ]]; then
    if [[ -z "$p12_pass_file" ]]; then
      echo "ERROR: PKCS#12 password file required (path to file containing password)" >&2
      printf 'p12=fail\n' >> "$summary"
      log_finish "fail" "missing p12 password file"
      rm -f "$tmp_pem"
      return 1
    fi
    if ! require_pass_file "$p12_pass_file" "PKCS#12 password file"; then
      printf 'p12=fail\n' >> "$summary"
      log_finish "fail" "p12 password file missing"
      rm -f "$tmp_pem"
      return 1
    fi
    local p12_pass_content
    p12_pass_content="$(read_pass_file "$p12_pass_file")"
    if ! password_meets_min_length "$p12_pass_content"; then
      printf 'p12=fail\n' >> "$summary"
      log_finish "fail" "p12 password too short"
      rm -f "$tmp_pem"
      p12_pass_content=""
      return 1
    fi
    p12_pass_content=""

    if [[ -n "$key_pass_file" ]]; then
      require_pass_file "$key_pass_file" "private key password file" || {
        printf 'p12=fail\n' >> "$summary"
        log_finish "fail" "key password file missing"
        rm -f "$tmp_pem"
        return 1
      }
    fi

    if ! _key_matches_cert "${out_dir}/cert.pem" "$key_path" "$key_pass_file"; then
      echo "ERROR: private key does not match certificate (wrong key or passphrase?)" >&2
      printf 'p12=fail\n' >> "$summary"
      log_info "key/cert public key mismatch"
      log_finish "fail" "key cert mismatch"
      rm -f "$tmp_pem"
      return 1
    fi

    local old_umask
    old_umask="$(umask)"
    umask 077
    local pkcs_args=(-export -inkey "$key_path" -in "${out_dir}/cert.pem" -out "${out_dir}/cert.p12" -password "file:${p12_pass_file}")
    if [[ -n "$key_pass_file" ]]; then
      pkcs_args+=(-passin "file:${key_pass_file}")
    fi
    if openssl pkcs12 "${pkcs_args[@]}" >/dev/null 2>&1; then
      chmod 600 "${out_dir}/cert.p12"
      printf 'p12=ok\n' >> "$summary"
    else
      umask "$old_umask"
      printf 'p12=fail\n' >> "$summary"
      echo "ERROR: PKCS#12 export failed (key/cert mismatch, passphrase, or invalid key)" >&2
      log_info "pkcs12 export failed"
      log_finish "fail" "pkcs12"
      rm -f "$tmp_pem"
      return 1
    fi

    if has_keytool; then
      if keytool -importkeystore \
        -srckeystore "${out_dir}/cert.p12" -srcstoretype PKCS12 -srcstorepass:file "$p12_pass_file" \
        -destkeystore "${out_dir}/cert.jks" -deststoretype JKS -deststorepass:file "$p12_pass_file" \
        -noprompt >/dev/null 2>&1; then
        chmod 600 "${out_dir}/cert.jks"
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
    umask "$old_umask"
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

  local cert_path key_path="" chain_path="" domain_label
  local p12_pass_file="" key_pass_file="" rc=0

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
    local key_pass="" p12_pass=""
    read -r -s -p "Private key passphrase (Enter if unencrypted): " key_pass
    printf '\n'
    if [[ -n "$key_pass" ]]; then
      key_pass_file="$(cert_hub_write_pass_file "$key_pass")"
      key_pass=""
    fi
    p12_pass="$(prompt_password_confirmed "PKCS#12/JKS password")"
    p12_pass_file="$(cert_hub_write_pass_file "$p12_pass")"
    p12_pass=""
  fi

  local out
  if out="$(import_convert_noninteractive "$cert_path" "$key_path" "$chain_path" "$domain_label" "$p12_pass_file" "$key_pass_file")"; then
    echo "Converted files written to: $out"
  else
    rc=1
  fi
  cert_hub_clear_pass_files
  return "$rc"
}
