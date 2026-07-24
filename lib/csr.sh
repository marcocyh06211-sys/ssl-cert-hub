#!/usr/bin/env bash
# CSR generation. Requires common.sh and log.sh.

_write_openssl_csr_config() {
  local conf_path="$1"
  local cn="$2"
  local sans_csv="$3"
  local idx=1

  validate_openssl_config_value "$cn" "CN" || return 1
  validate_openssl_config_value "${CSR_O:-}" "O" || return 1
  validate_openssl_config_value "${CSR_OU:-}" "OU" || return 1
  validate_openssl_config_value "${CSR_C:-}" "C" || return 1
  validate_openssl_config_value "${CSR_ST:-}" "ST" || return 1
  validate_openssl_config_value "${CSR_L:-}" "L" || return 1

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
      validate_openssl_config_value "$san" "SAN" || return 1
      printf 'DNS.%d = %s\n' "$idx" "$san" >> "$conf_path"
      idx=$((idx + 1))
    done
  fi
}

_effective_sans_list() {
  local cn="$1"
  local sans_csv="${2:-}"
  local result="$cn"
  if [[ -n "$sans_csv" ]]; then
    local IFS=','
    local san
    for san in $sans_csv; do
      san="$(printf '%s' "$san" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
      [[ -z "$san" || "$san" == "$cn" ]] && continue
      result="${result},${san}"
    done
  fi
  printf '%s\n' "$result"
}

# Args: domain key_type size_or_curve [sans_csv] [key_encrypt_pass_file]
generate_csr_noninteractive() {
  local domain="$1"
  local key_type="$2"
  local size_or_curve="$3"
  local sans_csv="${4:-}"
  local key_pass_file="${5:-}"

  require_openssl
  cert_hub_init_dirs

  if [[ -z "$domain" ]]; then
    echo "ERROR: domain is required" >&2
    return 1
  fi
  validate_openssl_config_value "$domain" "CN" || return 1
  validate_key_params "$key_type" "$size_or_curve" || return 1
  if [[ -n "$key_pass_file" ]]; then
    require_pass_file "$key_pass_file" "key encrypt password file" || return 1
  fi

  local safe out_dir key_file csr_file csr_pem req_txt conf_path
  safe="$(sanitize_domain "$domain")"
  out_dir="$(make_output_dir "$safe")"

  log_start "csr" "$domain" >/dev/null
  log_info "output_dir=$out_dir"
  log_info "key_type=$key_type size_or_curve=$size_or_curve"
  log_info "sans=${sans_csv:-none}"
  if [[ -n "$key_pass_file" ]]; then
    log_info "key_encrypted=yes"
  else
    log_info "key_encrypted=no"
  fi

  key_file="${out_dir}/${safe}.key"
  csr_file="${out_dir}/${safe}.csr"
  csr_pem="${out_dir}/${safe}.csr.pem"
  req_txt="${out_dir}/request.txt"
  conf_path="${out_dir}/openssl-csr.cnf"

  if ! _write_openssl_csr_config "$conf_path" "$domain" "$sans_csv"; then
    log_finish "fail" "invalid subject or SAN"
    return 1
  fi

  if [[ "$key_type" == "ECDSA" || "$key_type" == "EC" ]]; then
    if [[ -n "$key_pass_file" ]]; then
      if ! openssl ecparam -name "$size_or_curve" -genkey -noout 2>/dev/null \
        | openssl ec -aes256 -passout "file:${key_pass_file}" -out "$key_file" 2>/dev/null; then
        log_finish "fail" "ec keygen failed"
        return 1
      fi
    else
      if ! openssl ecparam -name "$size_or_curve" -genkey -noout -out "$key_file" 2>/dev/null; then
        log_finish "fail" "ec keygen failed"
        return 1
      fi
    fi
  else
    if [[ -n "$key_pass_file" ]]; then
      if ! openssl genrsa -aes256 -passout "file:${key_pass_file}" -out "$key_file" "$size_or_curve" 2>/dev/null; then
        log_finish "fail" "rsa keygen failed"
        return 1
      fi
    else
      if ! openssl genrsa -out "$key_file" "$size_or_curve" 2>/dev/null; then
        log_finish "fail" "rsa keygen failed"
        return 1
      fi
    fi
  fi
  chmod 600 "$key_file"

  local req_args=(-new -key "$key_file" -out "$csr_file" -config "$conf_path")
  if [[ -n "$key_pass_file" ]]; then
    req_args+=(-passin "file:${key_pass_file}")
  fi
  if ! openssl req "${req_args[@]}" 2>/dev/null; then
    log_finish "fail" "csr generation failed"
    return 1
  fi
  cp "$csr_file" "$csr_pem"

  {
    printf 'CN=%s\n' "$domain"
    printf 'key_type=%s\n' "$key_type"
    printf 'size_or_curve=%s\n' "$size_or_curve"
    printf 'key_encrypted=%s\n' "$([[ -n "$key_pass_file" ]] && echo yes || echo no)"
    printf 'SANs=%s\n' "$(_effective_sans_list "$domain" "$sans_csv")"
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

  local domain key_type size_or_curve sans_csv="" key_pass_file=""
  while true; do
    domain="$(prompt_with_default "Domain (CN)" "")"
    if [[ -z "$domain" ]]; then
      echo "ERROR: domain is required" >&2
      [[ -z "${CERT_HUB_MENU_MODE:-}" ]] && return 1
      continue
    fi
    if validate_openssl_config_value "$domain" "CN"; then
      break
    fi
    [[ -z "${CERT_HUB_MENU_MODE:-}" ]] && return 1
  done

  key_type="$(prompt_with_default "Key type (RSA/ECDSA)" "$DEFAULT_KEY_TYPE")"
  if [[ "$key_type" == "ECDSA" || "$key_type" == "EC" ]]; then
    size_or_curve="$(prompt_with_default "EC curve" "$DEFAULT_EC_CURVE")"
  else
    size_or_curve="$(prompt_with_default "RSA key size" "$DEFAULT_KEY_SIZE")"
  fi
  if ! validate_key_params "$key_type" "$size_or_curve"; then
    return 1
  fi

  CSR_O="$(prompt_with_default "Organization (O)" "")"
  CSR_OU="$(prompt_with_default "Organizational Unit (OU)" "")"
  CSR_C="$(prompt_with_default "Country (C)" "")"
  CSR_ST="$(prompt_with_default "State/Province (ST)" "")"
  CSR_L="$(prompt_with_default "Locality (L)" "")"
  validate_openssl_config_value "$CSR_O" "O" || return 1
  validate_openssl_config_value "$CSR_OU" "OU" || return 1
  validate_openssl_config_value "$CSR_C" "C" || return 1
  validate_openssl_config_value "$CSR_ST" "ST" || return 1
  validate_openssl_config_value "$CSR_L" "L" || return 1
  export CSR_O CSR_OU CSR_C CSR_ST CSR_L

  if prompt_yes_no "Add SANs?" "n"; then
    sans_csv="$(prompt_with_default "Comma-separated SANs" "")"
  fi

  if prompt_yes_no "Encrypt private key at rest?" "n"; then
    local enc_pass
    enc_pass="$(prompt_password_confirmed "Private key passphrase")"
    key_pass_file="$(cert_hub_write_pass_file "$enc_pass")"
    enc_pass=""
  fi

  local out rc=0
  if out="$(generate_csr_noninteractive "$domain" "$key_type" "$size_or_curve" "$sans_csv" "$key_pass_file")"; then
    echo "CSR written to: $out"
  else
    rc=1
  fi
  cert_hub_clear_pass_files
  return "$rc"
}
