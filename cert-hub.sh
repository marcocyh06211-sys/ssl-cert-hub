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
    printf '%s\n' "   Create a private key + CSR for your domain (optional SANs / key encryption)."
    printf '%s\n' "   Writes .key, .csr, .csr.pem, request.txt under output/."
    printf '%s\n' "2) Import & convert"
    printf '%s\n' "   Convert a provider cert into PEM, DER, fullchain; optional P12/JKS with key."
    printf '%s\n' "   Reads from import/ (or a path you enter); writes summary.txt."
    printf '%s\n' "3) Purge old logs"
    printf '%s\n' "   Delete older run logs; keep only the newest LOG_RETENTION_COUNT files."
    printf '%s\n' "4) Show help / manual"
    printf '%s\n' "   Print usage, actions, dependencies, paths, and security notes."
    printf '%s\n' "5) Exit"
    printf '%s\n' "   Quit the menu."
    local choice
    read -r -p "Select [1-5]: " choice
    case "$choice" in
      1)
        if ! CERT_HUB_MENU_MODE=1 generate_csr; then
          echo "Action failed." >&2
        fi
        ;;
      2)
        if ! import_convert; then
          echo "Action failed." >&2
        fi
        ;;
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
    help|-h|--help)
      check_prerequisites 1
      show_help
      ;;
    "")
      check_prerequisites
      show_menu
      ;;
    csr)
      check_prerequisites
      generate_csr
      ;;
    import)
      check_prerequisites
      import_convert
      ;;
    purge-logs)
      check_prerequisites
      local n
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
