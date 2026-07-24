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
