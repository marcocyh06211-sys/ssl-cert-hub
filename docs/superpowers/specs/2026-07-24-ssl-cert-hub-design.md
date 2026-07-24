# Public SSL Cert Hub — Design Spec

**Date:** 2026-07-24  
**Status:** Approved for implementation planning  
**Approach:** Entrypoint + modular lib scripts (Approach 2)

## Goal

A shell-based toolkit to generate CSRs and convert certificates from a provider into multiple formats, with an interactive menu (and matching subcommands), process logging, and retention of the last 3 log executions.

## Requirements mapping

| # | Requirement | Design |
|---|-------------|--------|
| 1 | Shell script | Bash toolkit (`cert-hub.sh` + `lib/`) |
| 2 | Manual for several actions | Interactive menu + `help` subcommand / usage text |
| 3 | Generate CSR → `output/` as `domain` + `yyyymmddHHmm` | CSR action writes under `output/<domain>_yyyymmddHHmm/` |
| 4 | Import provider cert → several formats | Import from `import/`; emit PEM, DER, PKCS#12, JKS (optional), full chain PEM |
| 5 | Log each process and result | Per-action log files under `logs/` |
| 6 | Retention for log | Keep only the newest 3 log executions |

## Architecture & layout

```
public-ssl-cert-hub/
├── cert-hub.sh              # entrypoint: menu (no args) or subcommands
├── config/
│   └── cert-hub.conf        # defaults (key type/size, paths, log retention)
├── lib/
│   ├── common.sh            # paths, deps check, prompts
│   ├── csr.sh               # generate key + CSR
│   ├── import.sh            # import provider cert → PEM/DER/P12/JKS/chain
│   ├── log.sh               # write process logs + keep last N executions
│   └── help.sh              # usage / manual text
├── import/                  # drop zone for provider certs
├── output/                  # generated CSRs/keys/converted certs
│   └── <domain>_yyyymmddHHmm/
├── logs/                    # one log file per run/action
└── README.md
```

### Invocation

- **No arguments** → interactive menu
- **With arguments** → subcommands for automation: `csr`, `import`, `purge-logs`, `help`

### Dependencies

- **OpenSSL** — required; exit with a clear message if missing
- **Java `keytool`** — optional; if missing, skip JKS conversion and warn, continue other formats

## Components

### `cert-hub.sh`

- Resolves project root, sources `config/cert-hub.conf` and `lib/*.sh`
- Dispatches menu or subcommands
- Ensures `import/`, `output/`, `logs/` exist

### Interactive menu

1. Generate CSR  
2. Import & convert  
3. Purge old logs (keep last 3 executions)  
4. Show help / manual  
5. Exit  

### `lib/csr.sh` — CSR generation

**Prompts**

1. Domain (CN) — required  
2. Key type — RSA / ECDSA (default from config)  
3. Key size / curve — e.g. 2048/4096 or P-256 (default from config)  
4. Subject fields — O, OU, C, ST, L (optional; blanks allowed)  
5. Add SANs? — if yes, collect additional hostnames; if no, CN only  

**Output** (`output/<domain>_yyyymmddHHmm/`)

- `<domain>.key` — private key  
- `<domain>.csr` — CSR  
- `<domain>.csr.pem` — PEM copy of CSR  
- `request.txt` — subject, SANs, key parameters used  

### `lib/import.sh` — Import & convert

**Inputs**

- Files from `import/` (list and pick), or an explicit path via subcommand flag  
- Leaf cert (`.crt` / `.cer` / `.pem`), optional separate chain/intermediate  
- Matching private key when building PKCS#12 / JKS  

**Prompts**

1. Select cert file (and chain if separate)  
2. Select private key (optional). If omitted: produce PEM/DER/fullchain only; skip P12/JKS and note in summary  
3. Domain label for output folder (default: CN from cert; sanitize for filesystem-safe folder names)  
4. PKCS#12 / JKS password (prompted only when building those formats; never logged)  

**Outputs** (`output/<domain>_yyyymmddHHmm/`)

- `cert.pem`  
- `cert.der`  
- `fullchain.pem`  
- `cert.p12` (PKCS#12) — only when private key provided  
- `cert.jks` — only when private key provided and `keytool` present; otherwise warn and skip  
- `summary.txt` — formats produced / skipped  

### `lib/log.sh` — Logging & retention

- One file per action: `logs/<action>_<domain-or-name>_yyyymmddHHmmss.log`  
- Records: timestamp, action, inputs (paths/names only), result (ok/fail), output dir, errors  
- **Never** writes private keys or passwords  
- After each run and via menu/`purge-logs`: keep only the newest **3** log files (`LOG_RETENTION_COUNT`); delete older ones

### `config/cert-hub.conf`

- Default key type and size (or curve)  
- Paths: `import/`, `output/`, `logs/`  
- `LOG_RETENTION_COUNT=3`

### `lib/help.sh`

- Manual text for menu and `help` subcommand covering all actions, paths, and dependencies

## Data flow

```
CSR:
  prompts → OpenSSL key+CSR → output/<domain>_yyyymmddHHmm/ → log

Import:
  import/ (or path) → OpenSSL convert (+ keytool for JKS) → output/<domain>_yyyymmddHHmm/ → log
  └─ missing keytool → skip JKS, warn, continue

Retention:
  keep newest LOG_RETENTION_COUNT (default 3) logs; delete the rest
```

## Error handling

| Condition | Behavior |
|-----------|----------|
| OpenSSL missing | Exit with clear message |
| `keytool` missing | Skip JKS, warn, continue |
| Invalid cert / key mismatch | Fail action, log reason, note partial outputs in `summary.txt` |
| Empty/missing domain for CSR | Reject and re-prompt (menu) or exit non-zero (subcommand) |

## Testing

- Dependency detection for OpenSSL and `keytool`
- CSR: generate for a test domain; assert files under `output/`
- Import: convert sample PEM + key; assert PEM/DER/P12 (+ JKS if available)
- Retention: create an old log file; run purge; assert removal

## Out of scope (v1)

- ACME / Let's Encrypt issuance
- Auto-upload to load balancers / CDNs
- GUI

## Success criteria

- User can generate a CSR into a timestamped output folder via menu or subcommand
- User can drop provider certs into `import/` and convert to PEM, DER, PKCS#12, full chain PEM, and JKS when `keytool` is available
- Every action produces a log; only the newest 3 log executions are retained
- Help/manual documents all actions
