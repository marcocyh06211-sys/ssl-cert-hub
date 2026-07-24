# Public SSL Cert Hub

A Bash toolkit for generating certificate signing requests (CSRs) and converting provider-issued certificates into common formats (PEM, DER, PKCS#12, JKS, full chain), with per-action logging and automatic log retention.

## From zero to hero

End-to-end path for beginners: install tools → create a CSR → get a cert from a CA → convert it for your server or Java app.

### Step 0 — What you will do

1. Create a **private key** + **CSR** (request) for your domain.
2. Send the CSR to a certificate authority (DigiCert, Let’s Encrypt via another tool, internal CA, etc.).
3. Receive a signed **certificate** (and maybe a chain/intermediate file).
4. Use this toolkit to convert that cert into PEM / DER / PKCS#12 / JKS / full chain.

This tool does **not** talk to Let’s Encrypt or upload certs for you — it prepares files and converts formats.

### Step 1 — Install dependencies

You need **Bash 3.2+** and **OpenSSL**. Java `keytool` is optional (only for `.jks`).

**macOS (Homebrew):**

```bash
brew install openssl
# optional, for JKS:
brew install openjdk
```

**Linux (Debian/Ubuntu):**

```bash
sudo apt update
sudo apt install -y openssl
# optional, for JKS:
sudo apt install -y default-jre-headless
```

Check:

```bash
bash --version
openssl version
command -v keytool || echo "keytool optional — JKS will be skipped"
```

### Step 2 — Get the project

```bash
cd /path/to/public-ssl-cert-hub
chmod +x cert-hub.sh
```

### Step 3 — First run (safe)

Read the built-in manual (no OpenSSL required for `help`):

```bash
./cert-hub.sh help
```

Then start the interactive menu:

```bash
./cert-hub.sh
```

You should see each action with a short description, for example:

```text
=== Public SSL Cert Hub ===
1) Generate CSR
   Create a private key + CSR for your domain ...
2) Import & convert
   Convert a provider cert into PEM, DER, fullchain ...
3) Purge old logs
   Delete older run logs ...
4) Show help / manual
   Print usage, actions, dependencies ...
5) Exit
   Quit the menu.
```

Or call actions directly:

```bash
./cert-hub.sh csr
./cert-hub.sh import
./cert-hub.sh purge-logs
```

### Step 4 — Generate your first CSR (hero move #1)

1. Run `./cert-hub.sh` and choose **1**, or run `./cert-hub.sh csr`.
2. Answer the prompts (press Enter to accept defaults in `[brackets]`):

| Prompt | Beginner tip |
|--------|----------------|
| Domain (CN) | e.g. `www.example.com` (required) |
| Key type | `RSA` is fine to start; `ECDSA` is also supported |
| RSA key size / EC curve | Keep defaults (`2048` / `prime256v1`) unless you know otherwise |
| O / OU / C / ST / L | Optional org fields; leave blank if unsure |
| Add SANs? | Say `y` if you need extras like `example.com,api.example.com` |
| Encrypt private key? | `y` if the key may sit on a shared disk; remember the passphrase |

3. When it finishes, note the path printed as `CSR written to: ...`.

### Step 5 — Understand the output folder

Files land in `output/<domain>_yyyymmddHHmm/`:

| File | What it is | Who gets it |
|------|------------|-------------|
| `<domain>.key` | **Private key** — secret | Keep on your machine only |
| `<domain>.csr` | Certificate signing request | Send to your CA |
| `<domain>.csr.pem` | Same CSR in PEM form | Same as `.csr` |
| `request.txt` | Human-readable summary of what you asked for | Your notes |

**Never email or commit the `.key` file.** `output/` is gitignored for this reason.

Peek at the CSR (optional):

```bash
openssl req -in output/<domain>_*/<domain>.csr -noout -subject -text | head
```

### Step 6 — Get a signed certificate from a CA

1. Upload or paste the `.csr` to your certificate provider.
2. Complete their validation (DNS / email / HTTP — whatever they require).
3. Download the issued files. Typical names:
   - Leaf cert: `yourdomain.crt` / `.pem` / `.cer`
   - Intermediate / chain: `chain.pem` / `intermediate.crt` (optional but common)
4. Copy those files into this project’s `import/` folder (or keep any path you can paste later).

Also keep the **same private key** you generated in Step 4 — you will need it for PKCS#12 / JKS.

### Step 7 — Import & convert (hero move #2)

1. Run `./cert-hub.sh` → **2**, or `./cert-hub.sh import`.
2. Pick the cert from the `import/` list, or type a full path.
3. When asked for the private key, point at `output/.../<domain>.key` (or Enter to skip — then only PEM/DER/fullchain are produced).
4. Optional chain/intermediate path — paste if you have one.
5. If you provided a key:
   - Key passphrase: Enter if the key is unencrypted; otherwise type it (hidden).
   - PKCS#12/JKS password: choose one (≥ 8 characters) and confirm it.

Output appears under a new `output/<label>_yyyymmddHHmm/` folder:

| File | Use for |
|------|---------|
| `cert.pem` | Nginx, most Linux TLS configs |
| `cert.der` | Some Windows / Java tooling |
| `fullchain.pem` | Nginx/Caddy-style “cert + chain” |
| `cert.p12` | IIS, some browsers, Java import |
| `cert.jks` | Java apps (needs `keytool`) |
| `summary.txt` | What succeeded / was skipped |

If a chain was provided, `summary.txt` includes `chain_verify=ok` or `chain_verify=fail` (files are still written; fix the chain if it failed).

### Step 8 — Use the files (common examples)

**Nginx** (conceptually): use `fullchain.pem` + your `.key`.

**PKCS#12 check:**

```bash
openssl pkcs12 -info -in output/<label>_*/cert.p12 -noout
```

**Java keystore:** use `cert.jks` with the password you set (only if `keytool` was available during import).

### Step 9 — Logs, cleanup, and good habits

- Each CSR/import writes a log under `logs/` (no private keys or passwords inside).
- Menu **3** or `./cert-hub.sh purge-logs` keeps only the newest `LOG_RETENTION_COUNT` logs (default 3).
- Keep `import/`, `output/`, and `logs/` private (the tool sets them to mode `700`).
- For personal config overrides, prefer a local file pattern your team agrees on; do not put secrets in git.

### Step 10 — Optional: tune defaults

Edit `config/cert-hub.conf` (plain `KEY=VALUE` only):

- Stronger RSA default: `DEFAULT_KEY_SIZE=3072`
- Retention: `LOG_RETENTION_COUNT=5`
- Longer P12 passwords: `MIN_P12_PASSWORD_LEN=12`

See [Config defaults](#config-defaults) for the full table.

### Step 11 — Prove the install (hero badge)

```bash
bash tests/run-tests.sh
```

You want: `ALL TESTS PASSED`.

### Beginner checklist

- [ ] OpenSSL installed and `./cert-hub.sh help` works
- [ ] Generated a CSR; `.key` never left your machine
- [ ] Submitted `.csr` to a CA and received a cert
- [ ] Imported cert (+ key) and got `cert.pem` / `fullchain.pem`
- [ ] (Optional) Built `cert.p12` / `cert.jks` with a strong password
- [ ] Ran `bash tests/run-tests.sh` successfully

## Dependencies

- **Bash 3.2+** — required (`#!/usr/bin/env bash`; not plain `/bin/sh`).
- **OpenSSL** — required; checked at startup (except `help`). Exits with a clear message if missing.
- **Java `keytool`** — optional; used for JKS output. Status is reported at startup. If missing/stub, JKS is skipped with a warning; other formats still run.

## Quick reference

```bash
chmod +x cert-hub.sh
./cert-hub.sh              # interactive menu
./cert-hub.sh help         # full manual
./cert-hub.sh csr          # generate CSR
./cert-hub.sh import       # import & convert
./cert-hub.sh purge-logs   # keep newest N logs
bash tests/run-tests.sh    # run test suite
```

## Flowchart

Overview of entrypoint dispatch and the two main actions:

```mermaid
flowchart TD
  start([./cert-hub.sh]) --> load[Load config/cert-hub.conf + lib/*.sh<br/>mkdir import/output/logs mode 700]
  load --> cmd{Argument?}

  cmd -->|help / -h / --help| helpOnly[show_help] --> doneHelp([Done])
  cmd -->|none| preMenu[check_prerequisites] --> menu
  cmd -->|csr| preCsr[check_prerequisites] --> csr
  cmd -->|import| preImp[check_prerequisites] --> imp
  cmd -->|purge-logs| prePurge[check_prerequisites] --> purgeOnce[purge_old_logs] --> donePurge([Done])
  cmd -->|other| err([Exit 1: unknown command])

  menu[Interactive menu] --> choice{Select 1–5}
  choice -->|1 Generate CSR| csr
  choice -->|2 Import and convert| imp
  choice -->|3 Purge old logs| purgeMenu[purge_old_logs] --> menu
  choice -->|4 Show help| helpMenu[show_help] --> menu
  choice -->|5 Exit| exitNode([Exit])
  choice -->|invalid| menu

  csr[generate_csr] --> csrIn[Prompt CN / key / subject / SANs / encrypt?]
  csrIn --> csrVal[Validate DN/SAN + key strength]
  csrVal --> csrKey[OpenSSL key + CSR]
  csrKey --> csrOut["output/domain_yyyymmddHHmm/<br/>.key .csr .csr.pem request.txt"]
  csrOut --> csrLog[Write log + purge_old_logs]
  csrLog --> afterCsr{From menu?}
  afterCsr -->|yes| menu
  afterCsr -->|no| doneCsr([Done])

  imp[import_convert] --> impIn[Select cert / optional key / chain]
  impIn --> impPem[Write cert.pem + cert.der + fullchain.pem]
  impPem --> chainChk{Chain provided?}
  chainChk -->|yes| verify[openssl verify → chain_verify in summary]
  chainChk -->|no| keyChk
  verify --> keyChk{Private key provided?}
  keyChk -->|no| impSum[summary.txt]
  keyChk -->|yes| passFiles[Passphrases via mode-600 temp files]
  passFiles --> match{Key matches cert?}
  match -->|no| failImp([Fail + log])
  match -->|yes| p12[cert.p12 mode 600]
  p12 --> jks{keytool available?}
  jks -->|yes| jksOut[cert.jks mode 600]
  jks -->|no| skipJks[jks=skipped]
  jksOut --> impSum
  skipJks --> impSum
  impSum --> impLog[Write log + purge_old_logs]
  impLog --> afterImp{From menu?}
  afterImp -->|yes| menu
  afterImp -->|no| doneImp([Done])
```

## Folder layout

| Path | Purpose |
|------|---------|
| `cert-hub.sh` | Entrypoint (menu or subcommands) |
| `config/cert-hub.conf` | Defaults for keys, paths, retention, security floors |
| `lib/common.sh` | Paths, config loader, prompts, validators, pass-file helpers |
| `lib/csr.sh` | CSR + key generation |
| `lib/import.sh` | Import / convert (PEM, DER, fullchain, P12, JKS) |
| `lib/log.sh` | Per-action logs + retention purge |
| `lib/help.sh` | Manual text (`help` / menu option 4) |
| `import/` | Drop zone for provider certificate files |
| `output/` | Generated CSRs and converted certs (`<domain>_yyyymmddHHmm/`) |
| `logs/` | One log file per CSR or import run |
| `tests/run-tests.sh` | Test runner (all `tests/test_*.sh`) |
| `tests/test_common.sh` | Common helpers / config / dir modes |
| `tests/test_csr.sh` | CSR generation |
| `tests/test_import.sh` | Import / convert |
| `tests/test_log.sh` | Logging + retention |
| `tests/test_help.sh` | Help / dispatch |
| `tests/test_e2e.sh` | Entrypoint smoke |
| `tests/test_security.sh` | Security controls |

## Menu actions

Shown in `./cert-hub.sh` (interactive menu):

1. **Generate CSR** — create a private key + CSR for your domain (optional SANs / key encryption); writes `.key`, `.csr`, `.csr.pem`, `request.txt` under `output/`.
2. **Import & convert** — convert a provider cert into PEM, DER, fullchain; optional P12/JKS with key; reads from `import/` (or a path); writes `summary.txt`.
3. **Purge old logs** — delete older run logs; keep only the newest `LOG_RETENTION_COUNT` files (default 3).
4. **Show help / manual** — print usage, actions, dependencies, paths, and security notes (same as `./cert-hub.sh help`).
5. **Exit** — quit the menu.

## Config defaults

Edit `config/cert-hub.conf` (safe `KEY=VALUE` only — not shell-sourced):

| Key | Default | Purpose |
|-----|---------|---------|
| `DEFAULT_KEY_TYPE` | `RSA` | CSR key type default (`RSA` / `ECDSA`) |
| `DEFAULT_KEY_SIZE` | `2048` | Default RSA size |
| `DEFAULT_EC_CURVE` | `prime256v1` | Default EC curve |
| `IMPORT_DIR_NAME` | `import` | Import drop zone (relative to project root) |
| `OUTPUT_DIR_NAME` | `output` | Output folder name |
| `LOG_DIR_NAME` | `logs` | Log folder name |
| `LOG_RETENTION_COUNT` | `3` | Keep newest N log files |
| `MIN_RSA_KEY_SIZE` | `2048` | Reject weaker RSA sizes |
| `ALLOWED_EC_CURVES` | `prime256v1 secp384r1 secp521r1` | EC curve allowlist |
| `MIN_P12_PASSWORD_LEN` | `8` | Minimum PKCS#12/JKS password length |

## Security

- Private keys and passwords are **never** written to process logs (key paths logged as basenames only).
- `import/`, `output/`, and `logs/` are created as mode `700`; `.key` / `.p12` / `.jks` as mode `600`.
- Passphrases are passed to OpenSSL/keytool via mode-600 files (`file:` / `-storepass:file`), not argv.
- DN/SAN values reject newlines and OpenSSL config metacharacters.
- Optional AES encryption for CSR private keys at generation time.
- Write access to `config/cert-hub.conf` is a trust boundary.

## Tests

```bash
bash tests/run-tests.sh
```
