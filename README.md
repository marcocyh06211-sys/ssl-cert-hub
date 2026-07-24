# Public SSL Cert Hub

A Bash toolkit for generating certificate signing requests (CSRs) and converting provider-issued certificates into common formats (PEM, DER, PKCS#12, JKS, full chain), with per-action logging and automatic log retention.

## Dependencies

- **OpenSSL** — required; the script exits with a clear message if `openssl` is not on your `PATH`.
- **Java `keytool`** — optional; used for JKS output. If missing, JKS conversion is skipped with a warning; other formats still run.

## Quick start

```bash
chmod +x cert-hub.sh
./cert-hub.sh
```

With no arguments, an interactive menu runs. Subcommands are available for scripting:

```bash
./cert-hub.sh help
./cert-hub.sh csr
./cert-hub.sh import
./cert-hub.sh purge-logs
```

Run `./cert-hub.sh help` for the full manual.

## Folder layout

| Path | Purpose |
|------|---------|
| `cert-hub.sh` | Entrypoint (menu or subcommands) |
| `config/cert-hub.conf` | Defaults for keys, paths, log retention |
| `lib/` | Shared logic (CSR, import, logging, help) |
| `import/` | Drop zone for provider certificate files |
| `output/` | Generated CSRs and converted certs (`<domain>_yyyymmddHHmm/`) |
| `logs/` | One log file per CSR or import run |

## Menu actions

1. **Generate CSR** — prompts for domain, key type/size, subject fields, and optional SANs; writes key, CSR, PEM CSR, and `request.txt` under `output/`.
2. **Import & convert** — reads files from `import/` or a path you enter; produces PEM, DER, full chain, and optionally P12/JKS when a key and password are supplied.
3. **Purge old logs** — deletes `logs/*.log` older than the retention period.
4. **Show help** — prints the same manual as `./cert-hub.sh help`.
5. **Exit**

## Config defaults

Edit `config/cert-hub.conf`:

- `DEFAULT_KEY_TYPE` — `RSA` (default)
- `DEFAULT_KEY_SIZE` — `2048` for RSA
- `DEFAULT_EC_CURVE` — `prime256v1` for ECDSA
- `LOG_RETENTION_DAYS` — `30`

Directory names (`import`, `output`, `logs`) are also defined there.

## Security

Private keys and passwords are **never** written to process logs. Keep `output/` and `import/` permissions tight on shared systems.

## Tests

```bash
bash tests/run-tests.sh
```
