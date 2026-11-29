# Changelog

All notable changes are documented here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
contain breaking changes, which `update.sh` migrates automatically.

## v0.1.0 — first release

### PKI
- Two-tier (online root with separate passphrase), offline-root and
  single-tier topologies; setup wizard on the CLI.
- ECDSA P-256/P-384, RSA 2048/3072/4096 and Ed25519 keys.
- Built-in profiles `tls-server`, `tls-server-client`, `tls-client`,
  `pkcs12-server`, `acme-default`; versioned tenant profiles.
- Application presets with snippets: Nginx, Apache, Proxmox VE/PBS,
  Nextcloud, Grafana, Paperless-ngx, Immich, qBittorrent, BookOrbit, Plex,
  MariaDB/MySQL server and client.
- CSR upload and server-side key generation with one-time download (PKCS#12
  modern and legacy, PEM zip); automatic revocation if the download fails.
- Exports: PEM, DER, full chain, chain, CA bundle.
- Revocation with RFC 5280 reasons; CRLs re-signed on revocation and on a
  schedule; public repository for CRLs and CA certificates.
- Offline root vault: `iridium offline init|inspect-csr|sign|revoke|crl|list`;
  pending CAs with CSR export and activation; CRL import.
- Trust snippets for Debian/Proxmox, Windows, macOS, Firefox, Java and
  containers with fingerprint check.

### ACME
- RFC 8555 server per tenant and directory: accounts, EAB (required by
  default), orders, HTTP-01, DNS-01, finalize, certificate download,
  revokeCert, keyChange, account deactivation, rate limits, source-network and
  domain restrictions, SSRF-guarded HTTP-01 validator.
- Client configuration snippets for Proxmox VE/PBS, certbot, acme.sh, Caddy,
  Traefik and the nginx ACME module.

### Web UI and access control
- Dashboard, searchable/filterable/sortable certificate list, certificate and
  CA pages, light/dark mode.
- Tenants with dedicated or name-constrained shared roots; roles super admin,
  tenant admin, operator, auditor.
- TOTP two-factor authentication with recovery codes, mandatory for
  administrators; step-up re-authentication; CSRF protection, strict CSP and
  security headers.
- Tamper-evident audit log with verification and JSON Lines export.

### Notifications
- Expiry rules with thresholds (default 30/14/7/1 days), CA expiry, CRL
  freshness and sealed alerts; channels for SMTP, ntfy, Gotify, Slack,
  Discord and generic signed webhooks; webhook host allowlist.

### Operations
- Encrypted CA keys (AES-256-GCM, envelope encryption), manual unseal,
  optional TPM2 auto-unseal, recovery key.
- Hardened systemd unit, `install.sh`, `update.sh` (backup, migration, health
  check, automatic rollback), `uninstall.sh`, `enable-auto-unseal.sh`.
- Daily backups with retention, `backup create|list|verify|restore`, restore
  to a new machine with app-key recovery, `iridium doctor`.

### Known limitations
- Storage is an embedded journaled store and passwords use PBKDF2 instead of
  SQLite and Argon2id (no third-party modules in this release); see
  docs/architecture.md.
- No OCSP, PostgreSQL, HSM, WebAuthn, per-tenant ACME host names or Unicode
  domain names (use punycode).
