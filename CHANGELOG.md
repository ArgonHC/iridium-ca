# Changelog

All notable changes are documented here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
contain breaking changes, which `update.sh` migrates automatically.

## v0.2.0

### Installation and releases
- Releases are signed: `SHA256SUMS.sig` (Ed25519, key `deploy/release-signing-key.pub`);
  `install.sh` and `update.sh` verify it and refuse unsigned or tampered releases
  (`--allow-unsigned` for v0.1.0). Releases also carry an SPDX SBOM and build provenance.
- The release workflow now runs when a release is published in the GitHub web UI as well as
  on tag pushes, and can be re-run for an existing tag. `docs/RELEASING.md` describes
  publishing with GitHub Desktop without a terminal.
- Fixed: `install.sh` without a published release failed with an unclear URL error; it now
  explains that the release build is missing and links to the Actions tab.
- `install.sh` detects LXC containers without nesting and installs a relaxed sandbox drop-in
  instead of failing with `226/NAMESPACE`; `iridium doctor` checks the sandbox.
- `install.sh` and `iridium setup` warn about problematic `pki_host` names (`.local`, invented
  TLDs, single labels, IPs, names that do not resolve to this host); new `iridium check-name`.
- CI: separate race-detector run, shellcheck limited to errors, new **ACME interop** workflow
  with certbot, acme.sh, lego, Caddy and Traefik.

### PKI
- Migration assistant from a single-tier CA to a two-tier hierarchy, including moving ACME
  directories and Iridium's own TLS certificate; `server.alt_names` keeps old host names working.
- Appliance presets: QNAP, Synology DSM, FRITZ!Box, UniFi OS, TrueNAS, OPNsense, pfSense,
  Home Assistant and a generic appliance preset (RSA 2048, PKCS#1 key, combined PEM, upload steps).
- Trust distribution: installers for Debian/Proxmox, Fedora/Bazzite, Windows, an Apple
  `.mobileconfig`, Firefox `policies.json`, and a QR code that opens a phone install page.

### ACME
- ACME Renewal Information (RFC 9773) with the `replaces` field; "ask the client to renew"
  for single certificates and in bulk.
- Recent problems per directory with hints, and a reachability test (DNS + port 80) from the
  Iridium server.

### Monitoring and notifications
- Endpoint monitoring: Iridium checks every 6 hours which certificate TLS services serve and
  reports outdated (renewed but not deployed), expiring, revoked, foreign and unreachable
  endpoints; network discovery for up to a /22.
- New notification events: security events, endpoint problems, backup age, audit checkpoints.
- Audit checkpoints every 1000 entries in addition to daily; forwarding of audit entries and
  checkpoints to remote syslog (`[audit] syslog`).

### API and operations
- REST API `/api/v1` with per-user API tokens (certificates, CAs, profiles, ACME directories and
  EAB keys, endpoints) and Prometheus metrics at `/metrics`; `iridium token create`.
- Remote backup copies to WebDAV (Nextcloud, NAS, Storage Box) with retention and age warnings.
- Dashboard: expiry timeline for 12 weeks and warnings; certificate list: CSV export and bulk
  actions (renew, revoke, revoke and re-issue).
- TOTP enrolment shows a QR code.
- Optional German user interface (browser language or per-user setting).
- The unseal passphrase can be reset with the recovery key.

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
