# Iridium

**A self-hosted certificate authority for homelabs and small businesses.**
One static binary, Debian 13 native, secure by default, no Docker, no
database server.

Iridium issues and manages the TLS certificates of your internal services —
Proxmox VE and Backup Server, Nginx and Apache, Nextcloud, Grafana,
Paperless-ngx, Immich, Plex, MariaDB and anything else that speaks X.509 — via
a web UI, CSR upload, server-side key generation or ACME.

> **Status:** 0.2 — tested against OpenSSL, an independent JOSE/ACME client
> and (in CI) certbot, acme.sh, lego, Caddy and Traefik, but not
> independently audited yet. Read [SECURITY.md](SECURITY.md) before relying
> on it.

---

## Features

**PKI**
- Root and intermediate CAs with ECDSA P-256/P-384, RSA 2048/3072/4096,
  Ed25519 — Go's standard `crypto/x509`, no custom cryptography.
- Two-tier hierarchy by default; **offline root** workflow with an air-gapped
  CLI vault (`iridium offline`) and CSR hand-over; single-tier for labs.
- Certificate profiles (server, client, server+client, PKCS#12, ACME) and
  application presets with configuration snippets: Nginx, Apache, Proxmox
  VE/PBS, Nextcloud, Grafana, Paperless-ngx, Immich, qBittorrent, BookOrbit,
  Plex, MariaDB/MySQL server and client (mTLS).
- CSR upload or server-side key generation with one-time download.
- Exports: PEM, DER, full chain, CA bundle, PEM zip, PKCS#12 (AES-256) and
  legacy PKCS#12 (3DES/SHA-1) for old Windows, Java 8 and appliances.
- Revocation with RFC 5280 reasons, CRLs re-signed immediately and kept fresh
  automatically, CRL distribution point and AIA in every certificate, public
  HTTP repository.
- Trust distribution: installers for Debian/Proxmox, Fedora/Bazzite and
  Windows, an Apple configuration profile, a Firefox policy and a QR code
  for phones — all with fingerprint check.
- Appliance presets for QNAP, Synology, FRITZ!Box, UniFi, TrueNAS,
  OPNsense/pfSense and Home Assistant (RSA/PKCS#1 keys, combined PEM,
  upload steps).
- Assistant to migrate a single-tier CA to a two-tier hierarchy.

**Automation**
- **ACME (RFC 8555)** per tenant and directory: HTTP-01, optional DNS-01
  (wildcards), External Account Binding required by default, domain and
  source-network restrictions, key rollover, revocation. Ready-made client
  configuration for Proxmox VE/PBS, certbot, acme.sh, Caddy, Traefik, the
  nginx ACME module and Apache mod_md. ACME Renewal Information (RFC 9773),
  per-directory error log with hints and a reachability test.
- **Endpoint monitoring:** finds certificates that were renewed but never
  deployed, expiring or foreign certificates, with network discovery.
- **REST API** with per-user tokens and **Prometheus metrics**.
- Expiry notifications at 30/14/7/1 days (configurable) via SMTP and webhooks
  (ntfy, Gotify, Slack, Discord, generic JSON with HMAC signature); CA expiry,
  stale-CRL, sealed, security, endpoint and backup alerts. Renewed
  certificates do not alert.

**Multi-tenancy and access control**
- Tenants with their own CAs (dedicated root, or shared root with X.509 name
  constraints), profiles, ACME directories, users and notification rules.
- Roles: super admin, tenant admin, operator, auditor.
- Passwords hashed with PBKDF2-HMAC-SHA256 (600 000 iterations), mandatory
  TOTP for administrators with recovery codes, login back-off, session
  hardening, CSRF tokens plus origin checks, strict CSP and security headers,
  step-up re-authentication for sensitive actions.
- Tamper-evident audit log (HMAC hash chain; daily Ed25519-signed
  checkpoints written to the journal), verifiable in the UI and from the
  CLI, JSON Lines export.

**Key protection**
- All CA keys encrypted at rest with AES-256-GCM under per-tenant data keys
  and a master key that never touches the disk.
- The master key is unlocked at start-up with the unseal passphrase (in the
  web UI) or a TPM2-bound systemd credential (optional auto-unseal); a
  printed recovery key covers lost passphrases.
- Online roots additionally require a separate root passphrase per
  operation.

**Operations**
- Single static Go binary; embedded web UI (server-rendered, light/dark
  mode, English and German, no external assets, no build step).
- Signed releases (Ed25519) with SBOM; the installer verifies signatures.
- Hardened systemd unit (`ProtectSystem=strict`, no new privileges,
  syscall filter, secrets via `LoadCredentialEncrypted`).
- Idempotent `install.sh`, `update.sh` with automatic backup, migration,
  health check and rollback, `uninstall.sh`.
- Daily backups with retention, `iridium backup verify`, documented restore
  to a new machine, remote copies to WebDAV, `iridium doctor` health check.

## Quick start

On Debian 13, with a DNS name for the CA (here `pki.example.internal`):

```bash
VERSION=v0.2.0 ARCH=amd64
curl -fLO https://github.com/ArgonHC/iridium-ca/releases/download/$VERSION/iridium-$VERSION-linux-$ARCH.tar.gz
curl -fLO https://github.com/ArgonHC/iridium-ca/releases/download/$VERSION/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS    # signature check: see docs/INSTALL.md
tar -xzf iridium-$VERSION-linux-$ARCH.tar.gz && cd iridium-$VERSION-linux-$ARCH
sudo ./install.sh --pki-host pki.example.internal
```

The installer runs the setup wizard, prints the **recovery key** and the root
fingerprint, and starts the service. Open
`https://pki.example.internal:8443`, sign in, enrol TOTP and unseal.

**The complete guide — requirements, setup, trusting the root, ACME for
Proxmox and web servers, notifications, backup/restore, updates and
troubleshooting — is in [docs/INSTALL.md](docs/INSTALL.md).**

## Documentation

| Document | Content |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Installation and operations guide |
| [docs/API.md](docs/API.md) | REST API, tokens, Ansible and Prometheus examples |
| [docs/RELEASING.md](docs/RELEASING.md) | Publishing releases with GitHub Desktop |
| [docs/architecture.md](docs/architecture.md) | Components, data model, key hierarchy, design decisions |
| [SECURITY.md](SECURITY.md) | Threat model, security properties, reporting vulnerabilities |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup and guidelines |

## Ports

| Port | Purpose |
|---|---|
| 8443/tcp (HTTPS) | Web UI |
| 9443/tcp (HTTPS) | ACME directories |
| 80/tcp (HTTP) | CRL and CA certificate repository |

## Building from source

```bash
sudo apt install -y golang-go make git openssl   # Go 1.24 or newer
git clone https://github.com/ArgonHC/iridium-ca.git && cd iridium-ca
make check     # gofmt, vet, tests (OpenSSL is used for interoperability tests)
make build     # ./iridium, static (CGO_ENABLED=0)
make release   # dist/iridium-<version>-linux-{amd64,arm64}.tar.gz + SHA256SUMS
```

Iridium has **no third-party Go dependencies** — only the Go standard
library. See [docs/architecture.md](docs/architecture.md#dependency-policy)
for why and what that means.

## Not (yet) included

OCSP responder, PostgreSQL backend, HSM/PKCS#11 keys, WebAuthn/passkeys,
per-tenant ACME host names (SNI), SQLite storage and Argon2id (planned once
third-party modules are vendored), CT logging and internationalised domain
names in Unicode form (use punycode). See the
roadmap in [docs/architecture.md](docs/architecture.md#roadmap).

## License

[Apache License 2.0](LICENSE).
