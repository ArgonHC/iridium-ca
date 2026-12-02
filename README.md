<p align="center">
  <img src="docs/assets/iridium-icon.svg" alt="Iridium" width="112" height="112">
</p>

<h1 align="center">Iridium</h1>

<p align="center">
  <strong>Self-hosted private certificate authority for internal infrastructure.</strong><br>
  X.509 and SSH certificates, ACME, multi-tenancy — one static binary, secure by default.
</p>

<p align="center">
  <a href="docs/INSTALL.md">Installation</a> ·
  <a href="docs/SSH.md">SSH guide</a> ·
  <a href="docs/ENTERPRISE.md">Enterprise guide</a> ·
  <a href="docs/HARDENING.md">Hardening</a> ·
  <a href="docs/API.md">API</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

Iridium issues, renews and revokes the certificates an organisation needs
internally: web applications and APIs, virtualisation and backup platforms,
databases, directory services, VPN and Wi-Fi authentication, servers,
network appliances, users and SSH access. Certificates are requested in the
web UI, through the REST API or automatically via ACME.

It runs as a single Go binary with a hardened systemd unit on Debian,
Ubuntu, Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, CentOS Stream,
openSUSE Leap and SLES — no Docker, no database server, no runtime.

> **Status:** 0.3 — tested against OpenSSL, OpenSSH's certificate format,
> an independent JOSE/ACME client and (in CI) certbot, acme.sh, lego, Caddy
> and Traefik, but not independently audited yet. Read
> [SECURITY.md](SECURITY.md) before relying on it.

## Features

**Certificate authority**
- Root and intermediate CAs with ECDSA P-256/P-384, RSA 2048–4096 and
  Ed25519 — Go's standard `crypto/x509`, no custom cryptography.
- Two-tier hierarchy by default; **offline root** with an air-gapped CLI
  vault (`iridium offline`); single-tier for test environments.
- Profiles for TLS servers and clients, **Windows computers and RDP**,
  **domain controllers** (LDAPS, Kerberos), **users** (S/MIME, VPN, 802.1X,
  UPN for Windows) and **VPN gateways**; additional extended key usages per
  profile.
- **Subject fields** (organisation, unit, locality, state, country) with
  per-tenant defaults.
- Presets with configuration snippets for web servers and reverse proxies,
  virtualisation and backup platforms, SQL Server, PostgreSQL, MariaDB,
  Active Directory, OpenVPN, strongSwan, FreeRADIUS, Kubernetes, HAProxy,
  Keycloak, Kafka, Elasticsearch and network appliances.
- CSR upload or server-side key generation with one-time download; PEM,
  DER, PKCS#12 (AES-256) and legacy PKCS#12 exports.
- Revocation with RFC 5280 reasons, CRLs re-signed immediately and kept
  fresh, CRL distribution point and AIA in every certificate.
- Root distribution: installers for Linux, Windows and macOS, Apple
  configuration profile, Firefox policy, QR code for phones, Group Policy
  and Intune guidance.

**SSH certificate authority**
- Host and user CAs (Ed25519): host certificates end fingerprint prompts,
  user certificates replace `authorized_keys` files.
- Principals, validity down to hours, `force-command`, `source-address`,
  permissions; revocation list for `RevokedKeys`; API for automation.

**Automation**
- **ACME (RFC 8555)** per tenant and directory: HTTP-01, DNS-01 (wildcards),
  External Account Binding, domain and network restrictions, ACME Renewal
  Information (RFC 9773), per-directory diagnostics. Tested in CI with
  certbot, acme.sh, lego, Caddy and Traefik; documented for Proxmox,
  cert-manager and win-acme.
- **REST API** with per-user tokens, **Prometheus metrics**.
- **Endpoint monitoring**: finds renewed-but-not-deployed, expiring or
  foreign certificates on your servers.
- Notifications via e-mail and webhooks (ntfy, Gotify, Slack, Discord,
  signed JSON): expiries, CA and CRL health, security events, backups,
  new releases and host security findings.

**Access control and audit**
- Tenants with their own CAs (dedicated root or name-constrained
  intermediates), profiles, ACME directories, users and notifications.
- Roles: super admin, tenant admin, operator, auditor. Mandatory TOTP for
  administrators, step-up re-authentication, CSRF and origin checks, strict
  CSP.
- Tamper-evident audit log (HMAC hash chain, signed checkpoints), syslog
  forwarding, JSON Lines export.

**Key protection**
- CA keys encrypted at rest (AES-256-GCM, per-tenant data keys) under a
  master key that never touches the disk; unsealed with a passphrase or a
  TPM2-bound systemd credential; printed recovery key.
- Online roots require an additional root passphrase per operation.

**Operations**
- Single static binary with an embedded web UI (light/dark, English and
  German, no external assets).
- Installer for Debian, Ubuntu, RHEL family and SUSE with requirement check,
  SELinux labelling and firewall setup; signed releases (Ed25519) with SBOM.
- `update.sh` with backup, migration, health check and automatic rollback;
  **update notification** in the web UI.
- **Host security check**: daily review of SSH, firewall, updates, accounts,
  SELinux/AppArmor and Iridium's own files, with fixes per distribution.
- Daily encrypted backups, remote copies to WebDAV, documented disaster
  recovery, `iridium doctor`.

## System requirements

| | |
|---|---|
| Operating system | Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL / Rocky Linux / AlmaLinux / CentOS Stream 9/10, openSUSE Leap / SLES 15 SP6+ |
| Architecture | amd64 or arm64 — physical server, VM or LXC container |
| CPU / RAM | 1 core / 512 MB minimum; 2 cores / 1 GB recommended |
| Disk | 2 GB free (10 GB recommended for backups) |
| Software | systemd 247+ (250+ for encrypted credentials and auto-unseal), OpenSSL 3 for release verification |
| Network | a DNS name for the CA, NTP-synchronised clock |
| Ports | 8443/tcp web UI and API, 9443/tcp ACME, 80/tcp CRLs and CA certificates |
| Clients | current Firefox, Chrome, Edge or Safari |

`bash install.sh --check-only` checks a machine before installation.

## Quick start

With a DNS name for the CA (here `pki.example.internal`):

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/iridium-ca/main/scripts/install.sh
less install.sh                                   # read it first
sudo bash install.sh --pki-host pki.example.internal
```

The installer detects the distribution, downloads the latest release,
verifies its signature, runs the setup wizard, prints the **recovery key**
and starts the service. Open `https://pki.example.internal:8443`, sign in,
enrol TOTP and unseal.

**The complete guide — setup decisions, trusting the root, ACME, SSH,
notifications, backup and restore, updates and troubleshooting — is in
[docs/INSTALL.md](docs/INSTALL.md).**

## Documentation

| Document | Content |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Installation and operations guide |
| [docs/SSH.md](docs/SSH.md) | SSH certificates step by step, for beginners |
| [docs/ENTERPRISE.md](docs/ENTERPRISE.md) | Windows, Active Directory, users, databases, VPN, 802.1X, Kubernetes |
| [docs/HARDENING.md](docs/HARDENING.md) | Hardening the host: SSH keys, firewall, updates, SELinux/AppArmor |
| [docs/API.md](docs/API.md) | REST API, tokens, SSH signing, Ansible and Prometheus examples |
| [docs/RELEASING.md](docs/RELEASING.md) | Publishing releases |
| [docs/architecture.md](docs/architecture.md) | Components, data model, key hierarchy, design decisions |
| [SECURITY.md](SECURITY.md) | Threat model, security properties, reporting vulnerabilities |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup and guidelines |

## Building from source

```bash
sudo apt install -y golang-go make git openssl   # Debian 13; elsewhere Go 1.24+ from go.dev
git clone https://github.com/ArgonHC/iridium-ca.git && cd iridium-ca
make check     # gofmt, vet, tests (OpenSSL is used for interoperability tests)
make build     # ./iridium, static (CGO_ENABLED=0), runs on every supported distribution
make release   # dist/iridium-<version>-linux-{amd64,arm64}.tar.gz + SHA256SUMS
```

Iridium has **no third-party Go dependencies** — only the Go standard
library. See [docs/architecture.md](docs/architecture.md#dependency-policy).

## Not (yet) included

OCSP responder, SCEP/EST and Microsoft auto-enrollment, PostgreSQL backend,
HSM/PKCS#11 keys, WebAuthn/passkeys, per-tenant ACME host names (SNI),
SQLite storage and Argon2id (planned once third-party modules are vendored),
CT logging and internationalised domain names in Unicode form (use
punycode). See the roadmap in
[docs/architecture.md](docs/architecture.md#roadmap).

## License

[Apache License 2.0](LICENSE).
