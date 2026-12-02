# Changelog

All notable changes are documented here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
contain breaking changes, which `update.sh` migrates automatically.

## v0.3.1

### SSH certificates for beginners
- The **SSH certificates** page now contains an expandable **step-by-step guide** (steps 1–9 plus
  troubleshooting) with status indicators, Linux/macOS and Windows variants and buttons that create
  the CAs directly.
- The CA public keys are written **into the commands** instead of being downloaded over HTTP, so nobody
  on the network can substitute them.
- Separate, pre-configured forms for user certificates ("principals = login names") and host
  certificates ("principals = server names").
- After signing, the result page shows ready-to-copy commands that save a user certificate on Linux,
  macOS or Windows, or install a host certificate on the server. Existing certificates have a
  details page with the same commands.
- Hourly refresh of the SSH revocation list as a copy-paste block (script plus systemd timer); keeps
  the previous list if a download fails or looks wrong.
- New guide `docs/SSH.md` with expandable steps, troubleshooting, automation and special cases
  (Proxmox VE nodes, Windows OpenSSH servers). German translations for all new texts.
- Key IDs of SSH certificates are limited to 128 printable characters.

### Security fixes from code scanning (CodeQL)
- Redirects: a crafted `Referer` such as `https://pki//evil.example/` could redirect to another host
  after a form submission. Local paths are now checked for `//` and `/\` (two places).
- Endpoint monitor: TLS 1.2 minimum. Devices that only offer TLS 1.0/1.1 are reported with a clear
  message instead of being contacted with outdated protocols.
- Write-ahead log: transactions larger than the reader accepts (256 MiB) are refused instead of
  writing a truncated length header.
- PKCS#12 export and configuration parsing: explicit bounds for allocation sizes and integer values.
- ACME HTTP-01 validator: tokens and host names are validated before a request is built; the existing
  SSRF safeguards are documented. Remaining intentional findings are explained in `SECURITY.md`.

### Documentation
- Wiki content for the GitHub wiki (start page, concepts, quick start, platforms, ACME clients, trust,
  SSH, Windows, appliances, host security, backup, troubleshooting, FAQ, glossary).
- `INSTALL.md` section 10 now summarises the SSH steps and links to `docs/SSH.md`.

### Upgrading
- `sudo /opt/iridium/update.sh`. No manual steps. Installations updated from v0.2.x with the old
  updater get the daily host security check installed now.

## v0.3.0

### Platforms and installation
- Supported distributions: **Debian 12/13, Ubuntu 22.04/24.04 LTS, Red Hat Enterprise Linux,
  Rocky Linux, AlmaLinux and CentOS Stream 9/10, openSUSE Leap and SLES 15 SP6+** (amd64, arm64).
- `install.sh` detects the distribution and uses apt, dnf or zypper; works with systemd 247+
  (app key as root-only file below systemd 250); finds OpenSSL 3 (`openssl-3` on SUSE 15);
  labels the binary `bin_t` on SELinux systems (persistent with `semanage`, also in `update.sh`);
  offers to open the ports in firewalld or ufw (`--open-firewall`).
- New installer modes: `--check-only` (system requirements, works without root) and
  `--self-test` (prerequisites and signature verification); CI runs the self-test on every
  supported distribution.
- System requirements documented in README and INSTALL.md.
- Trust installers and docs cover openSUSE/SLES (`/etc/pki/trust/anchors`).

### Updates and host security
- **Update check**: once a day Iridium asks GitHub for the latest release; super admins see
  "Update available! vX.Y.Z" in the web UI with release notes and the update command.
  *System settings › Updates* has a *Check now* button; `iridium update-check`, metric
  `iridium_update_available` and the new notification event *New Iridium releases and host
  security problems*. Disable with `[updates] check = false`.
- **Host security check**: `iridium host-check` reviews SSH (keys, password and root logins,
  weak keys), firewall, listening services, automatic updates, pending reboots, time sync,
  SELinux/AppArmor, accounts and sudo, Iridium's file permissions and sandbox, backups, disk
  and swap encryption and kernel settings — with fixes per distribution. Runs daily as root
  via `iridium-host-check.timer` (installed by `install.sh`, once by `update.sh`); results under
  *Host security* in the web UI, on the dashboard, as metrics and notifications.
- New guide `docs/HARDENING.md`: SSH keys from Linux and Windows, firewall, automatic updates,
  SELinux/AppArmor, accounts, Iridium settings.

### Certificates
- **SSH certificate authority**: host and user CAs (Ed25519), signing of Ed25519, ECDSA and RSA
  keys with principals, validity, `force-command`, `source-address` and permissions;
  revocation list for `RevokedKeys`; public files `/ssh/<tenant>/{user-ca.pub,host-ca.pub,
  known_hosts,revoked_keys}`; web UI page and API (`/api/v1/ssh/...`).
- **Subject fields**: organisation, unit, locality, state and country per certificate, with
  per-tenant defaults (UI, API `subject`, optional for ACME directories).
- **Enterprise profiles**: `windows-computer` (RDP), `user` (S/MIME, client auth, UPN),
  `domain-controller` (KDC, smart-card logon) and `vpn-gateway` (IKE). Profiles can carry
  additional extended key usages; user principal names (`upn:`) as subject alternative names.
- New presets: Windows RDP/WinRM/IIS, AD LDAPS, user certificate, SQL Server, PostgreSQL server
  and client, OpenVPN, strongSwan, FreeRADIUS EAP-TLS, Kubernetes ingress, HAProxy, Keycloak,
  Kafka, Elasticsearch/OpenSearch.
- New guide `docs/ENTERPRISE.md`: Group Policy and Intune root distribution, RDP, LDAPS and
  certificate logon (KB5014754 strong mapping), S/MIME, SQL Server, PostgreSQL, VPN, 802.1X,
  cert-manager, Ansible.

### Project
- New README with logo, professional description and system requirements; social preview
  image in `docs/assets/`.

### Upgrading from v0.2.x
- `sudo /opt/iridium/update.sh`. No manual steps; the store schema is unchanged. The host
  check timer is installed once (disable with `systemctl disable --now iridium-host-check.timer`).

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
