# Iridium architecture

This document describes how Iridium 0.1 is built. The original Phase 1
specification proposed the same structure; [Deviations from the
specification](#deviations-from-the-phase-1-specification) lists where the
implementation differs and why.

## Components

One process, three listeners with different trust levels, one data
directory.

```text
  Admins (browser)          ACME clients                Relying parties
        |                         |                            |
        v                         v                            v
 +-- admin :8443 (TLS) --+  +-- acme :9443 (TLS) --+  +-- repository :80 (HTTP) --+
 | internal/web          |  | internal/acme        |  | web.RepoHandler           |
 | headers, CSP, CSRF,   |  | JWS/JWK, nonces, EAB |  | /ca/{tenant}/{ca}.crt     |
 | sessions, TOTP, RBAC  |  | orders, HTTP-01,     |  | /crl/{tenant}/{ca}.crl    |
 | templates (embedded)  |  | DNS-01, finalize     |  | /ssh/{tenant}/...         |
 |                       |  |                      |  | no cookies, read-only     |
 +-----------+-----------+  +----------+-----------+  +-------------+-------------+
             +-------------------------+----------------------------+
                                       v
 +-- internal/core -------------------------------------------------------------+
 | tenants, users, RBAC (Can), CAs, profiles, issuance, revocation, CRLs,        |
 | settings, backups, audit (hash chain), service TLS                            |
 +---------+----------------------+------------------------+--------------------+
           v                      v                        v
 +-- internal/keystore --+  +-- internal/store ------+  +-- internal/app (scheduler) --+
 | key slots, master key |  | journaled JSON tables  |  | CRL refresh, TLS renewal,    |
 | AES-256-GCM envelope  |  | WAL + snapshots, flock |  | notifications, ACME/session  |
 +-----------------------+  +------------------------+  | GC, daily backup, checkpoint |
                                                         +------------------------------+
 internal/pki      X.509 issuance, CSR, CRL, SAN rules, profiles, presets
 internal/pkcs12   PKCS#12 encoder (modern and legacy)
 internal/auth     PBKDF2 password hashing, TOTP, recovery codes, rate limiter
 internal/notify   SMTP and webhook notifications
 internal/offline  air-gapped root vault (`iridium offline`)
 internal/monitor  endpoint monitoring and network discovery
 internal/qr       QR code encoder (TOTP enrolment, trust page)
 internal/sshca    OpenSSH certificate format (PROTOCOL.certkeys), Ed25519 CA signatures
 internal/update   daily GitHub release check (update banner, metric, notification)
 internal/hostcheck host hardening checks; run as root by iridium-host-check.timer,
                   result in <data_dir>/host-check.json, shown in the UI
 internal/web      also: REST API (/api/v1), Prometheus /metrics, German UI (i18n pass)
 internal/cli      command line; cmd/iridium is the entry point
```

The admin and ACME listeners can share one port (`acme_listen =
admin_listen`); ACME is then routed by the `/acme/` prefix. The repository
stays plain HTTP because CRL and AIA fetchers expect it and the content is
signed.

### Lifecycle

`not initialised` → `iridium setup` (CLI only; `serve` exits with code 78
until then, so the web UI can never be taken over on first run) → `sealed` →
unseal (web UI or systemd credential) → `unsealed`. While sealed, login,
browsing, downloads and the repository work; issuance, CRL re-signing and
ACME finalize answer "sealed" (HTTP 503 for ACME).

### Issuance pipeline

Every path (UI with CSR, UI with server-side key, ACME, renewals, service
certificate) goes through `core.Issue` → `pki.IssueLeaf`:

1. Permission check (`issue` for CSRs, additionally `keygen` for server-side
   keys) and tenant scope.
2. Profile lookup (versioned; the certificate records the exact profile
   version).
3. Key check: allowed algorithms and sizes, never a CA key.
4. Names: normalisation (lower-case, punycode, no trailing dot), wildcard
   only as the leftmost label when the profile allows it, IP/e-mail/URI only
   when allowed, tenant domain and IP allowlists, and the issuing CA's name
   constraints (X.509 semantics: only constrained name types are checked).
   For server profiles the CN must be one of the SANs.
5. Validity: notBefore = now − 5 min; notAfter = min(requested, profile max,
   issuer notAfter); server certificates are capped at 825 days.
6. 127-bit random serial, SKI (RFC 7093), AKI, KU/EKU from the profile, CRL
   distribution point and AIA caIssuers URLs.
7. Sign with the issuing CA's `crypto.Signer`, parse and verify the chain,
   store certificate and audit entry in one transaction.

CSR extensions are ignored except the requested SANs, which go through the
same checks.

### Revocation and CRLs

- Reasons 0, 1, 3, 4, 5, 9 for leaves; 2 (cACompromise) only for CAs.
  Revocation is final.
- A revocation marks the CA's CRL dirty and re-signs immediately when the CA
  key is available. The scheduler re-signs software-CA CRLs when they are
  dirty, past half of their validity, or older than 24 hours.
- CRL number = max(previous + 1, Unix time), so it stays monotonic after a
  restore. nextUpdate: 7 days for issuing CAs, 180 days for roots.
- CRLs of online roots need the root passphrase (*Re-sign CRL now*); offline
  roots upload CRLs signed in the vault (`ImportCRL` checks signature, expiry
  and a higher CRL number).

### ACME

- Per tenant one or more directories ("provisioners") binding an issuing CA,
  a profile, validity, challenge types, domain and source-network
  restrictions: `/acme/{tenant}/{directory}/…`.
- JWS: algorithms ES256, ES384, RS256 (2048–8192 bit), EdDSA. `jwk` only for
  newAccount and certificate-key revokeCert, `kid` elsewhere; the protected
  `url` must equal the request URL; nonces are single-use, in memory, 1 h.
- EAB (HS256) required by default; each key binds exactly one account and may
  expire.
- HTTP-01 validator: port 80 (configurable for tests), resolves the name
  itself and refuses loopback (unless `allow_loopback`), link-local,
  multicast and unspecified addresses, at most 10 redirects to ports 80/443,
  8 KiB, 10 s. Private ranges are allowed — that is the purpose of an internal
  CA. DNS-01 queries TXT records through the configured resolvers.
- Finalize requires the CSR names to equal the order identifiers exactly, then
  runs the normal issuance pipeline.
- Rate limits: 50 orders per account per hour, 10 new accounts per IP per
  hour.

### Notifications

An hourly job evaluates per-tenant rules (certificate expiry, CA expiry,
CRL next update, sealed) against thresholds and sends one digest per
channel. Each (rule, channel, subject, threshold) is sent once; failed
deliveries are retried next run. Superseded (renewed) and revoked
certificates are skipped. Webhook targets must be on the super admin's
allowlist, redirects are not followed, timeout 10 s.

### SSH certificates

SSH CAs are Ed25519 keys stored like X.509 CA keys (`ca_keys`, envelope
encrypted with the tenant DEK) and signed through the same `core.Signer`.
`internal/sshca` writes the OpenSSH certificate format directly (key fields,
serial, type, key ID, principals, validity, critical options, extensions,
CA key, signature). Tests parse and verify every certificate, and in CI
OpenSSH's `ssh-keygen -L` parses Ed25519, ECDSA and RSA host and user
certificates (which includes checking the CA signature). Host principals obey the tenant's domain policy. Revocation
publishes the subject keys as a plain `RevokedKeys` list; KRL files are not
used.

### Host check and update check

The service is sandboxed (`ProtectSystem=strict`, own user) and cannot
inspect the host. `iridium host-check` therefore runs as a separate root
oneshot unit with a read-only sandbox, writes a JSON report owned by the
service user, and the web UI only reads it. The update check is a daily GET
to `api.github.com/repos/<repo>/releases/latest`; tags are parsed as
semantic versions and the release URL is restricted to `github.com`.

## Data storage

`internal/store` is a small embedded document store: named tables of JSON
records, serialisable transactions, durable commits.

- **Write-ahead log** (`wal.log`): each committed transaction is one record
  — 4-byte length, 4-byte CRC32C, JSON payload with sequence number and
  operations — appended and `fsync`ed before the commit returns.
- **Snapshots** (`snapshot.json`): written atomically (temp file, fsync,
  rename, directory fsync) when the WAL exceeds 64 MiB; the WAL then
  restarts.
- **Recovery**: on open, the snapshot is loaded and WAL records are replayed;
  a torn or corrupt tail (crash during append) is truncated.
- **Locking**: an exclusive `flock` on `LOCK` prevents two writers; the CLI
  opens read-only for backups and checks while the service runs.
- **Backups** are consistent snapshots of all tables (`WriteSnapshot`) in a
  tar.gz with a manifest.

### Tables

| Table | Content |
|---|---|
| `meta` | schema version, setup state, wrapped app key, audit head, settings, service TLS |
| `keyslots` | LUKS-style slots, each wrapping the same master key |
| `tenants`, `tenant_keys` | tenants and their data encryption keys (wrapped by the master key) |
| `users` | accounts, password hashes, TOTP secrets (app-key encrypted), recovery code hashes |
| `ca_keys`, `cas` | encrypted CA keys; CA metadata, certificate, CSR (pending), name constraints, CRL state |
| `profiles` | tenant profiles (versioned); built-ins are compiled in |
| `certs`, `cert_der` | certificate metadata (indexed by SAN set hash for renewal detection) and DER |
| `crls` | published CRLs per CA |
| `audit` | hash-chained audit entries |
| `acme_prov`, `acme_acct`, `acme_eab`, `acme_order`, `acme_authz`, `acme_chal` | ACME state |
| `notify_channels`, `notify_rules`, `notify_sent` | notifications and delivery de-duplication |
| `api_tokens` | API tokens (SHA-256 of the token, user, expiry) |
| `endpoints` | monitored TLS endpoints and their last result |
| `syslog_pos` | position of the audit syslog forwarder |
| `ssh_cas`, `ssh_certs` | SSH CAs (key in `ca_keys`) and issued SSH certificates |

Tenant scoping is enforced in `core` (every function takes an `Actor` and
checks `Can(actor, permission, tenantID)`), not only in HTTP handlers.

## Key management

```text
 unseal passphrase --PBKDF2-SHA256 (1M)--> slot KEK --+
 recovery key (256 bit, printed) --HKDF--> slot KEK --+--> master key (memory only)
 systemd credential (TPM2/host) ---HKDF--> slot KEK --+          |
                                                                 v
                                        tenant DEK (per tenant, versioned, wrapped by MK,
                                                    AAD tenant|version)
                                                                 |
                                                                 v  AES-256-GCM, AAD
                                        issuing-CA keys (PKCS#8)    iridium/ca-key/v1|tenant|key
 root passphrase --PBKDF2--> root KEK --> online root keys (decrypted per operation only)
 vault passphrase --PBKDF2--> offline root key (air-gapped vault)
 app key (systemd credential) --HKDF subkeys--> TOTP secrets, EAB keys, SMTP password,
                                                webhook secrets, service TLS key, audit MAC
```

- Envelope format: `IRK1 | 12-byte nonce | ciphertext+tag`.
- The app key is needed before unseal (login with TOTP), so it is not under
  the master key hierarchy; it is delivered by systemd
  (`LoadCredentialEncrypted`). A copy wrapped by the master key is stored so
  backups can be restored on a new machine with the passphrase or recovery
  key (`iridium recover-app-key`, `backup restore`).
- Changing the passphrase re-wraps only the master key. The recovery key can
  replace a lost passphrase.
- Signing goes through `crypto.Signer`; decrypted issuing-CA signers are cached
  in memory while unsealed and dropped on seal.

## Web security

- Server-rendered `html/template` pages; no inline scripts or styles; CSP
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'
  data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none';
  base-uri 'none'`.
- HSTS, `nosniff`, `Referrer-Policy: no-referrer`, restrictive
  `Permissions-Policy`, COOP/CORP same-origin, `Cache-Control: no-store`.
- CSRF: per-session token on every POST plus Fetch-Metadata/Origin checks.
- Sessions in memory: 256-bit token in `__Host-iridium` (Secure, HttpOnly,
  SameSite=Strict); only its SHA-256 is kept; idle 30 min, absolute 12 h,
  rotated at login. A restart signs everyone out.
- Step-up re-authentication (password, valid 5 min) for CA operations, tenant
  and user administration, ACME directories and EAB keys.
- Request bodies limited to 2 MiB (uploads 1 MiB), POST rate limit per IP.

## Dependency policy

Iridium uses **only the Go standard library**. Everything else is
implemented in the repository with tests against reference implementations:

| Function | Implementation | Verified against |
|---|---|---|
| X.509, CSR, CRL, ECDSA/RSA/Ed25519 | Go `crypto/*` | OpenSSL 3 `verify -x509_strict -crl_check_all` |
| PKCS#12 (RFC 7292) | `internal/pkcs12` | `openssl pkcs12 -info` (modern and legacy) |
| JWS/JWK, RFC 7638 thumbprints | `internal/acme/jws.go` | Python `cryptography` ACME client in the smoke test |
| TOTP (RFC 6238) | `internal/auth` | RFC 6238 test vectors |
| Password hashing | PBKDF2-HMAC-SHA256 (`crypto/pbkdf2`) | |
| Storage | `internal/store` | crash/torn-write tests |
| TOML | subset parser in `internal/config` | |

## Deviations from the Phase 1 specification

| Specification | Implementation 0.1 | Reason / plan |
|---|---|---|
| SQLite (`modernc.org/sqlite`) with STRICT schema | Embedded journaled JSON store | Built without third-party modules. Same durability model (fsync per commit, WAL). A SQLite backend can replace `internal/store` behind the same transaction API. |
| Argon2id for passwords and key slots | PBKDF2-HMAC-SHA256, 600 000 (passwords) / 1 000 000 (slots) iterations | Argon2id lives in `golang.org/x/crypto`. Hash strings are versioned (`$pbkdf2-sha256$…`), so a later Argon2id switch re-hashes on login. |
| htmx + Tailwind | Hand-written CSS and ~100 lines of JS, full page loads | No build step, no vendored JS; the CSP stays strict. |
| `http.CrossOriginProtection` (Go 1.25) | Own Fetch-Metadata/Origin check + CSRF token | Toolchain is Go 1.24 (Debian 13). |
| go-jose, pquerna/otp, go-mail, go-pkcs12, go-toml | Standard-library implementations | See dependency policy. |
| Sessions in the database | In memory | Simpler; a restart logs users out (and the service is sealed then anyway). |
| TOTP QR code | Own QR encoder (`internal/qr`, verified with OpenCV) | Done in 0.2. |
| IDNA (Unicode) names | Punycode (`xn--`) required | No IDNA tables in the standard library. |
| Per-tenant ACME host names via SNI | One service certificate from the system CA | Tenants with dedicated roots must also trust the system root for the ACME endpoint, or run Iridium behind a proxy with their own certificate. |
| Signed releases (minisign), SBOM, provenance | Ed25519 signature via OpenSSL (`SHA256SUMS.sig`), SPDX SBOM, GitHub attestations | Done in 0.2; OpenSSL instead of minisign because it is on every Debian host. |
| Audit checkpoint every 1 000 entries and daily | Both, to the journal, syslog and notification channels | Done in 0.2. |
| CI interop matrix with certbot, lego, Caddy, Traefik containers | `.github/workflows/interop.yml` (certbot, acme.sh, lego, Caddy, Traefik) | Done in 0.2. |

## Roadmap

- 0.2 (done): signed releases and SBOM, TOTP QR code, interop CI, ARI,
  endpoint monitoring, REST API and metrics, WebDAV backup copies,
  migration assistant, appliance presets, German UI.
- 0.3 (done): SSH certificate authority, enterprise profiles (Windows,
  domain controllers, users, VPN), subject fields, update check, host
  security check, Ubuntu/RHEL family/SUSE support.
- 0.4: SQLite storage backend and Argon2id (once dependencies are vendored),
  `.deb`/`.rpm` packages, SCEP or EST for device enrolment.
- 1.0: community security review, per-tenant ACME host names, JSON API.
- Later: OCSP, PostgreSQL, PKCS#11/HSM, WebAuthn, OIDC/LDAP, four-eyes
  approval for CA operations.
