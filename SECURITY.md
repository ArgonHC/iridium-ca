# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's *Report a
vulnerability* button (Security › Advisories) of this repository. Do not open
public issues for security problems.

Include the version (`iridium version`), a description, steps to reproduce
and the impact you expect. We aim to acknowledge reports within 7 days and to
publish a fix within 90 days; we will credit you in the advisory unless you
prefer otherwise.

## Supported versions

Only the latest release receives security fixes until 1.0.

## Verifying releases

Every release contains `SHA256SUMS` and `SHA256SUMS.sig`, an Ed25519
signature made by the release workflow with a key that exists only as a
GitHub secret. The public key is `deploy/release-signing-key.pub` and is built
into `install.sh` and `update.sh`, which refuse unsigned or tampered releases:

```bash
openssl pkeyutl -verify -pubin -inkey release-signing-key.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
```

Releases also carry an SPDX SBOM and GitHub build provenance
(`gh attestation verify iridium-*.tar.gz --repo ArgonHC/iridium-ca`).

## Security model in brief

Iridium protects CA private keys and the right to use them.

| Asset | Protection |
|---|---|
| Issuing-CA keys | AES-256-GCM under a per-tenant key, wrapped by a master key that exists only in memory after unseal |
| Online root keys | Additionally encrypted under a separate root passphrase; decrypted only for one operation |
| Offline root keys | Never on the online system (`iridium offline` vault) |
| Master key | Unlocked with the unseal passphrase, the recovery key or an optional TPM2-bound systemd credential |
| Login | PBKDF2-SHA256 password hashes, mandatory TOTP for administrators, back-off on failures |
| Web UI | CSP without inline code, CSRF token plus origin checks, `__Host-` session cookie, HSTS |
| Audit trail | HMAC hash chain; signed checkpoints daily and every 1000 entries, optionally forwarded to syslog and notification channels |
| API | bearer tokens bound to a user and role, stored as SHA-256 hashes, rate-limited, audited |
| Service | Unprivileged user, hardened systemd unit, secrets via systemd credentials |

### What Iridium does not protect against

- **Root access to the running server.** While unsealed, issuing-CA keys are
  in process memory. Use an offline root so that a compromised server only
  costs you the issuing CA, which you can revoke and replace.
- **A stolen disk with host-key auto-unseal.** With
  `enable-auto-unseal.sh --allow-host-key` anyone with a copy of the disk can
  unseal. Use TPM2 binding or manual unseal.
- **Lost passphrase and recovery key.** The CA keys are then unrecoverable by
  design.
- **Weak revocation checking by clients.** Many TLS clients do not check CRLs
  of private CAs. Prefer short certificate lifetimes (ACME).
- **Tamper-proof audit.** The audit log is tamper-*evident*: root can rewrite
  the data directory, but `iridium audit verify` will notice unless the
  attacker also has the app key. Ship the journal off-host to keep the
  checkpoints.

### Hardening recommendations

1. Keep the root offline (`offline-root` topology) for anything long-lived.
2. Bind the admin listener to a management network or VPN.
3. Keep *Require External Account Binding* enabled for ACME directories.
4. Use shared roots only with name-constrained tenant CAs; prefer dedicated
   roots for unrelated organisations.
5. Copy backups off-host and keep the recovery key separate from them.
6. Forward the journal (`journalctl -u iridium`) to a remote log host.
7. Act on the daily host security check (*Host security* in the UI, `sudo
   iridium host-check`); [docs/HARDENING.md](docs/HARDENING.md) explains each
   recommendation.

### Outbound connections and privileged helpers

- The **update check** sends one HTTPS GET per day to `api.github.com`
  (User-Agent `Iridium/<version>`, nothing else). It never downloads or
  installs anything; disable it with `[updates] check = false`.
- The **host check** (`iridium-host-check.service`) runs as root because it
  reads sshd, firewall and account settings. It is a oneshot unit with a
  read-only file system sandbox (`ProtectSystem=strict`, only the data
  directory writable), executes only local inspection tools (`sshd -T`,
  `ss`, `nft`, `systemctl`, …) and writes a single JSON report.

### Static analysis and intentional exceptions

GitHub code scanning (CodeQL) runs on every push. Three findings are
intentional and documented in the code:

| Finding | Where | Why it is intended |
|---|---|---|
| Uncontrolled data used in network request | `internal/acme/validate.go` | HTTP-01 validation *is* a request to the name a client asked for (RFC 8555 §8.3). Names must match the directory's allowed domains; the validator resolves names itself and refuses loopback, link-local (cloud metadata), multicast and unspecified addresses — also after redirects —, uses no proxy, only ports 80/443 and reads at most 8 KiB. |
| Disabled TLS certificate check | `internal/monitor/monitor.go` | The endpoint monitor must read whatever certificate a server presents — expired, self-signed or foreign — to report it. It sends no data and evaluates the certificate itself. TLS 1.2 is the minimum. |
| Weak cryptographic algorithm (3DES) | `internal/pkcs12/pkcs12.go` | Only the explicitly selected *PKCS#12 legacy* export uses PBE-SHA1-3DES, because Windows Server 2016 and many appliances cannot read anything else. The default export uses PBES2 with AES-256 and PBKDF2-SHA256. |

See [docs/architecture.md](docs/architecture.md) for the full key hierarchy.
