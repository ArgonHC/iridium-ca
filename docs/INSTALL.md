# Installing Iridium

This guide takes you from a fresh Linux server — Debian, Ubuntu, Red Hat
Enterprise Linux, Rocky Linux, AlmaLinux, CentOS Stream, openSUSE Leap or
SLES — to a working private CA: installation, the setup wizard, first login,
trusting the root on your clients, your first certificates, ACME, SSH
certificates, notifications, host hardening, backups, updates and
troubleshooting.

For Windows, Active Directory, user certificates, databases, VPN, Wi-Fi and
Kubernetes see [ENTERPRISE.md](ENTERPRISE.md); for hardening the host see
[HARDENING.md](HARDENING.md).

Plan about 30 minutes for the first installation.

---

## Contents

1. [Before you start](#1-before-you-start)
2. [Prepare the server](#2-prepare-the-server)
3. [Install Iridium](#3-install-iridium)
4. [Run the setup wizard](#4-run-the-setup-wizard)
5. [First login and unsealing](#5-first-login-and-unsealing)
6. [Trust the root CA on your clients](#6-trust-the-root-ca-on-your-clients)
7. [Firewall](#7-firewall)
8. [Issue your first certificate](#8-issue-your-first-certificate)
9. [ACME: automatic certificates](#9-acme-automatic-certificates)
10. [SSH certificates](#10-ssh-certificates)
11. [Notifications and monitoring](#11-notifications-and-monitoring)
12. [Tenants and users](#12-tenants-and-users)
13. [Host security](#13-host-security)
14. [Backup and restore](#14-backup-and-restore)
15. [Updating](#15-updating)
16. [Optional configuration](#16-optional-configuration)
17. [Offline root CA](#17-offline-root-ca)
18. [Troubleshooting](#18-troubleshooting)
19. [Reference: files, ports, commands](#19-reference)
20. [Uninstalling](#20-uninstalling)

---

## 1. Before you start

### System requirements

| | Minimum | Recommended | Notes |
|---|---|---|---|
| CPU | 1 core, amd64 or arm64 | 2 cores | RSA 4096 key generation is the only CPU-heavy task |
| RAM | 512 MB | 1 GB | Iridium itself uses about 30–80 MB |
| Disk | 2 GB free | 10 GB | data is small; backups are kept 14 days by default |
| systemd | 247 | 250 or newer | 250+ encrypts secrets with `systemd-creds` and enables auto-unseal |
| OpenSSL | 3.0 | | only for verifying release signatures during install and update |
| Clock | synchronised (NTP) | | certificates and TOTP depend on correct time |
| Network | a DNS name for the CA | static IP | see *Decisions to make first* below |
| Browser | current Firefox, Chrome, Edge or Safari | | for the web UI |

Runs on physical servers, virtual machines and LXC containers (see
[LXC notes](#lxc-containers-proxmox)). No database server, Docker, web
server or language runtime is needed — Iridium is a single static binary.

### Supported operating systems

| Distribution | Versions | Package manager | Notes |
|---|---|---|---|
| Debian | 12, 13 | apt | reference platform |
| Ubuntu Server LTS | 22.04, 24.04 | apt | 22.04 has systemd 249: app key as root-only file, no auto-unseal |
| Red Hat Enterprise Linux | 9, 10 | dnf | SELinux enforcing is supported (the installer labels the binary) |
| Rocky Linux, AlmaLinux | 9, 10 | dnf | as RHEL |
| CentOS Stream | 9, 10 | dnf | as RHEL |
| openSUSE Leap, SLES | 15 SP6 and newer | zypper | the installer adds `openssl-3` for signature checks |

Other systemd-based distributions usually work with `install.sh --force`
but are not tested. Check a machine before installing:

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/iridium-ca/main/scripts/install.sh
bash install.sh --check-only
```

### Decisions to make first

**1. The DNS name of the CA (`pki_host`).** Every certificate Iridium issues
contains URLs like `http://pki.example.internal/crl/...` (CRL distribution
point) and `http://pki.example.internal/ca/...` (issuer certificate). These
URLs live as long as the certificates do, so choose a name you can keep for
years, for example `pki.home.arpa`, `pki.lab.example.com` or
`ca.corp.internal`. Create a DNS record (A/AAAA) for it that points to the
server before you start. Moving to a new server later is easy as long as the
name stays the same.

Avoid these names; the installer and `iridium setup` warn about them
(`iridium check-name NAME` checks a name on its own):

| Avoid | Why |
|---|---|
| `*.local` | reserved for mDNS (Bonjour/Avahi): macOS, iOS, many Linux desktops and partly Windows resolve it by multicast instead of your DNS server, so CRL downloads and the UI fail on some clients |
| `*.lan`, `*.home`, `*.corp` | invented top-level domains that may become real or clash |
| single labels (`pki`) or IP addresses | many clients cannot resolve them; an IP changes |

Good choices: `pki.home.arpa` (RFC 8375), `pki.example.internal`
(`.internal` is reserved for private use) or a subdomain of a domain you own.

**2. The CA topology.**

| Topology | What it is | When to choose it |
|---|---|---|
| `two-tier` (default) | Root CA + issuing CA, both on this server. The root key is protected by an additional *root passphrase* and is used only to sign intermediates and root CRLs. | Recommended for most installations. |
| `offline-root` | The root key lives on an air-gapped machine or encrypted USB stick (`iridium offline`). Iridium only holds the issuing CA. | Highest protection of the root; you need to re-sign the root CRL every few months. See [section 17](#17-offline-root-ca). |
| `single-tier` | One CA signs certificates directly. | Throw-away labs only. |

**3. Your secrets.** The setup wizard asks for three secrets and shows you a
fourth. Prepare a password manager entry for each:

| Secret | Used for | If lost |
|---|---|---|
| Admin password | Logging in to the web UI (plus TOTP) | Reset with `iridium user reset-password` |
| Unseal passphrase (16+ chars) | Decrypting the CA keys after every restart | Use the recovery key, then set a new passphrase |
| Root passphrase (16+ chars, two-tier only) | Signing new intermediate CAs and root CRLs | Root operations are impossible — keep it safe |
| **Recovery key** (shown once) | Unsealing and restoring backups when the passphrase is lost | Together with a lost passphrase: **the CA keys are unrecoverable** |

Store the recovery key offline (printed in a safe, or in a separate password
manager vault). Backups are encrypted and useless without the passphrase or
the recovery key.

**4. Ports.**

| Port | Protocol | Purpose | Who needs access |
|---|---|---|---|
| 8443 | HTTPS | Web UI | Administrators |
| 9443 | HTTPS | ACME directories | ACME clients (Proxmox, certbot, …) |
| 80 | HTTP | CRL and CA certificate repository | Every machine that validates your certificates |

Port 80 is plain HTTP on purpose: RFC 5280 clients fetch CRLs over HTTP, and
CRLs and certificates are signed, so they need no transport security. If
another web server already uses port 80 on this machine, see
[Port 80 is already in use](#port-80-is-already-in-use).

---

## 2. Prepare the server

Log in as root (or use `sudo`) and bring the system up to date:

```bash
# Debian, Ubuntu
apt update && apt full-upgrade -y && apt install -y curl ca-certificates
# RHEL, Rocky, AlmaLinux, CentOS Stream
dnf upgrade -y && dnf install -y curl tar
# openSUSE Leap, SLES
zypper refresh && zypper update -y && zypper install -y curl tar openssl-3
```

Make sure the clock is synchronised:

```bash
timedatectl            # "System clock synchronized: yes"
```

If it says `no`: on Debian/Ubuntu `apt install -y systemd-timesyncd && timedatectl set-ntp true`,
on RHEL/SUSE `systemctl enable --now chronyd`.

If you log in with a password over SSH, now is a good time to switch to SSH
keys — [HARDENING.md](HARDENING.md) walks through it for Linux and Windows
clients. Iridium's daily host check (section 13) reminds you of it and of
other hardening steps.

Check that the CA name resolves to this server:

```bash
getent hosts pki.example.internal
```

---

## 3. Install Iridium

The installer is idempotent: running it again never overwrites your
configuration, keys or data. It

- creates the system user `iridium`,
- installs the binary to `/opt/iridium/releases/<version>/` and links
  `/opt/iridium/current` and `/usr/local/bin/iridium`,
- writes `/etc/iridium/iridium.toml` (only if it does not exist),
- generates the app key as an encrypted systemd credential
  (`/etc/iridium/credentials/iridium-app-key.cred`),
- installs the hardened systemd unit,
- on SELinux systems labels the binary `bin_t` (persistently with `semanage`),
- installs the daily host security check (`iridium-host-check.timer`),
- offers to open the ports in an active firewalld or ufw,
- runs the setup wizard (on a terminal) and starts the service.

It detects the distribution and uses apt, dnf or zypper to install what it
needs for downloads (curl, tar, OpenSSL 3).

Choose **one** of the following options.

### Option A — release archive (recommended)

Replace `v0.3.0` with the latest release from the
[releases page](https://github.com/ArgonHC/iridium-ca/releases) and `amd64`
with `arm64` on ARM machines.

```bash
VERSION=v0.3.0 ARCH=amd64
BASE=https://github.com/ArgonHC/iridium-ca/releases/download/$VERSION
cd /tmp
curl -fLO $BASE/iridium-$VERSION-linux-$ARCH.tar.gz
curl -fLO $BASE/SHA256SUMS
curl -fLO $BASE/SHA256SUMS.sig
cat > release.pub <<'KEY'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaTVy1j95dRBamfEpIgGC/+mgFEYwilI7uui8LKZnoTY=
-----END PUBLIC KEY-----
KEY
openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig   # Signature Verified Successfully
sha256sum -c --ignore-missing SHA256SUMS          # must print: OK
tar -xzf iridium-$VERSION-linux-$ARCH.tar.gz
cd iridium-$VERSION-linux-$ARCH
sudo ./install.sh --pki-host pki.example.internal
```

### Option B — let the installer download the release

```bash
curl -fLO https://raw.githubusercontent.com/ArgonHC/iridium-ca/main/scripts/install.sh
less install.sh                                    # read before you run it
sudo bash install.sh --pki-host pki.example.internal            # latest release
sudo bash install.sh --pki-host pki.example.internal --version v0.3.0
```

The script checks the Ed25519 signature of `SHA256SUMS` (the public key is
built into the script and published in `deploy/release-signing-key.pub`) and
then the checksum of the archive. It refuses unsigned or tampered releases.
If it reports "no published release found", the release build on GitHub has
not finished (or failed): see the repository's *Actions* tab.

### Option C — build from source

Go 1.24 or newer is needed: Debian 13 ships it (`apt install golang-go`);
on other distributions use the official archive from
[go.dev/dl](https://go.dev/dl/) or build on a Debian 13 machine and copy the
static binary (it runs on every supported distribution).

```bash
sudo apt install -y golang-go make git          # Debian 13
git clone https://github.com/ArgonHC/iridium-ca.git
cd iridium-ca
make check                                      # vet + tests (optional; tests need openssl)
make build                                      # produces ./iridium
sudo ./scripts/install.sh --pki-host pki.example.internal
```

### Installer options

| Option | Effect |
|---|---|
| `--pki-host NAME` | DNS name of the CA (otherwise asked, default `hostname -f`) |
| `--version vX.Y.Z` | Download this release instead of the latest |
| `--binary PATH` | Install a binary you built or copied yourself |
| `--non-interactive` | Do not run the setup wizard; run `sudo iridium setup` later |
| `--no-start` | Do not enable/start the service |
| `--open-firewall` | Open Iridium's ports in an active firewalld or ufw without asking |
| `--no-host-check` | Do not install the daily host security check |
| `--check-only` | Only check the system requirements (works without root) |
| `--self-test` | Install the download prerequisites and test signature verification |
| `--force` | Continue on an untested distribution, or replace an installed version (normally `update.sh` does that) |
| `--allow-unsigned` | Accept a release without `SHA256SUMS.sig` (only releases before v0.2.0) |

In an LXC container without *nesting* the installer detects that systemd
cannot build the service sandbox and installs a relaxed drop-in
(`/etc/systemd/system/iridium.service.d/lxc.conf`), see
[LXC containers](#lxc-containers-proxmox).

---

## 4. Run the setup wizard

When you install on a terminal, the installer starts the wizard
automatically. Otherwise (or after `--non-interactive`) run:

```bash
sudo systemctl stop iridium        # the wizard needs exclusive access
sudo iridium setup
```

The wizard asks for:

1. **Topology** — `two-tier` (Enter), `offline-root` or `single-tier`.
2. **Organisation name** — appears in the CA subjects, e.g. `Example Corp`.
3. **Super admin username** (default `admin`) and **password** (12+ characters,
   not the username, not a common password).
4. **Unseal passphrase** (16+ characters).
5. **Root passphrase** (two-tier only, 16+ characters, different from the
   unseal passphrase).

Iridium then creates:

- `System Root` — ECDSA P-384, valid 20 years (`two-tier`),
- `System Issuing CA` — ECDSA P-384, valid 5 years, signed by the root,
- a TLS certificate for the web UI and ACME endpoint (90 days, renewed
  automatically).

At the end the wizard prints the **recovery key** and the **SHA-256
fingerprint of the root CA**:

```
==============================================================================
 RECOVERY KEY — store it offline (password manager, printed in a safe).
 ...
   UT3H-KMWH-IARC-4ITV-RLY2-WLWN-ARIZ-2VKJ-2MJG-2RLK-C6Q7-S4KE-KK7A
==============================================================================

Root CA "System Root"
  SHA-256 fingerprint 3C:10:4C:4B:...:A8:16
  download: http://pki.example.internal/ca/system/system-root.crt
```

Write down both. The recovery key is never shown again. You will use the
fingerprint to check that you trust the right root on your clients.

Automation: the wizard also reads `IRIDIUM_ADMIN_PASSWORD`,
`IRIDIUM_UNSEAL_PASSPHRASE` and `IRIDIUM_ROOT_PASSPHRASE` from the environment
and accepts `--admin`, `--topology`, `--org`, `--domains`, `--root-key-type`,
`--recovery-key-file` and `--yes` (see `iridium setup -h`).

Start the service if the installer did not:

```bash
sudo systemctl enable --now iridium
sudo systemctl status iridium
```

---

## 5. First login and unsealing

Iridium starts **sealed** after every restart: the encrypted CA keys stay
locked until an administrator enters the unseal passphrase. While sealed,
the UI, the CRL repository and already issued certificates keep working; only
issuance and ACME pause. (You can enable automatic unsealing with a TPM —
see [section 16](#auto-unseal-with-tpm2).)

1. Trust the root on your admin workstation first ([section 6](#6-trust-the-root-ca-on-your-clients)),
   or accept the browser warning once and compare the fingerprint.
2. Open `https://pki.example.internal:8443` and sign in with the super admin.
3. **Enrol two-factor authentication** (mandatory for administrators): scan
   the secret with an authenticator app (Aegis, 2FAS, Google Authenticator,
   1Password, Bitwarden …) and enter a code. Iridium shows **10 one-time
   recovery codes** — store them with your password.
4. The yellow banner says *Iridium is sealed*. Open **Unseal**, enter the
   unseal passphrase.
5. Check the dashboard: two CAs, no certificates yet.

Run the built-in health check at any time:

```bash
sudo iridium doctor
```

---

## 6. Trust the root CA on your clients

Every client that should accept your certificates needs the root CA in its
trust store. The CA page in the UI (**CAs › System Root › Trust this
hierarchy**) shows ready-to-copy snippets with your URLs and fingerprint
filled in, **ready-made installers** (shell scripts for Debian/Ubuntu/Proxmox and
for Fedora/Bazzite/RHEL family/SUSE, a Windows PowerShell script, an Apple configuration profile and a
Firefox `policies.json`) that check the fingerprint before installing, and a
**QR code** for phones: it opens a small page in the repository
(`http://<pki_host>/trust/<tenant>/<root>`) with the iOS profile and the
Android certificate. Always compare the fingerprint with the one from the
setup.

Put **only the root** into the trust stores, never server certificates.

**Fedora, Bazzite, RHEL** (on Bazzite `/etc` is writable, the commands work
on the immutable system)

```bash
curl -fsSL http://pki.example.internal/ca/system/system-root.pem -o /tmp/iridium-root.pem
openssl x509 -in /tmp/iridium-root.pem -noout -fingerprint -sha256
sudo cp /tmp/iridium-root.pem /etc/pki/ca-trust/source/anchors/iridium-root.pem
sudo update-ca-trust
trust list | grep -A2 -i "root ca"
```

**openSUSE Leap, SLES**

```bash
sudo curl -fsSL http://pki.example.internal/ca/system/system-root.pem -o /etc/pki/trust/anchors/iridium-root.pem
openssl x509 -in /etc/pki/trust/anchors/iridium-root.pem -noout -fingerprint -sha256
sudo update-ca-certificates
```

**Firefox, including the Flatpak on Bazzite**, keeps its own certificate
store and ignores `/etc/pki/ca-trust`: *Settings › Privacy & Security ›
Certificates › View Certificates › Authorities › Import*, tick *Trust this CA
to identify websites*.

**Debian, Ubuntu, Proxmox VE, Proxmox Backup Server**

```bash
curl -fsSL http://pki.example.internal/ca/system/system-root.pem \
  -o /usr/local/share/ca-certificates/iridium-root.crt
openssl x509 -in /usr/local/share/ca-certificates/iridium-root.crt -noout -fingerprint -sha256
update-ca-certificates
```

**Windows** (PowerShell as administrator)

```powershell
Invoke-WebRequest http://pki.example.internal/ca/system/system-root.crt -OutFile $env:TEMP\iridium-root.cer
(Get-PfxCertificate $env:TEMP\iridium-root.cer).GetCertHashString('SHA256')
Import-Certificate -FilePath $env:TEMP\iridium-root.cer -CertStoreLocation Cert:\LocalMachine\Root
```

In an Active Directory domain distribute it with a GPO: *Computer
Configuration › Windows Settings › Security Settings › Public Key Policies ›
Trusted Root Certification Authorities*.

**macOS**

```bash
curl -fsSL http://pki.example.internal/ca/system/system-root.crt -o /tmp/iridium-root.cer
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /tmp/iridium-root.cer
```

**Firefox** uses its own store unless `security.enterprise_roots.enabled` is
`true` (default on Windows/macOS). Otherwise: *Settings › Privacy & Security ›
Certificates › View Certificates › Authorities › Import*.

**Android**: *Settings › Security › Encryption & credentials › Install a
certificate › CA certificate*. **iOS/iPadOS**: open the `.crt` URL in Safari,
install the profile, then enable it under *Settings › General › About ›
Certificate Trust Settings*.

**Containers and runtimes**: Java needs `keytool -importcert -cacerts`,
Node.js `NODE_EXTRA_CA_CERTS=/path/iridium-root.pem`, Python `requests`
`REQUESTS_CA_BUNDLE`; Docker images based on Debian/Alpine use
`update-ca-certificates` as above.

---

## 7. Firewall

Allow the three ports, ideally only from your networks. If firewalld or ufw
is active, the installer offers to open them (`--open-firewall` does it
without asking).

**firewalld** (RHEL family, SUSE):

```bash
firewall-cmd --permanent --add-port=8443/tcp --add-port=9443/tcp --add-port=80/tcp
firewall-cmd --reload
# only from your networks instead:
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/16 port port=8443 protocol=tcp accept'
```

**nftables** (`/etc/nftables.conf`, inside your `input` chain):

```
ip saddr { 192.168.0.0/16, 10.0.0.0/8 } tcp dport { 8443, 9443 } accept
tcp dport 80 accept
```

Then `systemctl reload nftables`. With `ufw`:

```bash
ufw allow from 192.168.0.0/16 to any port 8443,9443 proto tcp
ufw allow 80/tcp
```

Iridium also makes **outgoing** connections: to port 80 of ACME clients
(HTTP-01 validation), to DNS resolvers (DNS-01), to your SMTP relay and to
webhook targets.

---

## 8. Issue your first certificate

Open **Issue certificate**. There are two ways:

- **Upload a CSR** (preferred; the private key never leaves the server that
  needs it):

  ```bash
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout grafana.key -out grafana.csr -subj "/CN=grafana.example.internal"
  ```

  Paste `grafana.csr`, choose the profile, enter the names, *Issue
  certificate*. Download `fullchain.pem` from the certificate page.

- **Generate the key in Iridium**: choose an application preset, enter the
  names and a format, *Generate and download*. The private key is shown and
  downloaded **once** and never stored.

**Application presets** fill in profile, key type and export format and show
a configuration snippet:

| Preset | Format | Notes |
|---|---|---|
| Nginx, Apache | PEM bundle | `ssl_certificate fullchain.pem` / `SSLCertificateFile` |
| Proxmox VE / PBS | PEM | upload in *System › Certificates*, or better use [ACME](#proxmox-ve-and-proxmox-backup-server) |
| Nextcloud, Grafana, Paperless-ngx, Immich, qBittorrent, BookOrbit | PEM | usually behind a reverse proxy; snippet shows where the files go |
| Plex | PKCS#12 | Plex needs a `.p12` with password; *Settings › Network › Custom certificate* |
| MariaDB/MySQL server, client | PEM | server and client (mTLS) profiles with `ssl_ca/ssl_cert/ssl_key` snippets |
| Microsoft SQL Server, PostgreSQL server/client | PKCS#12 / PEM | see [ENTERPRISE.md](ENTERPRISE.md#5-databases) |
| Windows RDP, AD LDAPS, user certificate | PKCS#12 | Windows import steps, see [ENTERPRISE.md](ENTERPRISE.md) |
| OpenVPN, strongSwan, FreeRADIUS (EAP-TLS) | PEM | server and client profiles for VPN and Wi-Fi |
| Kubernetes ingress, HAProxy, Keycloak, Kafka, Elasticsearch | PEM / PKCS#12 | snippets for each |

**Download formats**: PEM zip (`privkey.pem`, `cert.pem`, `fullchain.pem`,
`chain.pem`, `ca-bundle.pem`), PKCS#12 (AES-256, modern) and PKCS#12 legacy
(3DES/SHA-1 for old Windows, Java 8, some appliances), DER, chain bundles.

Certificates are listed under **Certificates** with search, filters (status,
issuer, profile), sorting and expiry status. From the certificate page you
can renew (same names, new key or CSR) and revoke with an RFC 5280 reason —
the CRL is re-signed immediately.

---

### Appliances: QNAP, Synology, FRITZ!Box, UniFi, TrueNAS, OPNsense …

Many appliances accept only **RSA keys in the old PKCS#1 form**
(`-----BEGIN RSA PRIVATE KEY-----`) and reject modern keys as "invalid
private key". Choose the matching preset under *Issue certificate* (QNAP,
Synology DSM, FRITZ!Box, UniFi OS, TrueNAS, OPNsense, pfSense, Home
Assistant, "Printer, switch or other appliance"): Iridium then generates an
RSA 2048 key, writes `privkey.pem` in PKCS#1 form (plus `privkey-pkcs8.pem`),
adds a combined `<name>-fritzbox.pem` / `<name>-combined.pem` where a device
wants one file, and puts the upload steps into `README.txt`.

Add the device's DNS name **and** its IP address as names. Typical upload
fields: certificate = `cert.pem`, private key = `privkey.pem`, intermediate =
`chain.pem` (empty for a single-tier CA – leave the field empty then).

QNAP: after the import, open the **HTTPS port** (QTS 5: 443, older: 8081), not
`https://…:8080` – that is the HTTP port and gives `ERR_SSL_PROTOCOL_ERROR`.

Appliances cannot renew themselves. Add them under **Endpoints** (section 11)
so Iridium tells you when a renewed certificate was not uploaded.

### Organisation, location and country in certificates

By default certificates carry only the common name and the subject
alternative names — which is all TLS clients look at. Many organisations
still want the classic subject fields:

| Field | Meaning | Example |
|---|---|---|
| O | Organisation | Example Corp |
| OU | Organisational unit | IT Operations |
| L | City / locality | Munich |
| ST | State / province | Bavaria |
| C | Country (two letters, ISO 3166) | DE |

Set defaults per tenant under **Tenant settings › Default certificate
subject**. They pre-fill the *Subject and validity* section of the issue
form, apply to API requests that send no `subject`, and — if you tick *Add
the tenant's organisation fields* on an ACME directory — to ACME
certificates. With a CSR, empty fields are taken from the CSR's subject.

### Enterprise profiles

| Profile | Use | Extended key usages |
|---|---|---|
| `windows-computer` | Windows machines: RDP, IIS, WinRM, 802.1X machine authentication | server + client auth, Remote Desktop |
| `user` | people: client authentication, S/MIME e-mail, Windows logon mapping | client auth, e-mail protection; SAN e-mail and UPN |
| `domain-controller` | Active Directory: LDAPS, Kerberos PKINIT/smart-card logon | server + client auth, KDC, smart-card logon |
| `vpn-gateway` | IPsec/IKEv2 and OpenVPN gateways | server + client auth, IKE intermediate |

Profiles can carry additional key usages (*Profiles › Additional extended
key usages*) and allow user principal names (`upn:jane@corp.example` as a
name). Step-by-step guides — Group Policy distribution of the root, RDP,
user certificates, LDAPS, SQL Server, PostgreSQL, VPN, Wi-Fi with
FreeRADIUS, Kubernetes with cert-manager — are in
[ENTERPRISE.md](ENTERPRISE.md).

**SQLite** has no network protocol and therefore no TLS: there is nothing to
put a certificate on. Protect SQLite files with file permissions and disk
encryption; if you need encrypted connections to a database, use a database
server such as PostgreSQL, MariaDB or SQL Server (presets above).

---

## 9. ACME: automatic certificates

ACME clients request and renew certificates on their own, like with Let's
Encrypt. Iridium supports HTTP-01 and (optionally) DNS-01 challenges and
**External Account Binding (EAB)**, which is required by default: only clients
with a key you hand out can register.

### Create an ACME directory

1. **ACME › New ACME directory**: name `Servers`, slug `servers`, issuing CA,
   profile `ACME default`, validity 90 days (or shorter), keep *Require
   External Account Binding* on. Enable DNS-01 only if you need wildcards and
   Iridium can resolve your zone (`acme.dns_resolvers`).
2. Optionally restrict the allowed domains (`example.internal`) and client
   networks (`192.168.10.0/24`).
3. The directory URL looks like
   `https://pki.example.internal:9443/acme/system/servers/directory`.
4. **Create EAB key** with a label per host (`pve01`). Copy the *key ID* and
   *HMAC key* — the page shows ready-made commands for the clients below. Each
   EAB key binds exactly one account.

Every ACME client must **trust the Iridium root** (section 6), because the
directory is served over HTTPS. For HTTP-01, Iridium must reach the client
on **port 80** under the requested name, so the name has to resolve to the
client from the Iridium server.

### Proxmox VE and Proxmox Backup Server

Proxmox VE 8.2+ and current Proxmox Backup Server releases support custom
ACME directories with EAB. Install the Iridium root on the node first
(section 6), otherwise the node cannot fetch the directory.

*Proxmox VE, web UI*: *Datacenter › ACME › Accounts › Add*, ACME directory
*Custom*, paste the directory URL; the EAB fields appear because the
directory requires them — paste key ID and HMAC key. Then *Node › System › Certificates › ACME › Add* the domain
(challenge type HTTP), select the account and *Order Certificates Now*.
Proxmox renews automatically.

*Proxmox VE, CLI* (asks for the EAB values because the directory requires
them):

```bash
pvenode acme account register iridium admin@example.internal \
  --directory https://pki.example.internal:9443/acme/system/servers/directory
pvenode config set --acme account=iridium,domains=pve01.example.internal
pvenode acme cert order
```

*Proxmox Backup Server, CLI* (the account must be named `default` to be used
from the GUI):

```bash
proxmox-backup-manager acme account register default admin@example.internal \
  --directory https://pki.example.internal:9443/acme/system/servers/directory
proxmox-backup-manager node update --acme account=default
proxmox-backup-manager node update --acmedomain0 domain=pbs01.example.internal
proxmox-backup-manager acme cert order
```

HTTP-01 on Proxmox listens on port 80 of the node during validation; make
sure nothing else uses it and the firewall allows Iridium → node:80.

### certbot (Nginx, Apache, standalone)

```bash
apt install -y certbot python3-certbot-nginx     # or python3-certbot-apache
certbot --nginx -d app.example.internal \
  --server https://pki.example.internal:9443/acme/system/servers/directory \
  --eab-kid KID --eab-hmac-key HMAC \
  --agree-tos -m admin@example.internal
```

certbot uses its own CA bundle; if it reports a TLS error, run it with
`REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt` (after
`update-ca-certificates`). Renewal runs from the `certbot.timer`.

### acme.sh

```bash
acme.sh --register-account --server https://pki.example.internal:9443/acme/system/servers/directory \
  --eab-kid KID --eab-hmac-key HMAC
acme.sh --issue --server https://pki.example.internal:9443/acme/system/servers/directory \
  -d app.example.internal --nginx
```

### Caddy, Traefik, Nginx ACME module, Apache mod_md

The EAB page in the UI shows configuration blocks for Caddy (`acme_ca` +
`acme_eab`), Traefik (`caServer` + `eab`) and the nginx native ACME module.
Apache `mod_md`:

```apache
MDCertificateAuthority https://pki.example.internal:9443/acme/system/servers/directory
MDCACertificateFile /etc/ssl/certs/ca-certificates.crt
MDExternalAccountBinding KID HMAC
MDomain app.example.internal
```

### Without EAB

For clients that cannot do EAB, create a second directory with *Require EAB*
off, restricted to specific domains and source networks. Anyone who can
answer a challenge for an allowed name can then get a certificate.

---

### Diagnosing ACME problems

The ACME page shows **Recent problems** per directory: every error Iridium
returned to a client (wrong EAB key, name not allowed, client network
blocked …) and every failed challenge, with a hint what to do.
**Test reachability** checks from the Iridium server exactly what HTTP-01
validation will see for a host name: DNS resolution and port 80.

### Renewal information (ARI) and forced renewals

Iridium implements ACME Renewal Information (RFC 9773). Clients that support
it (certbot 2.8+, lego, Caddy, Traefik, cert-manager) ask Iridium when to
renew. On the certificate page, **Ask the ACME client to renew** (or the bulk
action *Renew now* in the certificate list) makes these clients renew at
their next check – useful after a key compromise or when you move to a new
CA. Proxmox and acme.sh do not use ARI yet; they renew 30 days before expiry.

---

## 10. SSH certificates

Iridium can also act as an **OpenSSH certificate authority**. Instead of
copying public keys into `authorized_keys` on every server and confirming
host fingerprints on every client:

- servers trust one **user CA**: every user certificate signed by it is
  accepted for the login names (*principals*) it lists, until it expires;
- clients trust one **host CA**: every host certificate for your domains is
  accepted without a fingerprint prompt.

SSH certificates are a different format than X.509, so they use their own
CAs (Ed25519). They are listed per tenant under **SSH certificates**.

### Set up

1. *SSH certificates › Create SSH CA*: one **Host CA** and one **User CA**.
2. **Host certificate** for each server: paste
   `/etc/ssh/ssh_host_ed25519_key.pub`, enter the names clients use
   (`web01.corp.example`, `web01`, its IP), *Sign*. Host principals must
   belong to the tenant's allowed domains. Default validity 365 days.
3. On the server:

   ```bash
   sudo install -m 0644 ssh_host_ed25519_key-cert.pub /etc/ssh/
   sudo curl -fsSL http://pki.example.internal/ssh/system/user-ca.pub -o /etc/ssh/iridium_user_ca.pub
   sudo curl -fsSL http://pki.example.internal/ssh/system/revoked_keys -o /etc/ssh/iridium_revoked_keys
   printf '%s\n' 'HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub' \
     'TrustedUserCAKeys /etc/ssh/iridium_user_ca.pub' \
     'RevokedKeys /etc/ssh/iridium_revoked_keys' | sudo tee /etc/ssh/sshd_config.d/50-iridium.conf
   sudo sshd -t && (sudo systemctl reload ssh || sudo systemctl reload sshd)
   ```

   On RHEL 9 the drop-in directory is included by default as well; on older
   systems append the three lines to `/etc/ssh/sshd_config`.
4. On clients (or once in `/etc/ssh/ssh_known_hosts` for all users):

   ```bash
   curl -fsSL http://pki.example.internal/ssh/system/known_hosts >> ~/.ssh/known_hosts
   ```

   The line reads `@cert-authority *.corp.example,corp.example ssh-ed25519 …`.
5. **User certificate**: the user creates a key (`ssh-keygen -t ed25519`),
   you sign `id_ed25519.pub` with the User CA and the login name as
   principal, the user saves the result as `~/.ssh/id_ed25519-cert.pub`.
   Default validity 30 days (maximum 365); short lifetimes such as 8–24
   hours work well with the API. Optional: restrict to source networks
   (`source-address`), force a command, remove permissions such as port
   forwarding.

**Who may sign what:** everyone with the *operator* role (issue permission)
in the tenant can sign user certificates for **any** login name, including
`root`, on every server that trusts the user CA. Give that role only to
people who may log in everywhere, use separate tenants (and user CAs) for
separate server groups, and restrict principals per account with
`AuthorizedPrincipalsFile` where needed. Every signature is in the audit log.

Windows 10/11 has OpenSSH built in: the same files go to
`C:\Users\<name>\.ssh\`.

### Revocation and automation

*Revoke* adds the key to `http://<pki_host>/ssh/<tenant>/revoked_keys`.
Servers read that file locally, so refresh it regularly, e.g. with a systemd
timer or cron job running the `curl` line from step 3. **If the file is
missing or unreadable, sshd rejects every public-key login** — keep the
download atomic (`curl … -o file.tmp && mv file.tmp file`).

Host certificates can be renewed with the API (token with the *operator*
role):

```bash
curl -fsS -H "Authorization: Bearer $TOKEN" -X POST https://pki.example.internal:8443/api/v1/ssh/sign \
  -d "{\"ca\":\"host\",\"public_key\":\"$(cat /etc/ssh/ssh_host_ed25519_key.pub)\",\"principals\":[\"$(hostname -f)\"]}" \
  | jq -r .certificate | sudo tee /etc/ssh/ssh_host_ed25519_key-cert.pub
```

See [API.md](API.md#ssh-certificates) for all endpoints.

---

## 11. Notifications and monitoring

Iridium warns before certificates, CAs and CRLs expire, by e-mail and
webhooks (ntfy, Gotify, Slack, Discord, generic JSON with HMAC signature).
Renewed certificates (a newer one with the same names exists) are skipped, so
ACME hosts only alert when renewal fails.

1. **System settings** (super admin):
   - *E-mail (SMTP relay)*: host, port, user, password, sender, TLS mode
     (`starttls` on 587, `implicit` on 465, `none` for a local relay).
   - *Webhook destinations*: allowlist of hosts webhooks may call, for
     example `ntfy.sh`, `ntfy.example.internal`, `discord.com`,
     `hooks.slack.com`. This prevents tenants from abusing webhooks to probe
     your network.
2. **Notifications › Add channel**:
   - ntfy: target `https://ntfy.example.internal/iridium`, secret = access
     token (optional);
   - Gotify: target `https://gotify.example.internal/message`, secret = app
     token;
   - Slack/Discord: the incoming webhook URL;
   - E-mail: comma-separated addresses.
   Click **Test**.
3. **Add rule**: event *Certificates expiring*, thresholds `30, 14, 7, 1`,
   choose channels. Further events: *CA certificates expiring*, *CRLs close to
   their next update* (important for offline roots), *Iridium is sealed*
   (system tenant; fires when Iridium has been sealed for 10 minutes after a
   restart).

Further events:

| Event | Reports |
|---|---|
| *Security events* | failed logins (5+), failed unseal attempts, new super admins, role and 2FA resets, certificates issued outside ACME, new API tokens, CA changes |
| *Monitored endpoints with problems* | endpoints that serve an outdated, expiring, revoked or foreign certificate, or are unreachable for more than 2 hours |
| *Backups missing or remote copies failing* | no local backup for 36 h, or the last remote copy is older than 48 h (system tenant) |
| *Signed audit checkpoints* | every audit checkpoint (daily and every 1000 entries), as off-host tamper evidence (system tenant) |

Rules are evaluated hourly; each certificate/threshold is reported once per
channel, bundled into one message per run.

### Endpoint monitoring

Under **Endpoints** you list TLS services (host, port, optionally the name
to check via SNI). Every 6 hours, or with *Check all now*, Iridium connects,
reads the certificate the service actually presents and compares it with its
inventory:

| Status | Meaning |
|---|---|
| ok | the newest certificate from Iridium is deployed |
| outdated | Iridium has a newer certificate for the same names that was never installed – typical for manually managed devices |
| expiring / expired / revoked | the served certificate needs attention |
| foreign | not issued by Iridium (shows the issuer) |
| mismatch | the checked name is not in the certificate |
| unreachable | no TLS handshake (wrong port, device off) |

*Scan the network* probes a range (up to /22) on common TLS ports (443, 8006,
8007, 8443, 5001, 9443) and lets you add what it finds with one click.



---

## 12. Tenants and users

Tenants separate teams, customers or environments. Each tenant has its own
CAs, profiles, ACME directories, users and notification rules.

- **Tenants › New tenant** (super admin). *Root mode*:
  - *dedicated* (default): the tenant gets its own root and issuing CA —
    clients must trust that tenant's root;
  - *shared*: the tenant's issuing CA is signed by the system root and
    **name-constrained** to the tenant's allowed domains/IP ranges, so it
    cannot issue for other names.
- **Users › New user**: roles
  - *Super admin* — everything, all tenants,
  - *Tenant admin* — CAs, profiles, ACME, users and settings of one tenant,
  - *Operator* — issue, renew and (if allowed in the tenant settings) revoke
    and generate keys,
  - *Auditor* — read-only plus the audit log.
- **Tenant settings**: allowed domains and IP ranges, whether operators may
  revoke or have keys generated server-side, and whether every user must use
  2FA.

New users must change their initial password at first login.

---

## 13. Host security

A CA is only as safe as the machine it runs on. Iridium checks the host once
a day and shows the result to super admins under **Host security** (with a
badge in the navigation and a note on the dashboard when action is needed).

The check runs as root from `iridium-host-check.timer` — the Iridium service
itself is sandboxed and cannot see the host. It only reads the system and
writes one report to `/var/lib/iridium/host-check.json`. It covers:

| Area | Checks |
|---|---|
| SSH | key-based logins set up, password logins, root login, weak keys, brute-force protection, SSH certificates |
| Network | active firewall (nftables, firewalld, ufw, iptables), services listening on the network |
| Updates | automatic security updates (unattended-upgrades, dnf-automatic, SUSE online update), pending reboot |
| System | supported distribution, time synchronisation, SELinux/AppArmor, container detection |
| Accounts | additional UID 0 accounts, accounts without password, login shells, passwordless sudo |
| Iridium | permissions of configuration, data and binary, auto-unseal, systemd sandbox score, backups |
| Storage, kernel | free space, disk and swap encryption, kernel hardening settings |

Every finding comes with the commands to fix it for your distribution.
Run it yourself at any time:

```bash
sudo iridium host-check            # readable report
sudo iridium host-check --json     # for scripts
sudo systemctl start iridium-host-check.service   # refresh the web UI now
```

Problems that need action can also be sent by e-mail or webhook: create a
notification rule for the event *New Iridium releases and host security
problems* in the system tenant.

[HARDENING.md](HARDENING.md) explains the recommendations step by step —
switching SSH to keys (from Linux and Windows), firewall, automatic updates,
SELinux/AppArmor and more.

---

## 14. Backup and restore

### What is backed up

Iridium writes a backup **every day** at `backup.hour` (default 03:00) to
`/var/backups/iridium/` and keeps the last 14 (`backup.keep`). Each file
(`iridium-<timestamp>-daily.tar.gz`) contains:

- `snapshot.json` — the complete database: CAs, certificates, users, ACME
  accounts, audit log. CA keys inside are **encrypted** with the master key;
- `iridium.toml` — your configuration;
- `manifest.json` — version, schema and creation time.

Not in the backup, on purpose:

- the unseal passphrase and the recovery key (you keep them),
- the TPM-bound auto-unseal credential (re-create it after a restore).

The app key is contained only wrapped by the master key, so a stolen backup
reveals nothing without the passphrase or recovery key.

### Create, list and check backups

```bash
sudo iridium backup create                       # also works while the service runs
sudo iridium backup list
sudo iridium backup verify /var/backups/iridium/iridium-20261129T030000Z-daily.tar.gz
```

**Copy backups off the machine.** For example with a systemd timer or cron:

```bash
rsync -a /var/backups/iridium/ backup@nas.example.internal:/srv/backups/iridium/
```

Proxmox users can additionally back up the whole VM/CT with PBS — the
Iridium backup files are still the portable way to restore.

### Restore on the same machine

```bash
sudo systemctl stop iridium
sudo iridium backup restore /var/backups/iridium/iridium-20261129T030000Z-daily.tar.gz
sudo iridium migrate
sudo systemctl start iridium
```

The current data directory is moved aside to
`/var/lib/iridium.pre-restore-<timestamp>` (delete it once everything works).
Unseal in the web UI.

### Restore on a new machine (disaster recovery)

1. Install a supported Linux distribution and give the new machine the **same DNS name**
   (`pki_host`) — or repoint the DNS record.
2. Install without running the wizard:

   ```bash
   sudo ./install.sh --pki-host pki.example.internal --non-interactive
   ```

3. Copy the backup file to the new machine and restore. The new machine has
   a different app key, so Iridium asks for the **unseal passphrase or the
   recovery key** and recovers the original app key from the backup:

   ```bash
   sudo iridium backup restore /root/iridium-20261129T030000Z-daily.tar.gz
   sudo iridium migrate
   sudo systemctl enable --now iridium
   ```

4. If the backup contained a customised `iridium.toml`, compare it with
   `/etc/iridium/iridium.toml` (extract with `tar -xzf FILE iridium.toml`).
5. Unseal in the web UI, run `sudo iridium doctor`, and re-enable
   auto-unseal if you used it.

### Remote copies (WebDAV)

Under **System settings › Remote backup copy** you can enter a WebDAV
folder, for example a Nextcloud folder
(`https://cloud.example.internal/remote.php/dav/files/USER/iridium/`), a
WebDAV share on a Synology/QNAP NAS or a Hetzner Storage Box. After every
daily backup Iridium uploads a copy and keeps the configured number of remote
copies. *Copy latest backup now* tests the target. The dashboard, `iridium
doctor` and the *backup* notification event warn when the last remote copy is
older than 48 hours. Targets with a certificate from Iridium itself are
trusted automatically.

### Lost passphrase or 2FA

- **Unseal passphrase lost**: unseal with the recovery key (the unseal page
  accepts both), then *System settings › Change unseal passphrase* — enter
  the recovery key as "current passphrase".
- **Admin lost the TOTP device**: sign in with one of the recovery codes, or
  on the server:

  ```bash
  sudo systemctl stop iridium
  sudo iridium user reset-2fa admin          # or: user reset-password admin / user unlock admin
  sudo systemctl start iridium
  ```

- **All admins locked out**: `sudo iridium user add-super-admin rescue`
  (service stopped).

---

## 15. Updating

```bash
sudo /opt/iridium/update.sh                    # latest release
sudo /opt/iridium/update.sh --version v0.3.0   # specific release
sudo /opt/iridium/update.sh --binary ./iridium # self-built binary
```

The updater:

1. downloads and verifies the release,
2. stops the service and writes a `pre-update` backup,
3. installs the new release next to the old one and switches
   `/opt/iridium/current`,
4. runs the store migrations,
5. starts the service and checks `https://127.0.0.1:8443/healthz`,
6. **rolls back automatically** (old binary + pre-update backup) if
   migration, start or health check fail.

Iridium is sealed after the restart — unseal in the UI (or use auto-unseal).
To go back manually:

```bash
sudo /opt/iridium/update.sh --rollback
```

A rollback keeps your current data when the previous release can read it;
only if the update migrated the data to a newer schema does it restore the
pre-update backup (and asks first, because changes made since are lost).
The last three releases are kept in `/opt/iridium/releases/`. Read the
[CHANGELOG](../CHANGELOG.md) before major updates.

### Update notifications

Iridium asks GitHub once a day whether a newer release exists. Super admins
then see **Update available! vX.Y.Z** at the top of every page, with a link
to the release notes; *System settings › Updates* shows the exact command and
a *Check now* button. `sudo iridium update-check` does the same on the
command line, the metric `iridium_update_available` exposes it to
Prometheus, and the notification event *New Iridium releases and host
security problems* sends it by e-mail or webhook.

Only a GET request to `api.github.com` is made (the installed version is
sent as User-Agent). Disable it on air-gapped hosts:

```toml
[updates]
check = false
```

Iridium never updates itself: you decide when to run `update.sh`.

**Updating from v0.2.x:** run `sudo /opt/iridium/update.sh`. It installs the
daily host security check once (disable it with
`sudo systemctl disable --now iridium-host-check.timer`; later updates will
not re-enable it).

**Updating from v0.1.0:** run `sudo /opt/iridium/update.sh` as usual. The
v0.1.0 updater does not check release signatures yet; from v0.2.0 on,
`update.sh` refuses releases without a valid signature. If v0.1.0 was
installed from a self-built or hand-copied archive, download the v0.2.0
archive and run `sudo /opt/iridium/update.sh --binary ./iridium` from the
extracted folder.

---

## 16. Optional configuration

All settings live in `/etc/iridium/iridium.toml`; restart after changes:
`sudo systemctl restart iridium`. Unknown keys are rejected at start-up, so
typos show up immediately in `journalctl -u iridium`.

### Auto-unseal with TPM2

If the machine (or VM with a virtual TPM) has a TPM 2.0 chip, Iridium can
unseal itself at boot. The unseal secret is encrypted with `systemd-creds`
and bound to this machine's TPM, so a copied disk or backup cannot unseal it
elsewhere.

```bash
sudo /opt/iridium/enable-auto-unseal.sh
```

Proxmox VE: add a TPM state disk to the VM (*Hardware › Add › TPM State*,
version 2.0). Without a TPM, `--allow-host-key` binds the credential to the
host key only — then root on this machine, or anyone with a copy of its disk,
can unseal. Decide consciously.

Disable again with `sudo /opt/iridium/enable-auto-unseal.sh --disable` and
remove the credential slot it lists (`sudo iridium keyslot remove ID`).

### Use your own TLS certificate or a reverse proxy

By default Iridium serves a certificate from its own issuing CA. To use
another certificate:

```toml
[server]
tls_cert_file = "/etc/iridium/tls/fullchain.pem"
tls_key_file  = "/etc/iridium/tls/privkey.pem"
```

The files must be readable by the `iridium` user (`chgrp iridium`, mode
0640). Behind a reverse proxy, set the public URLs so links, the ACME
directory and the CSRF origin check match what clients see:

```toml
admin_base_url = "https://pki.example.internal"
acme_base_url  = "https://acme.example.internal"
```

### One port for UI and ACME

```toml
admin_listen = ":8443"
acme_listen  = ":8443"     # ACME is then served under /acme/ on the same port
```

### Port 80 is already in use

If a web server on the same machine owns port 80, move the repository to
another port and let that web server forward `/ca/` and `/crl/`:

```toml
repo_listen   = "127.0.0.1:8080"
repo_base_url = "http://pki.example.internal"     # what goes into certificates
```

```nginx
location /ca/  { proxy_pass http://127.0.0.1:8080; }
location /crl/ { proxy_pass http://127.0.0.1:8080; }
```

Set `repo_base_url` **before** you create CAs — the URLs are written into
every certificate.

### Migrating from single-tier to two-tier

A single-tier CA keeps the root key online and signs with it directly. To
move to a root + issuing CA hierarchy without breaking existing
certificates, open **Certificate authorities › Migrate to a two-tier
hierarchy** (shown when the tenant has a single-tier CA):

1. Iridium creates a new root (protected by a new **root passphrase**) and
   an issuing CA.
2. The single-tier CA stops issuing; its certificates stay valid and its CRL
   keeps being published until they expire.
3. Optionally the ACME directories switch to the new issuing CA, so clients
   move at their next renewal (use *Renew now* to speed this up), and
   Iridium's own TLS certificate is re-issued from the new CA.
4. Distribute the **new root** to all clients and keep the old one installed
   until its last certificate has expired.

**Changing the host name at the same time** (e.g. from `.local` to
`.internal`): set the new `pki_host` in `/etc/iridium/iridium.toml` and the
old one in `alt_names` *before* migrating, restart, and keep a DNS record for
the old name pointing to Iridium until the old certificates have expired:

```toml
[server]
pki_host  = "pki.example.internal"      # new name: used in all new certificates
alt_names = ["iridium.example.local"]   # old name: still served for old CRL/AIA URLs
```

The repository answers under any name, so the CRL URLs inside old
certificates keep working as long as their name resolves to this server.

### Forward the audit log to syslog

```toml
[audit]
syslog = "udp://192.168.1.10:514"   # or tcp://
```

Every audit entry and every signed checkpoint is then also sent to the remote
syslog server (facility auth, tag `iridium-audit`). Entries written while the
server is unreachable follow later. Checkpoints are made daily and every 1000
entries; `iridium audit verify` compares the chain with them.

### REST API and Prometheus

Tokens for scripts and monitoring are created under **Account › API
tokens**. The API (`/api/v1`) and the Prometheus endpoint (`/metrics`) are
described in [API.md](API.md).

### Language

The web interface is available in English and German. Iridium follows the
browser language; each user can pin a language under **Account ›
Language**.

### DNS-01 with internal DNS

```toml
[acme]
dns_resolvers = ["192.168.1.53:53"]
```

---

## 17. Offline root CA

With the `offline-root` topology the root key never touches the network. You
need an air-gapped machine (old laptop, Raspberry Pi, or a Debian live USB)
and a storage medium for the vault (encrypted USB stick). Copy only the
`iridium` binary to it.

**1. Create the root on the air-gapped machine**

```bash
iridium offline init --dir /media/usb/iridium-vault \
  --cn "Example Root CA R1" --org "Example" --key-type ecdsa-p384 --days 7300 \
  --repo-url http://pki.example.internal --tenant system --slug offline-root
```

The command asks for a vault passphrase and prints the root fingerprint.
Copy `out/root.crt` and `out/root.crl` to a transfer stick.

**2. Import the root online**: *CAs › Add a CA › Import an offline root
certificate*, slug `offline-root` (must match `--slug`). On the root's page
use *Import CRL* to upload `root.crl`.

**3. Create the issuing CA**: *CAs › Add a CA › Issuing CA for an offline root
(CSR)*. Iridium generates the key and shows *Waiting for the signed
certificate*; download the CSR (`csr.pem`).

**4. Sign it offline**:

```bash
iridium offline inspect-csr issuing.csr
iridium offline sign --dir /media/usb/iridium-vault --csr issuing.csr \
  --days 1825 --pathlen 0 --permit-dns example.internal
```

**5. Activate online**: on the pending CA, *Activate CA* and upload
`out/issued-<serial>.crt`.

**6. Every few months** (the root CRL is valid 180 days by default), re-sign
and upload the root CRL, otherwise strict clients reject your certificates:

```bash
iridium offline crl --dir /media/usb/iridium-vault
```

Create a notification rule for *CRLs close to their next update* so you are
reminded. Revoke a compromised intermediate with
`iridium offline revoke --serial HEX --reason 1` and upload the new CRL.

---

## 18. Troubleshooting

**Start with**:

```bash
sudo iridium doctor
journalctl -u iridium -n 100 --no-pager
```

**`status=78` / "iridium is not initialised"** — run `sudo iridium setup`
(service stopped), then start it.

**"the data directory is in use; stop the service first"** — maintenance
commands need exclusive access: `sudo systemctl stop iridium`, run the
command, start again. `backup create`, `doctor`, `audit verify` and
`user list` work while the service runs.

**Browser shows a certificate warning** — the root is not trusted on that
machine (section 6), or you use a name that is not in the service
certificate. Names come from `pki_host`, `alt_names` and the base URLs.
Firefox (also the Flatpak on Bazzite) has its own store; import the root
there. Check what the system trusts with `trust list` (Fedora/Bazzite) or
`Get-ChildItem Cert:\LocalMachine\Root` (Windows).

**`ERR_SSL_PROTOCOL_ERROR` on an appliance** (QNAP, NAS) — you opened
`https://` on the HTTP port (QNAP 8080). Use the HTTPS port from the device
settings, or toggle HTTPS off and on after replacing the certificate.

**An appliance says "invalid private key"** — use its preset under *Issue
certificate* (RSA key in PKCS#1 form, see section 8), or convert:
`openssl rsa -in privkey.pem -traditional -out privkey-rsa.pem`.

**Issuance or ACME returns "Iridium is sealed"** — unseal in the UI.

**ACME: TLS error when the client fetches the directory** — the client does
not trust the root. On Debian/Proxmox run `update-ca-certificates`; certbot
and Python clients may need `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`.

**ACME: HTTP-01 validation fails** — from the Iridium server,
`curl http://<client-name>/.well-known/acme-challenge/test` must reach the
client. Check DNS, the client's firewall (port 80) and that the name is in
the directory's allowed domains. Validation errors are shown in the client
output and in *Audit*.

**ACME: "externalAccountRequired"** — the client did not send EAB values, or
the EAB key was already used/deleted. Create a new EAB key.

**Webhook: "not on the webhook allowlist"** — add the host under *System
settings › Webhook destinations*.

**Service fails with `status=226/NAMESPACE` in an LXC container** — see
below.

**`install.sh` says another version is installed** — use `update.sh` to
change versions; it takes a backup and can roll back.

**`status=203/EXEC` on RHEL, Rocky, AlmaLinux or SUSE with SELinux** — the
binary has the wrong SELinux label (for example after copying it by hand).
Run `sudo restorecon -Rv /opt/iridium` (or `install.sh` again); without
`semanage`: `sudo chcon -t bin_t /opt/iridium/current/iridium`. Check with
`ls -Z /opt/iridium/current/iridium` (expected: `bin_t`) and
`ausearch -m avc -ts recent`.

**The web UI is not reachable on RHEL/SUSE** — firewalld blocks the ports
(section 7): `sudo firewall-cmd --list-ports`.

**Ubuntu 22.04: "no encrypted credentials"** — systemd 249 has no
`systemd-creds`; the app key is stored as a root-only file and auto-unseal is
not available. Everything else works. Ubuntu 24.04 has neither limitation.

**SSH: "Permission denied (publickey)" with a certificate** — check
`ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub` (principal = login name,
validity) and the server log (`journalctl -u ssh` / `-u sshd`); a missing or
unreadable `RevokedKeys` file blocks all key logins.

### LXC containers (Proxmox)

Iridium runs in unprivileged LXC containers (Debian, Ubuntu, Rocky, AlmaLinux, openSUSE templates). Enable *Options ›
Features › nesting* (default for new containers) so the systemd sandboxing of
the unit works; without it the service fails with `status=226/NAMESPACE`
("Failed to set up mount namespacing: Permission denied"). On the Proxmox
host:

```bash
pct set <CTID> --features nesting=1
pct reboot <CTID>
```

`install.sh` tests this. If the sandbox cannot be created it installs
`/etc/systemd/system/iridium.service.d/lxc.conf`, which turns the mount
namespace options off, and tells you so. Delete that file after enabling
nesting (`sudo rm …/lxc.conf && sudo systemctl daemon-reload && sudo
systemctl restart iridium`); `iridium doctor` reports whether the sandbox
works.

The app key is normally encrypted with `systemd-creds` using the host key,
which also works in containers. If encryption is not possible, the installer
says so and falls back to a root-only key file
(`/etc/iridium/credentials/iridium-app-key`, loaded with `LoadCredential=`);
`update.sh` keeps that mode. TPM-bound auto-unseal is not available in
containers — use `enable-auto-unseal.sh --allow-host-key` only if you accept
that root on the Proxmox host can then unseal the CA.

### Audit log

*Audit* shows every security-relevant action (logins, issuance, revocation,
key operations, configuration changes). The log is a hash chain with MACs;
*Verify chain* (or `sudo iridium audit verify`) detects modified or deleted
entries. Export as JSON Lines for your SIEM.

---

## 19. Reference

### Files and directories

| Path | Content | Owner / mode |
|---|---|---|
| `/opt/iridium/releases/<version>/iridium` | binaries (last three kept) | root, 0755 |
| `/opt/iridium/current` | symlink to the active release | |
| `/opt/iridium/{update,uninstall,enable-auto-unseal}.sh` | maintenance scripts | root, 0755 |
| `/usr/local/bin/iridium` | symlink for the CLI | |
| `/etc/iridium/iridium.toml` | configuration | root:iridium, 0640 |
| `/etc/iridium/credentials/iridium-app-key.cred` | app key (systemd credential) | root, 0600 |
| `/etc/iridium/credentials/iridium-unseal.cred` | auto-unseal credential (optional) | root, 0600 |
| `/var/lib/iridium/` | database (snapshot + write-ahead log) | iridium, 0700 |
| `/var/backups/iridium/` | daily and pre-update backups | iridium, 0700 |
| `/etc/systemd/system/iridium.service` | unit; local changes go into `iridium.service.d/*.conf` | |
| `/etc/systemd/system/iridium-host-check.{service,timer}` | daily host security check (root, read-only) | |
| `/var/lib/iridium/host-check.json` | last host check report (shown in the web UI) | iridium, 0600 |

### Public URLs

| URL | Content |
|---|---|
| `http://<pki_host>/ca/<tenant>/<ca>.crt` | CA certificate (DER); `.pem`, `-chain.pem` |
| `http://<pki_host>/crl/<tenant>/<ca>.crl` | CRL (DER); `.crl.pem` |
| `https://<pki_host>:9443/acme/<tenant>/<directory>/directory` | ACME directory |
| `https://<pki_host>:8443/healthz` | health check (`{"status":"ok","state":"unsealed"}`) |
| `http://<pki_host>/ca/<tenant>/<root>.mobileconfig` | Apple configuration profile of a root |
| `http://<pki_host>/trust/<tenant>/<root>` | install page for phones (target of the QR code) |
| `https://<pki_host>:8443/api/v1/…` | REST API (bearer token), see API.md |
| `https://<pki_host>:8443/metrics` | Prometheus metrics (bearer token) |
| `http://<pki_host>/ssh/<tenant>/user-ca.pub` | SSH user CA public keys (for `TrustedUserCAKeys`) |
| `http://<pki_host>/ssh/<tenant>/host-ca.pub` | SSH host CA public keys |
| `http://<pki_host>/ssh/<tenant>/known_hosts` | `@cert-authority` line for clients |
| `http://<pki_host>/ssh/<tenant>/revoked_keys` | revoked SSH keys (for `RevokedKeys`) |

The system tenant's default CAs have the slugs `system-root` and
`system-issuing-ca`.

### CLI

```
iridium [--config FILE] <command>

serve | setup | migrate | doctor | version | host-check | update-check
backup create|list|verify|restore      recover-app-key      gen-app-key
user list|reset-password|reset-2fa|unlock|add-super-admin
audit verify       keyslot list|add-credential|remove
token create       check-name
offline init|inspect-csr|sign|revoke|crl|list
```

`iridium <command> -h` shows the flags.

---

## 20. Uninstalling

```bash
sudo /opt/iridium/uninstall.sh            # removes service and binaries, keeps data and backups
sudo /opt/iridium/uninstall.sh --purge    # also deletes /var/lib/iridium and /etc/iridium (asks first)
```

Backups in `/var/backups/iridium` are never deleted by the script. Remember
to remove the root certificate from your clients (and SSH CA lines from
`sshd_config` and `known_hosts`) if you retire the CA. Firewall rules opened
for Iridium are left in place.
