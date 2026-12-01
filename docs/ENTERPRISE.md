# Iridium in enterprise environments

Recipes for the certificates organisations typically need beyond web
servers: Windows computers and Remote Desktop, Active Directory, user
certificates, databases, VPN, Wi-Fi (802.1X), Kubernetes and configuration
management. Every recipe has a matching **preset** under *Issue
certificate*: it selects the profile, key type and format and shows a
configuration snippet with your file names.

Before you start, set your organisation's subject fields once under
**Tenant settings › Default certificate subject** (O, OU, L, ST, C); they
are then added to every certificate issued in the UI or API
([INSTALL.md](INSTALL.md#organisation-location-and-country-in-certificates)).

> Iridium issues certificates through its web UI, REST API and ACME. It does
> not implement Microsoft's auto-enrollment protocols (MS-WCCE, CEP/CES),
> SCEP or EST. Windows machines get certificates by import (scripted with the
> API) or with an ACME client such as win-acme or Posh-ACME.

---

## Contents

1. [Distribute the root CA](#1-distribute-the-root-ca)
2. [Windows computers: RDP, WinRM, IIS](#2-windows-computers-rdp-winrm-iis)
3. [Active Directory: LDAPS and certificate logon](#3-active-directory-ldaps-and-certificate-logon)
4. [User certificates: S/MIME, VPN, Wi-Fi, mTLS](#4-user-certificates-smime-vpn-wi-fi-mtls)
5. [Databases](#5-databases)
6. [VPN: OpenVPN and IPsec/IKEv2](#6-vpn-openvpn-and-ipsecikev2)
7. [Wi-Fi and LAN: 802.1X with FreeRADIUS](#7-wi-fi-and-lan-8021x-with-freeradius)
8. [Kubernetes with cert-manager](#8-kubernetes-with-cert-manager)
9. [Load balancers, identity providers, Java and search](#9-load-balancers-identity-providers-java-and-search)
10. [SSH](#10-ssh)
11. [Automation with Ansible and the API](#11-automation-with-ansible-and-the-api)
12. [Profiles at a glance](#12-profiles-at-a-glance)

---

## 1. Distribute the root CA

Clients trust certificates only if they trust the Iridium root. The CA page
(**CAs › Root › Trust this hierarchy**) has installers with fingerprint
check for Linux, Windows, macOS, iOS and Android.

**Active Directory — Group Policy.** *Group Policy Management › (GPO linked
to the domain) › Computer Configuration › Policies › Windows Settings ›
Security Settings › Public Key Policies*:

- *Trusted Root Certification Authorities › Import*: the root (`.crt`),
- *Intermediate Certification Authorities › Import*: the issuing CA.

Alternatively publish both to Active Directory (Enterprise Admin), which
distributes them to every domain member:

```powershell
certutil -dspublish -f iridium-root.cer RootCA
certutil -dspublish -f iridium-issuing-ca.cer SubCA
```

**Microsoft Intune.** *Devices › Configuration › Create › Templates ›
Trusted certificate*, upload the root `.cer`, assign to devices. Repeat for
the issuing CA with destination *Computer certificate store - Intermediate*.

**Linux fleets.** The installer scripts from the CA page work unattended
(`curl … | sudo sh`), or use Ansible (section 11).

---

## 2. Windows computers: RDP, WinRM, IIS

Profile **`windows-computer`** (server + client authentication + Remote
Desktop authentication, RSA, PKCS#12), preset *Windows Server / client: RDP,
WinRM, IIS*.

1. Issue the certificate with the computer's FQDN (and short name, if users
   connect with it). Download as PKCS#12 with a password.
2. Import it into the computer store and bind it to Remote Desktop
   (PowerShell as administrator):

   ```powershell
   $pfx = Import-PfxCertificate -FilePath .\pc01.p12 -CertStoreLocation Cert:\LocalMachine\My `
          -Password (Read-Host -AsSecureString "PKCS#12 password")
   $ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
   Set-CimInstance -InputObject $ts -Property @{SSLCertificateSHA1Hash = $pfx.Thumbprint}
   ```

   If RDP still presents its self-signed certificate, give `NETWORK SERVICE`
   read access to the private key (*certlm.msc › Personal › Certificates ›
   All Tasks › Manage Private Keys*) and restart the *Remote Desktop
   Services* service.
3. **WinRM over HTTPS** (port 5986):

   ```powershell
   New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $pfx.Thumbprint -Force
   ```

4. **IIS**: *Site › Bindings › https › SSL certificate*.

Clients that trust the root connect without the "identity of the remote
computer cannot be verified" warning. To make it mandatory, set *Require use
of specific security layer for remote (RDP) connections* = *SSL* and, on
clients, *Configure server authentication for client* = *Do not connect if
authentication fails* (Group Policy, *Remote Desktop Services*).

Older systems (Windows Server 2016, Windows 10 before 1709) cannot read
AES-encrypted PKCS#12 files: download *PKCS#12 legacy* instead.

**Automatic renewal on Windows:** win-acme (`wacs.exe --baseuri
https://pki.example.internal:9443/acme/<tenant>/<directory>/directory
--eab-key-identifier … --eab-key …`) or Posh-ACME (`Set-PAServer
-DirectoryUrl …`) can request and renew certificates from an Iridium ACME
directory; both can install into IIS or run a script (for example the RDP
binding above) after renewal.

---

## 3. Active Directory: LDAPS and certificate logon

### LDAPS

Profile **`domain-controller`** (server + client authentication, KDC
authentication, smart-card logon), preset *Active Directory domain
controller*.

1. Distribute the root and issuing CA to the domain first (section 1).
2. Issue one certificate per domain controller with its FQDN **and** the
   domain name: `dc01.corp.example.com`, `corp.example.com`.
3. Import on the domain controller:

   ```powershell
   Import-PfxCertificate -FilePath .\dc01.p12 -CertStoreLocation Cert:\LocalMachine\My `
     -Password (Read-Host -AsSecureString "PKCS#12 password")
   ```

   AD DS picks the certificate up automatically; restart the *Active
   Directory Domain Services* service to force it.
4. Test from a client: `Test-NetConnection dc01.corp.example.com -Port 636`,
   then `ldp.exe` (port 636, SSL) or
   `openssl s_client -connect dc01.corp.example.com:636 -showcerts`.

### Certificate and smart-card logon (advanced)

Windows accepts certificates from a non-Microsoft CA for logon when all of
the following are true:

- domain controllers have a certificate with the KDC authentication usage
  (the `domain-controller` profile does this);
- the **issuing CA is published to the NTAuth store** (Enterprise Admin):
  `certutil -dspublish -f iridium-issuing-ca.cer NTAuthCA`;
- users have a certificate with smart-card logon and client authentication
  usages and their user principal name (`upn:jane@corp.example.com`): use
  the `user` profile and add *Smart card logon* under *Profiles ›
  Additional extended key usages*, or a copy of it;
- the CRL is reachable for domain controllers and clients (it is, over
  HTTP from `pki_host`);
- **the certificate is strongly mapped to the account.** Since the
  enforcement of KB5014754 (February 2025; the compatibility mode ended in
  September 2025) domain controllers reject certificates that are only
  mapped by name. Certificates from Microsoft AD CS carry a SID extension;
  Iridium's certificates do not, so add an explicit strong mapping, for
  example by subject key identifier:

  ```powershell
  $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(".\jane.cer")
  $ski = ($c.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.14" }).SubjectKeyIdentifier
  Set-ADUser jane -Add @{altSecurityIdentities = "X509:<SKI>$ski"}
  ```

  The issuer-and-serial mapping (`X509:<I>…<SR>…`) also counts as strong;
  see KB5014754 for its byte-reversed serial format. The mapping must be
  renewed together with the certificate.

For smart cards and security keys (YubiKey PIV), import the PKCS#12 into the
card's authentication slot with the vendor tool, for example
`ykman piv keys import 9a jane.key` and `ykman piv certificates import 9a jane.crt`.

Test certificate logon with a pilot group before rolling it out.

---

## 4. User certificates: S/MIME, VPN, Wi-Fi, mTLS

Profile **`user`** (client authentication and e-mail protection; e-mail and
UPN names allowed; RSA, PKCS#12), preset *User certificate*.

- Common name: the person's name (*Subject and validity › Common name*).
- Names: `email:jane.doe@example.com` and, for Windows, `upn:jane@corp.example.com`.
- Hand over the `.p12` file and its password separately.

| Client | Import |
|---|---|
| Windows, Outlook | double-click the `.p12` › *Current User*; Outlook: *File › Options › Trust Center › Email Security › Settings* |
| Thunderbird | *Account Settings › End-To-End Encryption › S/MIME › Import* |
| macOS, iOS | open the `.p12` (Keychain / *Settings › Profile Downloaded*) |
| Android | *Settings › Security › Encryption & credentials › Install a certificate › VPN & app user certificate* (or *Wi-Fi certificate*) |
| Linux (NetworkManager, browsers) | import the `.p12` in the connection settings or the browser |

S/MIME with a private CA works inside the organisation (all recipients trust
your root). For mail to external partners use a publicly trusted S/MIME
certificate.

---

## 5. Databases

### Microsoft SQL Server

Preset *Microsoft SQL Server*: RSA key, PKCS#12. SQL Server requires the
private key in a legacy CSP with *KeySpec AT_KEYEXCHANGE*, so import with
`certutil` (Command Prompt as administrator; it asks for the password):

```bat
certutil -csp "Microsoft Enhanced RSA and AES Cryptographic Provider" -importPFX My sql01.p12 AT_KEYEXCHANGE
```

1. *certlm.msc › Personal › Certificates ›* the certificate *› All Tasks ›
   Manage Private Keys*: give the service account (`NT Service\MSSQLSERVER`
   or your domain account) *Read*.
2. *SQL Server Configuration Manager › SQL Server Network Configuration ›
   Protocols for MSSQLSERVER › Properties › Certificate*: select it; *Flags ›
   Force Encryption*: *Yes* (SQL Server 2022 and later: *Force Strict
   Encryption* for TDS 8.0). Restart the service.
3. Clients: `Encrypt=True;TrustServerCertificate=False` with the Iridium root
   trusted. Names in the certificate: the FQDN clients use (availability
   group listener, too).

### PostgreSQL

Preset *PostgreSQL server* (server certificate) and *PostgreSQL client
certificate* (client authentication, common name = database role).

```ini
# postgresql.conf
ssl = on
ssl_cert_file = '/etc/postgresql/tls/fullchain.pem'
ssl_key_file  = '/etc/postgresql/tls/privkey.pem'      # owner postgres, mode 0600
ssl_ca_file   = '/etc/postgresql/tls/iridium-root.pem' # only for client certificates
ssl_min_protocol_version = 'TLSv1.2'
```

```
# pg_hba.conf - password plus verified client certificate, or certificate only
hostssl  all  all  10.0.0.0/8  scram-sha-256  clientcert=verify-full
hostssl  app  app  10.0.0.0/8  cert
```

Clients: `sslmode=verify-full sslrootcert=/path/iridium-root.pem` (plus
`sslcert`/`sslkey` for client certificates). PostgreSQL reloads certificates
with `SELECT pg_reload_conf();` — no restart needed after renewal.

### MariaDB / MySQL

Presets *MariaDB/MySQL server* and *client* (from v0.1): `ssl_ca`,
`ssl_cert`, `ssl_key`, and `REQUIRE X509` / `REQUIRE SUBJECT` for client
certificates.

### SQLite

SQLite is a library that reads a local file; it has no network protocol and
therefore nothing a TLS certificate could protect. Protect SQLite databases
with file permissions, disk encryption and backups — or move data that is
accessed over the network to one of the servers above.

---

## 6. VPN: OpenVPN and IPsec/IKEv2

Profile **`vpn-gateway`** (server + client authentication, IKE
intermediate). Clients use the `user` profile (people) or `tls-client`
(devices).

**OpenVPN** (preset *OpenVPN server*):

```
# server.conf
ca   /etc/openvpn/server/iridium-chain.pem
cert /etc/openvpn/server/vpn.crt
key  /etc/openvpn/server/vpn.key
crl-verify /etc/openvpn/server/iridium.crl.pem
# clients: remote-cert-tls server
```

Refresh the CRL regularly (it is re-signed on every revocation and
periodically):

```bash
curl -fsS http://pki.example.internal/crl/system/system-issuing-ca.crl.pem -o /etc/openvpn/server/iridium.crl.pem.tmp \
  && mv /etc/openvpn/server/iridium.crl.pem.tmp /etc/openvpn/server/iridium.crl.pem
```

**strongSwan / IKEv2** (preset *IPsec / IKEv2 gateway*): certificate in
`/etc/swanctl/x509/`, key in `/etc/swanctl/private/`, root and issuing CA in
`/etc/swanctl/x509ca/`. The gateway certificate must contain the DNS name
(and IP, if clients connect by IP) that clients use — Windows and iOS check
it. Windows' built-in IKEv2 client and macOS/iOS profiles work with these
certificates; import the user `.p12` on the client.

---

## 7. Wi-Fi and LAN: 802.1X with FreeRADIUS

Preset *RADIUS server for 802.1X / WPA2-Enterprise (EAP-TLS)* for the
RADIUS server; clients use `user` (people) or `windows-computer` / `tls-client`
(machines).

```
# /etc/freeradius/3.0/mods-available/eap  (Debian/Ubuntu; RHEL: /etc/raddb/mods-available/eap)
eap {
  default_eap_type = tls
  tls-config tls-common {
    private_key_file = ${certdir}/radius.key
    certificate_file = ${certdir}/radius-fullchain.pem
    ca_file          = ${cadir}/iridium-chain.pem
    check_crl        = yes
    ca_path          = ${cadir}
  }
  tls { tls = tls-common }
}
```

With `check_crl = yes` FreeRADIUS reads CRLs from `ca_path` (hashed names:
`openssl rehash` after each download). Client profiles (Windows Group
Policy, Intune Wi-Fi profiles, Apple configuration profiles) must name the
RADIUS server and pin the Iridium root as the trusted server CA — otherwise
clients can be lured to a rogue access point.

---

## 8. Kubernetes with cert-manager

Create an ACME directory in Iridium (*ACME › New directory*, HTTP-01 or
DNS-01, EAB required) and an EAB key, then:

```bash
kubectl -n cert-manager create secret generic iridium-eab --from-literal=secret='<EAB HMAC key>'
```

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: iridium
spec:
  acme:
    server: https://pki.example.internal:9443/acme/system/k8s/directory
    caBundle: <base64 of the Iridium root PEM>     # base64 -w0 iridium-root.pem
    privateKeySecretRef:
      name: iridium-acme-account
    externalAccountBinding:
      keyID: <EAB key ID>
      keySecretRef:
        name: iridium-eab
        key: secret
    solvers:
      - http01:
          ingress:
            ingressClassName: nginx
```

Ingresses then only need the annotation `cert-manager.io/cluster-issuer:
iridium` and a `tls:` section. Allow the cluster's ingress names under the
directory's allowed domains. To distribute the root to workloads, use
trust-manager (a `Bundle` from a ConfigMap with the root PEM).

---

## 9. Load balancers, identity providers, Java and search

| Preset | Notes |
|---|---|
| HAProxy / load balancer | one file with certificate, chain and key (`<name>-combined.pem`); `crt /etc/haproxy/certs/` picks it up |
| Keycloak / identity provider | Keycloak 17+ reads PEM: `https-certificate-file`, `https-certificate-key-file` |
| Kafka / Java application | PKCS#12 keystore and truststore; Java 9+ reads `.p12` directly |
| Elasticsearch / OpenSearch node | server + client authentication for the transport layer; PEM |
| Kubernetes ingress | prefer cert-manager (section 8); the preset covers one-off secrets |

The snippet under each preset shows the exact settings.

---

## 10. SSH

Iridium's SSH CA (host and user certificates, revocation list, API) is
described in [INSTALL.md, section 10](INSTALL.md#10-ssh-certificates). In
enterprise setups combine it with short-lived user certificates issued by
your automation (API token with the *operator* role) and per-account
`AuthorizedPrincipalsFile` mappings.

---

## 11. Automation with Ansible and the API

Distribute the root to every Linux host:

```yaml
- name: Trust the Iridium root CA
  hosts: all
  become: true
  tasks:
    - name: Debian / Ubuntu
      when: ansible_os_family == "Debian"
      block:
        - ansible.builtin.get_url:
            url: http://pki.example.internal/ca/system/system-root.pem
            dest: /usr/local/share/ca-certificates/iridium-root.crt
            checksum: "sha256:<root PEM file sha256>"
        - ansible.builtin.command: update-ca-certificates
    - name: RHEL family
      when: ansible_os_family == "RedHat"
      block:
        - ansible.builtin.get_url:
            url: http://pki.example.internal/ca/system/system-root.pem
            dest: /etc/pki/ca-trust/source/anchors/iridium-root.pem
            checksum: "sha256:<root PEM file sha256>"
        - ansible.builtin.command: update-ca-trust
    - name: SUSE
      when: ansible_os_family == "Suse"
      block:
        - ansible.builtin.get_url:
            url: http://pki.example.internal/ca/system/system-root.pem
            dest: /etc/pki/trust/anchors/iridium-root.pem
            checksum: "sha256:<root PEM file sha256>"
        - ansible.builtin.command: update-ca-certificates
```

Requesting certificates and SSH certificates with the REST API (including
an Ansible example) is described in [API.md](API.md).

---

## 12. Profiles at a glance

| Profile | Extended key usages | Names | Key / format | Default / max validity |
|---|---|---|---|---|
| `tls-server` | server auth | DNS (wildcards), IP | ECDSA or RSA / PEM | 397 / 825 days |
| `tls-server-client` | server + client auth | DNS, IP | ECDSA or RSA / PEM | 397 / 825 days |
| `tls-client` | client auth | DNS, e-mail, URI | ECDSA, RSA, Ed25519 / PEM | 365 / 730 days |
| `pkcs12-server` | server auth | DNS, IP | RSA or ECDSA / PKCS#12 | 397 / 825 days |
| `acme-default` | server auth (ACME only) | DNS (wildcards), IP | ECDSA or RSA | 90 / 397 days |
| `windows-computer` | server + client auth, Remote Desktop | DNS, IP | RSA / PKCS#12 | 365 / 825 days |
| `domain-controller` | server + client auth, KDC, smart-card logon | DNS | RSA / PKCS#12 | 365 / 825 days |
| `user` | client auth, e-mail protection | e-mail, UPN | RSA / PKCS#12 | 365 / 730 days |
| `vpn-gateway` | server + client auth, IKE intermediate | DNS, IP | ECDSA or RSA / PEM | 397 / 825 days |

Every profile can be copied and adjusted under **Profiles**: key types,
validity, allowed name types, additional key usages (e-mail protection,
IPsec IKE, KDC, smart-card logon, Remote Desktop, OCSP signing, time
stamping).
