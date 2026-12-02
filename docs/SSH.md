# SSH certificates with Iridium — step by step

This guide takes you from zero to logging in with an SSH certificate, and
optionally to servers that no longer ask *"Are you sure you want to continue
connecting?"*. No prior knowledge of SSH certificates is needed. Every step
can be expanded; the same guide (with your real CA keys already filled in)
is on the **SSH certificates** page of the Iridium web UI.

**Contents:** [What you get](#what-you-get) ·
[How it works](#how-it-works) · [Before you start](#before-you-start) ·
[Steps 1–9](#the-steps) · [Troubleshooting](#troubleshooting) ·
[Automation](#automation-with-the-api) · [Special cases](#special-cases) ·
[Security notes](#security-notes)

---

## What you get

| Without SSH certificates | With Iridium's SSH CA |
|---|---|
| Copy every admin's public key into `authorized_keys` on every server | Servers trust **one** user CA; any key it signed may log in |
| Removing someone means editing every server | Revoke the certificate once; servers pick it up automatically |
| Keys are valid forever | Certificates expire (30 days by default, or hours) |
| Fingerprint question on first connect, warnings after reinstalling a server | Clients trust **one** host CA; no fingerprint questions |

## How it works

```mermaid
flowchart LR
  subgraph Iridium
    U[User CA]
    H[Host CA]
  end
  U -- "signs your public key" --> C["Your computer<br/>id_ed25519 + id_ed25519-cert.pub"]
  H -- "signs the server's host key" --> S["Server<br/>trusts the user CA"]
  C -- "ssh root@web01" --> S
```

| Term | Meaning |
|---|---|
| **Key pair** | Created on your computer with `ssh-keygen`: the **private key** (`id_ed25519`) never leaves your computer; the **public key** (`id_ed25519.pub`) may be shared. |
| **Certificate** | Your public key plus Iridium's signature: *"this key may log in as these users until this date"*. File `id_ed25519-cert.pub`, next to the key. |
| **User CA** | Signs keys of people. Servers trust it with one line in their SSH configuration. |
| **Host CA** | Signs host keys of servers. Your computer trusts it with one line in `known_hosts`. |
| **Principal** | User certificates: the **login names** — what you type before the `@` in `ssh root@server`. Host certificates: the **names of the server** (`web01.example.com`). |

SSH certificates are not X.509 certificates, which is why they have their
own CAs in Iridium.

## Before you start

- Iridium v0.3.0 or newer, and a user with the **operator** role (tenant
  admins and super admins have it).
- Servers: OpenSSH 7.x or newer — every supported Linux distribution, also
  Proxmox VE and most NAS systems with SSH access.
- Your computer: Linux, macOS, Bazzite, or Windows 10/11 (OpenSSH client
  built in; check with `ssh -V` in PowerShell).
- In the examples, Iridium is `pki.example.internal`, the tenant is `system`
  and the server is `web01.example.internal`. The web UI shows your real
  values.

---

## The steps

<details>
<summary><b>Step 1 — Create the SSH CAs</b> (once)</summary>

<br>

In the web UI open **SSH certificates** and click **Create user CA** and
**Create host CA** in step 1 of the guide.

Iridium generates two Ed25519 signing keys and stores them encrypted like
its other CA keys. You never need to download them; only their *public*
halves are used on servers and clients.

</details>

<details>
<summary><b>Step 2 — Create a key on your computer</b></summary>

<br>

Skip this step if you already have a key (`~/.ssh/id_ed25519.pub` exists).

**Linux, macOS, Bazzite** — open a terminal:

```bash
ssh-keygen -t ed25519
cat ~/.ssh/id_ed25519.pub
```

**Windows 10/11** — open PowerShell:

```powershell
ssh-keygen -t ed25519
Get-Content $env:USERPROFILE\.ssh\id_ed25519.pub
```

Press Enter to accept the file name and **enter a passphrase**: it protects
the key if the computer is stolen. The second command prints your public key
— one line like `ssh-ed25519 AAAAC3Nza… max@laptop`. Copy it.

</details>

<details>
<summary><b>Step 3 — Sign your public key</b> (user certificate)</summary>

<br>

In the web UI, step 3 of the guide:

| Field | What to enter |
|---|---|
| **Your public key** | the line from step 2 (the `.pub` file — never the private key) |
| **Principals** | the **login names** you use on the servers: for `ssh root@web01` enter `root`; for `ssh max@web01` enter `max`; several names separated by commas |
| **Name for the logs** | optional, e.g. `max-laptop` — appears in the server's log at every login |
| **Valid for days / hours** | empty = 30 days; at most 365 days |

Click **Sign user key**.

> Every server that trusts the user CA accepts the certificate for **every**
> name you enter. A certificate with principal `root` may log in as root on
> all of them. Only enter the names you need.

</details>

<details>
<summary><b>Step 4 — Save the certificate on your computer</b></summary>

<br>

The result page shows ready-made commands with your certificate already in
them. Copy the one for your system and run it on **the computer that has the
private key**. It saves the certificate as `id_ed25519-cert.pub` in the
`.ssh` folder — SSH finds it there automatically.

Alternatively click **Download file** and move it:

```bash
# Linux, macOS, Bazzite
mv ~/Downloads/id_ed25519-cert.pub ~/.ssh/
ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub
```

```powershell
# Windows
Move-Item $env:USERPROFILE\Downloads\id_ed25519-cert.pub $env:USERPROFILE\.ssh\ -Force
ssh-keygen -L -f $env:USERPROFILE\.ssh\id_ed25519-cert.pub
```

`ssh-keygen -L` shows what the certificate contains — check `Principals` and
`Valid`. If you use an SSH agent, add the key again so the agent loads the
certificate as well: `ssh-add ~/.ssh/id_ed25519`.

</details>

<details>
<summary><b>Step 5 — Prepare each server</b> (trust the user CA)</summary>

<br>

Log in to the server **the way you do today** (password or existing key).
Copy the block from step 5 of the web UI guide and paste it into the
server's terminal. It looks like this — with your user CA's key in the
second line:

```bash
sudo tee /etc/ssh/iridium_user_ca.pub >/dev/null <<'EOF'
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… iridium-system-user-ca
EOF
sudo touch /etc/ssh/iridium_revoked_keys
sudo tee /etc/ssh/sshd_config.d/50-iridium.conf >/dev/null <<'EOF'
TrustedUserCAKeys /etc/ssh/iridium_user_ca.pub
RevokedKeys /etc/ssh/iridium_revoked_keys
EOF
sudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd) && echo "OK"
```

What it does:

1. saves the user CA's public key — copied from the web UI, so nobody on the
   network can swap it;
2. creates an empty list of revoked keys (step 9 keeps it up to date —
   **sshd refuses all key logins if this file is missing**);
3. adds two lines in a separate file; your `sshd_config` stays untouched;
4. checks the configuration with `sshd -t` and only then reloads the SSH
   server. Open sessions stay open.

Works on Debian, Ubuntu, RHEL, Rocky, AlmaLinux, openSUSE and SLES. On
systems without `/etc/ssh/sshd_config.d` put the two lines at the **top** of
`/etc/ssh/sshd_config`. To log in as `root`, `PermitRootLogin` must be
`prohibit-password` (the default) or `yes`.

</details>

<details>
<summary><b>Step 6 — Test the login</b></summary>

<br>

**Keep your current session open** until this works.

```bash
ssh -v root@web01.example.internal 2>&1 | grep -iE "cert|Authenticated"
```

Lines with `ED25519-CERT` and `Authenticated to … using "publickey"` mean the
certificate was used. Now log in normally: `ssh root@web01.example.internal`.

Afterwards you can remove your old key from `~/.ssh/authorized_keys` on the
server — the certificate is enough.

</details>

<details>
<summary><b>Step 7 — Optional: host certificate for a server</b></summary>

<br>

A host certificate proves the server's identity, so clients that trust the
host CA (step 8) never ask about fingerprints.

1. On the server, print its host key:
   ```bash
   cat /etc/ssh/ssh_host_ed25519_key.pub
   ```
2. In the web UI, step 7: paste it and enter as **principals every name and
   IP you use to connect**, e.g. `web01.example.internal, web01`. The names
   must belong to the tenant's allowed domains. Default validity 365 days.
3. The result page shows a block that installs the certificate. Paste it on
   the server:
   ```bash
   sudo tee /etc/ssh/ssh_host_ed25519_key-cert.pub >/dev/null <<'EOF'
   ssh-ed25519-cert-v01@openssh.com AAAA… web01.example.internal
   EOF
   echo 'HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub' | sudo tee /etc/ssh/sshd_config.d/51-iridium-host.conf >/dev/null
   sudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd)
   ```

</details>

<details>
<summary><b>Step 8 — Optional: let your computer trust host certificates</b></summary>

<br>

Add one line to your `known_hosts`; the web UI shows it with your host CA key
and your domains:

```bash
# Linux, macOS, Bazzite
echo '@cert-authority *.example.internal,example.internal ssh-ed25519 AAAA… iridium-system-host-ca' >> ~/.ssh/known_hosts
```

```powershell
# Windows
Add-Content -Encoding ascii $env:USERPROFILE\.ssh\known_hosts '@cert-authority *.example.internal,example.internal ssh-ed25519 AAAA… iridium-system-host-ca'
```

For all users of a computer use `/etc/ssh/ssh_known_hosts` (Windows:
`C:\ProgramData\ssh\ssh_known_hosts`). If you connected to a server before,
remove its old entry once — otherwise the old key wins:
`ssh-keygen -R web01.example.internal`.

</details>

<details>
<summary><b>Step 9 — Renew and revoke</b></summary>

<br>

**Renew.** User certificates expire (30 days by default). Sign the same
public key again (step 3) and save the new certificate (step 4). Host
certificates: repeat step 7 before they expire (365 days by default), or
automate it with the API.

**Revoke.** Lost laptop, employee left, key leaked? Click **Revoke** next to
the certificate. Iridium adds the key to
`http://pki.example.internal/ssh/system/revoked_keys`. Servers must fetch that
list regularly — paste the block from step 9 of the web UI once on every
server. It installs:

- `/usr/local/sbin/iridium-ssh-revoked-keys` — downloads the list and keeps
  the previous one if the download fails or looks wrong;
- `iridium-ssh-revoked-keys.timer` — runs it at boot and every hour.

sshd reads the list at every login, so no reload is needed. Check with
`systemctl list-timers iridium-ssh-revoked-keys.timer` and
`cat /etc/ssh/iridium_revoked_keys`.

</details>

---

## Troubleshooting

<details>
<summary><b>I am still asked for a password</b></summary>

<br>

Run `ssh -v root@server 2>&1 | grep -i cert`.

- **No `CERT` line at all:** the certificate is not next to the key or has
  the wrong name. For `id_ed25519` it must be `id_ed25519-cert.pub` in the
  same folder.
- **Desktop key agents** (some GNOME/KDE agents) ignore certificates. Add to
  `~/.ssh/config`:
  ```
  Host *
      CertificateFile ~/.ssh/id_ed25519-cert.pub
  ```
- **The certificate is offered but refused:** look at the server's log
  (next entries).

</details>

<details>
<summary><b>Server log: "name is not a listed principal"</b></summary>

<br>

`journalctl -u ssh -n 20` (Debian/Ubuntu) or `journalctl -u sshd -n 20`
(RHEL/SUSE). The login name you used is not in the certificate's
principals. Sign the key again with the right name (step 3).

</details>

<details>
<summary><b>"Certificate invalid: expired" or "not yet valid"</b></summary>

<br>

Sign again (step 3). If it happens right after signing, check the clock on
the server and on Iridium's host: `timedatectl`.

</details>

<details>
<summary><b>All key logins on a server fail</b></summary>

<br>

`/etc/ssh/iridium_revoked_keys` is missing or not readable — sshd then
refuses every public key. Fix it on the console:
`sudo touch /etc/ssh/iridium_revoked_keys`, then check the timer from step 9.

</details>

<details>
<summary><b>root login refused although the certificate is valid</b></summary>

<br>

The server has `PermitRootLogin no` (`sudo sshd -T | grep permitrootlogin`).
Better: use a personal account with sudo and sign that name. Otherwise set
`PermitRootLogin prohibit-password`.

</details>

<details>
<summary><b>The fingerprint question appears anyway</b></summary>

<br>

- The name you typed is not a principal of the host certificate — sign it
  again with all names you use.
- The server does not present the certificate: is the `HostCertificate` line
  active? `sudo sshd -T | grep hostcertificate`.
- An old entry in `known_hosts` wins: `ssh-keygen -R <name>`.
- The `@cert-authority` line covers other domains than the server's name.

</details>

---

## Automation with the API

With an API token (*Account › API tokens*, role operator):

```bash
# host certificate, renewed e.g. monthly by a timer on the server
jq -n --arg k "$(cat /etc/ssh/ssh_host_ed25519_key.pub)" --arg h "$(hostname -f)" \
  '{ca: "host", public_key: $k, principals: [$h]}' |
  curl -fsS -H "Authorization: Bearer $TOKEN" -X POST https://pki.example.internal:8443/api/v1/ssh/sign -d @- |
  jq -r .certificate | sudo tee /etc/ssh/ssh_host_ed25519_key-cert.pub >/dev/null

# user certificate valid for 8 hours, only from the admin network
jq -n --arg k "$(cat ~/.ssh/id_ed25519.pub)" \
  '{ca: "user", public_key: $k, principals: ["max"], hours: 8, source_address: "10.10.0.0/16"}' |
  curl -fsS -H "Authorization: Bearer $TOKEN" -X POST https://pki.example.internal:8443/api/v1/ssh/sign -d @- |
  jq -r .certificate > ~/.ssh/id_ed25519-cert.pub
```

All fields: [API.md](API.md#ssh-certificates).

---

## Special cases

<details>
<summary><b>Proxmox VE nodes</b></summary>

<br>

Step 5 (trust the user CA) works on Proxmox VE nodes as on any Debian
system. Do **not** add the `@cert-authority` line to the node's
`/etc/ssh/ssh_known_hosts`: Proxmox manages that file for the cluster. Use
your own `~/.ssh/known_hosts` on your computer instead (step 8). Host
certificates (step 7) are fine.

</details>

<details>
<summary><b>Windows servers with OpenSSH Server</b></summary>

<br>

PowerShell as administrator — save the CA key and an empty revocation list:

```powershell
Set-Content -Encoding ascii C:\ProgramData\ssh\iridium_user_ca.pub 'ssh-ed25519 AAAA… iridium-system-user-ca'
New-Item -ItemType File -Force C:\ProgramData\ssh\iridium_revoked_keys | Out-Null
notepad C:\ProgramData\ssh\sshd_config
```

In Notepad add these two lines **above** the line `Match Group administrators`
(settings below a `Match` line only apply to that group), save, then run
`Restart-Service sshd`:

```
TrustedUserCAKeys __PROGRAMDATA__/ssh/iridium_user_ca.pub
RevokedKeys __PROGRAMDATA__/ssh/iridium_revoked_keys
```

Principals are the Windows user names.

</details>

<details>
<summary><b>Different permissions per server group</b></summary>

<br>

Every server that trusts a user CA accepts all of its certificates. To
separate groups (e.g. production and test), use a separate tenant with its
own user CA per group, or restrict accepted principals per account with
`AuthorizedPrincipalsFile` (see `man sshd_config`).

</details>

<details>
<summary><b>Keys other than Ed25519</b></summary>

<br>

ECDSA and RSA keys (2048 bits or more) can be signed too. The certificate
file is then `id_ecdsa-cert.pub` or `id_rsa-cert.pub`; the result page uses
the right name. Security keys (`ed25519-sk`, FIDO2) are not supported yet.

</details>

---

## Security notes

- **Who may sign:** everyone with the operator role in the tenant can sign
  user certificates for **any** login name, including `root`. Give the role
  only to people who may log in everywhere. Every signature is in the audit
  log.
- **Trust anchors are copied, not downloaded:** the web UI puts the CA keys
  into the commands. Downloading them from the repository over plain HTTP
  would let someone on the network substitute their own CA.
- **Short lifetimes** limit the damage of a stolen key: hours or days for
  people (automate signing with the API), longer for hosts.
- **Revocation needs the refresh timer** (step 9). Without it, a revoked
  certificate stays valid on that server until it expires.
- The CA keys never leave Iridium. Losing Iridium means losing the ability to
  sign new certificates; keep its backups (see [INSTALL.md](INSTALL.md#14-backup-and-restore)).
