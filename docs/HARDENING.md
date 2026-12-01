# Hardening the Iridium host

Iridium encrypts its CA keys, seals them at every restart and keeps a
tamper-evident audit log — but whoever controls the server it runs on can
wait for the next unseal, replace the binary or read the certificates. A
certificate authority deserves a host that is hardened like any other
critical system.

Iridium checks the host every day and shows the result under **Host
security** in the web UI (super admins). This guide explains each
recommendation. Run the check yourself at any time:

```bash
sudo iridium host-check
```

---

## Contents

1. [Checklist](#1-checklist)
2. [SSH keys instead of passwords](#2-ssh-keys-instead-of-passwords)
3. [Firewall](#3-firewall)
4. [Automatic security updates](#4-automatic-security-updates)
5. [Time synchronisation](#5-time-synchronisation)
6. [SELinux and AppArmor](#6-selinux-and-apparmor)
7. [Accounts and sudo](#7-accounts-and-sudo)
8. [A dedicated host](#8-a-dedicated-host)
9. [Iridium settings](#9-iridium-settings)
10. [Disk, swap and kernel](#10-disk-swap-and-kernel)
11. [Virtualisation hosts and backups](#11-virtualisation-hosts-and-backups)

---

## 1. Checklist

| | Recommendation | Host check ID |
|---|---|---|
| ☐ | Log in with SSH keys, disable SSH passwords and direct root logins | `ssh.keys`, `ssh.password`, `ssh.root` |
| ☐ | Host firewall: SSH and the web UI only from admin networks | `net.firewall` |
| ☐ | Automatic security updates, planned reboots | `updates.auto`, `system.reboot` |
| ☐ | Clock synchronised with NTP | `system.time` |
| ☐ | SELinux enforcing or AppArmor enabled | `system.mac` |
| ☐ | Personal admin accounts with sudo; no shared or empty passwords | `accounts.*` |
| ☐ | Nothing else runs on the CA host | `net.listen` |
| ☐ | Backups copied off the host; recovery key stored offline | `iridium.backup` |
| ☐ | Admin UI reachable only from admin networks, TOTP for every admin | — |

---

## 2. SSH keys instead of passwords

Passwords can be guessed, phished and reused; an SSH key cannot be guessed
and never leaves your workstation. The plan: create a key, copy it to the
server, **test it in a second session**, then switch passwords off.

### 2.1 Create a key on your workstation

**Linux, macOS, Fedora/Bazzite** (terminal):

```bash
ssh-keygen -t ed25519 -C "$(whoami)@$(hostname)"
# Enter a passphrase. The key is ~/.ssh/id_ed25519, the public part ~/.ssh/id_ed25519.pub
```

**Windows 10/11** (PowerShell; the OpenSSH client is built in):

```powershell
ssh-keygen -t ed25519 -C "$env:USERNAME@$env:COMPUTERNAME"
# The key is C:\Users\<you>\.ssh\id_ed25519, the public part id_ed25519.pub
```

So that you type the passphrase only once per session, start the agent
(Windows, PowerShell as administrator, once):

```powershell
Get-Service ssh-agent | Set-Service -StartupType Automatic
Start-Service ssh-agent
ssh-add $env:USERPROFILE\.ssh\id_ed25519
```

On Linux desktops (GNOME, KDE, Bazzite) an agent already runs; `ssh-add`
adds the key.

**Hardware keys** (YubiKey, Nitrokey and other FIDO2 keys) keep the private
key on the token: `ssh-keygen -t ed25519-sk`. The server needs OpenSSH 8.2
or newer (all supported distributions).

### 2.2 Copy the public key to the server

**Linux, macOS:**

```bash
ssh-copy-id -i ~/.ssh/id_ed25519.pub admin@pki.example.internal
```

**Windows** (no `ssh-copy-id`):

```powershell
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh admin@pki.example.internal "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys"
```

### 2.3 Test before you change anything

Keep your current session open and log in from a **second** terminal,
forcing key authentication:

```bash
ssh -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no admin@pki.example.internal
sudo -v    # sudo still works?
```

Only continue when this works. On a Proxmox container you also have the
console (`pct enter <CTID>` on the host) as a way back in.

### 2.4 Disable password and root logins

Create a drop-in file. The name starting with `10-` matters: sshd uses the
**first** value it reads, and distributions ship their own drop-ins
(Ubuntu cloud images: `50-cloud-init.conf` with `PasswordAuthentication
yes`; RHEL: `50-redhat.conf`).

```bash
sudo tee /etc/ssh/sshd_config.d/10-hardening.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
MaxAuthTries 3
X11Forwarding no
EOF
sudo sshd -t                                  # syntax check, no output = fine
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '
sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd   # Debian/Ubuntu: ssh, RHEL/SUSE: sshd
```

`sshd -T` prints the **effective** settings — it must show `no` for all three.
If a value is still `yes`, another file sets it first: `grep -ri
passwordauthentication /etc/ssh/` finds it. Systems without
`/etc/ssh/sshd_config.d` (older SUSE releases): put the lines at the top of
`/etc/ssh/sshd_config` instead.

Automation that needs root over SSH (backup jobs, Ansible with `root`) can
use `PermitRootLogin prohibit-password` — keys only — instead of `no`.

### 2.5 Optional: SSH certificates from Iridium

With many servers and admins, Iridium's SSH CA replaces `authorized_keys`
files: servers trust one user CA, you get a short-lived certificate for your
key, and clients stop asking about host fingerprints. See
[INSTALL.md, section 10](INSTALL.md#10-ssh-certificates).

### 2.6 If passwords must stay

Install brute-force protection — `fail2ban` (Debian/Ubuntu: `apt install
fail2ban`; RHEL family: from EPEL; SUSE: `zypper install fail2ban`) — and
allow SSH only from admin networks (next section).

---

## 3. Firewall

Allow only what is needed, and the administrative ports only from the
networks your admins use. Iridium needs:

| Port | Who needs it |
|---|---|
| 22/tcp (SSH) | admins |
| 8443/tcp (web UI, API) | admins, automation |
| 9443/tcp (ACME) | servers that request certificates |
| 80/tcp (CRLs, CA certificates, SSH CA files) | every client that validates certificates |

**Debian, Ubuntu — ufw**

```bash
sudo apt install ufw
sudo ufw default deny incoming
sudo ufw allow from 192.168.10.0/24 to any port 22,8443 proto tcp    # admin network
sudo ufw allow 9443/tcp
sudo ufw allow 80/tcp
sudo ufw enable
```

**RHEL, Rocky, AlmaLinux, CentOS Stream, SUSE — firewalld**

```bash
sudo systemctl enable --now firewalld
sudo firewall-cmd --permanent --new-zone=admin
sudo firewall-cmd --permanent --zone=admin --add-source=192.168.10.0/24
sudo firewall-cmd --permanent --zone=admin --add-service=ssh --add-port=8443/tcp
sudo firewall-cmd --permanent --remove-service=ssh                     # public zone: no SSH
sudo firewall-cmd --permanent --add-port=9443/tcp --add-port=80/tcp
sudo firewall-cmd --reload
```

**Proxmox containers** usually rely on the Proxmox firewall instead: enable
it under *Datacenter › Firewall*, add rules under *CT › Firewall* and tick
*Firewall* on the container's network device.

---

## 4. Automatic security updates

**Debian, Ubuntu**

```bash
sudo apt install unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades     # answer "Yes"
```

Security updates are installed daily. Optional automatic reboots:
`Unattended-Upgrade::Automatic-Reboot "true";` and
`Unattended-Upgrade::Automatic-Reboot-Time "04:00";` in
`/etc/apt/apt.conf.d/50unattended-upgrades`.

**RHEL, Rocky, AlmaLinux, CentOS Stream**

```bash
sudo dnf install dnf-automatic
sudo sed -i 's/^upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf
sudo systemctl enable --now dnf-automatic-install.timer
```

**openSUSE Leap, SLES**: *YaST › Software › Online Update Configuration ›
Automatic Online Update* (package `yast2-online-update-configuration`),
category *Security*. SLES fleets usually use SUSE Multi-Linux Manager or RMT.

**Reboots.** Kernel and library updates need a reboot: Debian/Ubuntu create
`/run/reboot-required`, RHEL reports it with `needs-restarting -r`, SUSE
with `zypper needs-rebooting`. The host check shows a pending reboot. After
a reboot Iridium is **sealed** until someone unseals it — or it unseals
itself with auto-unseal ([INSTALL.md, section 16](INSTALL.md#auto-unseal-with-tpm2)).
Plan reboots accordingly.

Iridium itself is updated with `/opt/iridium/update.sh`; the web UI tells
super admins when a new release is available.

---

## 5. Time synchronisation

Certificates carry validity times; a wrong clock makes new certificates
"not yet valid" and breaks TOTP logins.

```bash
timedatectl          # "System clock synchronized: yes"
# Debian/Ubuntu: sudo apt install systemd-timesyncd   (or chrony)
# RHEL/SUSE:     sudo systemctl enable --now chronyd
```

Containers use the host's clock: make sure the Proxmox host synchronises.

---

## 6. SELinux and AppArmor

Keep the distribution's mandatory access control on:

- **RHEL family, openSUSE Leap 16**: SELinux `Enforcing` (`getenforce`).
  The installer labels the Iridium binary `bin_t`; with
  `policycoreutils-python-utils` installed the label is permanent. Never
  "fix" a problem with `setenforce 0` — see the SELinux entry in
  [INSTALL.md, Troubleshooting](INSTALL.md#18-troubleshooting).
- **Debian, Ubuntu, SUSE 15**: AppArmor is enabled by default
  (`aa-status`).

Independent of both, the Iridium service runs in a tight systemd sandbox
(read-only system, no new privileges, syscall filter, own user). Check it
with `systemd-analyze security iridium` — the shipped unit scores about 1–2
(lower is better).

---

## 7. Accounts and sudo

- One **personal account** per administrator, with sudo rights (group `sudo`
  on Debian/Ubuntu, `wheel` on RHEL/SUSE). No shared accounts, no shared
  root password.
- Once sudo works for everyone who needs it, lock the root password:
  `sudo passwd -l root` (console logins as root are then impossible; sudo
  keeps working).
- Remove accounts that are no longer needed: `sudo userdel -r name`.
- `NOPASSWD` sudo rules are acceptable for automation accounts that log in
  with keys only.
- Everybody with root on this host can read the CA's data and backups and —
  with auto-unseal — use the CA keys. Treat root access to the CA host like
  access to the CA itself.

---

## 8. A dedicated host

Run Iridium on its own VM or container with a minimal installation: no
desktop, no other web applications, no shared Docker host. `sudo iridium
host-check` lists every service that listens on the network; on a dedicated
CA host that should be SSH and Iridium only.

---

## 9. Iridium settings

- **Admin UI only from admin networks**: firewall rules for 8443 (section 3).
  If the UI must be reachable more widely, put it behind a reverse proxy
  with single sign-on or VPN access.
- **TOTP for everyone** with administrative rights (enforced for super and
  tenant admins). Review users under *Users* regularly.
- **Auto-unseal** is a trade-off: convenient after reboots, but anyone with
  root on the host (or a copy of its disk, without TPM binding) can use the
  CA keys. Prefer TPM2 binding; on hosts without TPM decide consciously.
- **Backups off the host**: configure a remote target (*System settings ›
  Backups*) or copy `/var/backups/iridium` with your backup system. Store
  the recovery key offline — together with a backup it restores the CA.
- **Offline root** for higher assurance: the root key never touches the
  server ([INSTALL.md, section 17](INSTALL.md#17-offline-root-ca)).
- **Audit trail off the host**: forward the audit log to syslog/SIEM and
  send signed checkpoints by e-mail or webhook
  ([INSTALL.md, section 16](INSTALL.md#forward-the-audit-log-to-syslog)).
- **Notifications**: create a rule for *New Iridium releases and host
  security problems* so findings and new releases reach you.

---

## 10. Disk, swap and kernel

- **Disk encryption** (LUKS) protects data on stolen disks and decommissioned
  hardware. CA keys are always encrypted by Iridium; certificates, the audit
  log and the configuration are not. On VMs, encrypting the hypervisor
  storage is an alternative.
- **Swap**: keys are decrypted in memory while Iridium is unsealed. Use
  encrypted swap, zram (`zram-generator`) or no swap on a dedicated CA host.
- **Kernel settings** — recommended values, as a drop-in:

  ```bash
  sudo tee /etc/sysctl.d/90-hardening.conf <<'EOF'
  kernel.kptr_restrict = 1
  kernel.dmesg_restrict = 1
  kernel.unprivileged_bpf_disabled = 1
  net.ipv4.tcp_syncookies = 1
  net.ipv4.conf.all.accept_redirects = 0
  net.ipv4.conf.all.send_redirects = 0
  net.ipv4.conf.all.rp_filter = 1
  fs.protected_symlinks = 1
  fs.protected_hardlinks = 1
  EOF
  sudo sysctl --system
  ```

  In containers these are set on the host.

---

## 11. Virtualisation hosts and backups

The hypervisor can read everything inside the CA's VM or container. On
Proxmox VE:

- restrict access to the Proxmox web UI and API (separate users, 2FA, no
  shared `root@pam` logins);
- `vzdump` backups of the CA contain its data directory and configuration —
  store them encrypted (Proxmox Backup Server with client-side encryption)
  and restrict who can restore them;
- keep the Proxmox host itself updated and firewalled.
