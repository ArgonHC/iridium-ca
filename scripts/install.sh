#!/usr/bin/env bash
# Iridium installer. Safe to run again: existing configuration, keys and data
# are never overwritten.
#
# Supported: Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL, Rocky Linux,
# AlmaLinux and CentOS Stream 9/10, openSUSE Leap and SLES 15.6+ (amd64, arm64).
#
#   sudo ./install.sh                       # from an extracted release archive
#   sudo ./install.sh --version v0.3.0      # download a release from GitHub
#   sudo ./install.sh --binary ./iridium    # use a binary you built yourself
#   ./install.sh --check-only               # only check the system requirements
#
# Options:
#   --pki-host NAME     DNS name of this CA (default: hostname -f)
#   --non-interactive   do not run the interactive setup (run 'iridium setup' later)
#   --no-start          do not enable/start the service
#   --open-firewall     open Iridium's ports in an active firewalld or ufw
#   --no-host-check     do not install the daily host security check
#   --force             continue on an untested distribution (or replace an
#                       installed version without update.sh)
#   --allow-unsigned    accept releases without SHA256SUMS.sig (before v0.2.0)
#   --check-only        print the requirement check and exit
#   --self-test         install download prerequisites and test signature checking
set -euo pipefail

REPO="ArgonHC/iridium-ca"
PREFIX=/opt/iridium
ETC=/etc/iridium
CREDS=$ETC/credentials
DATA=/var/lib/iridium
BACKUPS=/var/backups/iridium
UNIT=/etc/systemd/system/iridium.service
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

VERSION="" BINARY="" PKI_HOST="" INTERACTIVE=1 START=1 FORCE=0 ALLOW_UNSIGNED=0
OPEN_FW=0 HOST_CHECK=1 CHECK_ONLY=0 SELF_TEST=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --pki-host) PKI_HOST="$2"; shift 2 ;;
    --non-interactive) INTERACTIVE=0; shift ;;
    --no-start) START=0; shift ;;
    --open-firewall) OPEN_FW=1; shift ;;
    --no-host-check) HOST_CHECK=0; shift ;;
    --force) FORCE=1; shift ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    --check-only) CHECK_ONLY=1; shift ;;
    --self-test) SELF_TEST=1; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# Release signing key (Ed25519). SHA256SUMS.sig must verify against it.
RELEASE_PUBKEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaTVy1j95dRBamfEpIgGC/+mgFEYwilI7uui8LKZnoTY=
-----END PUBLIC KEY-----"
# Throwaway key and signature for --self-test (signs "iridium installer self-test\n").
SELFTEST_PUBKEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAf1qZe4GXJGeqsoh2G6+XdAurjctb33UKyIz2eoA3Ihc=
-----END PUBLIC KEY-----"
SELFTEST_SIG="nAFm5mXIVtJpc8zEyRUApRaMkWqwPkivwrGIjcupof1qIVUXB+Eo23kigirnMikjxMv89C82zbLpQSISbstcAQ=="

# --- platform detection --------------------------------------------------------------
# Read os-release in subshells: it defines VERSION, which would clash with ours.
OS_ID="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}")"
OS_LIKE="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID_LIKE:-}")"
OS_VER="$(. /etc/os-release 2>/dev/null && printf '%s' "${VERSION_ID:-}")"
OS_NAME="$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-unknown}")"
case " $OS_ID $OS_LIKE " in
  *" debian "*|*" ubuntu "*) FAMILY=debian PKG=apt ;;
  *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel PKG=dnf ;;
  *" suse "*|*opensuse*|*" sles "*) FAMILY=suse PKG=zypper ;;
  *) FAMILY=other PKG="" ;;
esac
case "$OS_ID" in
  debian) MIN_VER=12 ;;
  ubuntu) MIN_VER=22.04 ;;
  rhel|rocky|almalinux|centos) MIN_VER=9 ;;
  opensuse-leap|sles) MIN_VER=15.6 ;;
  *) MIN_VER="" ;;
esac

ver_ge() {   # $1 >= $2 for dotted numbers
  local -a a b; local i x y
  IFS=. read -ra a <<<"$1"; IFS=. read -ra b <<<"$2"
  for ((i = 0; i < ${#b[@]}; i++)); do
    x="${a[i]:-0}"; y="${b[i]:-0}"; x="${x%%[!0-9]*}"; y="${y%%[!0-9]*}"
    ((10#${x:-0} > 10#${y:-0})) && return 0
    ((10#${x:-0} < 10#${y:-0})) && return 1
  done
  return 0
}
SUPPORTED=0
[[ -n "$MIN_VER" && -n "$OS_VER" ]] && ver_ge "$OS_VER" "$MIN_VER" && SUPPORTED=1
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) ARCH="" ;;
esac
SYSTEMD_VER=0
if command -v systemctl >/dev/null; then
  read -r _ SYSTEMD_VER _ < <(systemctl --version 2>/dev/null | head -n1) || true
  SYSTEMD_VER="${SYSTEMD_VER%%[!0-9]*}"; SYSTEMD_VER="${SYSTEMD_VER:-0}"
fi

pkg_install() {
  say "installing $* ($PKG)"
  case "$PKG" in
    apt) export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq --no-install-recommends "$@" ;;
    dnf) dnf install -y -q "$@" ;;
    zypper) zypper --non-interactive --quiet install --no-recommends "$@" ;;
    *) die "please install these packages yourself: $*" ;;
  esac
}

find_openssl3() {
  local o
  for o in openssl openssl-3 openssl3; do
    command -v "$o" >/dev/null && "$o" version 2>/dev/null | grep -q '^OpenSSL [3-9]' && { printf '%s' "$o"; return 0; }
  done
  return 1
}

# Tools needed to download and verify a release.
OPENSSL=""
ensure_download_tools() {
  local need=()
  command -v curl >/dev/null || need+=(curl)
  command -v tar >/dev/null || need+=(tar)
  command -v gzip >/dev/null || need+=(gzip)
  [[ "$PKG" == apt && ! -e /etc/ssl/certs/ca-certificates.crt ]] && need+=(ca-certificates)
  if ! find_openssl3 >/dev/null; then
    # SUSE 15 ships OpenSSL 1.1 as "openssl"; OpenSSL 3 comes as openssl-3.
    if [[ "$FAMILY" == suse ]]; then need+=(openssl-3); else need+=(openssl); fi
  fi
  if ((${#need[@]})); then pkg_install "${need[@]}"; fi
  OPENSSL="$(find_openssl3)" || die "OpenSSL 3 is required to verify release signatures (Ed25519)"
}

verify_sig() {   # pubkey-file data-file sig-file
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1
}

same_file() { [[ -f "$1" && -f "$2" ]] && [[ "$(sha256sum <"$1")" == "$(sha256sum <"$2")" ]]; }

latest_release() {
  local json tag
  json="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null)" || true
  tag="$(printf '%s' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [[ -n "$tag" ]] || die "no published release found at https://github.com/$REPO/releases
       (a tag alone is not enough: the release workflow must have finished successfully).
       Check https://github.com/$REPO/actions, or install from source / with --binary."
  printf '%s' "$tag"
}

fetch_release() {   # $1 = version, $2 = target dir; prints the extracted binary path
  local ver="$1" dir="$2" archive="iridium-$1-linux-$ARCH.tar.gz" base="https://github.com/$REPO/releases/download/$1" f
  say "downloading $archive" >&2
  curl -fsSL -o "$dir/$archive" "$base/$archive" || die "download failed: $base/$archive
       Does release $ver exist with assets? See https://github.com/$REPO/releases"
  curl -fsSL -o "$dir/SHA256SUMS" "$base/SHA256SUMS" || die "SHA256SUMS missing in release $ver"
  if curl -fsSL -o "$dir/SHA256SUMS.sig" "$base/SHA256SUMS.sig" 2>/dev/null; then
    printf '%s\n' "$RELEASE_PUBKEY" > "$dir/release.pub"
    verify_sig "$dir/release.pub" "$dir/SHA256SUMS" "$dir/SHA256SUMS.sig" \
      || die "the signature of SHA256SUMS is INVALID - do not install this release"
    say "release signature verified" >&2
  elif [[ "${ALLOW_UNSIGNED:-0}" == "1" ]]; then
    warn "release $ver is not signed; continuing because of --allow-unsigned"
  else
    die "release $ver has no SHA256SUMS.sig; refusing to install (use --allow-unsigned for releases before v0.2.0)"
  fi
  (cd "$dir" && grep " $archive\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch for $archive"
  tar -xzf "$dir/$archive" -C "$dir"
  for f in "$dir"/*/iridium "$dir"/iridium; do
    [[ -f "$f" && -x "$f" ]] && { printf '%s' "$f"; return 0; }
  done
  die "no iridium binary in $archive"
}

listen_ports() {   # ports of the configured listeners (defaults if no config yet)
  local f="$ETC/iridium.toml" k p out=()
  for k in admin_listen acme_listen repo_listen; do
    p=""
    [[ -f "$f" ]] && p="$(sed -n "s/^$k *= *\"[^\"]*:\([0-9]*\)\".*/\1/p" "$f" | head -n1)"
    if [[ -z "$p" ]] && ! { [[ -f "$f" ]] && grep -q "^$k *= *\"\"" "$f"; }; then
      case $k in admin_listen) p=8443 ;; acme_listen) p=9443 ;; repo_listen) p=80 ;; esac
    fi
    [[ -n "$p" ]] && out+=("$p")
  done
  printf '%s\n' "${out[@]}" | sort -un | tr '\n' ' '
}

active_firewall() {
  if systemctl is-active --quiet firewalld 2>/dev/null; then echo firewalld
  elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then echo ufw
  fi
}

open_firewall() {   # $1 = firewall, rest = ports
  local fw="$1" p; shift
  case "$fw" in
    firewalld) for p in "$@"; do firewall-cmd --quiet --permanent --add-port="$p/tcp"; done; firewall-cmd --quiet --reload ;;
    ufw) for p in "$@"; do ufw allow "$p/tcp" >/dev/null; done ;;
  esac
}

firewall_cmds() {   # $1 = firewall, rest = ports
  local fw="$1" p; shift
  case "$fw" in
    firewalld) for p in "$@"; do echo "firewall-cmd --permanent --add-port=$p/tcp"; done; echo "firewall-cmd --reload" ;;
    ufw) for p in "$@"; do echo "ufw allow $p/tcp"; done ;;
  esac
}

sandbox_test() {   # 0 if systemd can set up the namespaces of the hardened unit
  systemd-run --quiet --wait --collect -p PrivateTmp=yes -p ProtectSystem=strict -p ProtectHome=yes \
    -p PrivateDevices=yes -p ProtectKernelTunables=yes /bin/true >/dev/null 2>&1
}

# --- --check-only ------------------------------------------------------------------------------
if [[ $CHECK_ONLY -eq 1 ]]; then
  PROBLEMS=0
  row() {   # status text
    local mark
    case "$1" in ok) mark='\033[1;32m ok \033[0m' ;; warn) mark='\033[1;33mWARN\033[0m' ;; fail) mark='\033[1;31mFAIL\033[0m'; PROBLEMS=$((PROBLEMS + 1)) ;; *) mark='\033[1;34mnote\033[0m' ;; esac
    printf "[$mark] %s\n" "$2"
  }
  echo "Iridium system requirements"
  if [[ $SUPPORTED -eq 1 ]]; then row ok "operating system: $OS_NAME"
  elif [[ "$FAMILY" != other ]]; then row warn "operating system: $OS_NAME is not tested (use --force; supported: Debian 12+, Ubuntu 22.04+, RHEL/Rocky/Alma/CentOS Stream 9+, openSUSE Leap/SLES 15.6+)"
  else row fail "operating system: $OS_NAME is not supported (use --force to try anyway)"; fi
  [[ -n "$ARCH" ]] && row ok "architecture: $(uname -m)" || row fail "architecture $(uname -m) is not supported (amd64 and arm64 only)"
  if [[ -d /run/systemd/system ]]; then
    if ((SYSTEMD_VER >= 250)); then row ok "systemd $SYSTEMD_VER (encrypted credentials)"
    elif ((SYSTEMD_VER >= 247)); then row warn "systemd $SYSTEMD_VER: no encrypted credentials (needs 250); the app key is stored as a root-only file and auto-unseal is unavailable"
    else row fail "systemd $SYSTEMD_VER is too old (247 or newer required)"; fi
  else
    row fail "systemd is not running as init system"
  fi
  if command -v systemd-creds >/dev/null && systemd-creds has-tpm2 --quiet 2>/dev/null; then row ok "TPM2 available (auto-unseal bound to this machine)"
  else row note "no TPM2: auto-unseal can only be bound to the host key (optional feature)"; fi
  MEM_KB="$(sed -n 's/^MemTotal: *\([0-9]*\).*/\1/p' /proc/meminfo 2>/dev/null)"
  if ((${MEM_KB:-0} >= 900000)); then row ok "memory: $((MEM_KB / 1024)) MB"
  elif ((${MEM_KB:-0} >= 450000)); then row warn "memory: $((MEM_KB / 1024)) MB (works; 1 GB recommended)"
  else row fail "memory: $((${MEM_KB:-0} / 1024)) MB (at least 512 MB required)"; fi
  FREE_KB=0; read -r _ _ _ FREE_KB _ < <(df -Pk "$(dirname "$DATA")" 2>/dev/null | tail -n1) || true
  if ((${FREE_KB:-0} >= 2000000)); then row ok "disk: $((FREE_KB / 1024)) MB free in $(dirname "$DATA")"
  else row warn "disk: $((${FREE_KB:-0} / 1024)) MB free in $(dirname "$DATA") (2 GB recommended for data and backups)"; fi
  if O="$(find_openssl3)"; then row ok "$("$O" version | cut -d' ' -f1-2) for release signature checks"
  else row note "OpenSSL 3 missing - the installer installs it when downloading a release"; fi
  command -v curl >/dev/null && row ok "curl" || row note "curl missing - the installer installs it when downloading a release"
  if command -v getenforce >/dev/null && [[ "$(getenforce 2>/dev/null)" == Enforcing ]]; then
    command -v semanage >/dev/null && row ok "SELinux enforcing; the binary is labelled bin_t" \
      || row warn "SELinux enforcing but semanage is missing: install policycoreutils-python-utils for a persistent label (chcon is used otherwise)"
  fi
  if command -v timedatectl >/dev/null && [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == yes ]]; then row ok "clock synchronised"
  else row warn "clock not (yet) synchronised: certificates depend on correct time"; fi
  read -ra PORTS <<<"$(listen_ports)"
  if command -v ss >/dev/null; then
    for p in "${PORTS[@]}"; do
      if [[ -n "$(ss -Htln "sport = :$p" 2>/dev/null)" ]]; then
        if systemctl is-active --quiet iridium 2>/dev/null; then row note "port $p is in use (by Iridium?)"
        else row warn "port $p is in use by another service: $(ss -Htlnp "sport = :$p" 2>/dev/null | sed -n 's/.*users:((\"\([^\"]*\)\".*/\1/p' | head -n1)"; fi
      else row ok "port $p/tcp free"; fi
    done
  fi
  FW="$(active_firewall)"
  [[ -n "$FW" ]] && row note "$FW is active: ports ${PORTS[*]} must be opened (install.sh --open-firewall does it)"
  CT="$(systemd-detect-virt --container 2>/dev/null || true)"
  if [[ -n "$CT" && "$CT" != none ]]; then
    if [[ $EUID -eq 0 ]] && command -v systemd-run >/dev/null; then
      sandbox_test && row ok "$CT container: systemd sandboxing works" \
        || row warn "$CT container without nesting: the installer relaxes the sandbox (better: pct set <CTID> --features nesting=1)"
    else
      row note "$CT container (run as root to test systemd sandboxing)"
    fi
  fi
  echo
  if [[ $PROBLEMS -gt 0 ]]; then echo "$PROBLEMS requirement(s) not met."; exit 1; fi
  echo "This system can run Iridium."
  exit 0
fi

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# --- --self-test -------------------------------------------------------------------------------
if [[ $SELF_TEST -eq 1 ]]; then
  [[ "$FAMILY" != other ]] || die "unknown distribution $OS_NAME"
  ensure_download_tools
  printf '%s\n' "$SELFTEST_PUBKEY" > "$TMP/t.pub"
  printf 'iridium installer self-test\n' > "$TMP/t.msg"
  printf '%s' "$SELFTEST_SIG" | base64 -d > "$TMP/t.sig"
  verify_sig "$TMP/t.pub" "$TMP/t.msg" "$TMP/t.sig" || die "signature verification fails with $("$OPENSSL" version)"
  printf 'tampered\n' > "$TMP/t.msg"
  if verify_sig "$TMP/t.pub" "$TMP/t.msg" "$TMP/t.sig"; then die "signature verification accepted a modified file"; fi
  say "self-test passed on $OS_NAME (family $FAMILY, $PKG, supported: $SUPPORTED, $("$OPENSSL" version | cut -d' ' -f1-2))"
  exit 0
fi

# --- 1. platform checks --------------------------------------------------------------------------
[[ -n "$ARCH" ]] || die "unsupported architecture $(uname -m) (amd64 and arm64 only)"
[[ -d /run/systemd/system ]] || die "systemd must be the init system (Iridium runs as a systemd service)"
((SYSTEMD_VER >= 247)) || die "systemd $SYSTEMD_VER is too old (247 or newer required)"
if [[ $SUPPORTED -eq 0 ]]; then
  [[ $FORCE -eq 1 ]] || die "$OS_NAME is not a tested distribution (Debian 12+, Ubuntu 22.04+, RHEL/Rocky/Alma/CentOS Stream 9+,
       openSUSE Leap/SLES 15.6+). Run with --check-only for details or --force to continue anyway."
  warn "untested distribution $OS_NAME, continuing because of --force"
fi
HAVE_CREDS=0
command -v systemd-creds >/dev/null && ((SYSTEMD_VER >= 250)) && HAVE_CREDS=1
[[ $HAVE_CREDS -eq 1 ]] || warn "systemd $SYSTEMD_VER has no encrypted credentials: the app key is stored as a root-only file"
say "platform: $OS_NAME ($FAMILY), systemd $SYSTEMD_VER, $ARCH"

# --- 2. obtain the binary --------------------------------------------------------------------------
if [[ -z "$BINARY" && -z "$VERSION" && -x "$SELF_DIR/iridium" && -f "$SELF_DIR/iridium.service" ]]; then
  BINARY="$SELF_DIR/iridium"                       # extracted release archive
elif [[ -z "$BINARY" && -z "$VERSION" && -x "$SELF_DIR/../iridium" && -f "$SELF_DIR/../go.mod" ]]; then
  BINARY="$SELF_DIR/../iridium"                    # repo checkout after 'make build'
fi
if [[ -z "$BINARY" ]]; then
  ensure_download_tools
  [[ -n "$VERSION" ]] || VERSION="$(latest_release)"
  BINARY="$(fetch_release "$VERSION" "$TMP")"
  SELF_DIR="$(dirname "$BINARY")"
fi
[[ -x "$BINARY" ]] || die "binary $BINARY not found or not executable"
"$BINARY" version >/dev/null || die "$BINARY does not run on this machine"
read -r _ NEW_VERSION _ <<<"$("$BINARY" version)"

# --- 3. user and directories -------------------------------------------------------------------------
if ! id iridium >/dev/null 2>&1; then
  say "creating system user iridium"
  NOLOGIN="$(command -v nologin || echo /usr/sbin/nologin)"
  getent group iridium >/dev/null || groupadd --system iridium
  useradd --system --gid iridium --home-dir "$DATA" --no-create-home --shell "$NOLOGIN" --comment "Iridium CA" iridium
fi
install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/releases"
install -d -m 0750 -o root -g iridium "$ETC"
install -d -m 0700 -o root -g root "$CREDS"
install -d -m 0700 -o iridium -g iridium "$DATA" "$BACKUPS"

# --- 4. install the release ----------------------------------------------------------------------------
if [[ -L "$PREFIX/current" ]]; then
  CUR_VERSION="$(basename "$(readlink -f "$PREFIX/current")")"
  if [[ "$CUR_VERSION" != "$NEW_VERSION" && $FORCE -eq 0 ]]; then
    die "iridium $CUR_VERSION is installed; use $PREFIX/update.sh to change versions (backup, migration and rollback included)"
  fi
fi
REL="$PREFIX/releases/$NEW_VERSION"
if ! same_file "$BINARY" "$REL/iridium"; then
  say "installing iridium $NEW_VERSION to $REL"
  install -d -m 0755 "$REL"
  install -m 0755 "$BINARY" "$REL/iridium"
fi
ln -sfn "$REL" "$PREFIX/current"
ln -sfn "$PREFIX/current/iridium" /usr/local/bin/iridium
for s in update.sh uninstall.sh enable-auto-unseal.sh; do # also copied by update.sh
  for d in "$SELF_DIR" "$SELF_DIR/scripts"; do
    [[ -f "$d/$s" ]] && install -m 0755 "$d/$s" "$PREFIX/$s" && break
  done
done

# SELinux (RHEL family, openSUSE Leap 16): files under /opt are usr_t; label
# the binary bin_t so systemd may execute it as a service.
if command -v selinuxenabled >/dev/null && selinuxenabled; then
  if command -v semanage >/dev/null; then
    semanage fcontext -a -t bin_t "$PREFIX/releases/[^/]+/iridium" 2>/dev/null \
      || semanage fcontext -m -t bin_t "$PREFIX/releases/[^/]+/iridium" 2>/dev/null || true
    restorecon -R "$PREFIX"
  else
    chcon -t bin_t "$REL/iridium"
    warn "semanage not found: SELinux label set with chcon (lost on a full relabel)."
    warn "Install policycoreutils-python-utils and run install.sh again for a permanent rule."
  fi
  say "SELinux: labelled $REL/iridium as bin_t"
fi

# --- 5. app key as an encrypted systemd credential ---------------------------------------------------
if [[ ! -f "$CREDS/iridium-app-key.cred" && ! -f "$CREDS/iridium-app-key" ]]; then
  if [[ $HAVE_CREDS -eq 1 ]] && "$REL/iridium" gen-app-key | systemd-creds encrypt --name=iridium-app-key - "$CREDS/iridium-app-key.cred" 2>"$TMP/creds.err"; then
    say "generated the app key (encrypted systemd credential)"
  else
    rm -f "$CREDS/iridium-app-key.cred"
    [[ $HAVE_CREDS -eq 1 ]] && warn "systemd-creds encrypt failed ($(head -n1 "$TMP/creds.err")); storing the app key as a root-only file instead"
    "$REL/iridium" gen-app-key --output "$CREDS/iridium-app-key"
    say "generated the app key (root-only file)"
  fi
else
  say "keeping existing app key"
fi
chmod 0600 "$CREDS"/iridium-app-key* 2>/dev/null || true
if [[ -f "$CREDS/iridium-app-key.cred" ]]; then APPKEY_FILE="$CREDS/iridium-app-key.cred"; else APPKEY_FILE="$CREDS/iridium-app-key"; fi

# --- 6. configuration (never overwritten) ---------------------------------------------------------------
if [[ ! -f "$ETC/iridium.toml" ]]; then
  if [[ -z "$PKI_HOST" ]]; then
    PKI_HOST="$(hostname -f 2>/dev/null || hostname 2>/dev/null || cat /proc/sys/kernel/hostname)"
    if [[ $INTERACTIVE -eq 1 && -t 0 ]]; then
      read -r -p "DNS name of this CA (goes into every certificate) [$PKI_HOST]: " ans
      PKI_HOST="${ans:-$PKI_HOST}"
    fi
  fi
  [[ "$PKI_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || die "invalid --pki-host '$PKI_HOST'"
  if ! "$REL/iridium" check-name "$PKI_HOST"; then
    warn "pki_host '$PKI_HOST' has the problems listed above. It cannot be changed after certificates are issued."
    if [[ $INTERACTIVE -eq 1 && -t 0 ]]; then
      read -r -p "Use it anyway? [y/N] " ans
      [[ "$ans" =~ ^[Yy]$ ]] || die "aborted; run again with --pki-host <better name>"
    fi
  fi
  TEMPLATE=""
  for t in "$SELF_DIR/iridium.example.toml" "$SELF_DIR/deploy/config/iridium.example.toml" "$SELF_DIR/../deploy/config/iridium.example.toml"; do
    [[ -f "$t" ]] && TEMPLATE="$t" && break
  done
  [[ -n "$TEMPLATE" ]] || die "iridium.example.toml not found next to the installer"
  say "writing $ETC/iridium.toml (pki_host = $PKI_HOST)"
  sed -e "s/^pki_host = .*/pki_host = \"$PKI_HOST\"/" -e "s#^app_key_file = .*#app_key_file = \"$APPKEY_FILE\"#" "$TEMPLATE" > "$ETC/iridium.toml"
  chown root:iridium "$ETC/iridium.toml"; chmod 0640 "$ETC/iridium.toml"
else
  say "keeping existing $ETC/iridium.toml"
fi

# --- 7. systemd units -----------------------------------------------------------------------------------------
unit_src() {
  local d
  for d in "$SELF_DIR" "$SELF_DIR/deploy/systemd" "$SELF_DIR/../deploy/systemd"; do
    [[ -f "$d/$1" ]] && { printf '%s' "$d/$1"; return 0; }
  done
  return 1
}
UNIT_SRC="$(unit_src iridium.service)" || die "iridium.service not found next to the installer"
# Plain key file fallback (systemd < 250, containers without credential encryption).
if [[ "$APPKEY_FILE" == *.cred ]]; then
  cp "$UNIT_SRC" "$TMP/iridium.service"
else
  sed "s#^LoadCredentialEncrypted=iridium-app-key:.*#LoadCredential=iridium-app-key:$APPKEY_FILE#" "$UNIT_SRC" > "$TMP/iridium.service"
fi
if ! same_file "$TMP/iridium.service" "$UNIT"; then
  say "installing $UNIT (local changes belong in $UNIT.d/*.conf)"
  install -m 0644 "$TMP/iridium.service" "$UNIT"
fi
systemctl daemon-reload

# Containers without nesting cannot create the mount namespaces of the
# hardened unit ("226/NAMESPACE"). Test it and relax the sandbox if needed.
SANDBOX_OK=1
DROPIN_DIR=/etc/systemd/system/iridium.service.d
CONTAINER="$(systemd-detect-virt --container 2>/dev/null || true)"
if command -v systemd-run >/dev/null && [[ -n "$CONTAINER" && "$CONTAINER" != "none" ]]; then
  if ! sandbox_test; then
    SANDBOX_OK=0
    warn "systemd sandboxing is not available in this $CONTAINER container (nesting disabled?)."
    warn "Installing $DROPIN_DIR/lxc.conf with a relaxed sandbox. Better: enable nesting on the Proxmox host"
    warn "  (pct set <CTID> --features nesting=1), reboot the container and delete lxc.conf."
    install -d -m 0755 "$DROPIN_DIR"
    cat > "$DROPIN_DIR/lxc.conf" <<'EOF2'
# Written by install.sh: this container cannot set up mount namespaces.
# Remove this file after enabling nesting (Proxmox: pct set <CTID> --features nesting=1).
[Service]
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
PrivateDevices=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectKernelLogs=no
ProtectControlGroups=no
ProtectClock=no
ProtectHostname=no
ProtectProc=default
ProcSubset=all
ReadWritePaths=
ReadOnlyPaths=
EOF2
    systemctl daemon-reload
  elif [[ -f "$DROPIN_DIR/lxc.conf" ]]; then
    say "systemd sandboxing works now; you can delete $DROPIN_DIR/lxc.conf"
  fi
fi

# Daily host security check (runs as root, read-only; results in the web UI).
if [[ $HOST_CHECK -eq 1 ]]; then
  HC_OK=1
  for u in iridium-host-check.service iridium-host-check.timer; do
    if src="$(unit_src "$u")"; then install -m 0644 "$src" "/etc/systemd/system/$u"; else HC_OK=0; fi
  done
  if [[ $HC_OK -eq 1 ]]; then
    if [[ $SANDBOX_OK -eq 0 ]]; then
      install -d -m 0755 /etc/systemd/system/iridium-host-check.service.d
      cat > /etc/systemd/system/iridium-host-check.service.d/lxc.conf <<'EOF2'
# Written by install.sh: this container cannot set up mount namespaces.
[Service]
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectControlGroups=no
ReadWritePaths=
EOF2
    fi
    systemctl daemon-reload
    systemctl enable --quiet iridium-host-check.timer
    systemctl start iridium-host-check.timer 2>/dev/null || true
  else
    warn "host check units not found next to the installer; skipping the daily host check"
  fi
fi

# --- 8. initialise --------------------------------------------------------------------------------------------------
IR=( "$REL/iridium" --config "$ETC/iridium.toml" )
if "${IR[@]}" is-setup >/dev/null 2>&1; then
  say "existing installation found — applying migrations"
  if systemctl is-active --quiet iridium; then systemctl stop iridium; RESTART=1; else RESTART=0; fi
  "${IR[@]}" migrate
  [[ $RESTART -eq 1 ]] && systemctl start iridium
elif [[ $INTERACTIVE -eq 1 && -t 0 ]]; then
  systemctl stop iridium 2>/dev/null || true
  say "running the setup wizard"
  "${IR[@]}" setup
else
  warn "not initialised yet: run 'sudo iridium setup', then 'sudo systemctl enable --now iridium'"
  START=0
fi

# --- 9. firewall -----------------------------------------------------------------------------------------------------------
read -ra PORTS <<<"$(listen_ports)"
FW="$(active_firewall)"
if [[ -n "$FW" ]]; then
  if [[ $OPEN_FW -eq 0 && $INTERACTIVE -eq 1 && -t 0 ]]; then
    read -r -p "$FW is active. Open TCP ports ${PORTS[*]} for Iridium? [Y/n] " ans
    [[ "${ans:-y}" =~ ^[Yy]$ ]] && OPEN_FW=1
  fi
  if [[ $OPEN_FW -eq 1 ]]; then
    open_firewall "$FW" "${PORTS[@]}"
    say "$FW: opened ${PORTS[*]/%//tcp}"
  else
    warn "$FW is active and Iridium's ports are probably blocked. Open them with:"
    firewall_cmds "$FW" "${PORTS[@]}" | sed 's/^/    sudo /' >&2
  fi
fi

# --- 10. start ------------------------------------------------------------------------------------------------------------------
if [[ $START -eq 1 ]]; then
  systemctl enable --quiet iridium
  systemctl restart iridium
  for _ in {1..20}; do systemctl is-active --quiet iridium && break; sleep 0.5; done
  systemctl is-active --quiet iridium || { journalctl -u iridium -n 30 --no-pager; die "the service did not start"; }
fi

HC_LINE=""
if [[ $HOST_CHECK -eq 1 ]]; then
  HC_LINE="$("${IR[@]}" host-check --write 2>/dev/null | sed -n 2p || true)"
fi

ADMIN_URL="$(sed -n 's/^admin_base_url *= *"\(.*\)"/\1/p' "$ETC/iridium.toml")"
HOST="$(sed -n 's/^pki_host *= *"\(.*\)"/\1/p' "$ETC/iridium.toml")"
PORT="$(sed -n 's/^admin_listen *= *"[^:]*:\([0-9]*\)".*/\1/p' "$ETC/iridium.toml")"
[[ -n "$ADMIN_URL" ]] || ADMIN_URL="https://$HOST:${PORT:-8443}"
cat <<EOF

Iridium $NEW_VERSION is installed on $OS_NAME.
  Web UI:        $ADMIN_URL  (unseal after every restart unless auto-unseal is enabled)
  Configuration: $ETC/iridium.toml
  Data:          $DATA   Backups: $BACKUPS (daily)
  Logs:          journalctl -u iridium -f
  Health check:  sudo iridium doctor
  Updates:       sudo $PREFIX/update.sh   (the web UI shows when a new release is available)
EOF
if [[ -n "$HC_LINE" ]]; then
  cat <<EOF
  Host security: $HC_LINE
                 details: sudo iridium host-check, or web UI › Host security (refreshed daily)
EOF
fi
