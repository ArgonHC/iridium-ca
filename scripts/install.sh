#!/usr/bin/env bash
# Iridium installer for Debian 13 (trixie). Safe to run again: existing
# configuration, keys and data are never overwritten.
#
#   sudo ./install.sh                       # from an extracted release archive
#   sudo ./install.sh --version v0.1.0      # download a release from GitHub
#   sudo ./install.sh --binary ./iridium    # use a binary you built yourself
#
# Options:
#   --pki-host NAME     DNS name of this CA (default: hostname -f)
#   --non-interactive   do not run the interactive setup (run 'iridium setup' later)
#   --no-start          do not enable/start the service
#   --force             continue on a distribution other than Debian 13 (or
#                       replace an installed version without update.sh)
#   --allow-unsigned    accept releases without SHA256SUMS.sig (before v0.2.0)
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
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --pki-host) PKI_HOST="$2"; shift 2 ;;
    --non-interactive) INTERACTIVE=0; shift ;;
    --no-start) START=0; shift ;;
    --force) FORCE=1; shift ;;
    --allow-unsigned) ALLOW_UNSIGNED=1; shift ;;
    -h|--help) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo $0)"

# Release signing key (Ed25519). SHA256SUMS.sig must verify against it.
RELEASE_PUBKEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAaTVy1j95dRBamfEpIgGC/+mgFEYwilI7uui8LKZnoTY=
-----END PUBLIC KEY-----"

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
  local ver="$1" dir="$2" archive="iridium-$1-linux-$ARCH.tar.gz" base="https://github.com/$REPO/releases/download/$1"
  say "downloading $archive" >&2
  curl -fsSL -o "$dir/$archive" "$base/$archive" || die "download failed: $base/$archive
       Does release $ver exist with assets? See https://github.com/$REPO/releases"
  curl -fsSL -o "$dir/SHA256SUMS" "$base/SHA256SUMS" || die "SHA256SUMS missing in release $ver"
  if curl -fsSL -o "$dir/SHA256SUMS.sig" "$base/SHA256SUMS.sig" 2>/dev/null; then
    printf '%s\n' "$RELEASE_PUBKEY" > "$dir/release.pub"
    openssl pkeyutl -verify -pubin -inkey "$dir/release.pub" -rawin -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null 2>&1 \
      || die "the signature of SHA256SUMS is INVALID - do not install this release"
    say "release signature verified" >&2
  elif [[ "${ALLOW_UNSIGNED:-0}" == "1" ]]; then
    warn "release $ver is not signed; continuing because of --allow-unsigned"
  else
    die "release $ver has no SHA256SUMS.sig; refusing to install (use --allow-unsigned for releases before v0.2.0)"
  fi
  (cd "$dir" && grep " $archive\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch for $archive"
  tar -xzf "$dir/$archive" -C "$dir"
  find "$dir" -type f -name iridium -perm -u+x | head -n1
}

command -v systemctl >/dev/null || die "systemd is required"

# --- 1. platform checks --------------------------------------------------------
# Read os-release in a subshell: it defines VERSION, which would clash with ours.
OS_ID="$(. /etc/os-release && echo "${ID:-}")"
OS_VER="$(. /etc/os-release && echo "${VERSION_ID:-}")"
OS_NAME="$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
if [[ "$OS_ID" != "debian" || "$OS_VER" != "13" ]]; then
  [[ $FORCE -eq 1 ]] || die "Iridium targets Debian 13 (found $OS_NAME); use --force to continue anyway"
  warn "unsupported distribution $OS_NAME, continuing because of --force"
fi
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
command -v systemd-creds >/dev/null || die "systemd-creds not found (systemd 250+ required)"

# --- 2. obtain the binary --------------------------------------------------------
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
if [[ -z "$BINARY" && -z "$VERSION" && -x "$SELF_DIR/iridium" && -f "$SELF_DIR/iridium.service" ]]; then
  BINARY="$SELF_DIR/iridium"                       # extracted release archive
elif [[ -z "$BINARY" && -z "$VERSION" && -x "$SELF_DIR/../iridium" && -f "$SELF_DIR/../go.mod" ]]; then
  BINARY="$SELF_DIR/../iridium"                    # repo checkout after 'make build'
fi
if [[ -z "$BINARY" ]]; then
  command -v curl >/dev/null && command -v openssl >/dev/null || { say "installing curl and openssl"; apt-get update -qq && apt-get install -y -qq curl ca-certificates openssl; }
  [[ -n "$VERSION" ]] || VERSION="$(latest_release)"
  BINARY="$(fetch_release "$VERSION" "$TMP")"
  SELF_DIR="$(dirname "$BINARY")"
fi
[[ -x "$BINARY" ]] || die "binary $BINARY not found or not executable"
"$BINARY" version >/dev/null || die "$BINARY does not run on this machine"
NEW_VERSION="$("$BINARY" version | awk '{print $2}')"

# --- 3. user and directories ----------------------------------------------------------
if ! id iridium >/dev/null 2>&1; then
  say "creating system user iridium"
  adduser --system --group --home "$DATA" --no-create-home --shell /usr/sbin/nologin --quiet iridium 2>/dev/null \
    || useradd --system --user-group --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin iridium
fi
install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/releases"
install -d -m 0750 -o root -g iridium "$ETC"
install -d -m 0700 -o root -g root "$CREDS"
install -d -m 0700 -o iridium -g iridium "$DATA" "$BACKUPS"

# --- 4. install the release -------------------------------------------------------------
if [[ -L "$PREFIX/current" ]]; then
  CUR_VERSION="$(basename "$(readlink -f "$PREFIX/current")")"
  if [[ "$CUR_VERSION" != "$NEW_VERSION" && $FORCE -eq 0 ]]; then
    die "iridium $CUR_VERSION is installed; use $PREFIX/update.sh to change versions (backup, migration and rollback included)"
  fi
fi
REL="$PREFIX/releases/$NEW_VERSION"
if [[ ! -x "$REL/iridium" ]] || ! cmp -s "$BINARY" "$REL/iridium"; then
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

# --- 5. app key as an encrypted systemd credential ------------------------------------
if [[ ! -f "$CREDS/iridium-app-key.cred" && ! -f "$CREDS/iridium-app-key" ]]; then
  say "generating the app key (systemd credential)"
  if ! "$REL/iridium" gen-app-key | systemd-creds encrypt --name=iridium-app-key - "$CREDS/iridium-app-key.cred" 2>"$TMP/creds.err"; then
    rm -f "$CREDS/iridium-app-key.cred"
    warn "systemd-creds encrypt failed ($(head -n1 "$TMP/creds.err")); storing the app key as a root-only file instead"
    "$REL/iridium" gen-app-key --output "$CREDS/iridium-app-key"
  fi
else
  say "keeping existing app key"
fi
chmod 0600 "$CREDS"/iridium-app-key* 2>/dev/null || true
if [[ -f "$CREDS/iridium-app-key.cred" ]]; then APPKEY_FILE="$CREDS/iridium-app-key.cred"; else APPKEY_FILE="$CREDS/iridium-app-key"; fi

# --- 6. configuration (never overwritten) ----------------------------------------------------
if [[ ! -f "$ETC/iridium.toml" ]]; then
  if [[ -z "$PKI_HOST" ]]; then
    PKI_HOST="$(hostname -f 2>/dev/null || hostname)"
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

# --- 7. systemd unit ----------------------------------------------------------------------------------
UNIT_SRC=""
for u in "$SELF_DIR/iridium.service" "$SELF_DIR/deploy/systemd/iridium.service" "$SELF_DIR/../deploy/systemd/iridium.service"; do
  [[ -f "$u" ]] && UNIT_SRC="$u" && break
done
[[ -n "$UNIT_SRC" ]] || die "iridium.service not found next to the installer"
# Plain key file fallback (e.g. containers without credential encryption).
if [[ "$APPKEY_FILE" == *.cred ]]; then
  cp "$UNIT_SRC" "$TMP/iridium.service"
else
  sed "s#^LoadCredentialEncrypted=iridium-app-key:.*#LoadCredential=iridium-app-key:$APPKEY_FILE#" "$UNIT_SRC" > "$TMP/iridium.service"
fi
if ! cmp -s "$TMP/iridium.service" "$UNIT"; then
  say "installing $UNIT (local changes belong in $UNIT.d/*.conf)"
  install -m 0644 "$TMP/iridium.service" "$UNIT"
fi
systemctl daemon-reload

# Containers without nesting cannot create the mount namespaces of the
# hardened unit ("226/NAMESPACE"). Test it and relax the sandbox if needed.
DROPIN_DIR=/etc/systemd/system/iridium.service.d
CONTAINER="$(systemd-detect-virt --container 2>/dev/null || true)"
if command -v systemd-run >/dev/null && [[ -n "$CONTAINER" && "$CONTAINER" != "none" ]]; then
  if ! systemd-run --quiet --wait --collect -p PrivateTmp=yes -p ProtectSystem=strict -p ProtectHome=yes \
       -p PrivateDevices=yes -p ProtectKernelTunables=yes /bin/true >/dev/null 2>&1; then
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

# --- 8. initialise ------------------------------------------------------------------------------------------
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

# --- 9. start ---------------------------------------------------------------------------------------------------
if [[ $START -eq 1 ]]; then
  systemctl enable --quiet iridium
  systemctl restart iridium
  for _ in $(seq 1 20); do systemctl is-active --quiet iridium && break; sleep 0.5; done
  systemctl is-active --quiet iridium || { journalctl -u iridium -n 30 --no-pager; die "the service did not start"; }
fi

ADMIN_URL="$(sed -n 's/^admin_base_url *= *"\(.*\)"/\1/p' "$ETC/iridium.toml")"
HOST="$(sed -n 's/^pki_host *= *"\(.*\)"/\1/p' "$ETC/iridium.toml")"
PORT="$(sed -n 's/^admin_listen *= *"[^:]*:\([0-9]*\)".*/\1/p' "$ETC/iridium.toml")"
[[ -n "$ADMIN_URL" ]] || ADMIN_URL="https://$HOST:${PORT:-8443}"
cat <<EOF

Iridium $NEW_VERSION is installed.
  Web UI:        $ADMIN_URL  (unseal after every restart unless auto-unseal is enabled)
  Configuration: $ETC/iridium.toml
  Data:          $DATA   Backups: $BACKUPS (daily)
  Logs:          journalctl -u iridium -f
  Health check:  sudo iridium doctor
  Updates:       sudo $PREFIX/update.sh
EOF
