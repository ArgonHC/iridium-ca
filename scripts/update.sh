#!/usr/bin/env bash
# Iridium updater: backup -> install new release -> migrate -> restart -> health
# check, with automatic rollback if the new version does not come up.
#
#   sudo /opt/iridium/update.sh                    # latest GitHub release
#   sudo /opt/iridium/update.sh --version v0.2.0
#   sudo /opt/iridium/update.sh --binary ./iridium # self-built binary
#   sudo /opt/iridium/update.sh --rollback         # go back to the previous release
set -euo pipefail

REPO="ArgonHC/iridium-ca"
PREFIX=/opt/iridium
ETC=/etc/iridium
CONFIG=$ETC/iridium.toml
UNIT=/etc/systemd/system/iridium.service
KEEP_RELEASES=3

VERSION="" BINARY="" ROLLBACK=0 YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --rollback) ROLLBACK=1; shift ;;
    -y|--yes) YES=1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"
[[ -L "$PREFIX/current" ]] || die "no installation found in $PREFIX (run install.sh first)"
OLD_REL="$(readlink -f "$PREFIX/current")"
OLD_VERSION="$(basename "$OLD_REL")"
case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) die "unsupported architecture" ;; esac

health() {
  local port url
  port="$(sed -n 's/^admin_listen *= *"[^:]*:\([0-9]*\)".*/\1/p' "$CONFIG")"
  url="https://127.0.0.1:${port:-8443}/healthz"
  for _ in $(seq 1 30); do
    if systemctl is-active --quiet iridium && curl -fsk --max-time 2 "$url" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

if [[ $ROLLBACK -eq 1 ]]; then
  PREV="$(readlink -f "$PREFIX/previous" 2>/dev/null || true)"
  [[ -n "$PREV" && -x "$PREV/iridium" && "$PREV" != "$OLD_REL" ]] || die "no previous release recorded in $PREFIX/previous"
  say "rolling back $OLD_VERSION -> $(basename "$PREV")"
  systemctl stop iridium
  ln -sfn "$PREV" "$PREFIX/current"
  # Keep the current data if the old release can read it; restore the
  # pre-update backup only when the schema was migrated forward.
  if ! "$PREV/iridium" --config "$CONFIG" migrate; then
    BACKUP="$(ls -1t /var/backups/iridium/iridium-*-pre-update.tar.gz 2>/dev/null | head -n1 || true)"
    [[ -n "$BACKUP" ]] || die "the data needs a newer release and no pre-update backup exists"
    warn "the data was migrated by $OLD_VERSION; restoring $BACKUP — changes made since then are lost"
    if [[ $YES -eq 0 && -t 0 ]]; then
      read -r -p "Restore the backup? [y/N] " a; [[ "$a" =~ ^[Yy]$ ]] || { ln -sfn "$OLD_REL" "$PREFIX/current"; systemctl start iridium; die "rollback aborted"; }
    fi
    "$PREV/iridium" --config "$CONFIG" backup restore --force "$BACKUP"
  fi
  ln -sfn "$OLD_REL" "$PREFIX/previous"
  systemctl start iridium
  health && say "rolled back to $(basename "$PREV")" || die "service unhealthy after rollback — see journalctl -u iridium"
  exit 0
fi

# --- 1. get the new release -------------------------------------------------------
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
SRC_DIR=""
if [[ -z "$BINARY" ]]; then
  command -v curl >/dev/null || die "curl is required"
  if [[ -z "$VERSION" ]]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
    [[ -n "$VERSION" ]] || die "could not determine the latest release"
  fi
  ARCHIVE="iridium-${VERSION}-linux-${ARCH}.tar.gz"
  say "downloading $ARCHIVE"
  curl -fsSL -o "$TMP/$ARCHIVE" "https://github.com/$REPO/releases/download/$VERSION/$ARCHIVE"
  curl -fsSL -o "$TMP/SHA256SUMS" "https://github.com/$REPO/releases/download/$VERSION/SHA256SUMS"
  (cd "$TMP" && grep " $ARCHIVE\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch"
  tar -xzf "$TMP/$ARCHIVE" -C "$TMP"
  BINARY="$(find "$TMP" -type f -name iridium -perm -u+x | head -n1)"
  SRC_DIR="$(dirname "$BINARY")"
fi
[[ -x "$BINARY" ]] || die "$BINARY is not executable"
NEW_VERSION="$("$BINARY" version | awk '{print $2}')"
if [[ "$NEW_VERSION" == "$OLD_VERSION" ]] && cmp -s "$BINARY" "$OLD_REL/iridium"; then
  say "iridium $OLD_VERSION is already installed"; exit 0
fi
say "updating $OLD_VERSION -> $NEW_VERSION"
if [[ $YES -eq 0 && -t 0 ]]; then
  read -r -p "Continue? The service is stopped for a few seconds. [Y/n] " a
  [[ "${a:-y}" =~ ^[Yy]$ ]] || exit 1
fi

# --- 2. stop + backup (consistent, with the old binary) -----------------------------
WAS_ACTIVE=0; systemctl is-active --quiet iridium && WAS_ACTIVE=1
systemctl stop iridium || true
say "creating pre-update backup"
BACKUP="$("$OLD_REL/iridium" --config "$CONFIG" backup create --reason pre-update)"
say "backup: $BACKUP"

# --- 3. install + migrate ----------------------------------------------------------------
NEW_REL="$PREFIX/releases/$NEW_VERSION"
install -d -m 0755 "$NEW_REL"
install -m 0755 "$BINARY" "$NEW_REL/iridium"
ln -sfn "$NEW_REL" "$PREFIX/current"
if [[ -n "$SRC_DIR" ]]; then
  for s in update.sh uninstall.sh enable-auto-unseal.sh; do [[ -f "$SRC_DIR/$s" ]] && install -m 0755 "$SRC_DIR/$s" "$PREFIX/$s"; done
  if [[ -f "$SRC_DIR/iridium.service" ]]; then
    if [[ -f "$ETC/credentials/iridium-app-key.cred" ]]; then
      cp "$SRC_DIR/iridium.service" "$TMP/unit"
    else
      sed "s#^LoadCredentialEncrypted=iridium-app-key:.*#LoadCredential=iridium-app-key:$ETC/credentials/iridium-app-key#" "$SRC_DIR/iridium.service" > "$TMP/unit"
    fi
    if ! cmp -s "$TMP/unit" "$UNIT"; then say "updating the systemd unit"; install -m 0644 "$TMP/unit" "$UNIT"; fi
  fi
fi
systemctl daemon-reload

rollback() {
  warn "$1 — rolling back to $OLD_VERSION"
  systemctl stop iridium || true
  ln -sfn "$OLD_REL" "$PREFIX/current"
  "$OLD_REL/iridium" --config "$CONFIG" backup restore --force "$BACKUP" || warn "restore failed; data is still in the moved-aside directory"
  [[ "$NEW_REL" != "$OLD_REL" ]] && rm -rf -- "$NEW_REL"
  systemctl start iridium || true
  die "update failed; $OLD_VERSION restored (backup: $BACKUP)"
}

say "applying migrations"
"$NEW_REL/iridium" --config "$CONFIG" migrate || rollback "migration failed"

# --- 4. start + health check -----------------------------------------------------------------
if [[ $WAS_ACTIVE -eq 1 ]]; then
  systemctl start iridium || rollback "service did not start"
  health || rollback "health check failed"
fi

ln -sfn "$OLD_REL" "$PREFIX/previous"

# --- 5. prune old releases (never the current or previous one) --------------------------------------
ls -1dt "$PREFIX"/releases/*/ | sed 's#/$##' | tail -n +$((KEEP_RELEASES + 1)) | while read -r old; do
  [[ "$old" == "$NEW_REL" || "$old" == "$OLD_REL" ]] || rm -rf -- "$old"
done

say "iridium $NEW_VERSION is running. Unseal in the web UI unless auto-unseal is enabled."
say "previous release kept; roll back with: sudo $PREFIX/update.sh --rollback"
