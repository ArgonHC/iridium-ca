#!/usr/bin/env bash
# Enables (or disables) automatic unsealing at boot with a systemd credential.
#
# By default the credential is bound to the TPM2 chip, so a copied disk or
# backup cannot unseal Iridium on another machine. Without a TPM you can bind
# it to the host key with --allow-host-key: then anyone with root on this
# machine (or a copy of its disk) can unseal — weigh that against convenience.
#
#   sudo /opt/iridium/enable-auto-unseal.sh
#   sudo /opt/iridium/enable-auto-unseal.sh --allow-host-key
#   sudo /opt/iridium/enable-auto-unseal.sh --disable
set -euo pipefail

CRED=/etc/iridium/credentials/iridium-unseal.cred
DROPIN_DIR=/etc/systemd/system/iridium.service.d
DROPIN=$DROPIN_DIR/auto-unseal.conf
IR=(/opt/iridium/current/iridium --config /etc/iridium/iridium.toml)

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
if ! command -v systemd-creds >/dev/null; then
  echo "systemd-creds is not available (systemd 250 or newer needed, e.g. Ubuntu 22.04 has 249)." >&2
  echo "Auto-unseal is not supported on this system; unseal in the web UI after each restart." >&2
  exit 1
fi
MODE=tpm2
case "${1:-}" in
  --allow-host-key) MODE=host ;;
  --disable)
    systemctl stop iridium
    rm -f "$DROPIN" "$CRED"
    systemctl daemon-reload
    "${IR[@]}" keyslot list
    echo
    echo "Auto-unseal disabled. Remove the credential slot listed above with:"
    echo "  sudo iridium keyslot remove <ID>"
    systemctl start iridium
    exit 0 ;;
  "") ;;
  *) echo "unknown option $1" >&2; exit 2 ;;
esac

if [[ $MODE == tpm2 ]]; then
  if ! systemd-creds has-tpm2 --quiet; then
    echo "No usable TPM2 found. Re-run with --allow-host-key to bind the credential to this host instead." >&2
    exit 1
  fi
  WITH_KEY=host+tpm2
else
  WITH_KEY=host
  echo "warning: the unseal credential will only be protected by this host's key (root access = unseal)." >&2
fi

systemctl stop iridium
"${IR[@]}" keyslot add-credential --with-key "$WITH_KEY" --output "$CRED"
chmod 0600 "$CRED"
install -d -m 0755 "$DROPIN_DIR"
cat > "$DROPIN" <<EOF
[Service]
LoadCredentialEncrypted=iridium-unseal:$CRED
EOF
systemctl daemon-reload
systemctl start iridium
sleep 2
if journalctl -u iridium -n 50 --no-pager | grep -q "auto-unsealed"; then
  echo "Auto-unseal enabled ($WITH_KEY). Iridium unseals itself at boot."
else
  echo "Credential installed, but no auto-unseal message yet — check: journalctl -u iridium" >&2
fi
