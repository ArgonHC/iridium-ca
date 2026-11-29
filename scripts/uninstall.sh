#!/usr/bin/env bash
# Removes the Iridium service and binaries. Data, configuration, keys and
# backups are kept unless --purge is given.
#
#   sudo /opt/iridium/uninstall.sh            # keep data + backups
#   sudo /opt/iridium/uninstall.sh --purge    # also delete data, config and keys (asks first)
set -euo pipefail

PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

systemctl disable --now iridium 2>/dev/null || true
rm -f /etc/systemd/system/iridium.service
rm -rf /etc/systemd/system/iridium.service.d
systemctl daemon-reload
rm -f /usr/local/bin/iridium
rm -rf /opt/iridium
echo "service and binaries removed"

if [[ $PURGE -eq 1 ]]; then
  echo "This deletes /var/lib/iridium (all CA keys and certificates) and /etc/iridium."
  echo "Backups in /var/backups/iridium are kept; delete them yourself if wanted."
  read -r -p "Type 'delete my CA' to continue: " a
  [[ "$a" == "delete my CA" ]] || { echo "aborted; data kept"; exit 1; }
  rm -rf /var/lib/iridium /etc/iridium
  userdel iridium 2>/dev/null || true
  echo "data and configuration deleted"
else
  echo "kept: /etc/iridium, /var/lib/iridium, /var/backups/iridium (reinstall with install.sh to continue)"
fi
