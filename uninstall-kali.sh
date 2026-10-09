#!/usr/bin/env bash
set -euo pipefail

echo "NETSECOPS Security uninstaller"
echo "The application and services will be removed."
echo "audit reports, scan profiles, failure logs, metrics, and Mesh identity are preserved."
printf "Continue? [y/N] "
read -r answer
case "${answer}" in
    y|Y|yes|YES) ;;
    *) echo "Uninstall cancelled."; exit 0 ;;
esac

systemctl --user disable --now netsecops-mesh.service 2>/dev/null || true
sudo systemctl disable --now netsecops.service 2>/dev/null || true
sudo apt remove -y netsecops

echo "netsecops removed."
echo "Preserved user configuration: ${HOME}/.config/netsecops"
echo "Preserved reports remain in the NETSECOPS_DATA_DIR used during scanning."
