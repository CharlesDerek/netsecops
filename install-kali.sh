#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -eq 0 ]]; then
  echo "Run this installer as the intended desktop user; it will use sudo when needed." >&2
  exit 1
fi

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

missing=()
for tool in cargo rustc nmap make gcc; do
  command -v "${tool}" >/dev/null 2>&1 || missing+=("${tool}")
done

if ((${#missing[@]})); then
  echo "Missing tools: ${missing[*]}"
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential cargo rustc nmap
fi

cd "${repo_dir}"
cargo build --release --locked
sudo install -Dm0755 target/release/netsecops /usr/local/bin/netsecops
sudo install -Dm0755 scripts/manual-passive-wireless-survey.sh /usr/local/share/netsecops/manual-passive-wireless-survey.sh
sudo install -Dm0644 packaging/netsecops.service /etc/systemd/system/netsecops.service
sudo install -Dm0644 packaging/netsecops-mesh.service /usr/lib/systemd/user/netsecops-mesh.service
sudo groupadd --system --force netsecops
sudo usermod -aG netsecops "${USER}"
sudo install -d -m0700 /var/lib/netsecops /var/lib/netsecops/results /var/lib/netsecops/exports
sudo install -d -m0700 /var/log/netsecops /run/netsecops
sudo systemctl daemon-reload
sudo systemctl daemon-reload
sudo systemctl enable netsecops.service
sudo systemctl restart netsecops.service
sudo systemctl is-active --quiet netsecops.service

echo "Installed netsecops. Run: netsecops menu"
echo "Background daemon: systemctl status netsecops.service"
echo "Open a new login session before running daemon commands so netsecops group membership is active."
