#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
version="$("${project_dir}/scripts/package-version.sh")"
architecture="amd64"
artifact="${project_dir}/dist/netsecops_${version}_${architecture}.deb"

if [[ "${1:-}" == "--validate-only" ]]; then
  command -v dpkg-deb >/dev/null 2>&1 || {
    echo "dpkg-deb is required to build the Kali package." >&2
    exit 1
  }
  grep -q '^Package: netsecops$' "${project_dir}/packaging/debian/DEBIAN/control"
  grep -q '^Architecture: amd64$' "${project_dir}/packaging/debian/DEBIAN/control"
  grep -q '^\.TH NETSECOPS-SECURITY 1' "${project_dir}/docs/netsecops.1"
  test -x "${project_dir}/scripts/manual-passive-wireless-survey.sh"
  bash -n "${project_dir}/scripts/manual-passive-wireless-survey.sh"
  echo "Debian package inputs are valid for netsecops ${version}."
  exit 0
fi

if (($#)); then
  echo "Usage: $0 [--validate-only]" >&2
  exit 2
fi

command -v dpkg-deb >/dev/null 2>&1 || {
  echo "dpkg-deb is required to build the Kali package." >&2
  exit 1
}
package_root="$(mktemp -d)"
trap 'rm -rf -- "${package_root}"' EXIT

cd "${project_dir}"
cargo build --release --locked

mkdir -p "${package_root}/DEBIAN" \
         "${package_root}/usr/local/bin" \
         "${package_root}/usr/local/share/netsecops" \
         "${package_root}/usr/local/share/doc/netsecops" \
         "${package_root}/usr/local/share/man/man1" \
         "${package_root}/etc/systemd/system" \
         "${package_root}/usr/lib/systemd/user" \
         "${package_root}/var/lib/netsecops/results" \
         "${package_root}/var/lib/netsecops/exports" \
         "${package_root}/var/log/netsecops" \
         "${project_dir}/dist"
find "${package_root}" -type d -exec chmod 0755 {} +

install -m0644 packaging/debian/DEBIAN/control "${package_root}/DEBIAN/control"
sed -i "s/^Version:.*/Version: ${version}/" "${package_root}/DEBIAN/control"
install -m0755 packaging/debian/DEBIAN/postinst "${package_root}/DEBIAN/postinst"
install -m0755 packaging/debian/DEBIAN/prerm "${package_root}/DEBIAN/prerm"
install -m0755 target/release/netsecops "${package_root}/usr/local/bin/netsecops"
install -m0755 uninstall-kali.sh "${package_root}/usr/local/share/netsecops/uninstall-kali.sh"
install -m0755 scripts/manual-passive-wireless-survey.sh "${package_root}/usr/local/share/netsecops/manual-passive-wireless-survey.sh"
install -m0644 packaging/netsecops.service "${package_root}/etc/systemd/system/netsecops.service"
install -m0644 packaging/netsecops-mesh.service "${package_root}/usr/lib/systemd/user/netsecops-mesh.service"
install -m0644 docs/DAEMON.md "${package_root}/usr/local/share/doc/netsecops/DAEMON.md"
gzip -n -9 -c docs/netsecops.1 >"${package_root}/usr/local/share/man/man1/netsecops.1.gz"
chmod 0644 "${package_root}/usr/local/share/man/man1/netsecops.1.gz"

dpkg-deb --root-owner-group --build "${package_root}" "${artifact}"
echo "Single-file installer: ${artifact}"
echo "Install locally with: sudo apt install ./${artifact#"${project_dir}/"}"
