#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dist_dir="${project_dir}/dist"
version="$("${project_dir}/scripts/package-version.sh")"
mkdir -p "${dist_dir}"

mapfile -d '' artifacts < <(
  find "${dist_dir}" -maxdepth 1 -type f \
    \( -name "netsecops_${version}_*.deb" -o -name "netsecops_${version}_windows-*.zip" \) \
    -print0 | sort -z
)
if ((${#artifacts[@]} == 0)); then
  echo "No packaged release artifacts exist; no checksums generated." >&2
  exit 1
fi

temporary="$(mktemp)"
trap 'rm -f -- "${temporary}"' EXIT
for artifact in "${artifacts[@]}"; do
  (
    cd "${dist_dir}"
    sha256sum "${artifact##*/}"
  ) >>"${temporary}"
done
mv -- "${temporary}" "${dist_dir}/SHA256SUMS"
echo "Checksums: ${dist_dir}/SHA256SUMS"
