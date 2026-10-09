#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=$("$project_dir/scripts/package-version.sh")

# This list is deliberately confined to current-version generated release files.
# It never references report, configuration, credential, state, or runtime paths.
rm -f -- \
    "$project_dir/dist/netsecops_${version}_amd64.deb" \
    "$project_dir/dist/netsecops_${version}_windows-x86_64.zip" \
    "$project_dir/dist/SHA256SUMS"
printf '%s\n' 'Removed current generated package/release files; Cargo output and network audit evidence were preserved.'
