#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
found=0

show_file() {
    if [ -f "$1" ]; then
        printf '%s\n' "$1"
        found=1
    fi
}

show_file "$project_dir/target/debug/netsecops"
show_file "$project_dir/target/release/netsecops"
show_file "$project_dir/target/x86_64-pc-windows-gnu/release/netsecops.exe"

if [ -d "$project_dir/dist" ]; then
    find "$project_dir/dist" -maxdepth 1 -type f \
        \( -name 'netsecops_*.deb' -o -name 'netsecops_*_windows-*.zip' -o -name 'SHA256SUMS' \) \
        -print | sort
    if find "$project_dir/dist" -maxdepth 1 -type f \
        \( -name 'netsecops_*.deb' -o -name 'netsecops_*_windows-*.zip' -o -name 'SHA256SUMS' \) \
        -print -quit | grep -q .; then
        found=1
    fi
fi

if [ "$found" -eq 0 ]; then
    printf '%s\n' 'No build or packaged artifacts currently exist.'
fi
