#!/bin/sh
set -eu

missing_required=0

required() {
    label=$1
    command_name=$2
    if command -v "$command_name" >/dev/null 2>&1; then
        version=$("$command_name" --version 2>/dev/null | sed -n '1p' || true)
        printf '  [required] %-18s %s\n' "$label" "${version:-installed}"
    else
        printf '  [MISSING]  %-18s baseline development is unavailable\n' "$label"
        missing_required=1
    fi
}

optional() {
    label=$1
    command_name=$2
    feature=$3
    if command -v "$command_name" >/dev/null 2>&1; then
        version=$("$command_name" --version 2>/dev/null | sed -n '1p' || true)
        printf '  [optional] %-18s %s\n' "$label" "${version:-installed}"
    else
        printf '  [optional] %-18s missing; %s unavailable\n' "$label" "$feature"
    fi
}

printf '%s\n' 'Baseline developer tools:'
required rustc rustc
required cargo cargo
required make make
required Git git

printf '%s\n' '' 'Rust toolchain management:'
optional rustup rustup 'target inspection and Windows cross-build setup'
if command -v rustup >/dev/null 2>&1; then
    printf '%s\n' '  Installed Rust targets:'
    rustup target list --installed | sed 's/^/    /'
    if rustup target list --installed | grep -qx 'x86_64-pc-windows-gnu'; then
        printf '%s\n' '  [optional] Windows GNU target  installed'
    else
        printf '%s\n' '  [optional] Windows GNU target  missing; Windows CLI cross-build unavailable'
        printf '%s\n' '             install with: rustup target add x86_64-pc-windows-gnu'
    fi
fi

printf '%s\n' '' 'Runtime and optional development tools:'
optional Nmap nmap 'actual network scans'
optional Zenmap zenmap 'graphical Nmap inspection'
optional dpkg-deb dpkg-deb 'Kali Debian package generation'
optional Docker docker 'Compose review server'
if command -v docker >/dev/null 2>&1; then
    if docker compose version >/dev/null 2>&1; then
        printf '%s\n' '  [optional] Docker Compose     installed'
    else
        printf '%s\n' '  [optional] Docker Compose     missing; Compose server unavailable'
    fi
fi
optional MinGW x86_64-w64-mingw32-gcc 'Windows GNU CLI cross-build'
optional zip zip 'Windows CLI archive generation'
optional systemctl systemctl 'systemd service management'

if [ "$missing_required" -ne 0 ]; then
    printf '%s\n' '' 'Baseline requirements are missing.' >&2
    exit 1
fi
printf '%s\n' '' 'Baseline local Cargo development is available.'
