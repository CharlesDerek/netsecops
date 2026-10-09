#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
target=x86_64-pc-windows-gnu
binary="$project_dir/target/$target/release/netsecops.exe"
dist_dir="$project_dir/dist"

need_build_tools() {
    command -v rustup >/dev/null 2>&1 || {
        printf '%s\n' 'rustup is required to inspect/install the Windows Rust target.' >&2
        exit 1
    }
    rustup target list --installed | grep -qx "$target" || {
        printf '%s\n' "Missing Rust target: $target" >&2
        printf '%s\n' "Install it with: rustup target add $target" >&2
        exit 1
    }
    command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 || {
        printf '%s\n' 'Missing MinGW cross-compiler: x86_64-w64-mingw32-gcc' >&2
        printf '%s\n' 'On Kali/Debian install the appropriate mingw-w64 toolchain.' >&2
        exit 1
    }
}

cd "$project_dir"
case "${1:-}" in
    check)
        need_build_tools
        cargo check --locked --target "$target"
        ;;
    build)
        need_build_tools
        cargo build --release --locked --target "$target"
        test -f "$binary" || {
            printf '%s\n' "Windows CLI build completed without expected output: $binary" >&2
            exit 1
        }
        printf '%s\n' "Windows CLI: $binary"
        ;;
    package)
        test -f "$binary" || {
            printf '%s\n' "Windows CLI does not exist: $binary" >&2
            printf '%s\n' 'Run: make build-windows-cli' >&2
            exit 1
        }
        version=$("$project_dir/scripts/package-version.sh")
        archive="$dist_dir/netsecops_${version}_windows-x86_64.zip"
        command -v zip >/dev/null 2>&1 || {
            printf '%s\n' 'zip is required to package the Windows CLI.' >&2
            exit 1
        }
        mkdir -p "$dist_dir"
        temporary=$(mktemp -d)
        trap 'rm -rf -- "$temporary"' EXIT HUP INT TERM
        cp "$binary" "$temporary/netsecops.exe"
        (cd "$temporary" && zip -q "$archive" netsecops.exe)
        printf '%s\n' "Windows CLI archive: $archive"
        ;;
    *)
        printf '%s\n' 'Usage: build-windows.sh check|build|package' >&2
        exit 2
        ;;
esac
