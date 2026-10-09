#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"

make help >/dev/null
make -n run-menu | grep -F 'cargo run -- menu' >/dev/null
make -n self-test | grep -F 'cargo run -- self-test' >/dev/null
make -n dry-run | grep -F 'cargo run -- workflow dry-run' >/dev/null
make -n build-debug | grep -F 'cargo build' >/dev/null
make -n build-release | grep -F 'cargo build --release' >/dev/null
grep -F 'scripts/package-version.sh' build-deb.sh >/dev/null
grep -F 'make run-menu' scripts/dev-menu.sh >/dev/null
grep -F 'make package-kali' scripts/dev-menu.sh >/dev/null
grep -F 'make build-windows' scripts/dev-menu.sh >/dev/null
grep -F 'make release-all' scripts/dev-menu.sh >/dev/null

if grep -F 'NetSecOps-Audits' scripts/clean.sh >/dev/null; then
    printf '%s\n' 'Cleanup implementation must not reference the network audit evidence directory.' >&2
    exit 1
fi

temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT HUP INT TERM
mkdir -p "$temporary/project with spaces/scripts"
cp Cargo.toml "$temporary/project with spaces/Cargo.toml"
cp scripts/package-version.sh "$temporary/project with spaces/scripts/package-version.sh"
chmod +x "$temporary/project with spaces/scripts/package-version.sh"
test "$("$temporary/project with spaces/scripts/package-version.sh")" = "$("./scripts/package-version.sh")"

printf '%s\n' 'Build-interface wiring checks passed.'
