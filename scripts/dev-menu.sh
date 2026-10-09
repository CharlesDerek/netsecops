#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"

while :; do
    printf '%s\n' \
        '' \
        'netsecops developer/build menu' \
        ' 1. Run application locally (debug)' \
        ' 2. Run interactive application menu (debug)' \
        ' 3. Run application locally (release)' \
        ' 4. Run application self-test' \
        ' 5. Run workflow dry-run (no scan)' \
        ' 6. Fast developer check' \
        ' 7. Full validation' \
        ' 8. Compile native debug binary' \
        ' 9. Compile native release binary' \
        '10. Build installable Kali Debian package' \
        '11. Cross-build supported Windows CLI' \
        '12. Build all supported release artifacts' \
        '13. Run locally reproducible CI pipeline' \
        '14. Clean generated package/release files' \
        '15. Show artifacts that currently exist' \
        '16. Show available Make targets' \
        '17. Exit'
    printf 'Selection: '
    IFS= read -r choice || exit 0
    case "$choice" in
        1) make run ;;
        2) make run-menu ;;
        3) make run-release ;;
        4) make self-test ;;
        5) make dry-run ;;
        6) make dev ;;
        7) make check ;;
        8) make build-debug ;;
        9) make build-release ;;
        10) make package-kali ;;
        11) make build-windows ;;
        12) make release-all ;;
        13) make ci-local ;;
        14) make clean ;;
        15) make artifacts ;;
        16) make help ;;
        17) exit 0 ;;
        *) printf '%s\n' 'Choose a number from 1 through 17.' >&2 ;;
    esac
done
