SHELL := /bin/sh

BINARY := netsecops
WINDOWS_TARGET := x86_64-pc-windows-gnu

.DEFAULT_GOAL := help

.PHONY: help cli-help man dev-menu menu run run-menu run-release run-release-menu self-test dry-run \
	dev dev-release fmt check test clippy validate ci-local build-debug build-release build \
	deb package-kali install-kali-local uninstall-kali-local windows-check build-windows \
	build-windows-cli build-windows-desktop package-windows release-linux release-windows \
	release-all checksums artifacts doctor clean clean-all docker-up docker-down \
	test-build-interface

help:
	@printf '%s\n' \
		'netsecops developer interface' \
		'Usage: make TARGET' \
		'' \
		'Start here:' \
		'  make dev-menu        Interactive build/run menu; no package is built by default' \
		'  make run-menu        Test the Rust UI directly through Cargo as the current user' \
		'  make dev             Fast edit/compile/test feedback with incremental builds' \
		'  make check           Full pre-commit Rust validation' \
		'  make package-kali    Validated, installable Debian package in dist/' \
		'  make release-all     Linux package plus every required supported Windows artifact' \
		'' \
		'Local development:' \
		'  run                 Run the application locally (existing menu behavior)' \
		'  run-menu            Run the interactive application menu in debug mode' \
		'  run-release         Run the application locally in release mode' \
		'  run-release-menu    Run the interactive application menu in release mode' \
		'  self-test           Run the application prerequisite self-test' \
		'  dry-run             Run the guided workflow without starting Nmap' \
		'  dev                 Fast format, compile, and unit-test feedback' \
		'  dev-release         Build an optimized native binary (no installer)' \
		'' \
		'Validation:' \
		'  fmt                 Check Rust formatting' \
		'  check               Run full validation (format, check, tests, clippy)' \
		'  test                Run Rust tests' \
		'  clippy              Lint all targets with warnings denied' \
		'  validate            Alias for the full check pipeline' \
		'  ci-local            Run locally reproducible CI and package checks' \
		'  test-build-interface Validate Make target/script wiring' \
		'' \
		'Native builds:' \
		'  build-debug         Build target/debug/netsecops' \
		'  build-release       Build target/release/netsecops' \
		'  build               Existing release/native build behavior' \
		'' \
		'Kali/Linux packaging:' \
		'  package-kali        Validate and build the versioned Debian package' \
		'  deb                 Existing alias for package-kali' \
		'  install-kali-local  Build and install the new package using sudo' \
		'  uninstall-kali-local Run the preserving Kali uninstaller' \
		'' \
		'Windows:' \
		'  build-windows       Build the supported Windows CLI target' \
		'  build-windows-cli   Cross-build the Windows GNU CLI executable' \
		'  windows-check       Existing Windows GNU compile check' \
		'  build-windows-desktop Explain unavailable desktop-app support' \
		'  package-windows     Archive an already-built Windows CLI' \
		'' \
		'Release:' \
		'  release-linux       Validate and build native/Kali artifacts' \
		'  release-windows     Build and archive the supported Windows CLI' \
		'  release-all         Build every required supported artifact' \
		'  checksums           Generate SHA-256 sums for current release files' \
		'  artifacts           Print only artifact paths that currently exist' \
		'' \
		'Utilities:' \
		'  doctor              Report required and optional build tools' \
		'  clean               Remove current generated package/release files' \
		'  clean-all           Also remove Cargo output (explicit only)' \
		'  dev-menu            Open the interactive developer/build menu' \
		'  help                Show this target list' \
		'  cli-help            Show the application command reference' \
		'  man                 Display the source-tree manual page' \
		'  docker-up/down      Start or stop the existing Compose server'
	@printf '%s\n' \
		'' \
		'Artifact and data boundaries:' \
		'  target/debug/                         Cargo debug output' \
		'  target/release/                       Cargo native release output' \
		'  target/x86_64-pc-windows-gnu/         Windows GNU cross-build output' \
		'  dist/                                 Installable packages and checksums' \
		'  $$HOME/NetSecOps-Audits              network audit evidence; never touched by build cleanup' \
		'' \
		'Important behavior:' \
		'  - Normal local menus do not use sudo. Scan privilege is requested only when needed.' \
		'  - "make build" retains its existing native release-build meaning.' \
		'  - "make clean" preserves Cargo output; "make clean-all" removes it explicitly.' \
		'  - Windows desktop/installer output is unsupported because no desktop project exists.' \
		'  - Use "make artifacts" to list real files; missing outputs are never reported as built.' \
		'' \
		'Application reference:' \
		'  make cli-help' \
		'  cargo run -- --help' \
		'  cargo run -- COMMAND --help' \
		'  make man'

cli-help:
	cargo run -- --help

man:
	@set -eu; \
	if command -v man >/dev/null 2>&1; then \
		man ./docs/netsecops.1; \
	else \
		printf '%s\n' 'man is not installed; manual source follows:'; \
		sed -n '1,260p' docs/netsecops.1; \
	fi

dev-menu:
	@./scripts/dev-menu.sh

menu: dev-menu

run:
	cargo run -- menu

run-menu:
	cargo run -- menu

run-release:
	cargo run --release --

run-release-menu:
	cargo run --release -- menu

self-test:
	cargo run -- self-test

dry-run:
	cargo run -- workflow dry-run

dev:
	cargo fmt --check
	cargo check
	cargo test --bins
	@printf '%s\n' 'Fast developer check passed. Run "make run-menu" to test the UI.'

dev-release: build-release

fmt:
	cargo fmt --check

test:
	cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

check validate:
	cargo fmt --check
	cargo check
	cargo test
	cargo clippy --all-targets -- -D warnings

ci-local: check test-build-interface
	./build-deb.sh --validate-only
	cargo build --release --locked

build-debug:
	cargo build
	@printf '%s\n' 'Native debug binary: target/debug/$(BINARY)'

build-release:
	cargo build --release
	@printf '%s\n' 'Native release binary: target/release/$(BINARY)'

build: build-release

package-kali:
	$(MAKE) check
	./build-deb.sh

deb: package-kali

install-kali-local: package-kali
	@set -eu; \
	version="$$(./scripts/package-version.sh)"; \
	package="dist/$(BINARY)_$${version}_amd64.deb"; \
	test -f "$$package" || { printf '%s\n' "Package was not created: $$package" >&2; exit 1; }; \
	printf '%s\n' "Installing $$package with sudo; normal sudo confirmation follows."; \
	sudo apt install "./$$package"

uninstall-kali-local:
	@printf '%s\n' 'The uninstaller invokes sudo and preserves reports and configuration.'
	./uninstall-kali.sh

windows-check:
	./scripts/build-windows.sh check

build-windows-cli:
	./scripts/build-windows.sh build

build-windows: build-windows-cli

build-windows-desktop:
	@printf '%s\n' 'No Windows desktop crate or installer exists in this repository.' >&2
	@printf '%s\n' 'Only the Windows CLI GNU target is currently defined.' >&2
	@exit 2

package-windows:
	./scripts/build-windows.sh package

release-linux:
	$(MAKE) package-kali
	$(MAKE) checksums
	$(MAKE) artifacts

release-windows:
	$(MAKE) build-windows
	$(MAKE) package-windows
	$(MAKE) checksums
	$(MAKE) artifacts

release-all:
	$(MAKE) package-kali
	$(MAKE) build-windows
	$(MAKE) package-windows
	$(MAKE) checksums
	$(MAKE) artifacts

checksums:
	./scripts/checksums.sh

artifacts:
	./scripts/artifacts.sh

doctor:
	./scripts/doctor.sh

test-build-interface:
	./scripts/test-build-interface.sh

clean:
	./scripts/clean.sh

clean-all: clean
	cargo clean

docker-up:
	docker compose up --build -d server

docker-down:
	docker compose down
