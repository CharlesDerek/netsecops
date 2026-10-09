# CODEX.md

## Project intent

Maintain `netsecops` as a broad Rust network and endpoint operations suite.
Preserve the original device, printer, Windows field-device, connectivity,
interface, and traceroute hierarchy. Net-Audits is one nested defensive tool,
not the identity or sole purpose of the application. Keep the native compiled
binary as the primary interface; Docker Compose is optional.

## Safety invariants

- Never start an Nmap scan batch without an immediate, explicit operator confirmation that clearly covers its three scans.
- Default scans to loopback. Reject non-loopback targets unless the operator supplies `--allow-remote`.
- Do not add stealth, evasion, credential attacks, exploitation, or unbounded network discovery.
- Bind the Docker-published review server to `127.0.0.1` unless a user explicitly requests and documents a different exposure model.
- Treat the output as readiness evidence, not certification or proof of compliance.
- Pass process arguments without a shell. Do not interpolate targets into shell commands.

## Engineering expectations

- Keep commands usable both interactively (`netsecops menu`) and non-interactively through subcommands.
- Keep long-running dashboard tasks visible in a persistent right-pane session.
  `Ctrl+Alt+X` must detach without stopping the child, and `q` while focused
  must close only that task session without breaking the surrounding TUI.
- Keep audit navigation native to the left-pane hierarchy. Run interactive
  audit prompts and command output in the PTY-backed right pane; do not replace
  the dashboard with the legacy prompt menu.
- Record a review for each external operation, including success, failure detail, and attempts.
- `--retries X` means one initial attempt plus at most X retries.
- Run `cargo fmt`, `cargo test`, and `cargo clippy --all-targets -- -D warnings` before handoff.
- Preserve the confirmation gate in native and Docker scan modes.
- Preserve resumable per-scan state and verify all three `-oA` files are non-empty before calling a scan successful.
- Keep the Kali preset at TCP+UDP connect scanning, T4, two Nmap retries, one-minute host timeout, and ports 0-65535 unless explicitly revised.

## Base build

Use `make build` for the native release binary, `make check` for validation, and `make docker-up` for the localized Compose server. The service provides `GET /health` and `GET /reviews`.

## 2026 field improvement checklist

- [x] Persist a user-editable location checklist, with add/rename/remove and an explicit save confirmation.
- [x] Give every interactive submenu a visible Back option and keep nested menus open after an action.
- [x] Detect Compose v2 (`docker compose`) and v1 (`docker-compose`) instead of passing v2 arguments to an incompatible Docker CLI.
- [x] Detect Docker socket permission failures and retry the selected Compose frontend through `sudo`.
- [x] Let the operator choose and persist the Compose restart policy.
- [x] Add connected-interface discovery and an explicit authorized-network selector. Never scan every connected network automatically.
- [x] Add authenticated mesh discovery and peer health/status views.
- [x] Add a checksummed evidence manifest, authenticated peer endpoints, staged transfer, and atomic file completion.
- [x] Implement deterministic merge rules: preserve all unique evidence and rank overlapping scan sets by valid-file count, byte count, recency, then evidence digest; retain the best three.
- [x] Add conflict/audit logs, atomic interrupted-transfer recovery, and explicit peer revocation controls.
- [x] Replace trusted-link HTTP transfer with certificate-pinned encrypted transport and per-device credentials.
- [x] Add packaged per-user service configuration for explicit automatic startup.
- [ ] Complete an end-to-end test on two physical Kali laptops before enabling unattended synchronization by default.

## 2026 field usability checklist

- [x] Add a numbered Quick Field Workflow for connect, scan, sync, retrieve, and update.
- [x] Default the guided workflow to a stable per-user report directory.
- [x] Detect connected scan networks and mesh interface addresses for selection.
- [x] Automatically enroll identical-build Mesh Mode nodes with an encrypted certificate exchange and no PIN or peer address.
- [x] Export timestamped report archives to detected removable media without device keys or peer credentials.
- [x] Validate in-app Debian updates as `netsecops`, confirm before sudo installation, reload services, and verify the installed version.
- [x] Add named scan profiles with T1-T5 and depth/reliability tradeoff descriptions, active selection, and reset to the T4 default.
- [x] Add successful scan durations plus per-location and overall medians in dd:hh:mm:ss.
- [x] Classify missing/empty scan artifacts and persist a nested failure/recovery tree with exponential backoff and jitter.
- [x] Add a confirmed in-app and standalone Kali uninstaller that stops services and preserves network audit evidence and configuration.

Mesh mode remains opt-in until the unchecked security and data-integrity work is complete. Automatic network scanning must still require the existing explicit scan confirmations.
