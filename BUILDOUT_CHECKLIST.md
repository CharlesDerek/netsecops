# Durable background scanner buildout

This checklist translates `buildout.md` into implementation-sized chunks. Items are
checked only after code and proportional automated tests are complete.

## Repository assessment

- [x] Identify entry points and menus (`src/main.rs`, `src/field.rs`, `src/workflow.rs`).
- [x] Identify Nmap ownership (foreground UI in `scan` and `workflow::run_scan`).
- [x] Identify output handling (foreground `Command::output` and Nmap `-oA` files).
- [x] Identify persistence (atomic/JSON workflow records; no durable job database).
- [x] Identify runtime/error/config patterns (Tokio, `anyhow`, JSON settings).
- [x] Map the target architecture and record conflicts/assumptions below.

### Architecture map

| Target component | Planned Rust module/process | Existing code to migrate |
| --- | --- | --- |
| Controller/UI | `main` plus a daemon client | Interactive menus in `main`, `field`, `workflow` |
| Scan daemon | `netsecops daemon` | New long-lived process |
| Worker engine | daemon-owned worker module | Direct Nmap calls in `main` and `workflow` |
| Persistent state | SQLite repository | JSON scan/workflow records |
| Local IPC | Unix socket protocol/client/server | New |
| Terminal/session | daemon-owned output hub and optional PTY | Foreground stdout and `Command::output` |

The current UI owns its child processes, so UI-close durability cannot be added
safely until daemon, persistence, and IPC foundations exist. Existing confirmation
gates, loopback defaults, explicit remote authorization, and argument-array process
launching remain mandatory during migration.

## Chunk 1 — durable job/state model

- [x] Add schema-versioned serializable job, task, process, retry, network, output,
  cancellation, pause, inhibitor, and export records.
- [x] Represent every required top-level scan state and failure category.
- [x] Define terminal/nonterminal states and validated state transitions.
- [x] Prevent a stage checkpoint until process success/accepted partial output,
  parse validation, and result commit are all recorded.
- [x] Track worker/Nmap identity beyond PID (start time, executable, process group,
  command hash, worker token).
- [x] Add unit tests for valid/invalid transitions and checkpoint invariants.

## Chunk 2 — transactional SQLite persistence

- [x] Add SQLite schema, WAL mode, foreign keys, migrations, and busy handling.
- [x] Store job transitions and stage results/checkpoints in one transaction.
- [x] Add repositories for jobs, tasks, attempts, processes, results, and audit events.
- [x] Recover schema-versioned records and preserve prior data through migrations.
- [x] Test rollback atomicity, restart recovery, and completed-task deduplication.

## Chunk 3 — daemon and local IPC

- [x] Add a long-lived daemon command with graceful shutdown and bounded channels.
- [x] Add a versioned, validated Unix-socket request/response protocol (streaming
  events are added with attachable output in chunk 5).
- [x] Secure the socket with owner permissions and peer-credential authorization.
- [x] Add create/list/status/pause/resume/cancel/retry/shutdown commands.
- [x] Reconstruct controller state after reconnect and warn before stopping active jobs.

## Chunk 4 — worker/process management and recovery

- [x] Build structured scan profiles and validated Nmap argument arrays.
- [x] Split authorized CIDRs into bounded tasks, including non-octet prefixes.
- [x] Launch each task in a process group and continuously consume output.
- [x] Add timeouts and graceful-then-forced whole-group cancellation.
- [x] Validate process identity on recovery and restart only incomplete tasks.
- [x] Parse/validate stable Nmap XML before committing completion.

## Chunk 5 — persistent attachable output

- [x] Add bounded per-job ring buffers and rotating persistent logs.
- [x] Add replay-then-live attach streams with one writer and read-only viewers.
- [x] Use a daemon-owned persistent session abstraction; current Nmap tasks do not
  require a PTY, so no unnecessary PTY or child stdin is exposed.
- [x] Document/pass only supported keys and make `Ctrl+]` detach view-only.
- [x] Prove detached streams cannot block or signal workers.

## Chunk 6 — pause, retry, network, and power behavior

- [x] Implement safe pause/resume/cancel checkpoints.
- [x] Add classified bounded retries with exponential backoff and jitter.
- [x] Observe interface/source IP/route changes and require reauthorization.
- [x] Add sleep diagnostics and active-job systemd-logind inhibitor management.
- [x] Detect/log suspend-resume and expose inhibitor state in status.

## Chunk 7 — systemd, UI migration, logging, and export

- [x] Add hardened systemd unit, runtime directories, capabilities guidance, and packaging.
- [x] Migrate one-off/background scan menus to daemon-backed job operations and
  attach/detach controls (the legacy three-copy location evidence workflow remains
  separately available until its output format is migrated).
- [x] Add structured daemon/per-job/audit logs, rotation, retention, and disk checks.
- [x] Add summarized progress and durable partial/final result export.
- [x] Preserve all explicit authorization and depth/scope expansion confirmations.

## Chunk 8 — integration tests and documentation

- [x] Map all 25 scenarios listed in `buildout.md` and automate every scenario that
  can be faithfully exercised without physical Kali power/session/network hardware.
- [x] Run formatting, unit/integration tests, Clippy with warnings denied, and release build.
- [x] Document schema, state machine, IPC, configuration, recovery, terminal controls,
  systemd lifecycle, known limits, and operational commands.
- [ ] Perform the physical lock/display-off/lid/network-change checks that cannot be
  faithfully simulated, recording the environment and results.
