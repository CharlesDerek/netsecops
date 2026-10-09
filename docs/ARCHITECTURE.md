# Durable scanner architecture

## Components and ownership

- **Controller/UI** — `main.rs` renders menus and sends versioned commands. It never
  owns a durable worker.
- **Daemon** — `daemon.rs` owns scheduling, recovery, task state, cancellation
  senders, concurrency permits, terminal sessions, and sleep inhibition.
- **Worker** — `worker.rs` launches Nmap directly, creates a process group, drains
  both output pipes, enforces timeouts, validates XML, and returns structured results.
- **State store** — `storage.rs` owns SQLite. WAL, foreign keys, full synchronous
  commits, busy timeout, and schema migrations are enabled at open.
- **IPC** — `ipc.rs` uses newline-delimited JSON on a Unix socket. Filesystem mode
  and peer UID/GID authorize clients.
- **Terminal session** — `terminal.rs` owns bounded replay, live broadcasts,
  writer leases, and rotating logs. It does not own or signal Nmap.

## Database schema

SQLite `user_version=1` contains:

| Table | Purpose and important constraints |
| --- | --- |
| `jobs` | Current schema-versioned job document and indexed top-level state |
| `tasks` | Durable bounded work units; indexed by job and state |
| `job_transitions` | Append-only state, timestamp, actor UID, and reason |
| `attempts` | One document per task attempt; unique `(task_id, attempt)` |
| `processes` | Worker/Nmap identity; unique `(job_id, task_id, role)` |
| `results` | Parsed stage result; unique `(task_id, stage)` |
| `audit_events` | Scope/control/power/system actions with optional actor UID |

Foreign keys cascade job deletion into task data. A successful task checkpoint,
its job document, task document, and parsed result are committed in one transaction.
A task is complete only when process success or accepted partial output, XML
validation, result commit, and checkpoint time are all present.

## State machine

Normal execution is:

```text
Created -> ValidatingScope -> Queued -> ScanningPorts
        -> ProcessingResults -> Completed | CompletedWithErrors
```

Discovery/service/check/export stages are represented by their dedicated states and
may be inserted by richer profiles. Any nonterminal execution state may enter
`Paused`, `WaitingForNetwork`, `RetryScheduled`, `Interrupted`, or `Failed` through
validated transitions. Recovery uses:

```text
Interrupted | RetryScheduled -> Recovering -> last incomplete stage
```

`Cancelled`, `Completed`, and `Failed` are terminal except that explicit manual
retry permits `Failed` or `CompletedWithErrors` to enter `RetryScheduled`.
Completed task checkpoints are never scheduled again.

## Crash and process recovery

The configured policy is `restart_incomplete_task`. On daemon startup:

1. Nonterminal jobs are loaded from SQLite.
2. Completed checkpoints are retained.
3. Recorded Nmap identity is checked against PID, process group, start time,
   executable, command-line hash, and daemon token from `/proc`.
4. A matching orphan group is terminated; a mismatching PID is left untouched.
5. Only incomplete tasks are marked interrupted and rescheduled.

The systemd unit also uses `KillMode=control-group`, limiting orphan risk during
managed stops. Forced IPC shutdown requests cancellation and waits up to 30 seconds.

## IPC protocol

Protocol version 1 is newline-delimited JSON, limited to 1 MiB per message. Requests
contain `protocol_version` and a tagged `command`. Supported commands are:

```text
ping, diagnostics, create_job, start_job, list_jobs, get_job, get_progress,
export_job, pause_job, resume_job, cancel_job, retry_job, attach_terminal,
shutdown
```

Responses are tagged as `ok`, `pong`, `diagnostics`, `job`, `jobs`, `progress`,
`exported`, `terminal_attached`, `terminal_line`, or `error`. Errors carry a stable
category such as `invalid_request`, `incompatible_protocol`, `unauthorized`,
`not_found`, `invalid_state`, `storage`, or `shutting_down`.

Terminal attachment changes the connection into a replay/live stream. Closing it or
sending the detach byte releases only the viewer/writer lease. The protocol exposes
no arbitrary child-input or arbitrary-Nmap-argument message.

The socket is mode `0660`. The daemon accepts root, its own UID, or the socket group
after verifying Linux peer credentials. The packaged group is `netsecops`.

## Scope and concurrency

Every original scope and normalized scope is persisted. IPv4 networks broader than
`/24` are split into contained `/24` work units, including non-octet boundaries.
At most 65,536 work units are generated. Generated networks are checked against an
original authorization range. Loopback is the default; remote scope needs
`allow_remote` and start needs a second immediate authorization.

Global execution is limited to four Nmap workers. Profile limits are discovery 4,
standard 2, deep TCP 1, and Cisco management 1. Limits are reacquired after recovery.

## Output

Each task has Nmap XML and normal output, structured JSONL events, and a human
terminal log. Terminal memory and subscriber queues are bounded. A detached or slow
viewer cannot block pipe draining. `Ctrl+]` only drops the IPC view; no input is
forwarded to Nmap.
