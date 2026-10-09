Refactor this Kali Linux Rust network-scanning application so scans continue reliably in the background after the user detaches from the built-in terminal, closes the visible interface, locks the screen, or leaves the laptop unattended.

The application must provide a durable background scan engine, an attachable/detachable interactive terminal view, stage-level persistence, failure recovery, and safe process management.

## Primary architecture

Separate the application into these logical components:

1. Controller/UI

   * Displays the main menu.
   * Creates, pauses, resumes, cancels, and monitors scan jobs.
   * Allows the user to attach to or detach from a running job's verbose terminal.
   * Must not directly own the lifetime of the active scan.

2. Background scan daemon

   * Runs independently of the visible UI or terminal.
   * Owns scan jobs, state transitions, subprocesses, retries, and checkpoints.
   * Continues running after the UI exits or the user detaches.
   * Prefer a systemd service or a persistent daemon managed through systemd.
   * Do not depend on an open shell, terminal emulator, SSH session, or desktop session.

3. Worker engine

   * Executes bounded scanning tasks such as one subnet, target batch, or scan phase.
   * Tracks every worker by job ID, task ID, process ID, process group ID, and current stage.
   * Reports structured progress to the daemon.

4. Persistent state layer

   * Prefer SQLite with transactions and WAL mode.
   * A structured atomic state-file implementation is acceptable only if SQLite is unsuitable.
   * State must survive crashes, reboots, UI closure, daemon restarts, Nmap failures, and temporary network loss.

5. Local IPC layer

   * Use a Unix domain socket for communication between the UI and daemon.
   * Do not expose the control interface on a TCP port by default.
   * Restrict socket permissions to root and/or an explicitly configured local group.
   * Authenticate and authorize commands using Unix peer credentials where practical.

6. Attachable terminal/session layer

   * Provide a tmux-like experience inside the application.
   * The user must be able to attach to a running scan's verbose output, interact with supported controls, detach without stopping the scan, and reattach later.
   * The attached terminal is only a view/control interface. It must not own the scan process.

## Required menu behavior

Add menu actions similar to:

* Start new scan
* List active scans
* List paused scans
* List recoverable scans
* Attach to scan terminal
* Detach from scan terminal
* View summarized progress
* Pause scan safely
* Resume scan
* Cancel scan
* Retry failed stage
* Resume incomplete scan
* View logs
* Export results
* Exit UI without stopping scans
* Stop daemon, with an explicit warning if jobs are active

When attached to a running scan terminal, provide clear controls such as:

* `Ctrl+]` or another documented key sequence to detach
* Pause current job
* Resume current job
* Request graceful cancellation
* Switch between verbose output and structured progress
* Show current subnet, host, scan phase, retry count, elapsed time, and estimated remaining work

Detaching must never send SIGHUP, SIGTERM, SIGINT, or another terminating signal to the scan worker.

## Persistent pseudo-terminal design

Implement the attachable terminal using a proper pseudo-terminal or persistent session abstraction.

Acceptable approaches include:

* A Rust PTY implementation using a maintained crate
* A daemon-owned PTY with multiple UI reconnections
* Integration with tmux as an optional backend
* A custom ring-buffered terminal stream with daemon-owned stdin/stdout/stderr

Preferred behavior:

* The daemon owns the PTY master.
* The Nmap process or worker shell uses the PTY slave only when a PTY is genuinely needed.
* Output is continuously copied into:

  * a bounded in-memory ring buffer,
  * a rotating persistent log,
  * and the currently attached UI, when one exists.
* On reattach, replay a configurable amount of recent output before showing live output.
* If no UI is attached, continue consuming output so the child process cannot block on a full pipe.
* Support only one interactive writer by default, while allowing multiple read-only viewers if practical.
* Document exactly which keystrokes or commands are passed to the child process.

Do not simply launch Nmap in a terminal emulator and assume the terminal will remain alive.

## Daemon and systemd integration

Create a systemd unit for the background daemon.

The unit should:

* Start after the network is available.
* Restart automatically after unexpected failure.
* Use an appropriate restart policy such as `Restart=on-failure`.
* Use a bounded restart delay.
* Store runtime data under an appropriate directory such as:

  * `/var/lib/<application-name>/`
  * `/var/log/<application-name>/`
  * `/run/<application-name>/`
* Create directories through systemd where practical.
* Run with the minimum privileges needed.
* Document when root or Linux capabilities are required for Nmap SYN scans.
* Consider using capabilities such as `CAP_NET_RAW` and `CAP_NET_ADMIN` instead of unrestricted root execution, but do not apply capabilities blindly.
* Use filesystem and process hardening settings that do not break Nmap or the required output paths.
* Preserve active job state across daemon restarts.

Provide install, start, status, stop, restart, enable, disable, and uninstall instructions.

## Screen locking, display power, sleep, and hibernation

The scan must continue when:

* the screen is locked,
* the display powers off,
* the desktop session is inactive,
* the UI is closed,
* the user switches virtual terminals,
* or the user detaches from the internal terminal.

Do not assume that screen locking means the machine is sleeping.

The application should detect and clearly warn when system sleep or hibernation could interrupt an active scan.

Add an optional configuration setting:

```toml
prevent_sleep_during_scan = true
```

When enabled, use an appropriate Linux/systemd inhibition mechanism while scans are active, such as a systemd-logind inhibitor lock or `systemd-inhibit`.

Requirements:

* Prevent system sleep and hibernation only while at least one scan requires it.
* Allow the display to turn off.
* Release the inhibitor when all relevant scans complete, pause, fail permanently, or are cancelled.
* Do not permanently modify the user's system power configuration.
* Log acquisition and release of the inhibitor.
* If an inhibitor cannot be acquired, warn the user and continue according to configured policy.
* Display the current sleep-inhibitor state in job status.

Also provide a startup diagnostics check that reports:

* Whether sleep is enabled
* Whether hibernation is enabled
* Whether lid-close behavior may suspend the laptop
* Whether the daemon is running under systemd
* Whether a sleep inhibitor is currently active
* Whether NetworkManager power-saving or interface state could interrupt scanning

Do not automatically alter the user's global power settings unless the user explicitly invokes a separate administrative setup command.

## Scan state machine

Represent each scan as a durable state machine.

Suggested top-level states:

* Created
* ValidatingScope
* Queued
* DiscoveringSubnets
* DiscoveringHosts
* ScanningPorts
* DetectingServices
* RunningApprovedChecks
* ProcessingResults
* ExportingResults
* Paused
* WaitingForNetwork
* RetryScheduled
* Interrupted
* Recovering
* Completed
* CompletedWithErrors
* Failed
* Cancelled

Each state transition must be stored transactionally.

Do not infer completion from the disappearance of a child process alone.

A stage is complete only after:

1. The subprocess exits successfully or produces an explicitly accepted partial result.
2. Required output is parsed and validated.
3. Results are committed to persistent storage.
4. The stage completion checkpoint is committed.

## Stage-level persistence

Persist at minimum:

* Job ID
* Human-readable job name
* Creation time
* Last update time
* Original authorized CIDR scopes
* Normalized CIDR scopes
* Scan profile and timing configuration
* Generated `/24` or other bounded work units
* Current top-level state
* Current stage
* Current task
* Completed tasks
* Pending tasks
* Active tasks
* Failed tasks
* Retry counts
* Retry timestamps
* Worker PID
* Worker process group ID
* Nmap PID
* Command-line arguments
* Nmap executable path and version
* Output file paths
* Parsed live hosts
* Parsed ports and services
* Partial results
* Last known network interface
* Last known source IP
* Gateway information
* Error category
* Last error message
* Cancellation state
* Pause state
* Sleep-inhibitor state
* Export state
* Application version and state-schema version

Persist state after:

* Every completed subnet
* Every completed scan phase
* Every child-process exit
* Every retry decision
* Every pause or resume
* Every meaningful batch of results
* A configurable time interval during long-running stages

Use transactions so the database cannot claim that a stage is complete when its results were not committed.

## Recovery behavior

On daemon startup:

1. Open and validate the state database.
2. Check for jobs in nonterminal states.
3. Check whether recorded worker or Nmap processes still exist.
4. Verify that a PID belongs to the expected executable and job before adopting it.
5. Never trust a PID alone because Linux can reuse process IDs.
6. Use additional identifiers such as:

   * process start time,
   * executable path,
   * process group,
   * command-line hash,
   * daemon-generated worker token.
7. Reconcile persistent state with actual processes and output files.
8. Mark abandoned tasks as Interrupted or Recovering.
9. Resume from the last fully committed checkpoint.
10. Do not repeat completed subnet or host tasks unless the user requests a rescan.

If the daemon crashes while Nmap remains alive, either:

* securely re-adopt the process after validating its identity, or
* terminate the orphaned process group and restart only the incomplete task.

Choose one policy, make it configurable if practical, and document it clearly.

## Child-process management

Launch Nmap directly through Rust process APIs.

Requirements:

* Do not invoke a shell unless shell behavior is explicitly necessary.
* Pass arguments as an argument array, not concatenated command strings.
* Prevent shell injection.
* Redirect or continuously consume stdout and stderr.
* Save normal Nmap output using explicit output formats such as XML and normal text.
* Prefer parsing Nmap XML or another stable machine-readable format instead of scraping terminal text.
* Place each worker in a known process group.
* Track the complete process tree.
* Handle SIGCHLD correctly.
* Do not allow detached or orphaned Nmap processes to accumulate.
* Apply configurable timeouts by stage.
* On cancellation:

  1. send a graceful signal,
  2. wait a configured grace period,
  3. escalate only if necessary,
  4. checkpoint the interruption.
* On daemon shutdown, stop accepting new work and persist active job state.

Do not use `nohup`, shell backgrounding with `&`, or `disown` as the primary persistence architecture. They may be used only for a documented fallback mode.

## Self-healing behavior

Implement bounded, observable self-healing rather than infinite automatic retries.

Classify failures into categories such as:

* TemporaryNetworkFailure
* InterfaceUnavailable
* GatewayUnavailable
* DNSFailure
* PermissionFailure
* NmapMissing
* NmapExecutionFailure
* NmapTimeout
* OutputParseFailure
* CorruptOutput
* DatabaseBusy
* DatabaseCorruption
* DiskFull
* InsufficientDiskSpace
* ProcessUnexpectedlyExited
* DaemonRestarted
* SystemSuspended
* ConfigurationError
* UnauthorizedScope
* PermanentTargetFailure
* UserCancelled

For recoverable failures:

* Save state first.
* Retry only the failed task or stage.
* Use exponential backoff with jitter.
* Set a maximum retry count.
* Avoid retry storms.
* Display the retry reason and next retry time.
* Reset retry counters only after meaningful progress.
* Allow the user to manually retry a permanently failed task.

For nonrecoverable failures:

* Preserve all completed results.
* Mark the job Failed or CompletedWithErrors.
* Provide a clear recovery recommendation.
* Never silently discard the job or restart it from the beginning.

## Network-awareness

Before starting or resuming a task, verify:

* The configured interface exists.
* The interface is up.
* The expected source IP is still assigned.
* The network route to the authorized target exists.
* The current network does not unexpectedly differ from the network recorded when the job started.

If the laptop moves to another location or receives a different network:

* Pause the affected job.
* Do not automatically scan using the new connection.
* Display the detected network change.
* Require an explicit user decision before continuing, unless the new network was preauthorized in the job configuration.

Use NetworkManager D-Bus events, netlink, or another reliable Linux mechanism where appropriate rather than repeatedly shelling out to parse command output.

## Scope controls

Preserve strict authorization boundaries.

The program must:

* Accept explicit CIDR scopes.
* Normalize netmask and CIDR input.
* Split large scopes such as `/16` into bounded work units such as `/24`.
* Support non-octet boundaries such as `/20`, `/21`, `/22`, and `/23`.
* Never infer and scan additional routed networks automatically.
* Never scan outside the configured authorized ranges.
* Validate every generated target against the original authorized scope.
* Store the original and normalized scope in the job record.
* Require explicit confirmation before increasing scan depth or expanding scope.
* Preserve concurrency and rate limits after recovery.

## Scan depth profiles

Implement clear scan profiles rather than scattering raw Nmap arguments throughout the code.

Example profiles:

```toml
[profiles.discovery]
timing = "T4"
host_discovery_only = true
max_concurrent_subnets = 4

[profiles.standard]
timing = "T4"
top_ports = 1000
service_detection = true
max_concurrent_subnets = 2

[profiles.deep_tcp]
timing = "T3"
all_tcp_ports = true
service_detection = true
max_concurrent_subnets = 1

[profiles.cisco_management]
timing = "T3"
tcp_ports = [22, 23, 49, 80, 179, 443, 830, 2000, 4786, 5000, 8080, 8443]
udp_ports = [53, 67, 68, 69, 123, 161, 162, 500, 514, 1812, 1813, 4500]
max_concurrent_targets = 1
```

Do not run full TCP, broad UDP, OS detection, service detection, and vulnerability scripts simultaneously across an entire `/16` by default.

## Logging and output

Provide two distinct output paths:

1. Structured application logs

   * JSON or another structured format
   * Job ID
   * Task ID
   * Stage
   * Severity
   * Timestamp
   * Error category
   * Retry information

2. Human-readable terminal output

   * Suitable for the attachable verbose terminal
   * Clear progress messages
   * Current stage and target
   * No secrets or sensitive credentials

Implement:

* Log rotation
* Configurable retention
* Disk-space checks
* Safe handling of log-write failures
* Per-job logs
* Daemon logs
* Audit logs for scope changes, cancellations, retries, and privileged actions

The terminal ring buffer must be bounded so a long scan cannot exhaust memory.

## Configuration

Add a configuration structure similar to:

```toml
[daemon]
socket_path = "/run/net-audit-scanner/control.sock"
state_directory = "/var/lib/net-audit-scanner"
log_directory = "/var/log/net-audit-scanner"
run_as_systemd_service = true
resume_incomplete_scans = true
recovery_policy = "restart_incomplete_task"

[power]
prevent_sleep_during_scan = true
warn_if_suspend_enabled = true
allow_display_power_off = true

[terminal]
replay_lines_on_attach = 500
ring_buffer_lines = 10000
single_interactive_writer = true
detach_key = "Ctrl+]"

[retries]
max_retries = 4
initial_backoff_seconds = 10
maximum_backoff_seconds = 300
jitter = true

[shutdown]
graceful_shutdown_seconds = 30
child_termination_seconds = 15

[storage]
sqlite_wal = true
checkpoint_interval_seconds = 15
minimum_free_disk_mb = 1024

[network]
pause_on_interface_change = true
pause_on_source_ip_change = true
require_confirmation_after_network_change = true
```

Use application-specific names if the existing project already has a naming convention.

## Security requirements

* Validate all IPC messages.
* Restrict the Unix socket with filesystem permissions.
* Do not allow arbitrary Nmap arguments from an untrusted UI request.
* Build Nmap commands from validated structured options.
* Prevent command injection.
* Canonicalize and validate output paths.
* Prevent path traversal.
* Avoid world-writable state or log files.
* Drop privileges where possible.
* Avoid logging credentials or sensitive environment variables.
* Record who initiated, resumed, cancelled, or changed a scan when peer identity is available.
* Make scope expansion an explicit auditable action.

## Testing requirements

Add automated tests for:

1. Closing the UI while a scan is active does not stop the daemon or worker.
2. Detaching from the internal terminal does not stop Nmap.
3. Reattaching shows recent buffered output and then live output.
4. Locking the desktop session does not stop scanning.
5. Display power-off does not stop scanning.
6. The sleep inhibitor is acquired and released correctly.
7. A daemon restart resumes from the latest committed checkpoint.
8. A completed `/24` task is not rescanned after recovery.
9. An incomplete `/24` task is safely retried.
10. A temporary interface outage moves the job to WaitingForNetwork.
11. A changed source network pauses the job instead of scanning automatically.
12. Retry limits prevent infinite loops.
13. A corrupted Nmap output file does not mark a task complete.
14. A failed database transaction does not leave state partially committed.
15. PID reuse does not cause the daemon to adopt an unrelated process.
16. Cancellation terminates the full worker process group.
17. A detached output stream cannot block the child process.
18. A full disk produces a controlled failure with preserved state.
19. The daemon does not generate targets outside the authorized CIDR.
20. Multiple concurrent jobs respect global and per-profile limits.
21. Unix socket permissions prevent unauthorized local control.
22. A UI reconnection reconstructs the current job state from the daemon.
23. An unexpected worker crash is detected and recovered according to policy.
24. System suspend and resume are recognized and logged.
25. Schema migrations preserve prior job data.

Use fake workers and short-lived test commands where possible instead of requiring real network scans in every test.

## Implementation process

Before modifying code:

1. Inspect the repository.
2. Identify:

   * current program entry points,
   * current menu/UI implementation,
   * where Nmap is launched,
   * which object owns child-process lifetime,
   * how output is currently captured,
   * whether state is currently persisted,
   * existing async runtime,
   * current error-handling model,
   * existing configuration format.
3. Produce a concise implementation plan.
4. Map existing modules to the proposed architecture.
5. Identify risky assumptions or architectural conflicts.

Then implement incrementally in this order:

1. Durable job/state model
2. SQLite or atomic persistence
3. Daemon process
4. Unix socket IPC
5. Worker/process-group management
6. Persistent output buffering
7. Attach/detach terminal behavior
8. Pause/resume/cancel behavior
9. Network-change handling
10. Retry and self-healing logic
11. Sleep inhibitor
12. systemd service
13. UI integration
14. Tests
15. Documentation

Do not rewrite unrelated parts of the project unless necessary.

Keep the code idiomatic Rust with:

* explicit error types,
* structured tracing,
* bounded channels,
* graceful shutdown,
* cancellation tokens,
* no uncontrolled `unwrap()` or `expect()` in production paths,
* documented concurrency ownership,
* and clear state-transition validation.

At completion, provide:

* A summary of the architecture
* A list of files changed
* Database schema documentation
* State-machine documentation
* IPC protocol documentation
* systemd installation instructions
* Configuration examples
* Attach/detach instructions
* Recovery behavior examples
* Known limitations
* Test results
* Commands to build, install, run, inspect logs, and uninstall

The final behavior should allow this workflow:

1. The user starts the Kali laptop.
2. The systemd daemon starts automatically.
3. The user opens the Rust UI.
4. The user starts an authorized scan.
5. The daemon divides the scope into bounded tasks.
6. The user attaches to the verbose internal terminal.
7. The user detaches and closes the UI.
8. The screen locks or turns off.
9. The daemon continues scanning.
10. Temporary failures are checkpointed and retried within configured limits.
11. The user returns later and reopens the UI.
12. The UI reconnects to the daemon.
13. The user attaches to the existing scan terminal.
14. Recent output is replayed and live output continues.
15. The scan resumes from the last valid checkpoint after any recoverable interruption.
16. Completed work is not unnecessarily repeated.
17. Final results and partial failures remain available for review and export.
