# NetSecOps

NetSecOps is a Rust network operations and defensive audit suite designed for enterprise IT and security teams. It brings endpoint diagnostics, authorized assessment workflows, durable background jobs, and audit evidence management into a terminal dashboard with repeatable command-line entry points.

## Enterprise use cases

- Diagnose connectivity, interfaces, printers, and Windows field devices from a shared operations dashboard.
- Run scoped, confirmation-gated network assessments and authorized passive wireless surveys.
- Track assessment jobs across client disconnects and restarts, with checkpoints, bounded retries, and cancellation.
- Organize results for review and synchronize evidence between peers over encrypted connections.

## Engineering highlights

- **Durable execution:** SQLite-backed job state, transactional checkpoints, restart recovery, and completed-task deduplication.
- **Responsive operations:** PTY-backed task sessions with persistent output replay and detach/reattach support.
- **Operational controls:** explicit scope checks, authorization confirmations, bounded concurrency, disk-space checks, and network-change detection.
- **Deployment:** Debian packaging, systemd service integration, Docker configuration, and documented setup and diagnostics.
- **Validation:** 61 passing Rust tests covering job lifecycle, recovery, scope handling, peer authentication, terminal sessions, and cancellation.

The project demonstrates systems programming, asynchronous service design, operational tooling, and security-conscious workflow design. The README identifies placeholder integrations explicitly. The application organizes audit evidence; it does not certify compliance. Only assess systems and networks for which you have explicit authorization.

## Offline durable-job demonstration

Use a new SQLite database path in an existing temporary directory:

```sh
mkdir -p /tmp/netsecops-replay
cargo run --locked --example job_replay -- /tmp/netsecops-replay/new-demo.sqlite
```

The example prints synthetic JSON from the actual job model and SQLite storage. It
records transitions, closes and reopens the database, explicitly exercises interruption
and recovery transitions, and commits a completed checkpoint twice to demonstrate
result deduplication. It rejects an existing database path. It launches no worker,
performs no scan, and does not run the daemon recovery scheduler.

Worker cancellation and timeout tests use synthetic shell processes only. A closed
cancellation channel or a `false` notification must leave the timeout active; an
already cancelled worker must not create output or launch a process.

## Quick installation on Kali

The recommended deployment is the single Debian package. Do not copy the repository or Rust `target/` directory; `target/` contains thousands of compiler cache files that are unnecessary on endpoints.

Copy this one file to each 64-bit Intel/AMD Kali laptop:

```text
dist/netsecops_<Cargo-version>_amd64.deb
```

Install and open it:

```sh
sudo apt install ./netsecops_<Cargo-version>_amd64.deb
netsecops self-test
netsecops menu
```

The package installs:

- `/usr/local/bin/netsecops`
- `/etc/systemd/system/netsecops.service`
- the Nmap, sudo, and systemd runtime dependencies
- the durable `netsecops.service` scan daemon

Useful package commands:

```sh
systemctl status netsecops.service
netsecops daemon ping
sudo apt remove netsecops
```

## First-run checklist

1. Run `netsecops self-test`.
2. Resolve required failures with `netsecops setup`.
3. Run `netsecops workflow dry-run` and select the intended location, direction, and network.
4. Review the generated command carefully.
5. Start the real workflow from `netsecops workflow start` or the nested menu.
6. Answer both confirmations affirmatively only after verifying authorization and scope.

No self-test or dry-run operation performs a network scan.

## Terminal menu

Running `netsecops` without a command opens the same menu as:

```sh
netsecops menu
```

The NetOps-style dashboard is split into nested menus:

- **Devices**
  - Installed or known printers
  - Windows 11 Dell/Toughbook field-device tools
    - Imprivata state
    - Imprivata sync/update
    - NetMotion placeholder
    - LTE component placeholder
  - General Network Diagnostics
- **Network Diagnostics**
  - DNS, TCP, and HTTPS connectivity summary
  - Interface inventory
  - More diagnostics
    - ARP table placeholder
    - Nested traceroute targets, including custom input
- **Net-Audits**
  - Quick Field Workflow
  - Location Workflows
    - Start/resume, dry run, completion status, locations, profiles, metrics,
      and failure recovery
  - One-Off Scan
  - War-Driving Scans (Kali Linux only)
    - Overview, guided questionnaire, active/interrupted state, history,
      networking repair, storage, and settings
  - Review Server
  - Mesh Mode
  - Background Jobs
  - Self-Test, Doctor, Setup/Repair, and safe uninstall
- **About**

Use `netsecops classic-menu` to open the prompt-based audit operations menu
directly. Every submenu includes a visible Back entry, and the dashboard also
supports `Esc` or `Backspace` to return.

Longer-running stages such as the built-in self-test stream into a persistent
task session in the right-hand pane. While that pane is focused,
`Ctrl+Alt+X` detaches from it without stopping the task; the menu remains usable
and the output stays open. Select the task again to refocus it. Press `q` while
focused to stop and close that session without closing NetSecOps.

Audit operations use the same layout. Their complete hierarchy stays in the
left pane, while interactive selections, confirmations, progress, and command
output run through a PTY-backed terminal session in the right pane. Arrow keys,
text input, Enter, Backspace, and Escape are forwarded to the focused stage, so
the full-screen NetSecOps dashboard never needs to be replaced.

All major functions also have non-menu subcommands for repeatable operation.

## Authorized passive wireless surveys

Open **Net-Audits → War-Driving Scans** or run:

```sh
cargo run -- war-driving overview
cargo run -- war-driving guided
```

The child is platform-gated at execution time. Detection combines the compiled
operating system, `/etc/os-release` `ID`, `ID_LIKE`, version/name metadata, and
the required executables; having `airmon-ng` by itself does not identify Kali.
The required Kali tools are `airmon-ng`, `airodump-ng`, `iw`, `ip`, `nmcli`, and
`systemctl`. A secondary monitor-capable USB adapter is strongly recommended so
the survey does not own the interface carrying normal connectivity or SSH.

The guided workspace records purpose, existing or custom location, building,
floor, area, ticket, operator, notes, adapter, authorization scope, full
environment/SSID/BSSID focus, validated custom channels, a timed or
manual-until-`q` duration, and planned coverage. Full-environment channel
hopping provides the broadest passive view; SSID focus emphasizes all observed
radios for one authorized network; BSSID focus can lock one channel and therefore
reduces coverage. Unknown observations are not classified as rogue devices.

After the final authorization confirmation, the guided workspace can start the
packaged privileged passive-capture runner in the existing right pane. The same
pane displays the sudo prompt, recovery snapshot, monitor-mode transition, live
Airodump-ng terminal, evidence finalization, and restoration results. Timed scans
finish automatically. In manual mode, `q` is forwarded to Airodump-ng instead of
killing the PTY, allowing the restoration trap to run. `Ctrl+Alt+X` detaches the
workspace without stopping the child, and the dashboard blocks its global quit
shortcut while that wireless workflow is active.

The runner records atomic workflow stages, refuses to use an adapter that owns
the default route, never invokes `airmon-ng check kill`, discovers the actual
monitor-interface name, and restores managed mode and NetworkManager ownership.
It produces raw PCAP/CSV/Kismet evidence, recovery/connectivity state,
`summary.json`, `summary.txt`, and `report.html`. This integrated runner is still
frontend-process-owned rather than daemon-owned: closing the terminal emulator,
SSH connection, or operating-system session is not a supported detach mechanism.
Use only the in-app `Ctrl+Alt+X` detachment during a running scan.

Screen locking does not inherently suspend processes, but operating-system
suspend or hibernation does. Hardware and driver support determine whether an
adapter can enter monitor mode and which bands/channels it can observe.

For manual recovery, first discover the real interface names; never assume
`wlan0` or `wlan0mon`:

```sh
iw dev
sudo airmon-ng stop <actual-monitor-interface>
sudo systemctl restart NetworkManager
nmcli device status
nmcli connection show
nmcli connection up <previous-saved-profile>
```

## Durable background scans

The packaged systemd service owns Nmap process groups independently of the visible
menu. Closing the menu or attached terminal, locking the desktop, switching virtual
terminals, and display power-off do not stop a job. Actual system sleep suspends all
processes, so the daemon uses a temporary systemd inhibitor while relevant jobs run.

```sh
netsecops daemon create --name branch-a --scope 127.0.0.1/32
netsecops daemon start --confirm-authorized-scan JOB_ID
netsecops daemon list
netsecops daemon progress JOB_ID
netsecops daemon attach JOB_ID
```

Press `Ctrl+]` to detach. No terminal input is passed to Nmap. Non-loopback scopes
also require `--allow-remote` when the job is created. The start operation requires
its own immediate authorization confirmation.

State is stored in `/var/lib/netsecops/state.sqlite3`, results under
`/var/lib/netsecops/results`, exports under `/var/lib/netsecops/exports`,
and the local control socket at `/run/netsecops/control.sock`. See
`docs/DAEMON.md` for service installation, hardening, capabilities, recovery, and
shutdown behavior.

Detailed design and verification references:

- `docs/ARCHITECTURE.md`
- `docs/CONFIGURATION.md`
- `docs/TEST_MATRIX.md`

## Built-in self-test

Run:

```sh
netsecops self-test
```

The tester checks:

- Nmap can be launched and reports its version
- sudo is installed
- systemctl is installed
- Docker availability, reported as optional
- the report directory can be created, written, read, and cleaned up
- JSON report state can be serialized
- a loopback TCP socket can be bound for the local service

Required failures produce a nonzero exit status. Optional Docker absence is shown as `SKIP` and does not fail the test. The tester explicitly does not invoke Nmap against any target.

The older dependency-oriented check remains available:

```sh
netsecops doctor
```

On Kali/Debian, missing runtime components can be repaired interactively with:

```sh
netsecops setup
```

The setup command displays missing packages and asks before running `sudo apt-get`.

## Location workflow

### Catalog

The organization-neutral default catalog contains `Sample-Site-A` and
`Sample-Site-B`. Replace these examples with locations appropriate to your
authorized environment.

The two canonical directions are:

- `external-to-audit`
- `audit-to-external`

This produces four initial checklist items. Use the status command at any time:

```sh
netsecops workflow status
```

Use `netsecops workflow locations`, or **Location workflow → Edit locations**,
to stage additions, renames, and removals. Changes are persisted to
`net-audits/locations.json` only after confirmation. Removing a catalog entry
does not delete its existing reports.

An item is checked after at least one valid scan or a manual completion marker. Its displayed count shows how many of the three backup scans succeeded.

### Dry run

Run:

```sh
netsecops workflow dry-run
```

The dry run asks for the location, direction, and authorized IPv4 network. Connected
IPv4 networks are offered in a dropdown, with manual entry and Back options. Merely
selecting a network never starts a scan. It then:

- validates the IPv4 address and prefix
- defaults a missing prefix to `/24`
- converts host input to the matching network address, such as `10.20.30.44` to `10.20.30.0/24`
- creates the expected report folder structure
- prints the exact planned Nmap invocation and timestamped output base
- does not start Nmap
- does not create a successful scan record

Placeholder addresses such as `10.x.x.0/24` are rejected. Enter the concrete network supplied for the location.

### Starting or resuming scans

Run:

```sh
netsecops workflow start
```

After presenting the complete scope and preset, the application asks twice:

```text
Are you sure?
Final confirmation: is this exact target authorized to scan now?
```

Both answers default to `no`. No Nmap process starts unless both are answered affirmatively.

The location preset is equivalent to:

```sh
sudo nmap --privileged -sT -sU -T4 \
  --max-retries 2 \
  --host-timeout 1m \
  -p 0-65535 \
  -oA <timestamped-output-base> \
  <authorized-network>
```

`-oA` creates `.nmap`, `.gnmap`, and `.xml` output. A scan is successful only if Nmap exits successfully and all three files exist and are non-empty.

TCP and UDP scanning requires elevated network privileges. When the program is not running as root, it invokes `sudo nmap` and may request the operator password.

### Three-scan behavior

Each location/direction workflow aims for three successful scan sets:

1. The first successful scan is immediately considered usable.
2. Before scans two and three, the program waits for the profile's configurable pause (1 second by default).
3. Pressing Ctrl-C during that grace period exits cleanly and preserves every good result.
4. Running the same workflow later resumes from the next incomplete scan number.
5. After all three succeed, a `COMPLETE` marker is written.

Failed attempts are recorded but do not advance the scan number. Retry timing is:

- approximately one minute after the first failed attempt
- approximately 15 minutes after the next failure
- exponential increases thereafter, capped internally to prevent arithmetic overflow
- random jitter of up to 20 percent on each delay

Ctrl-C during a retry delay stops safely. Restart the same location and direction to resume.

### Scan settings, profiles, metrics, and recovery

Open **Quick field workflow → Scan settings and custom profiles**, or run:

```sh
netsecops workflow settings
```

The named `Kali audit default` profile uses T4, TCP connect plus UDP, Nmap retry
depth 2, a 60-second per-host timeout, ports 0–65535, and a 1-second pause between
the three scans. The settings screen
explains T1–T5 and the runtime/coverage tradeoffs for transport types, port depth,
probe retries, and host timeout. Operators can create, edit, select, and delete
named profiles or wipe everything back to the T4 default. Profiles never disable
the confirmation gates, three-scan requirement, artifact validation, or recovery.

Use these menu items or commands after scans:

```sh
netsecops workflow metrics
netsecops workflow failures
```

Metrics show each successful scan duration, the median for every location, and the
overall median in `dd:hh:mm:ss`. Failure records form a location → direction →
scan → attempt tree containing exit status, duration, output-file state and size,
active profile, jittered delay, and the resumable backtrack depth. A result advances
only when `.nmap`, `.gnmap`, and `.xml` are all present and non-empty.

### Shutdown after completion

The workflow can optionally call `systemctl poweroff` after all three scans succeed. Shutdown is never requested after only one scan, after a failed scan, or during a dry run.

### Manual completion

Use the menu or:

```sh
netsecops workflow complete Sample-Site-A audit-to-external
```

This creates a manual marker; it does not fabricate Nmap output or CSV scan records.

## Reports and state

By default, reports are written under the current user's home directory:

```text
~/NetSecOps-Audits/
├── scan-breakdown.csv
├── Sample-Site-A/
│   ├── external-to-audit/
│   └── audit-to-external/
└── Sample-Site-B/
    ├── external-to-audit/
    └── audit-to-external/
```

Choose an explicit root with the `NETSECOPS_DATA_DIR` environment variable:

```sh
export NETSECOPS_DATA_DIR="$HOME/NetSecOps-Audits"
netsecops workflow start
```

Output bases include location, direction, local date, hour/minute, scan number, and retry attempt:

```text
Sample-Site-A-audit-to-external-20260722-1435-scan1-attempt1
```

Each successful output set includes:

```text
...nmap
...gnmap
...xml
...console.log
scan-1.json
```

The console log uses the same output stem as the three Nmap artifacts and persistently
captures the verbose stdout and stderr also shown to the operator. The versioned
`scan-N.json` state remains backward-compatible with state created before console
logging was added.

### Zenmap legacy-verbose XML export

Choose **Net-Audits → Report Exports → Zenmap Legacy-Verbose XML**, or run:

```sh
netsecops reports legacy-verbose
```

This creates `~/NetSecOps-Audits/exports/legacy-verbose-YYYYMMDD-HHMMSS/`,
mirrors the location and direction folders, and exports only `.xml` scans. Each copy
embeds its same-stem `.console.log` as Zenmap legacy interactive output so the verbose
Nmap output is available during review. Original evidence is never modified. For an
older scan without a console log, the exporter embeds its XML run summary and prints a
warning.

`scan-breakdown.csv` records the location, direction, target network, scan number, start and finish timestamps, success, attempt count, output base, and result note.

Do not delete `scan-N.json` files if you want automatic resume behavior. Copy the entire configured reports directory when collecting results.

## One-off scans

One-off scans remain available for explicitly authorized targets:

```sh
netsecops scan 127.0.0.1
netsecops scan --allow-remote 10.20.30.0/24
netsecops scan --mode docker 127.0.0.1
```

Remote targets are refused without `--allow-remote`. One-off scans also require both confirmation prompts. Extra Nmap arguments can be placed after `--`, but the application passes arguments directly to the process without shell interpolation.

## Local review server

Run the native service in the foreground:

```sh
netsecops server run
```

Or manage the Docker Compose version:

```sh
netsecops server deploy
netsecops server restart-policy unless-stopped
netsecops server status
netsecops server stop
```

The CLI detects either the modern `docker compose` plugin or the legacy
`docker-compose` frontend. If the Docker socket rejects the current user, it retries
the selected operation through `sudo`. Restart choices are also available under
**Server → Configure restart behavior** and apply on the next deploy.

Endpoints:

- `GET http://127.0.0.1:8787/health`
- `GET http://127.0.0.1:8787/reviews`

The packaged systemd service and Compose mapping bind only to loopback by default.

## Mesh Mode (development milestone)

Mesh Mode has a separate interface-bound service; it does not expose the loopback
review server. In the Quick Field Workflow, select the connected interface on each
laptop and enable Mesh Mode:

```sh
netsecops field
```

Every two seconds, the service broadcasts its current address and installed-binary
SHA-256 fingerprint on UDP port `8789`. Two Mesh Mode laptops running the identical
build enroll automatically: the lower device ID starts an encrypted HTTPS
certificate exchange, both devices pin the other's certificate and random
directional credentials, and synchronization begins without a password or PIN.
Later address updates must carry the remembered peer's valid HMAC signature.
Each peer is pulled every five seconds, so newly completed evidence normally begins
synchronizing within seconds.
Complete `.nmap`, `.gnmap`, `.xml`, and scan metadata files are SHA-256 verified
into `.mesh-incoming` before promotion. Overlapping evidence is ranked by valid
file count, total bytes, completion time, and digest; the best three unique scan
sets become the resumable local set. Transfers use temporary files and atomic
renames, and actions are recorded in `mesh-audit.log`.

This is encrypted trust-on-first-contact, not organizational identity verification:
any laptop running the exact same build on that selected local network can enroll.
Keep Mesh Mode limited to the intended hotspot or wired test network.

Use `netsecops mesh forget <peer-id-or-name>` to revoke and deny a peer.
Use `netsecops mesh allow <peer-id>` to permit that device to enroll again.
Enable or disable automatic startup for the current user with:

```sh
netsecops mesh enable --bind 192.168.50.12
netsecops mesh disable
```

A physical two-laptop test is still required before unattended Mesh Mode should be
treated as production-ready.

### Two-laptop acceptance test

1. Install the same package build on both laptops and connect only the intended
   test interface.
2. On both, select **Quick field workflow → Connect/deploy Mesh Mode** and choose
   the hotspot or wired interface.
3. Wait approximately ten seconds.
4. Confirm `mesh status` says `reachable/authenticated` on both laptops without
   entering a PIN or peer address.
6. Place a known completed three-file scan set on only A, run `mesh sync`, and
   confirm matching SHA-256 hashes on B.
7. Repeat from B, then test an overlapping location with different evidence and
   verify that both laptops converge on the same ranked three scan sets.
8. Restart both laptops, confirm the user service is active, and repeat the status
   and hash checks.
9. Run `mesh forget` on one laptop and confirm subsequent access and automatic
   re-enrollment are rejected.

Keep `TCP/8788` and `UDP/8789` limited to the selected test network.

## Building from source

On a development system:

```sh
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
```

The binary is produced at:

```text
target/release/netsecops
```

For a blank Kali laptop where only the repository is available:

```sh
chmod +x install-kali.sh
./install-kali.sh
```

The source installer detects missing Rust/build tools, installs them through apt after sudo authorization, builds the binary, and installs the service. The `.deb` deployment is smaller and preferred.

## Developer build and execution interface

Normal UI and state changes can be tested directly through Cargo without creating
an installer or running the whole program with `sudo`:

```sh
make run-menu
# Equivalent: cargo run -- menu

make run-release-menu
make self-test
make dry-run
```

The application performs its existing privilege checks only when an actual scan
needs elevated Nmap capabilities. Local menus, dry runs, profile management, and
report views remain normal-user operations.

Use `make dev` for a fast formatting, compile, and unit-test cycle. Use `make check`
for formatting, `cargo check`, all tests, and Clippy with warnings denied. The
interactive developer interface is `make dev-menu`; `make help` lists every public
target.

Application command documentation is available through both short and long help:

```sh
netsecops -h
netsecops --help
netsecops workflow --help
netsecops daemon create --help
```

From the source tree, `make cli-help` displays the same application reference and
`make man` opens the full manual. The Kali package installs
`netsecops.1.gz`, so packaged systems can use:

```sh
man netsecops
```

Build outputs are deliberately separate:

- Cargo debug binary: `target/debug/netsecops`
- Cargo release binary: `target/release/netsecops`
- Kali and Windows package artifacts: `dist/`
- network audit evidence: `~/NetSecOps-Audits` (never used for builds)

`make build-debug` and `make build-release` compile local binaries. The existing
`make build` behavior remains a native release build. `make artifacts` prints only
files that currently exist.

## Building the one-file Kali package

Run:

```sh
make package-kali
# Existing compatible alias:
make deb
```

The transferable artifact is:

```text
dist/netsecops_<Cargo-version>_amd64.deb
```

Only this `.deb` needs to be copied to matching Kali machines.

## Uninstalling safely

Choose **Uninstall application (preserve reports)** from either the main menu or
Quick Field Workflow, or run:

```sh
netsecops uninstall
```

The uninstaller displays retained paths, asks for confirmation, stops the current
user's Mesh service and the system review service, then removes the Debian package.
Reports, profiles, metrics, failure logs, Mesh identity, and peer configuration are
preserved for evidence retention or a later reinstall.

The package also installs a standalone helper:

```sh
/usr/local/share/netsecops/uninstall-kali.sh
```

The source-tree copy is `uninstall-kali.sh`. Neither uninstaller silently deletes
network audit evidence.

For a complete Linux release run `make release-linux`. `make release-all` additionally
requires the supported Windows CLI cross-build to succeed and exits nonzero when a
required stage cannot be produced.

## Windows status

The current operational target is Kali Linux. A Windows compile check target is provided:

```sh
rustup target add x86_64-pc-windows-gnu
make windows-check
make build-windows
make package-windows
```

The real repository support is a MinGW `x86_64-pc-windows-gnu` CLI cross-build.
`make build-windows-cli` produces
`target/x86_64-pc-windows-gnu/release/netsecops.exe` when the Rust target,
MinGW linker, and source platform checks succeed. `make package-windows` archives
that executable under `dist/`.

There is currently no separate desktop crate, Windows GUI, service installer,
WiX/NSIS/Inno project, or Windows CI workflow in this checkout.
`make build-windows-desktop` therefore returns an actionable unsupported error.
Nmap privilege handling, systemd, apt setup, service installation, and shutdown
integration remain Linux-specific.

## Troubleshooting

### Thousands of files appear during copying

You selected the repository or `target/` directory. Cancel the copy and transfer only the current `dist/netsecops_<Cargo-version>_amd64.deb`.

### Nmap is missing

Run:

```sh
netsecops setup
netsecops self-test
```

### UDP scan reports a privilege error

Run the workflow as a user allowed to use sudo and enter the sudo password when requested. Do not remove `-sU` or force `--privileged` without actual privileges.

### A scan was interrupted

Run the same location and direction again. Successful `scan-N.json` state is detected and the next scan resumes.

### The network is rejected

Use a concrete IPv4 address or CIDR, for example `10.20.30.0/24` or `192.168.50.0/24`. Placeholder octets and malformed targets are intentionally refused.

### Docker is absent

Docker is optional for native location scans. The self-test reports it as `SKIP`. Install it only if Docker scan/server modes are required.

## Safety boundaries

- Obtain explicit authorization before scanning.
- Verify the location, direction, and network shown on screen.
- The default answer to both scan confirmations is no.
- Dry run and self-test never perform a network scan.
- The toolkit does not exploit hosts, guess credentials, evade monitoring, or determine compliance.
- Protect scan results because they may contain sensitive infrastructure details.

### Durable evidence identity and replay handling

SQLite writes now enforce task ownership across job snapshots, task updates,
attempts and process records. A task ID cannot migrate to another job, and a
completed checkpoint cannot be reopened or erased by a stale snapshot. Job
schema versions are validated during reads as well as writes.

Completion is transactional: the aggregate and checkpoint must describe the
same task. Replaying identical task facts and result payload is a no-op, even
with a fresh result-envelope ID or recording time. Conflicting evidence returns
an explicit error and preserves the original job, checkpoint and result. A
legacy completed task with no result can be repaired by submitting the identical
checkpoint with its missing result; it is no longer silently treated as committed.
Schema initialization reserves the SQLite writer before checking the version,
preventing concurrent initializers from both attempting the same migration.

These checks apply to writes through `StateStore`; they do not rewrite existing
records or replace the daemon's operator-confirmation and scope boundaries.

Job snapshots and their task rows now commit in the same SQLite transaction.
Concurrent first-time openers retry transient WAL/migration lock contention
within a bounded initialization window; non-lock errors still fail immediately.

Worker updates reload the current job under the controller lock, so completion,
failure and process-identity observations preserve later operator pause/cancel
requests. Cancellation is persisted before the child is notified. Resuming a
previously running job starts its remaining work even after the old scheduler
has exited; runner registration and retirement coordinate to close the resume
race. A paused job that was never started returns to Created and still needs
explicit StartJob authorization. Completed checkpoints are reused, not scanned
again. Synthetic subprocess tests exercise these paths without running Nmap or
contacting a target network.

Network safety observations now revalidate the current job, network context and
work units before applying a pause. They retain newer task/evidence updates,
interrupt the active worker, and prevent launches or retries while waiting for
the network. Accepted daemon shutdown fences new work and interrupts backoff
without restarting the scheduler; interrupted jobs remain recoverable. Shutdown
still completes if the requesting client disconnects before receiving its reply.

### Control connection lifecycle

The local daemon admits at most 64 concurrent control connections (including
attached terminals); excess connections close immediately so clients can retry.
A request must finish within 15 seconds, and each response write has a 15-second
budget. IPC frames require a newline and allow up to 1 MiB of JSON, excluding
that delimiter. Completed connection tasks are reaped continuously, and a broken
client cannot fail daemon cleanup. Shutdown gives outstanding clients one second
to drain, then closes idle connections and terminal viewers. Ctrl-C uses the same
worker interruption fence as a forced stop; persisted work remains recoverable.

Power and suspend audit events use independent random identities, so rapid
pause/resume operations in the same clock millisecond cannot collide and turn
successful state changes into storage errors.

An OS ownership lock beside the state database prevents two daemons (even with
different control socket paths) from recovering or launching the same persisted
work. The lock releases when the process exits; its small file intentionally
remains and must not be deleted while a daemon is running. Socket binding also
precedes recovery, so losing a socket bind race cannot start a worker.

Scan checkpoint validation requires one complete Nmap XML document with a unique
runstats completion marker and numeric host counts. XML input is limited to
64 MiB and 128 nesting levels; malformed UTF-8, ambiguous attributes, incomplete
roots and completion markers outside the real footer are rejected. This protects
resumable checkpoints from incomplete or misleading output, rather than treating
a stray success tag as completed evidence.

Worker stdout/stderr readers retain at most 16 KiB per line, mark truncation, and
continue with subsequent lines. Readers are owned by the worker and aborted on
cancellation or early failure. After process exit, both output pipes drain
concurrently for at most one second (or the remaining execution deadline), so an
inherited open pipe cannot strand completion or hide already-finished diagnostics.
The separate Nmap XML and normal result artifacts remain the checkpoint evidence.

Each worker stdout/stderr reader has a 16 MiB append budget measured from the
existing diagnostic file size. The two readers share a log path, so simultaneous
readers can grow a fresh shared log to at most 32 MiB; retries stop appending once
the existing file exceeds 16 MiB. Truncation markers indicate omitted output.
Live terminal/recent-output buffers keep receiving diagnostic lines. Existing
oversized logs are preserved without further growth. XML and normal scan result
artifacts are unaffected by this diagnostic-log budget.
