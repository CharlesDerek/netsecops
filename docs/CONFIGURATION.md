# Daemon configuration and operations

The current release exposes daemon settings as systemd/CLI arguments. The equivalent
future TOML is:

```toml
[daemon]
socket_path = "/run/netsecops/control.sock"
state_directory = "/var/lib/netsecops"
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

## Build and run

```sh
make build
make check
sudo ./install-kali.sh
sudo systemctl enable --now netsecops.service
netsecops daemon ping
netsecops daemon diagnostics
```

`install-kali.sh` must itself be run as the desktop user because it invokes `sudo`
and adds that user to the `netsecops` group. Log out and back in after initial
group enrollment.

Create and start a loopback job:

```sh
netsecops daemon create --name local-test --scope 127.0.0.1/32
netsecops daemon start --confirm-authorized-scan JOB_ID
netsecops daemon progress JOB_ID
netsecops daemon attach JOB_ID
```

For an authorized remote network, add `--allow-remote` when creating the job. Scope
expansion requires a new job and confirmation; arbitrary Nmap arguments are rejected.

## Inspect, recover, and export

```sh
netsecops daemon list
netsecops daemon status JOB_ID
netsecops daemon pause JOB_ID
netsecops daemon resume JOB_ID
netsecops daemon retry JOB_ID
netsecops daemon export JOB_ID
journalctl -u netsecops.service
```

After a network change, inspect status and create/reconfirm an appropriate scope
rather than silently continuing on the new network. Temporary interface loss enters
`WaitingForNetwork`; source/gateway changes enter `Paused`.

## Remove

```sh
sudo systemctl disable --now netsecops.service
sudo apt remove netsecops
```

Package removal preserves `/var/lib/netsecops`. Remove that directory separately
only after exporting and explicitly deciding that state/evidence is no longer needed.

## Known limitations

- The specialized legacy three-copy location workflow still writes its historical
  foreground `.nmap/.gnmap/.xml` evidence format. One-off and background-job scans
  use the daemon.
- Automatic IPv6 subdivision is limited to `/120` or narrower scopes.
- Nmap tasks do not expose child stdin and therefore use a persistent output session
  rather than a PTY. No current supported task needs an interactive PTY.
- Physical lock, display-power, lid, suspend, Wi-Fi roaming, and two-laptop behavior
  must be verified on the target Kali hardware before unattended deployment.
