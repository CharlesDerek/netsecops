# NETSECOPS Security scan daemon

The system service owns scan jobs and Nmap process groups independently of the
interactive controller. Closing the UI, locking the desktop, switching virtual
terminals, or allowing the display to power off does not stop the service.
Local controllers must run as root or belong to the `netsecops` group. After
adding a user with `sudo usermod -aG netsecops USER`, start a new login session
before connecting.

## Service lifecycle

```sh
sudo systemctl enable --now netsecops.service
systemctl status netsecops.service
sudo systemctl restart netsecops.service
sudo systemctl stop netsecops.service
sudo systemctl disable netsecops.service
journalctl -u netsecops.service
```

The Debian package can be removed with `sudo apt remove netsecops`. Scan state
and evidence under `/var/lib/netsecops` are preserved unless explicitly removed.

Runtime files are stored under `/run/netsecops`, durable state and scan output
under `/var/lib/netsecops`, and service logs under the system journal and
`/var/log/netsecops`.

The packaged service currently runs as root because Nmap discovery and UDP/SYN
features can require raw-packet access. Its capability bounding set is restricted to
`CAP_NET_RAW` and `CAP_NET_ADMIN`. Sites using connect-only profiles should test a
dedicated unprivileged service account before changing the unit. Capabilities must
not be applied blindly because Nmap behavior varies by scan type.

## Controller commands

```sh
netsecops daemon ping
netsecops daemon diagnostics
netsecops daemon list
netsecops daemon status JOB_ID
netsecops daemon attach JOB_ID
netsecops daemon pause JOB_ID
netsecops daemon resume JOB_ID
netsecops daemon cancel JOB_ID
```

`Ctrl+]` detaches from terminal output without signalling the worker. No other
keystrokes are passed to Nmap. Pause, resume, and cancellation are separate
authenticated control requests.

Normal daemon shutdown refuses while nonterminal jobs exist. `daemon stop --force`
is an explicit administrative override. The service uses
`Restart=on-failure`; durable SQLite checkpoints are reopened after restart.

Screen lock and display power-off do not stop the system service. Actual sleep or
hibernation suspends all processes. The default daemon configuration obtains a
systemd-logind inhibitor only while a resumed scan needs it and still allows display
power-off.
