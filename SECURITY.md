# Security policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability that could expose credentials,
audit evidence, or enable unsafe scanning. Use GitHub's private vulnerability
reporting feature for the repository, or contact the maintainer through a
private channel listed in the repository profile.

Include the affected version, impact, reproduction steps, and a suggested fix
when possible. Remove real addresses, credentials, certificates, and scan
artifacts from reports.

## Safe operation

NetSecOps defaults to loopback and requires explicit authorization before
non-loopback scans. Do not weaken the confirmation gates or add stealth,
credential attacks, exploitation, evasion, or unbounded discovery.
