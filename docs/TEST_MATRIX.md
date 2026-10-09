# Buildout verification matrix

Automated tests use fake executables and fixture data unless noted.

| # | Required scenario | Coverage |
| --- | --- | --- |
| 1 | UI closes during scan | `confirmed_job_continues_after_starting_client_disconnects` |
| 2 | Detach does not stop Nmap | `detaching_viewer_does_not_stop_worker` |
| 3 | Reattach replays then streams | `reattach_replays_bounded_recent_output_then_live_output`, daemon writer reattachment test |
| 4 | Desktop lock does not stop | Physical Kali check; system service has no desktop-session dependency |
| 5 | Display power-off does not stop | Physical Kali check |
| 6 | Inhibitor acquisition/release | `inhibitor_releases_only_after_last_relevant_job` |
| 7 | Restart resumes checkpoint | On-disk reopen test plus startup `recover_incomplete_jobs`; full systemd crash check is physical |
| 8 | Completed `/24` not rescanned | `completed_checkpoint_is_never_restarted`, completed-task deduplication |
| 9 | Incomplete task retried | Recovery action and daemon startup recovery path |
| 10 | Interface outage waits | `missing_interface_and_route_are_detected` and daemon reconciliation |
| 11 | Changed source pauses | `changed_source_address_pauses_instead_of_accepting_new_network` |
| 12 | Retry limits | `retry_limit_prevents_infinite_loops` |
| 13 | Corrupt Nmap output | `valid_and_corrupt_xml_are_distinguished` |
| 14 | Failed transaction rolls back | `failed_result_insert_rolls_back_task_update` |
| 15 | PID reuse/unrelated process | `unrelated_process_is_not_adopted_when_token_differs` |
| 16 | Cancel full process group | `cancellation_terminates_the_process_group` |
| 17 | Detached stream cannot block | `absent_or_slow_viewers_never_block_publishers` |
| 18 | Full disk controlled failure | `insufficient_disk_space_fails_before_process_launch` |
| 19 | No scope escape | non-octet scope containment tests |
| 20 | Concurrent jobs bounded | `profile_concurrency_is_bounded`; daemon uses global/profile semaphores |
| 21 | Socket permissions | daemon integration asserts `0660`; peer UID/GID checked |
| 22 | Reconnect reconstructs state | daemon list/status integration and on-disk state reopen |
| 23 | Worker crash recovered | classified unexpected-exit retry and startup recovery path; systemd crash check is physical |
| 24 | Suspend/resume logged | `suspend_gap_is_detected_without_wall_clock_false_positive` and monitor audit path |
| 25 | Migrations retain job data | `migrates_and_recovers_a_nonterminal_job` |

## Physical Kali acceptance checklist

- [ ] Start a long fake/authorized scan, close every UI, and verify progress continues.
- [ ] Attach, detach with `Ctrl+]`, reattach, and verify replay plus live output.
- [ ] Lock the desktop and power off the display; verify no state interruption.
- [ ] Close the lid with the inhibitor enabled; verify configured behavior and audit.
- [ ] Kill the daemon unexpectedly; verify only the incomplete task restarts.
- [ ] Disable/restore the interface and verify `WaitingForNetwork`.
- [ ] Roam to a different source network and verify the job pauses.
- [ ] Fill a disposable test filesystem and verify preserved state/failure reporting.
- [ ] Validate service permissions with an authorized group user and an unauthorized user.
- [ ] Test two physical Kali laptops before enabling unattended synchronization.

Record laptop model, Kali release, kernel, systemd, NetworkManager, Nmap version,
interface type, power configuration, and timestamps with the acceptance results.
