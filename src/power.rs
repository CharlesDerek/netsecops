//! Active-job sleep inhibition and non-mutating power diagnostics.

use std::{
    collections::HashSet,
    error::Error,
    fmt,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant, SystemTime},
};

use nix::{
    sys::signal::{killpg, Signal},
    unistd::Pid,
};
use serde::{Deserialize, Serialize};
use tokio::process::{Child, Command};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerDiagnostics {
    pub sleep_enabled: bool,
    pub hibernation_enabled: bool,
    pub lid_close_action: String,
    pub running_under_systemd: bool,
    pub inhibitor_active: bool,
    pub network_manager_wifi_power_save: Option<u8>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InhibitorEvent {
    Acquired,
    Released,
    AcquisitionFailed(String),
}

#[derive(Debug)]
pub enum PowerError {
    Io(std::io::Error),
    InhibitorExited(String),
}

impl fmt::Display for PowerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "power-management I/O error: {error}"),
            Self::InhibitorExited(message) => {
                write!(formatter, "sleep inhibitor exited: {message}")
            }
        }
    }
}

impl Error for PowerError {}

impl From<std::io::Error> for PowerError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct SleepInhibitor {
    enabled: bool,
    executable: PathBuf,
    active_jobs: HashSet<String>,
    child: Option<Child>,
    process_group: Option<i32>,
}

impl SleepInhibitor {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            executable: PathBuf::from("systemd-inhibit"),
            active_jobs: HashSet::new(),
            child: None,
            process_group: None,
        }
    }

    #[cfg(test)]
    fn with_executable(enabled: bool, executable: PathBuf) -> Self {
        Self {
            enabled,
            executable,
            active_jobs: HashSet::new(),
            child: None,
            process_group: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.child.is_some()
    }

    pub fn required_job_count(&self) -> usize {
        self.active_jobs.len()
    }

    pub async fn require_for_job(&mut self, job_id: &str) -> InhibitorEvent {
        self.active_jobs.insert(job_id.into());
        if !self.enabled || self.child.is_some() {
            return InhibitorEvent::Acquired;
        }
        match acquire_inhibitor(&self.executable).await {
            Ok((child, process_group)) => {
                self.child = Some(child);
                self.process_group = Some(process_group);
                InhibitorEvent::Acquired
            }
            Err(error) => InhibitorEvent::AcquisitionFailed(error.to_string()),
        }
    }

    pub async fn release_for_job(&mut self, job_id: &str) -> InhibitorEvent {
        self.active_jobs.remove(job_id);
        if !self.active_jobs.is_empty() || self.child.is_none() {
            return InhibitorEvent::Released;
        }
        self.release_process().await;
        InhibitorEvent::Released
    }

    pub async fn release_all(&mut self) -> InhibitorEvent {
        self.active_jobs.clear();
        self.release_process().await;
        InhibitorEvent::Released
    }

    async fn release_process(&mut self) {
        // Retain ownership across awaits: cancellation must leave Drop able to
        // clean up the inhibitor and its process group.
        if let Some(group) = self.process_group {
            let _ = killpg(Pid::from_raw(group), Signal::SIGTERM);
        }
        if let Some(child) = self.child.as_mut() {
            let reaped = matches!(
                tokio::time::timeout(Duration::from_millis(250), child.wait()).await,
                Ok(Ok(_))
            );
            if !reaped {
                if let Some(group) = self.process_group {
                    let _ = killpg(Pid::from_raw(group), Signal::SIGKILL);
                }
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
            }
        }
        self.child = None;
        self.process_group = None;
    }
}

impl Drop for SleepInhibitor {
    fn drop(&mut self) {
        if let Some(group) = self.process_group {
            // Drop cannot await a grace period, including when release was cancelled.
            let _ = killpg(Pid::from_raw(group), Signal::SIGKILL);
        }
    }
}

async fn acquire_inhibitor(executable: &Path) -> Result<(Child, i32), PowerError> {
    let mut command = Command::new(executable);
    command
        .args([
            "--what=sleep:handle-lid-switch",
            "--who=netsecops",
            "--why=authorized network scan is active",
            "--mode=block",
            "sleep",
            "infinity",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command.process_group(0);
    let mut child = command.spawn()?;
    let pid = child
        .id()
        .ok_or_else(|| PowerError::InhibitorExited("missing process ID".into()))?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    if let Some(status) = child.try_wait()? {
        return Err(PowerError::InhibitorExited(status.to_string()));
    }
    Ok((child, pid as i32))
}

pub async fn diagnostics(inhibitor_active: bool) -> PowerDiagnostics {
    let states = tokio::fs::read_to_string("/sys/power/state")
        .await
        .unwrap_or_default();
    let disk_modes = tokio::fs::read_to_string("/sys/power/disk")
        .await
        .unwrap_or_default();
    let lid_close_action = read_lid_action(&[
        PathBuf::from("/etc/systemd/logind.conf"),
        PathBuf::from("/etc/systemd/logind.conf.d"),
    ])
    .await
    .unwrap_or_else(|| "suspend (systemd default; verify locally)".into());
    let wifi_power_save = read_wifi_power_save(Path::new("/etc/NetworkManager")).await;
    let mut warnings = Vec::new();
    if states.contains("mem") {
        warnings.push("system sleep is available and can interrupt active scans".into());
    }
    if !disk_modes.trim().is_empty() && disk_modes.trim() != "[disabled]" {
        warnings.push("hibernation may be available and can interrupt active scans".into());
    }
    if lid_close_action.contains("suspend") || lid_close_action.contains("hibernate") {
        warnings.push(format!(
            "lid-close action may interrupt scanning: {lid_close_action}"
        ));
    }
    if matches!(wifi_power_save, Some(3)) {
        warnings.push("NetworkManager Wi-Fi power saving is enabled".into());
    }
    PowerDiagnostics {
        sleep_enabled: states.contains("mem") || states.contains("freeze"),
        hibernation_enabled: !disk_modes.trim().is_empty() && disk_modes.trim() != "[disabled]",
        lid_close_action,
        running_under_systemd: Path::new("/run/systemd/system").exists(),
        inhibitor_active,
        network_manager_wifi_power_save: wifi_power_save,
        warnings,
    }
}

async fn read_lid_action(paths: &[PathBuf]) -> Option<String> {
    let mut action = None;
    for path in paths {
        if path.is_dir() {
            let mut entries = tokio::fs::read_dir(path).await.ok()?;
            while let Ok(Some(entry)) = entries.next_entry().await {
                if entry.path().extension().and_then(|value| value.to_str()) == Some("conf") {
                    if let Ok(contents) = tokio::fs::read_to_string(entry.path()).await {
                        action = parse_key(&contents, "HandleLidSwitch").or(action);
                    }
                }
            }
        } else if let Ok(contents) = tokio::fs::read_to_string(path).await {
            action = parse_key(&contents, "HandleLidSwitch").or(action);
        }
    }
    action
}

async fn read_wifi_power_save(root: &Path) -> Option<u8> {
    let paths = [
        root.join("NetworkManager.conf"),
        root.join("conf.d/default-wifi-powersave-on.conf"),
    ];
    let mut value = None;
    for path in paths {
        if let Ok(contents) = tokio::fs::read_to_string(path).await {
            value = parse_key(&contents, "wifi.powersave")
                .and_then(|value| value.parse().ok())
                .or(value);
        }
    }
    value
}

fn parse_key(contents: &str, key: &str) -> Option<String> {
    contents.lines().rev().find_map(|line| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }
        let (candidate, value) = line.split_once('=')?;
        (candidate.trim() == key).then(|| value.trim().to_owned())
    })
}

pub struct SuspendDetector {
    wall: SystemTime,
    monotonic: Instant,
    threshold: Duration,
}

impl SuspendDetector {
    pub fn new(threshold: Duration) -> Self {
        Self {
            wall: SystemTime::now(),
            monotonic: Instant::now(),
            threshold,
        }
    }

    pub fn sample(&mut self) -> Option<Duration> {
        let wall_elapsed = self.wall.elapsed().unwrap_or_default();
        let monotonic_elapsed = self.monotonic.elapsed();
        self.wall = SystemTime::now();
        self.monotonic = Instant::now();
        detect_suspend(wall_elapsed, monotonic_elapsed, self.threshold)
    }
}

fn detect_suspend(
    wall_elapsed: Duration,
    monotonic_elapsed: Duration,
    threshold: Duration,
) -> Option<Duration> {
    let difference = wall_elapsed.saturating_sub(monotonic_elapsed);
    (difference >= threshold).then_some(difference)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn parses_uncommented_power_settings() {
        let contents = "#HandleLidSwitch=ignore\nHandleLidSwitch = suspend\nwifi.powersave=3\n";
        assert_eq!(
            parse_key(contents, "HandleLidSwitch").as_deref(),
            Some("suspend")
        );
        assert_eq!(parse_key(contents, "wifi.powersave").as_deref(), Some("3"));
    }

    #[test]
    fn suspend_gap_is_detected_without_wall_clock_false_positive() {
        assert_eq!(
            detect_suspend(
                Duration::from_secs(65),
                Duration::from_secs(5),
                Duration::from_secs(2)
            ),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            detect_suspend(
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::from_secs(2)
            ),
            None
        );
    }

    #[tokio::test]
    async fn disabled_inhibitor_tracks_jobs_without_spawning_processes() {
        let mut inhibitor = SleepInhibitor::new(false);
        assert_eq!(
            inhibitor.require_for_job("job-1").await,
            InhibitorEvent::Acquired
        );
        assert!(!inhibitor.is_active());
        assert_eq!(inhibitor.required_job_count(), 1);
        inhibitor.release_for_job("job-1").await;
        assert_eq!(inhibitor.required_job_count(), 0);
    }

    #[tokio::test]
    async fn term_ignoring_inhibitor_is_killed_and_reaped_within_release_budget() {
        let directory = tempfile::tempdir().unwrap();
        let fake = directory.path().join("systemd-inhibit");
        tokio::fs::write(&fake, b"#!/bin/sh\ntrap '' TERM\nexec sleep 60\n")
            .await
            .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut inhibitor = SleepInhibitor::with_executable(true, fake);
        assert_eq!(
            inhibitor.require_for_job("job-1").await,
            InhibitorEvent::Acquired
        );
        let group = inhibitor.process_group.unwrap();
        let released = tokio::time::timeout(Duration::from_secs(2), inhibitor.release_all()).await;
        if released.is_err() {
            // Cleanup even when demonstrating the unfixed unbounded wait.
            let _ = killpg(Pid::from_raw(group), Signal::SIGKILL);
        }
        assert_eq!(
            released.expect("inhibitor release must have a deadline"),
            InhibitorEvent::Released
        );
        assert!(!inhibitor.is_active());
        assert_eq!(inhibitor.required_job_count(), 0);
        assert_eq!(
            nix::sys::signal::kill(Pid::from_raw(group), None),
            Err(nix::errno::Errno::ESRCH)
        );
    }

    #[tokio::test]
    async fn cancelled_release_retains_process_ownership_for_drop() {
        let directory = tempfile::tempdir().unwrap();
        let fake = directory.path().join("systemd-inhibit");
        tokio::fs::write(&fake, b"#!/bin/sh\ntrap '' TERM\nexec sleep 60\n")
            .await
            .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut inhibitor = SleepInhibitor::with_executable(true, fake);
        assert_eq!(
            inhibitor.require_for_job("job-1").await,
            InhibitorEvent::Acquired
        );
        let group = inhibitor.process_group.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(25), inhibitor.release_all())
                .await
                .is_err()
        );
        assert!(inhibitor.is_active());
        drop(inhibitor);
        tokio::time::timeout(Duration::from_secs(2), async {
            while nix::sys::signal::kill(Pid::from_raw(group), None)
                != Err(nix::errno::Errno::ESRCH)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled release must not orphan the inhibitor");
    }

    #[tokio::test]
    async fn inhibitor_releases_only_after_last_relevant_job() {
        let directory = tempfile::tempdir().unwrap();
        let fake = directory.path().join("systemd-inhibit");
        tokio::fs::write(
            &fake,
            b"#!/bin/sh\ntrap 'exit 0' TERM\nwhile true; do sleep 1; done\n",
        )
        .await
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut inhibitor = SleepInhibitor::with_executable(true, fake);
        assert_eq!(
            inhibitor.require_for_job("job-1").await,
            InhibitorEvent::Acquired
        );
        assert!(inhibitor.is_active());
        inhibitor.require_for_job("job-2").await;
        inhibitor.release_for_job("job-1").await;
        assert!(inhibitor.is_active());
        inhibitor.release_for_job("job-2").await;
        assert!(!inhibitor.is_active());
    }
}
