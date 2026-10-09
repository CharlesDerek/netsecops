//! Authorized, passive wireless-survey workflow.
//!
//! Platform inspection and evidence parsing are deliberately separate from system mutation so
//! non-Kali builds and tests never touch wireless state.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, MultiSelect, Select};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::workflow;

const REQUIRED_TOOLS: &[&str] = &["airmon-ng", "airodump-ng", "iw", "ip", "nmcli", "systemctl"];
const OPTIONAL_TOOLS: &[&str] = &["rfkill", "lsusb", "lspci", "ethtool"];
const SCHEMA_VERSION: u32 = 1;
const MIN_DURATION_MINUTES: u32 = 1;
const MAX_DURATION_MINUTES: u32 = 12 * 60;

#[derive(Clone, Debug, Subcommand)]
pub enum WarDrivingCommand {
    Overview,
    Guided,
    Active,
    History,
    Interrupted,
    Repair,
    Storage,
    Settings,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub operating_system: OperatingSystem,
    pub distribution: Option<String>,
    pub distribution_version: Option<String>,
    pub is_linux: bool,
    pub is_kali: bool,
    pub supports_airmon_workflow: bool,
    pub available_wireless_tools: Vec<String>,
    pub missing_wireless_tools: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperatingSystem {
    Linux,
    Windows,
    MacOs,
    #[default]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkflowStage {
    EnvironmentCheck,
    ScanPurpose,
    LocationSelection,
    AdapterSelection,
    ConnectivityReview,
    NearbyNetworkDiscovery,
    SurveyTargetSelection,
    ScanModeSelection,
    DurationSelection,
    CoveragePlan,
    ReviewAndConfirm,
    RecoverySnapshot,
    MonitorModeTransition,
    CaptureStarting,
    CaptureRunning,
    CaptureFinishing,
    EvidenceValidation,
    NetworkRestoration,
    ReportGeneration,
    Completed,
    Cancelled,
    Aborted,
    RecoveryRequired,
    RecoveryFailed,
    IncompleteDueToDiskSpace,
    IncompleteDueToAdapterRemoval,
    CaptureFailed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanDuration {
    UntilOperatorStops,
    Timed { minutes: u32 },
}

impl ScanDuration {
    fn validate(minutes: u32) -> Result<Self> {
        if !(MIN_DURATION_MINUTES..=MAX_DURATION_MINUTES).contains(&minutes) {
            bail!("duration must be {MIN_DURATION_MINUTES}-{MAX_DURATION_MINUTES} whole minutes")
        }
        Ok(Self::Timed { minutes })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SurveyTarget {
    AllNearby,
    Ssid(String),
    Bssid(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanMode {
    FullEnvironment,
    FocusSsid,
    FocusBssid,
    CustomChannels(Vec<u16>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanManifest {
    pub schema_version: u32,
    pub workflow_id: String,
    pub stage: WorkflowStage,
    pub purpose: String,
    pub location_display: String,
    pub location_slug: String,
    pub building: String,
    pub floor: String,
    pub area: String,
    pub ticket: String,
    pub operator: String,
    pub initial_notes: String,
    pub adapter: String,
    pub target: SurveyTarget,
    pub mode: ScanMode,
    pub duration: ScanDuration,
    pub coverage: Vec<String>,
    pub authorization_confirmed_at: u64,
    pub created_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessPoint {
    pub bssid: String,
    pub channel: Option<u16>,
    pub privacy: String,
    pub power_dbm: Option<i16>,
    pub ssid: Option<String>,
}

pub async fn command(command: WarDrivingCommand) -> Result<()> {
    match command {
        WarDrivingCommand::Overview => overview().await,
        WarDrivingCommand::Guided => guided().await,
        WarDrivingCommand::Active => active().await,
        WarDrivingCommand::History => history(false).await,
        WarDrivingCommand::Interrupted => history(true).await,
        WarDrivingCommand::Repair => repair().await,
        WarDrivingCommand::Storage => storage().await,
        WarDrivingCommand::Settings => settings().await,
    }
}

fn parse_os_release(value: &str, compiled_os: &str) -> PlatformCapabilities {
    let operating_system = match compiled_os {
        "linux" => OperatingSystem::Linux,
        "windows" => OperatingSystem::Windows,
        "macos" => OperatingSystem::MacOs,
        _ => OperatingSystem::Unknown,
    };
    let fields = value
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim(), value.trim().trim_matches('"')))
        .collect::<BTreeMap<_, _>>();
    let id = fields.get("ID").copied().unwrap_or_default();
    let id_like = fields.get("ID_LIKE").copied().unwrap_or_default();
    let name = fields
        .get("PRETTY_NAME")
        .or_else(|| fields.get("NAME"))
        .map(|value| (*value).to_owned());
    let version = fields
        .get("VERSION_ID")
        .or_else(|| fields.get("VERSION"))
        .map(|value| (*value).to_owned());
    let is_linux = operating_system == OperatingSystem::Linux;
    // ID is authoritative. ID_LIKE is supporting metadata only: Debian-derived does not mean Kali.
    let is_kali = is_linux
        && (id.eq_ignore_ascii_case("kali")
            || name
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().contains("kali gnu/linux")))
        && (id_like.is_empty() || id_like.split_whitespace().any(|item| item == "debian"));
    PlatformCapabilities {
        operating_system,
        distribution: name,
        distribution_version: version,
        is_linux,
        is_kali,
        ..PlatformCapabilities::default()
    }
}

pub async fn detect_capabilities() -> PlatformCapabilities {
    let release = if cfg!(target_os = "linux") {
        tokio::fs::read_to_string("/etc/os-release")
            .await
            .unwrap_or_default()
    } else {
        String::new()
    };
    let mut capabilities = parse_os_release(&release, std::env::consts::OS);
    for tool in REQUIRED_TOOLS.iter().chain(OPTIONAL_TOOLS) {
        if which::which(tool).is_ok() {
            capabilities.available_wireless_tools.push((*tool).into());
        } else if REQUIRED_TOOLS.contains(tool) {
            capabilities.missing_wireless_tools.push((*tool).into());
        }
    }
    capabilities.supports_airmon_workflow =
        capabilities.is_kali && capabilities.missing_wireless_tools.is_empty();
    capabilities
}

async fn overview() -> Result<()> {
    let capabilities = detect_capabilities().await;
    println!("WAR-DRIVING SCANS\n");
    println!("Platform");
    println!(
        "  {}{}",
        capabilities
            .distribution
            .as_deref()
            .unwrap_or(match capabilities.operating_system {
                OperatingSystem::Linux => "Linux",
                OperatingSystem::Windows => "Windows",
                OperatingSystem::MacOs => "macOS",
                OperatingSystem::Unknown => "Unknown",
            }),
        capabilities
            .distribution_version
            .as_deref()
            .map(|version| format!(" {version}"))
            .unwrap_or_default()
    );
    if !capabilities.is_kali {
        println!(
            "\nUnavailable\n  Passive wireless surveys are currently supported only on Kali Linux."
        );
        return Ok(());
    }
    if !capabilities.missing_wireless_tools.is_empty() {
        println!(
            "\nMissing tools\n  {}",
            capabilities.missing_wireless_tools.join(", ")
        );
        println!("\nUse Net-Audits › Setup / Repair after reviewing the requested changes.");
    }
    let adapters = wireless_interfaces().await.unwrap_or_default();
    println!(
        "\nWireless hardware\n  Adapters detected: {}",
        adapters.len()
    );
    if let Some(adapter) = adapters.first() {
        println!("  Detected adapter: {adapter}");
    }
    let scans = scan_directories().await?;
    println!(
        "\nCurrent state\n  Active scan: {}",
        if active_state_path().is_file() {
            "Present"
        } else {
            "None"
        }
    );
    println!("\nHistory\n  Scan directories: {}", scans.len());
    println!("\nSelect Conduct Guided Scan to begin.");
    Ok(())
}

async fn require_kali() -> Result<PlatformCapabilities> {
    let capabilities = detect_capabilities().await;
    if !capabilities.is_kali {
        bail!("War-Driving Scans is unavailable: Kali Linux was not detected")
    }
    if !capabilities.missing_wireless_tools.is_empty() {
        bail!(
            "missing required tools: {}. Use Net-Audits › Setup / Repair",
            capabilities.missing_wireless_tools.join(", ")
        )
    }
    Ok(capabilities)
}

async fn guided() -> Result<()> {
    let capabilities = require_kali().await?;
    let theme = ColorfulTheme::default();
    println!("ENVIRONMENT CHECK\n");
    println!("[PASS] Kali Linux detected");
    for tool in &capabilities.available_wireless_tools {
        if REQUIRED_TOOLS.contains(&tool.as_str()) {
            println!("[PASS] {tool}");
        }
    }
    let adapters = wireless_interfaces()
        .await
        .context("enumerate wireless adapters")?;
    if adapters.is_empty() {
        bail!("no wireless adapter was detected by `iw dev`");
    }
    println!("[PASS] Wireless adapter detected");
    let root = war_root();
    tokio::fs::create_dir_all(&root).await?;
    probe_writable(&root).await?;
    println!("[PASS] Report directory writable: {}", root.display());
    if !Confirm::with_theme(&theme)
        .with_prompt("Continue?")
        .default(true)
        .interact()?
    {
        return Ok(());
    }

    let purposes = [
        "PCI wireless survey",
        "Authorized site survey",
        "Internal wireless inventory",
        "Troubleshooting survey",
        "Other authorized passive assessment",
    ];
    let purpose_index = Select::with_theme(&theme)
        .with_prompt("SELECT SCAN PURPOSE")
        .items(&purposes)
        .default(0)
        .interact()?;
    let purpose = if purpose_index == purposes.len() - 1 {
        nonempty_input(&theme, "Authorized survey purpose")?
    } else {
        purposes[purpose_index].into()
    };

    let mut locations = load_location_names().await?;
    locations.push("Add another location".into());
    let location_index = Select::with_theme(&theme)
        .with_prompt("SELECT LOCATION")
        .items(&locations)
        .default(0)
        .interact()?;
    let location_display = if location_index == locations.len() - 1 {
        nonempty_input(&theme, "Location name")?
    } else {
        locations[location_index].clone()
    };
    let location_slug = safe_slug(&location_display)?;
    let building = optional_input(&theme, "Building")?;
    let floor = optional_input(&theme, "Floor")?;
    let area = optional_input(&theme, "Specific area")?;
    let ticket = optional_input(&theme, "Ticket or work-order number")?;
    let operator = optional_input(&theme, "Operator")?;
    let initial_notes = optional_input(&theme, "Initial notes")?;

    let adapter_index = Select::with_theme(&theme)
        .with_prompt("SELECT SURVEY ADAPTER")
        .items(&adapters)
        .default(adapters.len().saturating_sub(1))
        .interact()?;
    let adapter = validate_interface(&adapters[adapter_index])?;
    println!("\nCONNECTIVITY REVIEW\n\nSelected adapter: {adapter}\n\nMoving this adapter into monitor mode may interrupt Wi-Fi, routes, DNS, online AI, and SSH that depend on it. NetSecOps must save recovery state before any transition and restore managed mode and the prior saved NetworkManager profile afterward. A secondary USB adapter is recommended.\n");
    if !Confirm::with_theme(&theme)
        .with_prompt("I reviewed the connectivity impact")
        .default(false)
        .interact()?
    {
        return Ok(());
    }

    println!("\nNearby discovery runs only after an atomic recovery snapshot and uses passive Airodump-ng observation. No probes, authentication, injection, or deauthentication are used.");
    let targets = [
        "Survey all nearby wireless networks",
        "Survey one manually entered authorized SSID",
        "Survey one manually entered authorized BSSID",
    ];
    let target_index = Select::with_theme(&theme)
        .with_prompt("SELECT AUTHORIZED SURVEY TARGET")
        .items(&targets)
        .default(0)
        .interact()?;
    let target = match target_index {
        0 => SurveyTarget::AllNearby,
        1 => SurveyTarget::Ssid(nonempty_input(&theme, "Authorized SSID")?),
        _ => SurveyTarget::Bssid(validate_bssid(&nonempty_input(
            &theme,
            "Authorized BSSID",
        )?)?),
    };
    let modes = [
        "Full environment survey",
        "Focus on selected SSID",
        "Focus on selected BSSID",
        "Custom channel plan",
    ];
    let mode_index = Select::with_theme(&theme)
        .with_prompt("SELECT SCAN MODE")
        .items(&modes)
        .default(0)
        .interact()?;
    let mode = match mode_index {
        0 => ScanMode::FullEnvironment,
        1 => ScanMode::FocusSsid,
        2 => {
            println!("Warning: channel locking reduces coverage of the surrounding wireless environment.");
            ScanMode::FocusBssid
        }
        _ => ScanMode::CustomChannels(parse_channels(&nonempty_input(
            &theme,
            "Channels (comma-separated)",
        )?)?),
    };
    let durations = [
        "Run until I press q",
        "5 minutes",
        "10 minutes",
        "15 minutes",
        "20 minutes",
        "30 minutes",
        "45 minutes",
        "60 minutes",
        "Enter a custom duration",
    ];
    let duration_index = Select::with_theme(&theme)
        .with_prompt("SELECT SCAN DURATION")
        .items(&durations)
        .default(0)
        .interact()?;
    let duration = match duration_index {
        0 => ScanDuration::UntilOperatorStops,
        1 => ScanDuration::validate(5)?,
        2 => ScanDuration::validate(10)?,
        3 => ScanDuration::validate(15)?,
        4 => ScanDuration::validate(20)?,
        5 => ScanDuration::validate(30)?,
        6 => ScanDuration::validate(45)?,
        7 => ScanDuration::validate(60)?,
        _ => ScanDuration::validate(
            Input::<u32>::with_theme(&theme)
                .with_prompt("Whole minutes")
                .interact_text()?,
        )?,
    };
    let coverage_options = [
        "Exterior perimeter",
        "Main entrances",
        "Public lobby",
        "Hallways",
        "Payment locations",
        "Administrative areas",
        "Conference or meeting rooms",
        "Stairwells",
        "Elevators",
        "Equipment rooms, when authorized",
        "Parking or service areas",
        "Other authorized area",
    ];
    let coverage = MultiSelect::with_theme(&theme)
        .with_prompt("SURVEY COVERAGE PLAN")
        .items(&coverage_options)
        .interact()?
        .into_iter()
        .map(|index| coverage_options[index].to_owned())
        .collect::<Vec<_>>();
    println!("\nREVIEW WAR-DRIVING SCAN\n\nPurpose: {purpose}\nLocation: {location_display}\nArea: {area}\nTicket: {ticket}\nSurvey adapter: {adapter}\nTarget: {target:?}\nMode: {mode:?}\nDuration: {duration:?}\nEvidence root: {}\n\nWalk at a normal pace and pause briefly in important areas so the adapter can observe several channel cycles.", root.display());
    if !Confirm::with_theme(&theme).with_prompt("I confirm this location and selected wireless survey target are within the authorized assessment scope").default(false).interact()? { bail!("authorization confirmation is required"); }

    let timestamp = now();
    let workflow_id = format!("wireless-{timestamp}-{}", std::process::id());
    let scan_dir = allocate_scan_dir(&root, &location_slug).await?;
    tokio::fs::create_dir_all(&scan_dir).await?;
    let mut manifest = ScanManifest {
        schema_version: SCHEMA_VERSION,
        workflow_id,
        stage: WorkflowStage::ReviewAndConfirm,
        purpose,
        location_display,
        location_slug,
        building,
        floor,
        area,
        ticket,
        operator,
        initial_notes,
        adapter,
        target,
        mode,
        duration,
        coverage,
        authorization_confirmed_at: now(),
        created_at: timestamp,
    };
    atomic_json(&scan_dir.join("scan.json"), &manifest).await?;
    println!(
        "\n[ok] Authorized questionnaire persisted atomically to {}",
        scan_dir.display()
    );
    if !Confirm::with_theme(&theme)
        .with_prompt("Start this passive wireless survey now?")
        .default(false)
        .interact()?
    {
        println!("\nSurvey saved at ReviewAndConfirm. No wireless interface was changed.");
        return Ok(());
    }

    manifest.stage = WorkflowStage::RecoverySnapshot;
    persist_manifest_and_active(&scan_dir, &manifest).await?;
    println!("\nRECOVERY SNAPSHOT\n\nThe privileged runner will validate connectivity and write recovery.json before changing the adapter.");
    let runner = wireless_runner_path()?;
    let mut runner_args = vec![
        "--interface".to_owned(),
        manifest.adapter.clone(),
        "--location".to_owned(),
        manifest.location_display.clone(),
        "--report-root".to_owned(),
        workflow::data_root().display().to_string(),
        "--scan-dir".to_owned(),
        scan_dir.display().to_string(),
        "--authorized".to_owned(),
    ];
    if let Some(ssid) = emphasized_ssid(&manifest.target) {
        runner_args.extend(["--emphasize-ssid".to_owned(), ssid.to_owned()]);
    }
    match &manifest.duration {
        ScanDuration::UntilOperatorStops => runner_args.push("--until-stopped".to_owned()),
        ScanDuration::Timed { minutes } => {
            runner_args.extend(["--minutes".to_owned(), minutes.to_string()]);
        }
    }
    println!(
        "\nMONITOR MODE TRANSITION\n\nRunner: {}\nThe sudo prompt, transition output, live Airodump display, and restoration results remain in this Output pane.",
        runner.display()
    );
    manifest.stage = WorkflowStage::MonitorModeTransition;
    persist_manifest_and_active(&scan_dir, &manifest).await?;
    let status = Command::new(&runner)
        .args(&runner_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("start wireless runner {}", runner.display()))?;

    if status.success() && restoration_succeeded(&scan_dir).await {
        manifest.stage = WorkflowStage::Completed;
        atomic_json(&scan_dir.join("scan.json"), &manifest).await?;
        remove_active_state().await?;
        println!(
            "\nWAR-DRIVING SCAN COMPLETE\n\nEvidence\n  {}\n\nNetworking\n  Managed mode restored: Yes\n\nReports\n  summary.txt\n  summary.json",
            scan_dir.display()
        );
        Ok(())
    } else {
        manifest.stage = if restoration_succeeded(&scan_dir).await {
            WorkflowStage::CaptureFailed
        } else {
            WorkflowStage::RecoveryRequired
        };
        atomic_json(&scan_dir.join("scan.json"), &manifest).await?;
        atomic_json(&active_state_path(), &manifest).await?;
        bail!(
            "wireless runner finished with {status}; stage is {:?}. Open Interrupted Scans or Repair Wireless Networking",
            manifest.stage
        )
    }
}

fn emphasized_ssid(target: &SurveyTarget) -> Option<&str> {
    match target {
        SurveyTarget::Ssid(value) => Some(value),
        SurveyTarget::AllNearby | SurveyTarget::Bssid(_) => None,
    }
}

fn wireless_runner_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("NETSECOPS_WIRELESS_RUNNER") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        bail!(
            "NETSECOPS_WIRELESS_RUNNER is not a file: {}",
            path.display()
        );
    }
    let installed = PathBuf::from("/usr/local/share/netsecops/manual-passive-wireless-survey.sh");
    if installed.is_file() {
        return Ok(installed);
    }
    let source =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/manual-passive-wireless-survey.sh");
    if source.is_file() {
        return Ok(source);
    }
    bail!("wireless capture runner is missing; reinstall the NetSecOps Debian package")
}

async fn persist_manifest_and_active(scan_dir: &Path, manifest: &ScanManifest) -> Result<()> {
    atomic_json(&scan_dir.join("scan.json"), manifest).await?;
    atomic_json(&active_state_path(), manifest).await
}

async fn remove_active_state() -> Result<()> {
    match tokio::fs::remove_file(active_state_path()).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn restoration_succeeded(scan_dir: &Path) -> bool {
    let Ok(bytes) = tokio::fs::read(scan_dir.join("connectivity-after.json")).await else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|value| {
            value
                .get("managed_mode")
                .and_then(serde_json::Value::as_bool)
        })
        .unwrap_or(false)
}

async fn active() -> Result<()> {
    if !active_state_path().is_file() {
        println!("ACTIVE WAR-DRIVING SCAN\n\nNo active scan.");
        return Ok(());
    }
    println!(
        "ACTIVE WAR-DRIVING SCAN\n\nState file: {}",
        active_state_path().display()
    );
    Ok(())
}

async fn history(interrupted_only: bool) -> Result<()> {
    println!(
        "{}\n",
        if interrupted_only {
            "INTERRUPTED WAR-DRIVING SCANS"
        } else {
            "PAST WAR DRIVES"
        }
    );
    let dirs = scan_directories().await?;
    if dirs.is_empty() {
        println!("No scan evidence found beneath {}", war_root().display());
        return Ok(());
    }
    for dir in dirs {
        let path = dir.join("scan.json");
        match tokio::fs::read(&path)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ScanManifest>(&bytes).ok())
        {
            Some(scan) if !interrupted_only || scan.stage != WorkflowStage::Completed => {
                let observations = observed_ap_count(&dir).await?;
                println!(
                    "{} — {:?} — {:?}{}",
                    dir.display(),
                    scan.stage,
                    scan.duration,
                    observations
                        .map(|count| format!(" — APs: {count}"))
                        .unwrap_or_default()
                )
            }
            None if !interrupted_only => println!("{} — damaged or legacy manifest", dir.display()),
            _ => {}
        }
    }
    Ok(())
}

async fn observed_ap_count(scan_dir: &Path) -> Result<Option<usize>> {
    let mut entries = tokio::fs::read_dir(scan_dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.file_type().await?.is_file()
            && name.ends_with(".csv")
            && !name.ends_with(".kismet.csv")
        {
            let csv = tokio::fs::read_to_string(entry.path()).await?;
            return Ok(Some(parse_airodump_csv(&csv).len()));
        }
    }
    Ok(None)
}

async fn repair() -> Result<()> {
    require_kali().await?;
    println!("REPAIR WIRELESS NETWORKING\n");
    let interrupted = scan_directories()
        .await?
        .into_iter()
        .filter(|dir| dir.join("recovery.json").is_file())
        .collect::<Vec<_>>();
    if interrupted.is_empty() {
        println!(
            "No NetSecOps recovery snapshots were found. No processes or interfaces were changed."
        );
    } else {
        println!("Found {} recovery snapshot(s). Automatic mutation is withheld unless a snapshot can be fully validated against PHY, permanent MAC, driver, process start time, executable, and arguments.", interrupted.len());
    }
    println!("\nFallback inspection (use actual detected names):\n  iw dev\n  sudo airmon-ng stop <actual-monitor-interface>\n  sudo systemctl restart NetworkManager\n  nmcli device status\n  nmcli connection show\n  nmcli connection up <previous-saved-profile>");
    Ok(())
}

async fn storage() -> Result<()> {
    let root = war_root();
    println!("MANAGE WAR-DRIVING STORAGE\n\nReport root: {}\nScan directories: {}\n\nDeletion requires an explicit scan, containment and symlink validation, inactive/recovery checks, and typed DELETE confirmation. No scan was selected, so nothing was deleted.", root.display(), scan_directories().await?.len());
    Ok(())
}

async fn settings() -> Result<()> {
    println!("WAR-DRIVING SETTINGS\n\nDiscovery period: 20 seconds\nTimed duration range: {MIN_DURATION_MINUTES}-{MAX_DURATION_MINUTES} minutes\nPaused time: excluded from countdown\nRequired tools: {}\nOptional tools: {}", REQUIRED_TOOLS.join(", "), OPTIONAL_TOOLS.join(", "));
    Ok(())
}

async fn wireless_interfaces() -> Result<Vec<String>> {
    let output = structured_output("iw", &["dev"]).await?;
    let mut found = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Interface "))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    found.sort();
    found.dedup();
    Ok(found)
}

async fn structured_output(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("execute {program}"))?;
    if !output.status.success() {
        bail!(
            "{program} {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_airodump_csv(value: &str) -> Vec<AccessPoint> {
    let mut aps = BTreeMap::<String, AccessPoint>::new();
    for line in value.lines() {
        let columns = line.split(',').map(str::trim).collect::<Vec<_>>();
        if columns.len() < 14 || validate_bssid(columns[0]).is_err() {
            continue;
        }
        let bssid = columns[0].to_ascii_uppercase();
        aps.insert(
            bssid.clone(),
            AccessPoint {
                bssid,
                channel: columns[3].parse().ok(),
                privacy: columns[5].to_owned(),
                power_dbm: columns[8].parse().ok(),
                ssid: (!columns[13].is_empty()).then(|| columns[13].to_owned()),
            },
        );
    }
    aps.into_values().collect()
}

fn parse_channels(value: &str) -> Result<Vec<u16>> {
    let mut channels = BTreeSet::new();
    for item in value.split(',') {
        let channel: u16 = item
            .trim()
            .parse()
            .context("channels must be comma-separated numbers")?;
        if !(1..=233).contains(&channel) {
            bail!("channel {channel} is outside the validated 1-233 range");
        }
        channels.insert(channel);
    }
    if channels.is_empty() {
        bail!("select at least one channel");
    }
    Ok(channels.into_iter().collect())
}

fn validate_interface(value: &str) -> Result<String> {
    if value.is_empty()
        || value.len() > 15
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!("invalid wireless interface name");
    }
    Ok(value.to_owned())
}

fn validate_bssid(value: &str) -> Result<String> {
    let normalized = value.trim().to_ascii_uppercase();
    let bytes = normalized.split(':').collect::<Vec<_>>();
    if bytes.len() != 6
        || bytes
            .iter()
            .any(|byte| byte.len() != 2 || !byte.chars().all(|c| c.is_ascii_hexdigit()))
    {
        bail!("BSSID must contain six colon-separated hexadecimal bytes");
    }
    Ok(normalized)
}

fn safe_slug(value: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        bail!("location must contain 1-80 characters");
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || Path::new(trimmed)
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("unsafe location name");
    }
    let slug = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else if matches!(c, '-' | '_' | ' ') {
                '-'
            } else {
                '_'
            }
        })
        .collect::<String>();
    if slug == "."
        || slug == ".."
        || Path::new(&slug)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        bail!("unsafe location name");
    }
    Ok(slug.trim_matches('-').to_owned())
}

fn war_root() -> PathBuf {
    workflow::data_root().join("war-driving")
}
fn active_state_path() -> PathBuf {
    war_root().join("active.json")
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

async fn load_location_names() -> Result<Vec<String>> {
    let path = workflow::data_root().join("locations.json");
    match tokio::fs::read(path).await {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(vec!["Sample-Site-A".into(), "Sample-Site-B".into()])
        }
        Err(error) => Err(error.into()),
    }
}

async fn probe_writable(root: &Path) -> Result<()> {
    let probe = root.join(format!(".write-probe-{}", std::process::id()));
    tokio::fs::write(&probe, b"netsecops").await?;
    tokio::fs::remove_file(probe).await?;
    Ok(())
}

async fn allocate_scan_dir(root: &Path, location: &str) -> Result<PathBuf> {
    let date = chrono::Local::now().format("%Y-%m-%d").to_string();
    let parent = root.join(location).join(date);
    for index in 1_u32.. {
        let candidate = parent.join(format!("scan-{index}"));
        if tokio::fs::symlink_metadata(&candidate).await.is_err() {
            return Ok(candidate);
        }
    }
    unreachable!()
}

async fn atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().context("state path has no parent")?;
    tokio::fs::create_dir_all(parent).await?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    tokio::fs::write(&temporary, serde_json::to_vec_pretty(value)?).await?;
    tokio::fs::rename(&temporary, path).await?;
    Ok(())
}

async fn scan_directories() -> Result<Vec<PathBuf>> {
    let root = war_root();
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut pending = vec![root.clone()];
    let mut found = Vec::new();
    while let Some(dir) = pending.pop() {
        let mut entries = tokio::fs::read_dir(&dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let kind = entry.file_type().await?;
            if kind.is_symlink() {
                continue;
            }
            let path = entry.path();
            if kind.is_dir() {
                if path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("scan-"))
                {
                    found.push(path);
                } else {
                    pending.push(path);
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn nonempty_input(theme: &ColorfulTheme, prompt: &str) -> Result<String> {
    let value = Input::<String>::with_theme(theme)
        .with_prompt(prompt)
        .interact_text()?;
    let value = value.trim().to_owned();
    if value.is_empty() {
        bail!("{prompt} cannot be empty");
    }
    Ok(value)
}
fn optional_input(theme: &ColorfulTheme, prompt: &str) -> Result<String> {
    Ok(Input::<String>::with_theme(theme)
        .with_prompt(prompt)
        .allow_empty(true)
        .interact_text()?
        .trim()
        .to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_kali_but_not_debian_like_distribution() {
        let kali = parse_os_release(
            "ID=kali\nID_LIKE=debian\nPRETTY_NAME=\"Kali GNU/Linux Rolling\"\nVERSION_ID=2026.2",
            "linux",
        );
        assert!(kali.is_kali);
        let ubuntu = parse_os_release("ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=Ubuntu", "linux");
        assert!(!ubuntu.is_kali);
    }

    #[test]
    fn distinguishes_supported_operating_systems() {
        assert_eq!(
            parse_os_release("", "windows").operating_system,
            OperatingSystem::Windows
        );
        assert_eq!(
            parse_os_release("", "macos").operating_system,
            OperatingSystem::MacOs
        );
        assert_eq!(
            parse_os_release("ID=fedora", "linux").operating_system,
            OperatingSystem::Linux
        );
    }

    #[test]
    fn duration_rejects_zero_and_excessive_values() {
        assert!(ScanDuration::validate(0).is_err());
        assert!(ScanDuration::validate(MAX_DURATION_MINUTES + 1).is_err());
        assert_eq!(
            ScanDuration::validate(5).unwrap(),
            ScanDuration::Timed { minutes: 5 }
        );
    }

    #[test]
    fn parses_partial_csv_hidden_and_duplicate_bssids() {
        let csv = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\nAA:BB:CC:DD:EE:01, x, x, 6, 54, WPA2, CCMP, PSK, -42, 2, 0, 0.0.0.0, 4, Lab1,\nAA:BB:CC:DD:EE:02, x, x, 11, 54, WPA2, CCMP, PSK, -60, 2, 0, 0.0.0.0, 0, ,\nAA:BB:CC:DD:EE:01, x, x, 1";
        let aps = parse_airodump_csv(csv);
        assert_eq!(aps.len(), 2);
        assert_eq!(
            aps.iter()
                .find(|ap| ap.ssid.as_deref() == Some("Lab1"))
                .unwrap()
                .power_dbm,
            Some(-42)
        );
        assert!(aps.iter().any(|ap| ap.ssid.is_none()));
    }

    #[test]
    fn validates_targets_channels_and_paths() {
        assert_eq!(
            validate_bssid("aa:bb:cc:dd:ee:ff").unwrap(),
            "AA:BB:CC:DD:EE:FF"
        );
        assert!(validate_bssid("not-a-bssid").is_err());
        assert_eq!(parse_channels("36, 1,36").unwrap(), vec![1, 36]);
        assert!(parse_channels("1; rm").is_err());
        assert!(safe_slug("../").is_err());
        assert_eq!(
            safe_slug("Adult Activity Center").unwrap(),
            "adult-activity-center"
        );
    }
}
