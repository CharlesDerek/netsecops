use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Local, Utc};
use clap::{Args, Subcommand};
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Select};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    signal,
    sync::Mutex,
    time::{sleep, Duration},
};

const SCAN_STATE_SCHEMA_VERSION: u32 = 2;

const DEFAULT_LOCATIONS: &[&str] = &["Sample-Site-A", "Sample-Site-B"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct ScanProfile {
    name: String,
    timing: u8,
    tcp_connect: bool,
    udp: bool,
    max_retries: u8,
    host_timeout_seconds: u32,
    port_start: u16,
    port_end: u16,
    #[serde(default = "default_inter_scan_pause_seconds")]
    inter_scan_pause_seconds: u64,
}

const fn default_inter_scan_pause_seconds() -> u64 {
    1
}

impl Default for ScanProfile {
    fn default() -> Self {
        Self {
            name: "Kali audit default".into(),
            timing: 4,
            tcp_connect: true,
            udp: true,
            max_retries: 2,
            host_timeout_seconds: 60,
            port_start: 0,
            port_end: u16::MAX,
            inter_scan_pause_seconds: default_inter_scan_pause_seconds(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ProfileSettings {
    active: String,
    profiles: Vec<ScanProfile>,
}

impl Default for ProfileSettings {
    fn default() -> Self {
        let profile = ScanProfile::default();
        Self {
            active: profile.name.clone(),
            profiles: vec![profile],
        }
    }
}

#[derive(Subcommand)]
pub enum WorkflowCommand {
    /// Interactively select location, direction, and network.
    Start,
    /// Validate inputs and preview outputs without invoking Nmap.
    DryRun,
    /// Show every expected location/direction and its completion state.
    Status,
    /// Mark an item complete without scanning.
    Complete(CompleteArgs),
    /// Edit the persisted location checklist.
    Locations,
    /// Configure, create, select, or reset scan profiles.
    Settings,
    /// Show scan durations and medians by location.
    Metrics,
    /// Show the nested failed-scan recovery tree.
    Failures,
}

#[derive(Args)]
pub struct CompleteArgs {
    location: String,
    direction: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScanRecord {
    #[serde(default = "legacy_scan_state_version")]
    schema_version: u32,
    location: String,
    direction: String,
    network: String,
    scan_number: u8,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    success: bool,
    output_base: String,
    #[serde(default)]
    console_log: Option<String>,
    attempts: u32,
    note: String,
}

const fn legacy_scan_state_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactCheck {
    extension: String,
    bytes: u64,
    state: String,
}

#[derive(Serialize, Deserialize)]
struct FailureRecord {
    record: ScanRecord,
    profile: ScanProfile,
    artifacts: Vec<ArtifactCheck>,
    retry_delay_seconds: u64,
    recovery_action: String,
}

pub async fn command(command: WorkflowCommand) -> Result<()> {
    match command {
        WorkflowCommand::Start => start_prompt(&ColorfulTheme::default(), false).await,
        WorkflowCommand::DryRun => start_prompt(&ColorfulTheme::default(), true).await,
        WorkflowCommand::Status => status().await,
        WorkflowCommand::Complete(args) => manual_complete(&args.location, &args.direction).await,
        WorkflowCommand::Locations => edit_locations(&ColorfulTheme::default()).await,
        WorkflowCommand::Settings => profile_settings(&ColorfulTheme::default()).await,
        WorkflowCommand::Metrics => metrics().await,
        WorkflowCommand::Failures => failure_tree().await,
    }
}

pub async fn interactive() -> Result<()> {
    let theme = ColorfulTheme::default();
    loop {
        let action = Select::with_theme(&theme)
            .with_prompt("Location scan workflow")
            .items(&[
                "Start/resume scans",
                "Dry run (no scan)",
                "Completion checklist",
                "Mark complete",
                "Edit locations",
                "Scan settings and profiles",
                "Duration metrics",
                "Failure/recovery tree",
                "Back",
            ])
            .default(0)
            .interact()?;
        match action {
            0 => start_prompt(&theme, false).await?,
            1 => start_prompt(&theme, true).await?,
            2 => status().await?,
            3 => {
                let location = pick_location(&theme).await?;
                let direction = pick_direction(&theme)?;
                manual_complete(&location, direction).await?;
            }
            4 => edit_locations(&theme).await?,
            5 => profile_settings(&theme).await?,
            6 => metrics().await?,
            7 => failure_tree().await?,
            _ => return Ok(()),
        }
    }
}

async fn start_prompt(theme: &ColorfulTheme, dry_run: bool) -> Result<()> {
    ensure_layout().await?;
    let profile = active_profile().await?;
    let location = pick_location(theme).await?;
    let direction = pick_direction(theme)?.to_string();
    let Some(network) = pick_network(theme).await? else {
        return Ok(());
    };
    let shutdown = !dry_run
        && Confirm::with_theme(theme)
            .with_prompt("Power off this laptop after all three successful scans?")
            .default(false)
            .interact()?;

    println!(
        "\nLocation: {location}\nDirection: {direction}\nNetwork: {network}\n{}\nNo scan has started.",
        profile_summary(&profile)
    );
    if dry_run {
        let stamp = Local::now().format("%Y%m%d-%H%M");
        let base = item_dir(&location, &direction)
            .join(format!("{location}-{direction}-{stamp}-scan1-attempt1"));
        println!(
            "\n[DRY RUN] Would execute:\nsudo nmap {} -oA {} {}",
            profile_args(&profile).join(" "),
            base.display(),
            network
        );
        println!("[DRY RUN] No Nmap process was started and no scan record was marked successful.");
        return Ok(());
    }
    if !Confirm::with_theme(theme)
        .with_prompt("Are you sure?")
        .default(false)
        .interact()?
    {
        bail!("workflow cancelled at first confirmation")
    }
    if !Confirm::with_theme(theme)
        .with_prompt("Final confirmation: is this exact target authorized to scan now?")
        .default(false)
        .interact()?
    {
        bail!("workflow cancelled at second confirmation")
    }

    run_three(&location, &direction, &network, &profile).await?;
    if shutdown {
        println!("All scans completed. Requesting system shutdown.");
        let status = Command::new("systemctl")
            .args(["poweroff"])
            .status()
            .await?;
        if !status.success() {
            bail!("systemctl poweroff failed; run it manually with appropriate privileges")
        }
    }
    Ok(())
}

async fn pick_network(theme: &ColorfulTheme) -> Result<Option<String>> {
    let connected = connected_networks().await;
    let mut choices = connected
        .iter()
        .map(|(interface, network)| format!("{interface}: {network}"))
        .collect::<Vec<_>>();
    choices.push("Enter an authorized network manually".into());
    choices.push("Back".into());
    let selected = Select::with_theme(theme)
        .with_prompt("Authorized network (selecting does not start a scan)")
        .items(&choices)
        .default(0)
        .interact()?;
    if selected < connected.len() {
        return Ok(Some(connected[selected].1.clone()));
    }
    if selected == connected.len() {
        let network: String = Input::with_theme(theme)
            .with_prompt("Authorized IPv4 network (/24 default)")
            .default("10.0.0.0/24".into())
            .interact_text()?;
        return Ok(Some(normalize_network(&network)?));
    }
    Ok(None)
}

async fn connected_networks() -> Vec<(String, String)> {
    let Ok(output) = Command::new("ip")
        .args(["-o", "-4", "addr", "show", "up", "scope", "global"])
        .output()
        .await
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut networks = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let inet = fields.iter().position(|field| *field == "inet")?;
            let interface = fields.get(1)?.trim_end_matches(':').to_string();
            let network = normalize_network(fields.get(inet + 1)?).ok()?;
            Some((interface, network))
        })
        .collect::<Vec<_>>();
    networks.sort();
    networks.dedup();
    networks
}

async fn pick_location(theme: &ColorfulTheme) -> Result<String> {
    let locations = load_locations().await?;
    let choice = Select::with_theme(theme)
        .with_prompt("Location")
        .items(&locations)
        .default(0)
        .interact()?;
    Ok(locations[choice].clone())
}

fn pick_direction(theme: &ColorfulTheme) -> Result<&'static str> {
    const DIRECTIONS: &[&str] = &["external-to-audit", "audit-to-external"];
    let choice = Select::with_theme(theme)
        .with_prompt("Traffic direction")
        .items(DIRECTIONS)
        .default(0)
        .interact()?;
    Ok(DIRECTIONS[choice])
}

async fn run_three(
    location: &str,
    direction: &str,
    network: &str,
    profile: &ScanProfile,
) -> Result<()> {
    let dir = item_dir(location, direction);
    tokio::fs::create_dir_all(&dir).await?;
    let completed = successful_count(&dir).await?;
    if completed >= 3 {
        println!("All three scans already exist for {location}-{direction}.");
        return Ok(());
    }
    if completed > 0 {
        println!("Resuming after {completed} successful scan(s).");
    }

    for number in (completed + 1)..=3 {
        if number > 1 {
            let pause = profile.inter_scan_pause_seconds;
            println!("Backup scan {number} is pending. Press Ctrl-C now to finish with the good scan(s), or wait {pause} second(s).");
            tokio::select! {
                _ = sleep(Duration::from_secs(pause)) => {},
                _ = signal::ctrl_c() => { println!("Stopped cleanly with {}/3 successful scan(s).", number - 1); return Ok(()) }
            }
        }
        run_until_success(location, direction, network, number, &dir, profile).await?;
    }
    tokio::fs::write(
        dir.join("COMPLETE"),
        format!("{}\n", Utc::now().to_rfc3339()),
    )
    .await?;
    println!("[complete] {location}-{direction}: 3/3 successful scans");
    Ok(())
}

async fn run_until_success(
    location: &str,
    direction: &str,
    network: &str,
    number: u8,
    dir: &Path,
    profile: &ScanProfile,
) -> Result<()> {
    let mut attempt = next_attempt_number(dir, number).await?;
    loop {
        let stamp = Local::now().format("%Y%m%d-%H%M");
        let basename = format!("{location}-{direction}-{stamp}-scan{number}-attempt{attempt}");
        let output_base = dir.join(&basename);
        let console_log = output_base.with_extension("console.log");
        let started = Utc::now();
        println!("Starting scan {number}/3, attempt {attempt}: {basename}");
        let privileged = is_root().await;
        let mut process = if privileged {
            Command::new("nmap")
        } else {
            let mut command = Command::new("sudo");
            command.arg("nmap");
            command
        };
        if !privileged {
            println!("Nmap TCP+UDP scanning requires privilege; sudo may request your password.");
        }
        let mut child = process
            .args(profile_args(profile))
            .arg("-oA")
            .arg(&output_base)
            .arg(network)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("could not execute nmap; install it or run the bootstrap installer")?;
        let stdout = child.stdout.take().context("capture Nmap stdout")?;
        let stderr = child.stderr.take().context("capture Nmap stderr")?;
        let log = Arc::new(Mutex::new(
            tokio::fs::File::create(&console_log)
                .await
                .with_context(|| format!("create {}", console_log.display()))?,
        ));
        let stdout_task = tokio::spawn(copy_verbose_output(
            stdout,
            log.clone(),
            tokio::io::stdout(),
        ));
        let stderr_task = tokio::spawn(copy_verbose_output(stderr, log, tokio::io::stderr()));
        let status = child.wait().await.context("wait for Nmap")?;
        stdout_task.await.context("join Nmap stdout capture")??;
        stderr_task.await.context("join Nmap stderr capture")??;
        let artifacts = inspect_outputs(&output_base).await;
        let outputs_valid = artifacts.iter().all(|artifact| artifact.state == "valid");
        let success = status.success() && outputs_valid;
        let finished = Utc::now();
        let record = ScanRecord {
            schema_version: SCAN_STATE_SCHEMA_VERSION,
            location: location.into(),
            direction: direction.into(),
            network: network.into(),
            scan_number: number,
            started_at: started,
            finished_at: finished,
            success,
            output_base: output_base.display().to_string(),
            console_log: Some(console_log.display().to_string()),
            attempts: attempt,
            note: if success {
                "valid output set".into()
            } else {
                format!(
                    "exit status {status}; {}",
                    artifacts
                        .iter()
                        .map(|item| format!(
                            "{}={}({} bytes)",
                            item.extension, item.state, item.bytes
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
        };
        append_csv(&record).await?;
        write_scan_state(dir, number, &record).await?;
        if success {
            println!("[ok] scan {number}/3: {}", output_base.display());
            return Ok(());
        }

        let base = if attempt == 1 {
            60
        } else {
            900_u64.saturating_mul(2_u64.saturating_pow(attempt.saturating_sub(2).min(6)))
        };
        let jitter = rand::thread_rng().gen_range(0..=(base / 5).max(1));
        let delay = base.saturating_add(jitter);
        write_failure(
            dir,
            number,
            attempt,
            FailureRecord {
                record: record.clone(),
                profile: profile.clone(),
                artifacts,
                retry_delay_seconds: delay,
                recovery_action: format!(
                    "backtrack to scan {number}; preserve scans 1..{} and retry this missing depth",
                    number.saturating_sub(1)
                ),
            },
        )
        .await?;
        eprintln!("[failed] scan {number}, attempt {attempt}; retrying in {delay}s (Ctrl-C to stop safely)");
        tokio::select! {
            _ = sleep(Duration::from_secs(delay)) => {},
            _ = signal::ctrl_c() => { bail!("stopped safely; resume this workflow later") }
        }
        attempt = attempt.saturating_add(1);
    }
}

async fn copy_verbose_output<R, W>(
    mut source: R,
    log: Arc<Mutex<tokio::fs::File>>,
    mut destination: W,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = [0_u8; 8192];
    loop {
        let read = source.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        destination.write_all(&buffer[..read]).await?;
        destination.flush().await?;
        let mut log = log.lock().await;
        log.write_all(&buffer[..read]).await?;
        log.flush().await?;
    }
    Ok(())
}

async fn next_attempt_number(dir: &Path, scan: u8) -> Result<u32> {
    let path = dir.join(format!("scan-{scan}.json"));
    let previous = match tokio::fs::read(path).await {
        Ok(bytes) => Some(read_scan_record(&bytes)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let mut highest = previous.map(|record| record.attempts).unwrap_or(0);
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(highest.saturating_add(1).max(1))
        }
        Err(error) => return Err(error.into()),
    };
    while let Some(entry) = entries.next_entry().await? {
        if let Some(attempt) = attempt_from_artifact_name(&entry.file_name(), scan) {
            highest = highest.max(attempt);
        }
    }
    Ok(highest.saturating_add(1).max(1))
}

fn attempt_from_artifact_name(name: &std::ffi::OsStr, scan: u8) -> Option<u32> {
    let name = name.to_str()?;
    let marker = format!("-scan{scan}-attempt");
    let suffix = name.rsplit_once(&marker)?.1;
    let digits = suffix
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect::<String>();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn read_scan_record(bytes: &[u8]) -> Result<ScanRecord> {
    let mut record: ScanRecord =
        serde_json::from_slice(bytes).context("read persistent scan state")?;
    if record.schema_version > SCAN_STATE_SCHEMA_VERSION {
        bail!(
            "scan state schema {} is newer than supported schema {}",
            record.schema_version,
            SCAN_STATE_SCHEMA_VERSION
        );
    }
    if record.schema_version < SCAN_STATE_SCHEMA_VERSION {
        record.schema_version = SCAN_STATE_SCHEMA_VERSION;
    }
    Ok(record)
}

async fn write_scan_state(dir: &Path, number: u8, record: &ScanRecord) -> Result<()> {
    let path = dir.join(format!("scan-{number}.json"));
    let temporary = dir.join(format!(".scan-{number}.json.tmp"));
    tokio::fs::write(&temporary, serde_json::to_vec_pretty(record)?).await?;
    tokio::fs::rename(&temporary, &path).await?;
    Ok(())
}

async fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .await
        .map(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "0"
        })
        .unwrap_or(false)
}

async fn inspect_outputs(base: &Path) -> Vec<ArtifactCheck> {
    let mut output = Vec::new();
    for extension in ["nmap", "gnmap", "xml"] {
        let (bytes, state) = match tokio::fs::metadata(base.with_extension(extension)).await {
            Ok(metadata) if metadata.len() > 0 => (metadata.len(), "valid"),
            Ok(_) => (0, "empty"),
            Err(_) => (0, "missing"),
        };
        output.push(ArtifactCheck {
            extension: extension.into(),
            bytes,
            state: state.into(),
        });
    }
    output
}

async fn write_failure(dir: &Path, scan: u8, attempt: u32, failure: FailureRecord) -> Result<()> {
    let path = dir
        .join("failures")
        .join(format!("scan-{scan}"))
        .join(format!("attempt-{attempt}.json"));
    tokio::fs::create_dir_all(path.parent().expect("failure parent")).await?;
    tokio::fs::write(path, serde_json::to_vec_pretty(&failure)?).await?;
    Ok(())
}

async fn append_csv(record: &ScanRecord) -> Result<()> {
    let path = data_root().join("scan-breakdown.csv");
    let new = tokio::fs::metadata(&path).await.is_err();
    let mut line = String::new();
    if new {
        line.push_str("location,direction,network,scan_number,started_at,finished_at,success,attempts,output_base,note\n");
    }
    line.push_str(&format!(
        "{},{},{},{},{},{},{},{},{},{}\n",
        record.location,
        record.direction,
        record.network,
        record.scan_number,
        record.started_at.to_rfc3339(),
        record.finished_at.to_rfc3339(),
        record.success,
        record.attempts,
        csv_escape(&record.output_base),
        csv_escape(&record.note)
    ));
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    file.write_all(line.as_bytes()).await?;
    Ok(())
}

fn csv_escape(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

async fn ensure_layout() -> Result<()> {
    for location in load_locations().await? {
        for direction in ["external-to-audit", "audit-to-external"] {
            tokio::fs::create_dir_all(item_dir(&location, direction)).await?;
        }
    }
    Ok(())
}

async fn status() -> Result<()> {
    ensure_layout().await?;
    for location in load_locations().await? {
        for direction in ["external-to-audit", "audit-to-external"] {
            let dir = item_dir(&location, direction);
            let count = successful_count(&dir).await?;
            let manual = tokio::fs::metadata(dir.join("MANUALLY-COMPLETE"))
                .await
                .is_ok();
            println!(
                "{} {:<20} {}/3{}",
                if count > 0 || manual { "[x]" } else { "[ ]" },
                format!("{location}-{direction}"),
                count,
                if manual { " (manual)" } else { "" }
            );
        }
    }
    Ok(())
}

async fn successful_count(dir: &Path) -> Result<u8> {
    let mut count = 0;
    for number in 1..=3 {
        let path = dir.join(format!("scan-{number}.json"));
        if let Ok(bytes) = tokio::fs::read(path).await {
            if read_scan_record(&bytes).map(|r| r.success).unwrap_or(false) {
                count += 1;
            }
        }
    }
    Ok(count)
}

async fn manual_complete(location: &str, direction: &str) -> Result<()> {
    let location = location.to_uppercase();
    if !load_locations().await?.contains(&location) {
        bail!("unknown location; use workflow status to see valid names")
    }
    if !["external-to-audit", "audit-to-external"].contains(&direction) {
        bail!("direction must be external-to-audit or audit-to-external")
    }
    let dir = item_dir(&location, direction);
    tokio::fs::create_dir_all(&dir).await?;
    tokio::fs::write(
        dir.join("MANUALLY-COMPLETE"),
        format!("{}\n", Utc::now().to_rfc3339()),
    )
    .await?;
    println!("Marked {location}-{direction} complete manually.");
    Ok(())
}

async fn load_locations() -> Result<Vec<String>> {
    let path = data_root().join("locations.json");
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let locations: Vec<String> =
                serde_json::from_slice(&bytes).context("read locations.json")?;
            if locations.is_empty() {
                bail!("locations.json cannot contain an empty checklist")
            }
            Ok(locations)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(DEFAULT_LOCATIONS
            .iter()
            .map(|value| (*value).to_string())
            .collect()),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

fn profiles_path() -> PathBuf {
    data_root().join("scan-profiles.json")
}

async fn load_profile_settings() -> Result<ProfileSettings> {
    match tokio::fs::read(profiles_path()).await {
        Ok(bytes) => {
            let settings: ProfileSettings = serde_json::from_slice(&bytes)?;
            if settings.profiles.is_empty() {
                bail!("scan-profiles.json must contain at least one profile")
            }
            Ok(settings)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(ProfileSettings::default())
        }
        Err(error) => Err(error.into()),
    }
}

async fn save_profile_settings(settings: &ProfileSettings) -> Result<()> {
    tokio::fs::create_dir_all(data_root()).await?;
    let path = profiles_path();
    let temporary = path.with_extension("json.tmp");
    tokio::fs::write(&temporary, serde_json::to_vec_pretty(settings)?).await?;
    tokio::fs::rename(temporary, path).await?;
    Ok(())
}

async fn active_profile() -> Result<ScanProfile> {
    let settings = load_profile_settings().await?;
    settings
        .profiles
        .into_iter()
        .find(|profile| profile.name == settings.active)
        .context("active scan profile is missing")
}

fn profile_args(profile: &ScanProfile) -> Vec<String> {
    let mut args = vec!["--privileged".into()];
    if profile.tcp_connect {
        args.push("-sT".into());
    }
    if profile.udp {
        args.push("-sU".into());
    }
    args.extend([
        format!("-T{}", profile.timing),
        "--max-retries".into(),
        profile.max_retries.to_string(),
        "--host-timeout".into(),
        format!("{}s", profile.host_timeout_seconds),
        "-p".into(),
        format!("{}-{}", profile.port_start, profile.port_end),
    ]);
    args
}

fn profile_summary(profile: &ScanProfile) -> String {
    format!(
        "Profile: {}\nDepth: {}{}, T{}, ports {}-{}, Nmap retries {}, host timeout {}s, pause between scans {}s",
        profile.name,
        if profile.tcp_connect {
            "TCP connect"
        } else {
            ""
        },
        if profile.udp {
            if profile.tcp_connect {
                " + UDP"
            } else {
                "UDP"
            }
        } else {
            ""
        },
        profile.timing,
        profile.port_start,
        profile.port_end,
        profile.max_retries,
        profile.host_timeout_seconds,
        profile.inter_scan_pause_seconds
    )
}

fn print_profile_help() {
    println!(
        "\
Timing T1-T5:
  T1 very slow/polite; lowest network pressure, longest runtime.
  T2 slow; reduced pressure for fragile or congested links.
  T3 normal; balanced Nmap timing.
  T4 aggressive (default); faster on reliable local networks, more traffic/load.
  T5 very aggressive; fastest but most likely to lose responses or stress a link.
TCP connect: completes operating-system TCP handshakes; broad TCP evidence without stealth.
UDP: substantially increases depth and runtime because silence may require retries/timeouts.
Ports: 0-65535 is maximum service depth; narrower ranges finish faster but omit evidence.
Nmap retries: more retries improve coverage on lossy links but increase duration.
Host timeout: caps time spent on a host; short values may truncate slow/deep scans.
Pause between scans: wait before scans two and three; the default is 1 second.
The application always keeps explicit confirmations, three evidence scans, output validation,
resumable recovery, and direct process arguments regardless of profile."
    );
}

async fn profile_settings(theme: &ColorfulTheme) -> Result<()> {
    loop {
        let mut settings = load_profile_settings().await?;
        println!("Active: {}", settings.active);
        let action = Select::with_theme(theme)
            .with_prompt("Scan settings and profiles")
            .items(&[
                "Explain settings and tradeoffs",
                "Select active profile",
                "Create custom profile",
                "Edit profile",
                "Delete custom profile",
                "Wipe profiles to defaults",
                "Back",
            ])
            .default(0)
            .interact()?;
        match action {
            0 => print_profile_help(),
            1 => {
                let names = settings
                    .profiles
                    .iter()
                    .map(|profile| profile.name.clone())
                    .collect::<Vec<_>>();
                let selected = Select::with_theme(theme)
                    .with_prompt("Active scan profile")
                    .items(&names)
                    .interact()?;
                settings.active = names[selected].clone();
                save_profile_settings(&settings).await?;
                println!("[ok] Active profile: {}", settings.active);
            }
            2 => {
                print_profile_help();
                let name: String = Input::with_theme(theme)
                    .with_prompt("Custom profile name")
                    .interact_text()?;
                if name.trim().is_empty()
                    || settings
                        .profiles
                        .iter()
                        .any(|profile| profile.name == name.trim())
                {
                    bail!("profile name must be non-empty and unique")
                }
                let mut profile = ScanProfile {
                    name: name.trim().to_string(),
                    ..ScanProfile::default()
                };
                edit_profile(theme, &mut profile)?;
                settings.active = profile.name.clone();
                settings.profiles.push(profile);
                save_profile_settings(&settings).await?;
            }
            3 => {
                let names = settings
                    .profiles
                    .iter()
                    .map(|profile| profile.name.clone())
                    .collect::<Vec<_>>();
                let selected = Select::with_theme(theme)
                    .with_prompt("Profile to edit")
                    .items(&names)
                    .interact()?;
                let old_name = settings.profiles[selected].name.clone();
                edit_profile(theme, &mut settings.profiles[selected])?;
                if settings.active == old_name {
                    settings.active = settings.profiles[selected].name.clone();
                }
                save_profile_settings(&settings).await?;
            }
            4 if settings.profiles.len() > 1 => {
                let names = settings
                    .profiles
                    .iter()
                    .map(|profile| profile.name.clone())
                    .collect::<Vec<_>>();
                let selected = Select::with_theme(theme)
                    .with_prompt("Profile to delete")
                    .items(&names)
                    .interact()?;
                let removed = settings.profiles.remove(selected);
                if settings.active == removed.name {
                    settings.active = settings.profiles[0].name.clone();
                }
                save_profile_settings(&settings).await?;
            }
            4 => println!("At least one profile is required."),
            5 => {
                if Confirm::with_theme(theme)
                    .with_prompt("Wipe all custom profiles and restore the T4 Kali audit default?")
                    .default(false)
                    .interact()?
                {
                    save_profile_settings(&ProfileSettings::default()).await?;
                    println!("[ok] Scan profiles reset to defaults.");
                }
            }
            _ => return Ok(()),
        }
    }
}

fn edit_profile(theme: &ColorfulTheme, profile: &mut ScanProfile) -> Result<()> {
    let timing: u8 = Input::with_theme(theme)
        .with_prompt("Nmap timing level T1-T5")
        .default(profile.timing)
        .validate_with(|value: &u8| {
            if (1..=5).contains(value) {
                Ok(())
            } else {
                Err("enter 1 through 5")
            }
        })
        .interact_text()?;
    let tcp_connect = Confirm::with_theme(theme)
        .with_prompt("Include TCP connect scanning?")
        .default(profile.tcp_connect)
        .interact()?;
    let udp = Confirm::with_theme(theme)
        .with_prompt("Include UDP scanning? (much deeper/slower)")
        .default(profile.udp)
        .interact()?;
    if !tcp_connect && !udp {
        bail!("profile must enable TCP connect, UDP, or both")
    }
    let max_retries: u8 = Input::with_theme(theme)
        .with_prompt("Nmap retries per probe (0-10)")
        .default(profile.max_retries)
        .validate_with(|value: &u8| {
            if *value <= 10 {
                Ok(())
            } else {
                Err("enter 0 through 10")
            }
        })
        .interact_text()?;
    let host_timeout_seconds: u32 = Input::with_theme(theme)
        .with_prompt("Per-host timeout in seconds (10-86400)")
        .default(profile.host_timeout_seconds)
        .validate_with(|value: &u32| {
            if (10..=86_400).contains(value) {
                Ok(())
            } else {
                Err("enter 10 through 86400")
            }
        })
        .interact_text()?;
    let port_start: u16 = Input::with_theme(theme)
        .with_prompt("First port (0-65535)")
        .default(profile.port_start)
        .interact_text()?;
    let port_end: u16 = Input::with_theme(theme)
        .with_prompt("Last port (0-65535)")
        .default(profile.port_end)
        .interact_text()?;
    if port_start > port_end {
        bail!("first port cannot be greater than last port")
    }
    let inter_scan_pause_seconds: u64 = Input::with_theme(theme)
        .with_prompt("Pause between the three scans in seconds (0-86400)")
        .default(profile.inter_scan_pause_seconds)
        .validate_with(|value: &u64| {
            if *value <= 86_400 {
                Ok(())
            } else {
                Err("enter 0 through 86400")
            }
        })
        .interact_text()?;
    *profile = ScanProfile {
        name: profile.name.clone(),
        timing,
        tcp_connect,
        udp,
        max_retries,
        host_timeout_seconds,
        port_start,
        port_end,
        inter_scan_pause_seconds,
    };
    println!("{}", profile_summary(profile));
    Ok(())
}

fn validate_location(value: &str) -> Result<String> {
    let value = value.trim().to_uppercase();
    if value.is_empty()
        || value.len() > 40
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
    {
        bail!("use 1-40 letters, numbers, hyphens, or underscores")
    }
    Ok(value)
}

async fn edit_locations(theme: &ColorfulTheme) -> Result<()> {
    let original = load_locations().await?;
    let mut locations = original.clone();
    loop {
        println!("Locations: {}", locations.join(", "));
        let action = Select::with_theme(theme)
            .with_prompt("Edit location checklist")
            .items(&[
                "Add",
                "Rename",
                "Remove",
                "Save changes",
                "Discard and go back",
            ])
            .default(0)
            .interact()?;
        match action {
            0 => {
                let value: String = Input::with_theme(theme)
                    .with_prompt("New location name")
                    .interact_text()?;
                let value = validate_location(&value)?;
                if locations.contains(&value) {
                    bail!("location {value} already exists")
                }
                locations.push(value);
                locations.sort();
            }
            1 if !locations.is_empty() => {
                let index = Select::with_theme(theme)
                    .with_prompt("Location to rename")
                    .items(&locations)
                    .interact()?;
                let value: String = Input::with_theme(theme)
                    .with_prompt("New name")
                    .with_initial_text(&locations[index])
                    .interact_text()?;
                let value = validate_location(&value)?;
                if locations
                    .iter()
                    .enumerate()
                    .any(|(other, name)| other != index && name == &value)
                {
                    bail!("location {value} already exists")
                }
                locations[index] = value;
                locations.sort();
            }
            2 if locations.len() > 1 => {
                let index = Select::with_theme(theme)
                    .with_prompt("Location to remove")
                    .items(&locations)
                    .interact()?;
                locations.remove(index);
            }
            2 => println!("At least one location is required."),
            3 => {
                if locations == original {
                    println!("No location changes to save.");
                    return Ok(());
                }
                println!(
                    "Old: {}\nNew: {}",
                    original.join(", "),
                    locations.join(", ")
                );
                if Confirm::with_theme(theme)
                    .with_prompt("Save these checklist changes?")
                    .default(false)
                    .interact()?
                {
                    tokio::fs::create_dir_all(data_root()).await?;
                    let path = data_root().join("locations.json");
                    let temporary = path.with_extension("json.tmp");
                    tokio::fs::write(&temporary, serde_json::to_vec_pretty(&locations)?).await?;
                    tokio::fs::rename(temporary, &path).await?;
                    ensure_layout().await?;
                    println!("[ok] Saved {} locations.", locations.len());
                    return Ok(());
                }
            }
            _ => return Ok(()),
        }
    }
}

async fn metrics() -> Result<()> {
    ensure_layout().await?;
    let mut overall = Vec::new();
    println!("Scan duration metrics (successful evidence scans)");
    for location in load_locations().await? {
        let mut location_values = Vec::new();
        for direction in ["external-to-audit", "audit-to-external"] {
            let dir = item_dir(&location, direction);
            for number in 1..=3 {
                let path = dir.join(format!("scan-{number}.json"));
                let Ok(bytes) = tokio::fs::read(path).await else {
                    continue;
                };
                let Ok(record) = read_scan_record(&bytes) else {
                    continue;
                };
                if record.success {
                    let seconds = (record.finished_at - record.started_at)
                        .num_seconds()
                        .max(0) as u64;
                    println!(
                        "  {} / {} / scan {}: {}",
                        location,
                        direction,
                        number,
                        format_duration(seconds)
                    );
                    location_values.push(seconds);
                    overall.push(seconds);
                }
            }
        }
        if !location_values.is_empty() {
            println!(
                "  {} median ({} scan(s)): {}",
                location,
                location_values.len(),
                format_duration(median(&mut location_values))
            );
        }
    }
    if overall.is_empty() {
        println!("No successful scan durations are available yet.");
    } else {
        let count = overall.len();
        println!(
            "Overall median ({count} scan(s)): {}",
            format_duration(median(&mut overall))
        );
    }
    println!("Duration format: dd:hh:mm:ss");
    Ok(())
}

fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        values[middle - 1]
            .saturating_add(values[middle])
            .saturating_div(2)
    } else {
        values[middle]
    }
}

fn format_duration(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    format!("{days:02}:{hours:02}:{minutes:02}:{seconds:02}")
}

async fn failure_tree() -> Result<()> {
    ensure_layout().await?;
    let mut any = false;
    println!("Failure and self-healing recovery tree");
    for location in load_locations().await? {
        for direction in ["external-to-audit", "audit-to-external"] {
            let dir = item_dir(&location, direction);
            let completed = successful_count(&dir).await?;
            let failures = dir.join("failures");
            if tokio::fs::metadata(&failures).await.is_err() {
                continue;
            }
            any = true;
            println!(
                "{location}\n└─ {direction} [{completed}/3 good; recovery depth scan {}]",
                (completed + 1).min(3)
            );
            for scan in 1..=3 {
                let scan_dir = failures.join(format!("scan-{scan}"));
                let Ok(mut entries) = tokio::fs::read_dir(&scan_dir).await else {
                    continue;
                };
                let mut records = Vec::new();
                while let Some(entry) = entries.next_entry().await? {
                    if let Ok(bytes) = tokio::fs::read(entry.path()).await {
                        if let Ok(record) = serde_json::from_slice::<FailureRecord>(&bytes) {
                            records.push(record);
                        }
                    }
                }
                records.sort_by_key(|record| record.record.attempts);
                if records.is_empty() {
                    continue;
                }
                println!("   └─ scan {scan}");
                for record in records {
                    println!(
                        "      ├─ attempt {} [{}] duration {} → retry {}s",
                        record.record.attempts,
                        record.record.note,
                        format_duration(
                            (record.record.finished_at - record.record.started_at)
                                .num_seconds()
                                .max(0) as u64
                        ),
                        record.retry_delay_seconds
                    );
                    println!("      │  recovery: {}", record.recovery_action);
                }
            }
        }
    }
    if !any {
        println!("No structured scan failures have been recorded.");
    }
    Ok(())
}

fn normalize_network(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let (ip_text, prefix) = match trimmed.split_once('/') {
        Some((ip, prefix)) => (ip, prefix.parse::<u8>()?),
        None => (trimmed, 24),
    };
    if prefix > 32 {
        bail!("IPv4 prefix must be between 0 and 32")
    }
    let ip: Ipv4Addr = ip_text
        .parse()
        .context("enter a concrete IPv4 address such as 10.20.30.0 or 192.168.1.0")?;
    let bits = u32::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ok(format!("{}/{}", Ipv4Addr::from(bits & mask), prefix))
}

pub(crate) fn data_root() -> PathBuf {
    std::env::var_os("NETSECOPS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join("NetSecOps-Audits")
        })
}
fn item_dir(location: &str, direction: &str) -> PathBuf {
    data_root().join(location).join(direction)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_scan_state_migrates_without_requiring_new_artifacts() {
        let legacy = br#"{
            "location":"Sample-Site-A",
            "direction":"audit-to-external",
            "network":"10.0.0.0/24",
            "scan_number":1,
            "started_at":"2026-07-22T18:35:00Z",
            "finished_at":"2026-07-22T18:36:00Z",
            "success":true,
            "output_base":"/evidence/Sample-Site-A/example-scan1-attempt1",
            "attempts":1,
            "note":"valid output set"
        }"#;
        let record = read_scan_record(legacy).unwrap();
        assert_eq!(record.schema_version, SCAN_STATE_SCHEMA_VERSION);
        assert_eq!(record.console_log, None);
        assert!(record.success);
    }

    #[test]
    fn artifact_attempt_parser_preserves_existing_stem_convention() {
        let name = std::ffi::OsStr::new(
            "Sample-Site-A-audit-to-external-20260722-1435-scan2-attempt17.console.log",
        );
        assert_eq!(attempt_from_artifact_name(name, 2), Some(17));
        assert_eq!(attempt_from_artifact_name(name, 1), None);
    }

    #[test]
    fn network_defaults_to_24_and_masks() {
        assert_eq!(normalize_network("10.2.3.44").unwrap(), "10.2.3.0/24");
    }
    #[test]
    fn network_accepts_192() {
        assert_eq!(
            normalize_network("192.168.8.0/24").unwrap(),
            "192.168.8.0/24"
        );
    }
    #[test]
    fn network_rejects_placeholders() {
        assert!(normalize_network("10.x.x.0/24").is_err());
    }

    #[test]
    fn default_profile_is_documented_t4_depth() {
        let profile = ScanProfile::default();
        assert_eq!(profile.timing, 4);
        assert_eq!(profile.port_start, 0);
        assert_eq!(profile.port_end, 65_535);
        assert!(profile.tcp_connect && profile.udp);
        assert_eq!(profile.inter_scan_pause_seconds, 1);
        let args = profile_args(&profile);
        assert!(args.contains(&"-T4".to_string()));
        assert!(args.contains(&"0-65535".to_string()));
    }

    #[test]
    fn legacy_profile_gets_default_inter_scan_pause() {
        let legacy = br#"{
            "name":"Existing profile",
            "timing":3,
            "tcp_connect":true,
            "udp":false,
            "max_retries":1,
            "host_timeout_seconds":30,
            "port_start":1,
            "port_end":1024
        }"#;
        let profile: ScanProfile = serde_json::from_slice(legacy).unwrap();
        assert_eq!(profile.inter_scan_pause_seconds, 1);
    }

    #[test]
    fn duration_median_and_format_are_stable() {
        assert_eq!(median(&mut [10, 30, 20]), 20);
        assert_eq!(median(&mut [10, 20]), 15);
        assert_eq!(format_duration(90_061), "01:01:01:01");
    }
}
