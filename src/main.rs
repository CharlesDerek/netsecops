use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use axum::{extract::State, routing::get, Json, Router};
use clap::{Args, Parser, Subcommand, ValueEnum};
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Select};
use serde::{Deserialize, Serialize};
use tokio::{
    process::Command,
    time::{sleep, Duration},
};

pub mod daemon;
mod diagnostics;
mod exec;
mod field;
mod imprivata;
pub mod ipc;
pub mod job;
mod mesh;
pub mod network;
pub mod power;
mod printers;
mod reports;
pub mod retry;
pub mod scope;
mod selftest;
pub mod storage;
pub mod terminal;
mod traceroute;
mod tui;
mod uninstall;
mod war_driving;
pub mod worker;
mod workflow;

const CLI_ABOUT: &str =
    "Open-source network and endpoint operations with device tools, connectivity diagnostics, \
route tracing, and a nested confirmation-gated Net-Audits system for durable scan jobs, evidence \
workflows, report inspection, and encrypted evidence sync.\n\n\
Running without a command opens the NetSecOps dashboard. Most operations run as a normal user. \
Actual Nmap scans request privilege only when the selected audit profile requires it.";

const CLI_AFTER_HELP: &str = "\
COMMON STARTING POINTS:
  netsecops menu
      Open the complete interactive application.
  netsecops field
      Open the guided field workflow.
  netsecops self-test
      Check runtime prerequisites without scanning.
  netsecops workflow dry-run
      Preview a three-scan workflow without invoking Nmap.
  netsecops workflow status
      Review location/direction completion state.
  netsecops daemon list
      List durable background jobs (requires netsecops.service).

HELP AND DOCUMENTATION:
  Add --help after any command for its options and subcommands:
      netsecops workflow --help
      netsecops daemon create --help
  Installed Kali packages also provide:
      man netsecops

DATA AND SAFETY:
  network audit evidence defaults to $HOME/NetSecOps-Audits and can be changed with NETSECOPS_DATA_DIR.
  Non-loopback scans require explicit authorization. A three-scan workflow requires immediate
  operator confirmations before Nmap starts. Evidence supports review but is not certification.

BACKGROUND SERVICE:
  Background commands use /run/netsecops/control.sock.
  Check availability with: systemctl status netsecops.service";

#[derive(Parser)]
#[command(
    name = "netsecops",
    version,
    about = CLI_ABOUT,
    long_about = CLI_ABOUT,
    after_help = CLI_AFTER_HELP,
    after_long_help = CLI_AFTER_HELP,
    next_line_help = true
)]
struct Cli {
    /// Number of retries after the first failed attempt.
    #[arg(long, global = true, default_value_t = 2)]
    retries: u8,
    #[command(subcommand)]
    command: Option<TopCommand>,
}

#[derive(Subcommand)]
enum TopCommand {
    /// Open the NetSecOps dashboard.
    Menu,
    /// Open the classic prompt-based operations menu.
    ClassicMenu,
    /// Open the guided one-off scanner.
    #[command(hide = true)]
    GuidedScan,
    /// Check local prerequisites.
    Doctor,
    /// Install/repair Kali runtime dependencies after confirmation.
    Setup,
    /// Verify required components without scanning a network.
    SelfTest,
    /// Manage the localized review server.
    Server {
        #[command(subcommand)]
        command: ServerCommand,
    },
    /// Run a confirmation-gated Nmap scan.
    Scan(ScanArgs),
    /// Run or inspect the location-based three-scan workflow.
    Workflow {
        #[command(subcommand)]
        command: workflow::WorkflowCommand,
    },
    /// Export audit reports in alternate review formats.
    Reports {
        #[command(subcommand)]
        command: ReportCommand,
    },
    /// Pair laptops and synchronize network audit evidence.
    Mesh {
        #[command(subcommand)]
        command: mesh::MeshCommand,
    },
    /// Run or control the durable background scan daemon.
    Daemon {
        #[command(subcommand)]
        command: DaemonCliCommand,
    },
    /// Open the guided connect, scan, sync, retrieve, and update workflow.
    Field,
    /// Remove the application and services while preserving network audit evidence.
    Uninstall,
    /// Run or inspect authorized passive wireless surveys (Kali Linux only).
    WarDriving {
        #[command(subcommand)]
        command: war_driving::WarDrivingCommand,
    },
}

#[derive(Subcommand)]
enum ReportCommand {
    /// Copy all scan XML into a Zenmap legacy-verbose export folder.
    LegacyVerbose,
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Run the server as this native binary.
    Run(ServerArgs),
    /// Build and start the loopback-only Docker Compose service.
    Deploy,
    /// Stop the Docker Compose service.
    Stop,
    /// Show Docker Compose service state.
    Status,
    /// Persist the server container restart policy.
    RestartPolicy {
        #[arg(value_enum)]
        policy: RestartPolicy,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum RestartPolicy {
    No,
    Always,
    UnlessStopped,
    OnFailure,
}

impl RestartPolicy {
    fn compose_value(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Always => "always",
            Self::UnlessStopped => "unless-stopped",
            Self::OnFailure => "on-failure",
        }
    }
}

#[derive(Args, Clone)]
struct ServerArgs {
    #[arg(long, default_value = "127.0.0.1")]
    host: IpAddr,
    #[arg(long, default_value_t = 8787)]
    port: u16,
}

#[derive(Args, Clone)]
struct ScanArgs {
    /// Host or CIDR authorized by the operator.
    target: String,
    /// Permit a target other than localhost/loopback.
    #[arg(long)]
    allow_remote: bool,
    /// Run Nmap from the Docker Compose scanner profile.
    #[arg(long, value_enum, default_value_t = ScanMode::Native)]
    mode: ScanMode,
    /// Nmap arguments placed after the safety defaults (for example: -p 443).
    #[arg(last = true)]
    nmap_args: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ScanMode {
    Native,
    Docker,
}

#[derive(Subcommand)]
enum DaemonCliCommand {
    /// Run the foreground daemon (normally invoked by systemd).
    Run(DaemonPaths),
    /// Verify that the daemon is reachable.
    Ping(DaemonSocket),
    /// Report power, lid, systemd, inhibitor, and Wi-Fi diagnostics.
    Diagnostics(DaemonSocket),
    /// List durable scan jobs.
    List(DaemonSocket),
    /// Show one durable scan job.
    Status {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
    },
    /// Show summarized durable task progress.
    Progress {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
    },
    /// Export a durable job summary and result references.
    Export {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
    },
    /// Create a durable job record. Execution is added in the worker chunk.
    Create {
        #[command(flatten)]
        socket: DaemonSocket,
        #[arg(long)]
        name: String,
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// Permit explicitly authorized non-loopback scopes.
        #[arg(long)]
        allow_remote: bool,
        #[arg(long, default_value = "standard")]
        profile: String,
        #[arg(long, default_value = "T3")]
        timing: String,
    },
    /// Start a durable job after explicit scope authorization confirmation.
    Start {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
        /// Confirm that every stored scope is authorized and may be scanned now.
        #[arg(long)]
        confirm_authorized_scan: bool,
    },
    /// Pause a job safely.
    Pause {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
    },
    /// Resume a paused job.
    Resume {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
    },
    /// Request cancellation.
    Cancel {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
    },
    /// Schedule a failed job for retry.
    Retry {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
    },
    /// Attach to replayed and live daemon-owned terminal output.
    Attach {
        #[command(flatten)]
        socket: DaemonSocket,
        job_id: String,
        /// Acquire the single interactive-writer lease.
        #[arg(long)]
        interactive: bool,
        #[arg(long, default_value_t = 500)]
        replay_lines: usize,
    },
    /// Gracefully stop the daemon.
    Stop {
        #[command(flatten)]
        socket: DaemonSocket,
        /// Stop even when nonterminal jobs exist.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args, Clone)]
struct DaemonSocket {
    #[arg(long, default_value = "/run/netsecops/control.sock")]
    socket: PathBuf,
}

#[derive(Args, Clone)]
struct DaemonPaths {
    #[arg(long, default_value = "/run/netsecops/control.sock")]
    socket: PathBuf,
    #[arg(long, default_value = "/var/lib/netsecops/state.sqlite3")]
    database: PathBuf,
    /// Prevent sleep and hibernation while a resumed scan requires it.
    #[arg(long, default_value_t = true)]
    prevent_sleep_during_scan: bool,
    #[arg(long, default_value = "/var/lib/netsecops/results")]
    output_directory: PathBuf,
    #[arg(long, default_value = "/usr/bin/nmap")]
    nmap_executable: PathBuf,
    #[arg(long, default_value = "/var/lib/netsecops/exports")]
    export_directory: PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
struct Review {
    operation: String,
    success: bool,
    attempts: u8,
    detail: String,
    timestamp_unix: u64,
}

#[derive(Clone, Default)]
struct AppState {
    reviews_dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match cli.command.unwrap_or(TopCommand::Menu) {
        TopCommand::Menu => tui::run(cli.retries).await,
        TopCommand::ClassicMenu => interactive(cli.retries).await,
        TopCommand::GuidedScan => guided_scan(cli.retries).await,
        TopCommand::Doctor => {
            doctor(cli.retries).await;
            Ok(())
        }
        TopCommand::Setup => setup().await,
        TopCommand::SelfTest => selftest::run().await,
        TopCommand::Server { command } => server_command(command, cli.retries).await,
        TopCommand::Scan(args) => scan(args, cli.retries).await,
        TopCommand::Workflow { command } => workflow::command(command).await,
        TopCommand::Reports { command } => report_command(command).await,
        TopCommand::Mesh { command } => mesh::command(command).await,
        TopCommand::Daemon { command } => daemon_cli(command).await,
        TopCommand::Field => field::interactive().await,
        TopCommand::Uninstall => uninstall::interactive().await,
        TopCommand::WarDriving { command } => war_driving::command(command).await,
    }
}

async fn report_command(command: ReportCommand) -> Result<()> {
    match command {
        ReportCommand::LegacyVerbose => {
            let summary = reports::export_legacy_verbose().await?;
            println!(
                "[ok] Exported {} legacy-verbose XML scan(s) to {}",
                summary.converted,
                summary.destination.display()
            );
            if summary.missing_console_logs > 0 {
                println!(
                    "[warning] {} scan(s) had no matching console log; their interactive output contains the XML run summary instead.",
                    summary.missing_console_logs
                );
            }
            Ok(())
        }
    }
}

async fn daemon_cli(command: DaemonCliCommand) -> Result<()> {
    use ipc::{CreateJob, DaemonCommand, Request, Response};

    if let DaemonCliCommand::Run(paths) = command {
        return daemon::run(daemon::DaemonConfig {
            socket_path: paths.socket,
            database_path: paths.database,
            prevent_sleep_during_scan: paths.prevent_sleep_during_scan,
            output_directory: paths.output_directory,
            nmap_executable: paths.nmap_executable,
            export_directory: paths.export_directory,
        })
        .await;
    }
    if let DaemonCliCommand::Attach {
        socket,
        job_id,
        interactive,
        replay_lines,
    } = command
    {
        return attach_terminal(socket.socket, job_id, interactive, replay_lines).await;
    }

    let (socket, command) = match command {
        DaemonCliCommand::Run(_) => unreachable!("daemon run handled above"),
        DaemonCliCommand::Attach { .. } => unreachable!("daemon attach handled above"),
        DaemonCliCommand::Ping(socket) => (socket.socket, DaemonCommand::Ping),
        DaemonCliCommand::Diagnostics(socket) => (socket.socket, DaemonCommand::Diagnostics),
        DaemonCliCommand::List(socket) => (socket.socket, DaemonCommand::ListJobs),
        DaemonCliCommand::Status { socket, job_id } => {
            (socket.socket, DaemonCommand::GetJob { job_id })
        }
        DaemonCliCommand::Progress { socket, job_id } => {
            (socket.socket, DaemonCommand::GetProgress { job_id })
        }
        DaemonCliCommand::Export { socket, job_id } => {
            (socket.socket, DaemonCommand::ExportJob { job_id })
        }
        DaemonCliCommand::Create {
            socket,
            name,
            scopes,
            allow_remote,
            profile,
            timing,
        } => (
            socket.socket,
            DaemonCommand::CreateJob {
                job: CreateJob {
                    name,
                    authorized_scopes: scopes,
                    allow_remote,
                    profile,
                    timing,
                },
            },
        ),
        DaemonCliCommand::Start {
            socket,
            job_id,
            confirm_authorized_scan,
        } => (
            socket.socket,
            DaemonCommand::StartJob {
                job_id,
                confirmed_authorized: confirm_authorized_scan,
            },
        ),
        DaemonCliCommand::Pause { socket, job_id } => {
            (socket.socket, DaemonCommand::PauseJob { job_id })
        }
        DaemonCliCommand::Resume { socket, job_id } => {
            (socket.socket, DaemonCommand::ResumeJob { job_id })
        }
        DaemonCliCommand::Cancel { socket, job_id } => {
            (socket.socket, DaemonCommand::CancelJob { job_id })
        }
        DaemonCliCommand::Retry { socket, job_id } => {
            (socket.socket, DaemonCommand::RetryJob { job_id })
        }
        DaemonCliCommand::Stop { socket, force } => {
            (socket.socket, DaemonCommand::Shutdown { force })
        }
    };
    let response = ipc::send_request(&socket, &Request::new(command))
        .await
        .with_context(|| format!("contact daemon at {}", socket.display()))?;
    match response {
        Response::Error { code, message } => bail!("daemon rejected request ({code:?}): {message}"),
        response => {
            println!("{}", serde_json::to_string_pretty(&response)?);
            Ok(())
        }
    }
}

async fn attach_terminal(
    socket: PathBuf,
    job_id: String,
    interactive: bool,
    replay_lines: usize,
) -> Result<()> {
    use crossterm::event::{self, Event, KeyCode, KeyModifiers};
    use ipc::{DaemonCommand, Request, Response};

    let request = Request::new(DaemonCommand::AttachTerminal {
        job_id,
        session_id: format!("ui-{}-{}", std::process::id(), now()),
        replay_lines,
        interactive,
    });
    let (mut stream, response) = ipc::open_stream(&socket, &request)
        .await
        .with_context(|| format!("attach to daemon at {}", socket.display()))?;
    let Response::TerminalAttached {
        replay,
        detach_key,
        input_forwarding,
        ..
    } = response
    else {
        if let Response::Error { code, message } = response {
            bail!("daemon rejected attachment ({code:?}): {message}")
        }
        bail!("daemon returned an unexpected attachment response")
    };
    for line in replay {
        println!("{line}");
    }
    eprintln!("[attached; {detach_key} detaches; input forwarding: {input_forwarding}]");

    crossterm::terminal::enable_raw_mode().context("enable raw terminal mode")?;
    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
    let _raw_mode = RawModeGuard;
    let (key_tx, mut key_rx) = tokio::sync::mpsc::channel(8);
    std::thread::spawn(move || {
        while let Ok(event) = event::read() {
            if key_tx.blocking_send(event).is_err() {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            response = ipc::read_message::<Response>(&mut stream) => {
                match response {
                    Ok(Response::TerminalLine { line }) => println!("{line}"),
                    Ok(Response::Error { code, message }) => {
                        bail!("terminal stream failed ({code:?}): {message}")
                    }
                    Ok(_) => {}
                    Err(ipc::IpcError::ConnectionClosed) => break,
                    Err(error) => return Err(error.into()),
                }
            }
            key = key_rx.recv() => {
                match key {
                    Some(Event::Key(key))
                        if key.code == KeyCode::Char(']')
                            && key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    None => break,
                    _ => {}
                }
            }
        }
    }
    eprintln!("[detached; the scan process was not signalled]");
    Ok(())
}

fn daemon_socket_path() -> PathBuf {
    PathBuf::from("/run/netsecops/control.sock")
}

async fn create_daemon_job(
    name: String,
    scopes: Vec<String>,
    allow_remote: bool,
    profile: String,
    timing: String,
) -> Result<Box<job::ScanJob>> {
    let response = ipc::send_request(
        &daemon_socket_path(),
        &ipc::Request::new(ipc::DaemonCommand::CreateJob {
            job: ipc::CreateJob {
                name,
                authorized_scopes: scopes,
                allow_remote,
                profile,
                timing,
            },
        }),
    )
    .await
    .context("create daemon job; verify netsecops.service is running")?;
    match response {
        ipc::Response::Job { job } => Ok(job),
        ipc::Response::Error { code, message } => {
            bail!("daemon rejected job ({code:?}): {message}")
        }
        _ => bail!("daemon returned an unexpected create response"),
    }
}

async fn start_daemon_job(job_id: &str) -> Result<()> {
    let response = ipc::send_request(
        &daemon_socket_path(),
        &ipc::Request::new(ipc::DaemonCommand::StartJob {
            job_id: job_id.into(),
            confirmed_authorized: true,
        }),
    )
    .await?;
    match response {
        ipc::Response::Job { .. } => Ok(()),
        ipc::Response::Error { code, message } => {
            bail!("daemon rejected start ({code:?}): {message}")
        }
        _ => bail!("daemon returned an unexpected start response"),
    }
}

fn report_background_daemon_error(error: &anyhow::Error) {
    eprintln!("\n[background daemon unavailable] {error:#}");
    eprintln!(
        "Background jobs require netsecops.service and its control socket at {}.",
        daemon_socket_path().display()
    );
    eprintln!("Check it with: systemctl status netsecops.service");
    eprintln!("If installed but stopped: sudo systemctl start netsecops.service\n");
}

async fn background_jobs_menu() -> Result<()> {
    let theme = ColorfulTheme::default();
    loop {
        let action = Select::with_theme(&theme)
            .with_prompt("Background scan jobs")
            .items(&[
                "Start new authorized scan",
                "List scans",
                "View summarized progress",
                "Attach terminal",
                "Pause scan",
                "Resume scan",
                "Cancel scan",
                "Retry failed scan",
                "Export results",
                "Power/network diagnostics",
                "Back",
            ])
            .default(0)
            .interact()?;
        if action == 10 {
            return Ok(());
        }
        if action == 0 {
            let name: String = Input::with_theme(&theme)
                .with_prompt("Job name")
                .default("authorized scan".into())
                .interact_text()?;
            let scope: String = Input::with_theme(&theme)
                .with_prompt("Authorized host or CIDR")
                .default("127.0.0.1/32".into())
                .interact_text()?;
            let remote = !scope.starts_with("127.") && scope != "::1" && scope != "localhost";
            let allow_remote = if remote {
                Confirm::with_theme(&theme)
                    .with_prompt("Confirm this non-loopback scope is explicitly authorized")
                    .default(false)
                    .interact()?
            } else {
                false
            };
            if remote && !allow_remote {
                println!("Remote scan was not authorized; no job was created.");
                continue;
            }
            let profiles = ["discovery", "standard", "deep_tcp", "cisco_management"];
            let profile = profiles[Select::with_theme(&theme)
                .with_prompt("Structured scan profile")
                .items(&profiles)
                .default(1)
                .interact()?]
            .to_owned();
            let job = match create_daemon_job(name, vec![scope], allow_remote, profile, "T3".into())
                .await
            {
                Ok(job) => job,
                Err(error) => {
                    report_background_daemon_error(&error);
                    continue;
                }
            };
            println!("Created job {}. No scan has started.", job.id);
            if !Confirm::with_theme(&theme)
                .with_prompt("Start this exact authorized scope and profile now?")
                .default(false)
                .interact()?
            {
                continue;
            }
            if !Confirm::with_theme(&theme)
                .with_prompt("Final confirmation: permit the daemon to launch Nmap?")
                .default(false)
                .interact()?
            {
                continue;
            }
            if let Err(error) = start_daemon_job(&job.id).await {
                report_background_daemon_error(&error);
                continue;
            }
            println!(
                "Scheduled job {}. Closing this UI will not stop it.",
                job.id
            );
            continue;
        }
        let command = if action == 1 {
            DaemonCliCommand::List(DaemonSocket {
                socket: daemon_socket_path(),
            })
        } else if action == 9 {
            DaemonCliCommand::Diagnostics(DaemonSocket {
                socket: daemon_socket_path(),
            })
        } else {
            let job_id: String = Input::with_theme(&theme)
                .with_prompt("Job ID")
                .interact_text()?;
            let socket = DaemonSocket {
                socket: daemon_socket_path(),
            };
            match action {
                2 => DaemonCliCommand::Progress { socket, job_id },
                3 => DaemonCliCommand::Attach {
                    socket,
                    job_id,
                    interactive: false,
                    replay_lines: 500,
                },
                4 => DaemonCliCommand::Pause { socket, job_id },
                5 => DaemonCliCommand::Resume { socket, job_id },
                6 => {
                    if !Confirm::with_theme(&theme)
                        .with_prompt("Request graceful cancellation?")
                        .default(false)
                        .interact()?
                    {
                        continue;
                    }
                    DaemonCliCommand::Cancel { socket, job_id }
                }
                7 => DaemonCliCommand::Retry { socket, job_id },
                8 => DaemonCliCommand::Export { socket, job_id },
                _ => continue,
            }
        };
        if let Err(error) = daemon_cli(command).await {
            report_background_daemon_error(&error);
        }
    }
}

async fn interactive(retries: u8) -> Result<()> {
    let theme = ColorfulTheme::default();
    loop {
        let choice = Select::with_theme(&theme)
            .with_prompt("NetSecOps audit operations")
            .items(&[
                "Quick field workflow",
                "Location workflow",
                "One-off scan",
                "Server",
                "Mesh mode",
                "Doctor",
                "Built-in self-test",
                "Setup/repair Kali tools",
                "Uninstall application (preserve data)",
                "Background scan jobs",
                "Exit",
            ])
            .default(0)
            .interact()?;
        match choice {
            0 => field::interactive().await?,
            1 => workflow::interactive().await?,
            2 => {
                guided_scan(retries).await?;
            }
            3 => loop {
                let action = Select::with_theme(&theme)
                    .with_prompt("Server menu")
                    .items(&[
                        "Run native",
                        "Deploy Docker Compose",
                        "Configure restart behavior",
                        "Status",
                        "Stop",
                        "Back",
                    ])
                    .default(0)
                    .interact()?;
                match action {
                    0 => {
                        server_command(
                            ServerCommand::Run(ServerArgs {
                                host: "127.0.0.1".parse()?,
                                port: 8787,
                            }),
                            retries,
                        )
                        .await?
                    }
                    1 => server_command(ServerCommand::Deploy, retries).await?,
                    2 => {
                        let policies = [
                            "unless-stopped (recommended)",
                            "always",
                            "on-failure",
                            "no",
                            "Back",
                        ];
                        let selected = Select::with_theme(&theme)
                            .with_prompt("Restart after reboot or failure")
                            .items(&policies)
                            .default(0)
                            .interact()?;
                        let policy = match selected {
                            0 => Some(RestartPolicy::UnlessStopped),
                            1 => Some(RestartPolicy::Always),
                            2 => Some(RestartPolicy::OnFailure),
                            3 => Some(RestartPolicy::No),
                            _ => None,
                        };
                        if let Some(policy) = policy {
                            server_command(ServerCommand::RestartPolicy { policy }, retries)
                                .await?;
                        }
                    }
                    3 => server_command(ServerCommand::Status, retries).await?,
                    4 => server_command(ServerCommand::Stop, retries).await?,
                    _ => break,
                }
            },
            4 => mesh::interactive().await?,
            5 => doctor(retries).await,
            6 => selftest::run().await?,
            7 => setup().await?,
            8 => uninstall::interactive().await?,
            9 => background_jobs_menu().await?,
            _ => return Ok(()),
        }
    }
}

async fn guided_scan(retries: u8) -> Result<()> {
    let theme = ColorfulTheme::default();
    let action = Select::with_theme(&theme)
        .with_prompt("One-off scan")
        .items(&["Configure and run scan", "Back"])
        .default(0)
        .interact()?;
    if action == 1 {
        return Ok(());
    }
    let target: String = Input::with_theme(&theme)
        .with_prompt("Authorized host or CIDR")
        .default("127.0.0.1".into())
        .interact_text()?;
    let docker = Confirm::with_theme(&theme)
        .with_prompt("Run Nmap in Docker?")
        .default(false)
        .interact()?;
    scan(
        ScanArgs {
            target,
            allow_remote: false,
            mode: if docker {
                ScanMode::Docker
            } else {
                ScanMode::Native
            },
            nmap_args: vec![],
        },
        retries,
    )
    .await
}

async fn setup() -> Result<()> {
    if !std::path::Path::new("/etc/debian_version").exists() {
        bail!("automatic setup currently supports Kali/Debian only")
    }
    let missing = [("nmap", "nmap"), ("docker", "docker.io")]
        .into_iter()
        .filter(|(tool, _)| {
            std::process::Command::new(tool)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| !s.success())
                .unwrap_or(true)
        })
        .map(|(_, package)| package)
        .collect::<Vec<_>>();
    if missing.is_empty() {
        println!("[ok] Kali runtime tools are already installed.");
        return Ok(());
    }
    println!("Missing packages: {}", missing.join(", "));
    if !Confirm::new()
        .with_prompt("Install them with sudo apt-get?")
        .default(false)
        .interact()?
    {
        bail!("setup cancelled")
    }
    let update = Command::new("sudo")
        .args(["apt-get", "update"])
        .status()
        .await?;
    if !update.success() {
        bail!("apt-get update failed")
    }
    let status = Command::new("sudo")
        .args(["apt-get", "install", "-y"])
        .args(missing)
        .status()
        .await?;
    if !status.success() {
        bail!("dependency installation failed")
    }
    println!("[ok] Kali runtime dependencies installed.");
    Ok(())
}

async fn server_command(server_action: ServerCommand, retries: u8) -> Result<()> {
    match server_action {
        ServerCommand::Run(args) => run_server(args).await,
        ServerCommand::Deploy => {
            run_reviewed("docker compose deploy", retries, || async {
                compose_command(&["up", "-d", "--build", "server"]).await
            })
            .await
        }
        ServerCommand::Stop => {
            run_reviewed("docker compose stop", retries, || async {
                compose_command(&["down"]).await
            })
            .await
        }
        ServerCommand::Status => {
            run_reviewed("docker compose status", retries, || async {
                compose_command(&["ps"]).await
            })
            .await
        }
        ServerCommand::RestartPolicy { policy } => set_restart_policy(policy).await,
    }
}

async fn set_restart_policy(policy: RestartPolicy) -> Result<()> {
    let path = PathBuf::from(".netsecops/compose.restart.yaml");
    tokio::fs::create_dir_all(path.parent().expect("restart policy parent")).await?;
    let content = format!(
        "services:\n  server:\n    restart: \"{}\"\n",
        policy.compose_value()
    );
    let temporary = path.with_extension("yaml.tmp");
    tokio::fs::write(&temporary, content).await?;
    tokio::fs::rename(temporary, &path).await?;
    println!(
        "[ok] Docker restart policy saved as '{}'. It applies on the next deploy.",
        policy.compose_value()
    );
    Ok(())
}

async fn compose_command(args: &[&str]) -> Result<String> {
    let (program, mut command_args) = if command("docker", &["compose", "version"]).await.is_ok() {
        ("docker", vec!["compose".to_string()])
    } else if command("docker-compose", &["version"]).await.is_ok() {
        ("docker-compose", Vec::new())
    } else {
        bail!(
                "Docker Compose is unavailable. Install docker-compose-plugin (preferred) or docker-compose."
            )
    };
    if std::path::Path::new(".netsecops/compose.restart.yaml").exists() {
        command_args.extend([
            "-f".into(),
            "compose.yaml".into(),
            "-f".into(),
            ".netsecops/compose.restart.yaml".into(),
        ]);
    }
    command_args.extend(args.iter().map(|value| (*value).to_string()));
    match command_owned(program, command_args.clone()).await {
        Ok(output) => Ok(output),
        Err(error)
            if format!("{error:#}")
                .to_ascii_lowercase()
                .contains("permission denied") =>
        {
            eprintln!("Docker socket access was denied; retrying this command with sudo.");
            let mut sudo_args = vec![program.to_string()];
            sudo_args.extend(command_args);
            command_owned("sudo", sudo_args).await.context(
                "Docker requires elevated access; add this user to the docker group or run with sudo",
            )
        }
        Err(error) => Err(error),
    }
}

async fn run_server(args: ServerArgs) -> Result<()> {
    let addr = SocketAddr::new(args.host, args.port);
    let state = AppState {
        reviews_dir: PathBuf::from(".netsecops/reviews"),
    };
    tokio::fs::create_dir_all(&state.reviews_dir).await?;
    let app = Router::new()
        .route("/health", get(health))
        .route("/reviews", get(reviews))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    println!("NetSecOps review server listening on http://{addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status":"ok"}))
}

async fn reviews(State(state): State<AppState>) -> Json<Vec<Review>> {
    let mut output: Vec<Review> = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(state.reviews_dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            if let Ok(bytes) = tokio::fs::read(entry.path()).await {
                if let Ok(review) = serde_json::from_slice(&bytes) {
                    output.push(review);
                }
            }
        }
    }
    output.sort_by_key(|r| r.timestamp_unix);
    Json(output)
}

async fn scan(args: ScanArgs, retries: u8) -> Result<()> {
    validate_target(&args.target, args.allow_remote)?;
    println!(
        "Target: {}\nMode: {}\nNo scan has started.",
        args.target,
        match args.mode {
            ScanMode::Native => "native",
            ScanMode::Docker => "Docker",
        }
    );
    if !Confirm::new()
        .with_prompt("Are you sure?")
        .default(false)
        .interact()?
    {
        bail!("scan cancelled at first confirmation")
    }
    if !Confirm::new()
        .with_prompt("Final confirmation: is this exact target authorized to scan now?")
        .default(false)
        .interact()?
    {
        bail!("scan cancelled at second confirmation")
    }
    if !args.nmap_args.is_empty() {
        bail!("raw Nmap arguments are not accepted by the durable daemon; choose a structured profile")
    }
    if matches!(args.mode, ScanMode::Docker) {
        bail!("durable Docker scan workers are not implemented; use the native daemon profile")
    }
    let job = create_daemon_job(
        "one-off scan".into(),
        vec![args.target],
        args.allow_remote,
        "standard".into(),
        "T3".into(),
    )
    .await?;
    start_daemon_job(&job.id).await?;
    println!(
        "[scheduled] job {}\nAttach with: netsecops daemon attach {}",
        job.id, job.id
    );
    let _ = retries;
    Ok(())
}

fn validate_target(target: &str, allow_remote: bool) -> Result<()> {
    if target.starts_with('-') || target.trim().is_empty() {
        bail!("invalid target")
    }
    let local = matches!(target, "localhost" | "127.0.0.1" | "::1") || target.starts_with("127.");
    if !local && !allow_remote {
        bail!("remote target refused; pass --allow-remote only for a system/network you are authorized to assess")
    }
    Ok(())
}

async fn doctor(retries: u8) {
    for (name, program, args) in [
        ("Rust binary", "netsecops", vec!["--version"]),
        ("Docker", "docker", vec!["--version"]),
        ("Docker Compose", "docker", vec!["compose", "version"]),
        ("Nmap", "nmap", vec!["--version"]),
    ] {
        if name == "Rust binary" {
            println!("[ok] {name}: {}", env!("CARGO_PKG_VERSION"));
            continue;
        }
        let _ = run_reviewed(&format!("doctor: {name}"), retries, || async {
            command(program, &args).await
        })
        .await;
    }
}

async fn run_reviewed<F, Fut>(operation: &str, retries: u8, mut action: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let mut last = String::new();
    for attempt in 1..=retries.saturating_add(1) {
        match action().await {
            Ok(detail) => {
                let review = Review {
                    operation: operation.into(),
                    success: true,
                    attempts: attempt,
                    detail,
                    timestamp_unix: now(),
                };
                save_review(&review).await?;
                println!("[ok] {operation} (attempt {attempt})\n{}", review.detail);
                return Ok(());
            }
            Err(error) => {
                last = format!("{error:#}");
                eprintln!("[failed] {operation} attempt {attempt}: {last}");
                if attempt <= retries {
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
    let review = Review {
        operation: operation.into(),
        success: false,
        attempts: retries.saturating_add(1),
        detail: last.clone(),
        timestamp_unix: now(),
    };
    save_review(&review).await?;
    bail!(
        "{operation} failed after {} attempt(s): {last}",
        review.attempts
    )
}

async fn save_review(review: &Review) -> Result<()> {
    let dir = PathBuf::from(".netsecops/reviews");
    tokio::fs::create_dir_all(&dir).await?;
    let slug: String = review
        .operation
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    tokio::fs::write(
        dir.join(format!("{}-{slug}.json", review.timestamp_unix)),
        serde_json::to_vec_pretty(review)?,
    )
    .await?;
    Ok(())
}

async fn command(program: &str, args: &[&str]) -> Result<String> {
    command_owned(program, args.iter().map(|s| (*s).to_string()).collect()).await
}

async fn command_owned(program: &str, args: Vec<String>) -> Result<String> {
    let output = Command::new(program)
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("could not execute {program}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        bail!("{}", if stderr.is_empty() { stdout } else { stderr })
    }
    Ok(if stdout.is_empty() { stderr } else { stdout })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod cli_help_tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn top_level_help_documents_safe_entry_points_and_manual() {
        let mut command = Cli::command();
        let mut rendered = Vec::new();
        command.write_long_help(&mut rendered).unwrap();
        let rendered = String::from_utf8(rendered).unwrap();
        assert!(rendered.contains("COMMON STARTING POINTS"));
        assert!(rendered.contains("workflow dry-run"));
        assert!(rendered.contains("man netsecops"));
        assert!(rendered.contains("NETSECOPS_DATA_DIR"));
        assert!(rendered.contains("/run/netsecops/control.sock"));
    }
}
