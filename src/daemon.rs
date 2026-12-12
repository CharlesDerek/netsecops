//! Long-lived scan controller daemon.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use rand::RngCore;
use tokio::{
    io::BufReader,
    net::{UnixListener, UnixStream},
    sync::{mpsc, watch, Mutex, Semaphore},
    task::JoinSet,
};

use crate::{
    ipc::{
        read_message, write_message, CreateJob, DaemonCommand, ErrorCode, JobProgress, Request,
        Response, IPC_PROTOCOL_VERSION,
    },
    job::{
        JobState, RetryRecord, ScanJob, ScanTask, StageCheckpoint, TaskState, STATE_SCHEMA_VERSION,
    },
    network::{self, InterfaceSnapshot, NetworkChange},
    power::{self, InhibitorEvent, SleepInhibitor},
    retry::{RetryDecision, RetryPolicy},
    storage::{AuditEvent, StageResult, StateStore, StorageError},
    terminal::{TerminalConfig, TerminalRegistry},
    worker::{ScanProfile, ScanTiming, WorkerControl, WorkerSpec},
};

const MAX_CONTROL_CONNECTIONS: usize = 64;
const REQUEST_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const CONNECTION_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub database_path: PathBuf,
    pub prevent_sleep_during_scan: bool,
    pub output_directory: PathBuf,
    pub nmap_executable: PathBuf,
    pub export_directory: PathBuf,
}

#[derive(Clone)]
struct WorkerRuntime {
    // Detached supervisors retain ownership until their final database access.
    _ownership: Arc<nix::fcntl::Flock<std::fs::File>>,
    store: Arc<Mutex<StateStore>>,
    terminals: TerminalRegistry,
    inhibitor: Arc<Mutex<SleepInhibitor>>,
    cancellations: Arc<Mutex<HashMap<String, watch::Sender<bool>>>>,
    running: Arc<Mutex<HashSet<String>>>,
    stopping: Arc<AtomicBool>,
    output_directory: PathBuf,
    nmap_executable: PathBuf,
    export_directory: PathBuf,
    global_workers: Arc<Semaphore>,
    profile_workers: Arc<HashMap<ScanProfile, Arc<Semaphore>>>,
}

#[derive(Clone)]
struct ConnectionContext {
    socket_owner_uid: u32,
    socket_group_gid: u32,
    store: Arc<Mutex<StateStore>>,
    terminals: TerminalRegistry,
    inhibitor: Arc<Mutex<SleepInhibitor>>,
    runtime: WorkerRuntime,
    shutdown_tx: mpsc::Sender<()>,
}

pub async fn run(config: DaemonConfig) -> Result<()> {
    prepare_parent(&config.socket_path)?;
    prepare_parent(&config.database_path)?;
    let ownership = Arc::new(acquire_daemon_ownership(&config.database_path)?);
    remove_stale_socket(&config.socket_path).await?;

    let store = StateStore::open(&config.database_path)
        .with_context(|| format!("open state database {}", config.database_path.display()))?;
    let store = Arc::new(Mutex::new(store));
    let inhibitor = Arc::new(Mutex::new(SleepInhibitor::new(
        config.prevent_sleep_during_scan,
    )));
    let terminal_root = config
        .database_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("terminal");
    let terminals = TerminalRegistry::new(terminal_root, TerminalConfig::default());
    let runtime = WorkerRuntime {
        _ownership: ownership,
        store: Arc::clone(&store),
        terminals: terminals.clone(),
        inhibitor: Arc::clone(&inhibitor),
        cancellations: Arc::new(Mutex::new(HashMap::new())),
        running: Arc::new(Mutex::new(HashSet::new())),
        stopping: Arc::new(AtomicBool::new(false)),
        output_directory: config.output_directory.clone(),
        nmap_executable: config.nmap_executable.clone(),
        export_directory: config.export_directory.clone(),
        global_workers: Arc::new(Semaphore::new(4)),
        profile_workers: Arc::new(
            [
                ScanProfile::Discovery,
                ScanProfile::Standard,
                ScanProfile::DeepTcp,
                ScanProfile::CiscoManagement,
            ]
            .into_iter()
            .map(|profile| {
                (
                    profile,
                    Arc::new(Semaphore::new(profile.maximum_concurrency())),
                )
            })
            .collect(),
        ),
    };
    let listener = UnixListener::bind(&config.socket_path)
        .with_context(|| format!("bind control socket {}", config.socket_path.display()))?;
    std::fs::set_permissions(&config.socket_path, std::fs::Permissions::from_mode(0o660))?;
    let socket_metadata = std::fs::metadata(&config.socket_path)?;
    let socket_owner_uid = socket_metadata.uid();
    let socket_group_gid = socket_metadata.gid();
    recover_incomplete_jobs(&runtime).await?;
    log_daemon("info", "daemon_started", None, None);
    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
    let (monitor_stop_tx, monitor_stop_rx) = watch::channel(false);
    let mut connections = JoinSet::new();
    let monitor = tokio::spawn(environment_monitor(runtime.clone(), monitor_stop_rx));
    let connection_slots = Arc::new(Semaphore::new(MAX_CONTROL_CONNECTIONS));

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted.context("accept daemon control connection")?;
                // Do not queue tasks or descriptors behind saturated clients.
                let Ok(slot) = connection_slots.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let store = Arc::clone(&store);
                let terminals = terminals.clone();
                let inhibitor = Arc::clone(&inhibitor);
                let runtime = runtime.clone();
                let shutdown_tx = shutdown_tx.clone();
                let context = ConnectionContext {
                        socket_owner_uid,
                        socket_group_gid,
                        store,
                        terminals,
                        inhibitor,
                        runtime,
                        shutdown_tx,
                };
                connections.spawn(async move {
                    let _slot = slot;
                    handle_connection(stream, context).await
                });
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(result) = completed { report_connection_result(result); }
            }
            _ = shutdown_rx.recv() => break,
            signal = tokio::signal::ctrl_c() => {
                signal.context("install daemon Ctrl-C handler")?;
                break;
            }
        }
    }

    drop(listener);
    // Ctrl-C uses the same worker fence and interruption path as explicit stop.
    if !runtime.stopping.load(Ordering::SeqCst) {
        let _ = dispatch(
            DaemonCommand::Shutdown { force: true },
            socket_owner_uid,
            &store,
            &inhibitor,
            &runtime,
        )
        .await;
    }
    let _ = monitor_stop_tx.send(true);
    let monitor_result = monitor.await;
    // Attached terminals may legitimately stay open forever. Give in-flight
    // replies a short drain window, then release their sockets and attachments.
    let drain = async {
        while let Some(result) = connections.join_next().await {
            report_connection_result(result);
        }
    };
    if tokio::time::timeout(CONNECTION_DRAIN_TIMEOUT, drain)
        .await
        .is_err()
    {
        connections.abort_all();
        while let Some(result) = connections.join_next().await {
            report_connection_result(result);
        }
    }
    if config.socket_path.exists() {
        std::fs::remove_file(&config.socket_path)
            .with_context(|| format!("remove control socket {}", config.socket_path.display()))?;
    }
    log_daemon("info", "daemon_stopped", None, None);
    monitor_result.context("environment monitor panicked")??;
    Ok(())
}

fn report_connection_result(result: Result<Result<()>, tokio::task::JoinError>) {
    match result {
        Ok(Ok(())) => {}
        Err(error) if error.is_cancelled() => {}
        Ok(Err(error)) => log_daemon(
            "warn",
            "control_connection_failed",
            None,
            Some(&error.to_string()),
        ),
        Err(error) => log_daemon(
            "warn",
            "control_connection_panicked",
            None,
            Some(&error.to_string()),
        ),
    }
}

async fn recover_incomplete_jobs(runtime: &WorkerRuntime) -> Result<()> {
    let jobs = runtime.store.lock().await.list_nonterminal_jobs()?;
    for mut job in jobs {
        if !matches!(
            job.state,
            JobState::ScanningPorts
                | JobState::DetectingServices
                | JobState::RunningApprovedChecks
                | JobState::ProcessingResults
                | JobState::Interrupted
                | JobState::Recovering
                | JobState::RetryScheduled
        ) {
            continue;
        }
        for task in job.tasks.values_mut() {
            if task.state == TaskState::Completed && task.checkpoint.is_complete() {
                continue;
            }
            if let Some(process) = &task.nmap {
                let _ = crate::worker::terminate_verified_process_group(process);
            }
            task.state = TaskState::Interrupted;
            task.error_category = Some(crate::job::FailureCategory::DaemonRestarted);
            task.last_error = Some("daemon restarted; incomplete task will be retried".into());
        }
        let previous = job.state;
        if job.state != JobState::Interrupted {
            job.transition(JobState::Interrupted, now_unix_ms())?;
        }
        {
            let mut store = runtime.store.lock().await;
            store.record_transition(&job, previous, None, Some("daemon startup recovery"))?;
            for task in job.tasks.values() {
                store.save_task(&job.id, task)?;
            }
        }
        register_job_runner(runtime, &job.id).await;
    }
    Ok(())
}

async fn environment_monitor(
    runtime: WorkerRuntime,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut detector = power::SuspendDetector::new(std::time::Duration::from_secs(2));
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Some(duration) = detector.sample() {
                    let now = now_unix_ms();
                    runtime.store.lock().await.record_audit_event(&AuditEvent {
                        id: generate_audit_id("suspend", now),
                        job_id: None,
                        actor_uid: None,
                        action: "system_suspend_resume".into(),
                        recorded_at_unix_ms: now,
                        detail: serde_json::json!({"estimated_duration_ms": duration.as_millis()}),
                    })?;
                }
                reconcile_job_networks(&runtime).await?;
            }
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn reconcile_job_networks(runtime: &WorkerRuntime) -> Result<()> {
    let jobs = runtime.store.lock().await.list_nonterminal_jobs()?;
    let routes = network::read_ipv4_routes("/proc/net/route").unwrap_or_default();
    for job in jobs {
        if !executable_job_state(job.state) {
            continue;
        }
        let Some(recorded) = &job.network else {
            continue;
        };
        let Ok(source_ip) = recorded.source_ip.parse::<IpAddr>() else {
            continue;
        };
        let gateway = recorded
            .gateway
            .as_deref()
            .and_then(|gateway| gateway.parse::<Ipv4Addr>().ok());
        let expected = InterfaceSnapshot {
            name: recorded.interface.clone(),
            up: true,
            addresses: vec![source_ip],
            gateway,
        };
        let current = network::snapshot(&recorded.interface)?;
        let target = job
            .work_units
            .first()
            .and_then(|scope| crate::scope::normalize_scope(scope).ok())
            .map(|scope| scope.network());
        let Some(target) = target else { continue };
        let change = network::detect_change(&expected, current.as_ref(), target, &routes);
        apply_network_observation(runtime, &job, change).await?;
    }
    Ok(())
}

async fn apply_network_observation(
    runtime: &WorkerRuntime,
    observed: &ScanJob,
    change: NetworkChange,
) -> Result<bool> {
    if change == NetworkChange::Unchanged {
        return Ok(false);
    }
    // Lock order: inhibitor -> cancellations -> store. Reload only after the
    // potentially slow inhibitor lock; never write an observed job snapshot.
    // Holding the inhibitor through release orders a concurrent resume's
    // reacquisition after this safety pause, without rewriting its newer state.
    let mut inhibitor = runtime.inhibitor.lock().await;
    let cancellations = runtime.cancellations.lock().await;
    let mut store = runtime.store.lock().await;
    let Some(mut current) = store.load_job(&observed.id)? else {
        return Ok(false);
    };
    if !executable_job_state(current.state)
        || current.network != observed.network
        || current.work_units != observed.work_units
    {
        return Ok(false);
    }
    let previous = current.state;
    let next = match change {
        NetworkChange::InterfaceUnavailable
        | NetworkChange::InterfaceDown
        | NetworkChange::RouteUnavailable { .. } => JobState::WaitingForNetwork,
        _ => JobState::Paused,
    };
    current.transition(next, now_unix_ms())?;
    current.last_error = Some(format!("network safety pause: {change:?}"));
    current.sleep_inhibitor_active = false;
    store.record_transition(
        &current,
        previous,
        None,
        Some("automatic network safety pause"),
    )?;
    // The same verified-process cancellation path used by operator control
    // stops scanning when its authorized network context is no longer valid.
    // Durable Waiting/Paused state makes the worker outcome an interruption.
    if let Some(sender) = cancellations.get(&current.id) {
        let _ = sender.send(true);
    }
    drop(store);
    drop(cancellations);
    inhibitor.release_for_job(&current.id).await;
    Ok(true)
}

async fn handle_connection(stream: UnixStream, context: ConnectionContext) -> Result<()> {
    let credential = stream.peer_cred().context("read Unix peer credentials")?;
    let peer_uid = credential.uid();
    let authorized = peer_is_authorized(
        peer_uid,
        credential.gid(),
        credential.pid(),
        context.socket_owner_uid,
        context.socket_group_gid,
    );
    let mut reader = BufReader::new(stream);
    if !authorized {
        write_message(
            reader.get_mut(),
            &Response::Error {
                code: ErrorCode::Unauthorized,
                message: "peer UID is not authorized for this daemon".into(),
            },
        )
        .await?;
        return Ok(());
    }

    let incoming = tokio::time::timeout(REQUEST_READ_TIMEOUT, read_message::<Request>(&mut reader))
        .await
        .context("control request read deadline exceeded")?;
    let request = match incoming {
        Ok(request) => request,
        Err(error) => {
            write_message(
                reader.get_mut(),
                &Response::Error {
                    code: ErrorCode::InvalidRequest,
                    message: error.to_string(),
                },
            )
            .await?;
            return Ok(());
        }
    };
    if request.protocol_version != IPC_PROTOCOL_VERSION {
        write_message(
            reader.get_mut(),
            &Response::Error {
                code: ErrorCode::IncompatibleProtocol,
                message: format!(
                    "client protocol {} is incompatible with daemon protocol {}",
                    request.protocol_version, IPC_PROTOCOL_VERSION
                ),
            },
        )
        .await?;
        return Ok(());
    }
    let command = match request.command {
        DaemonCommand::AttachTerminal {
            job_id,
            session_id,
            replay_lines,
            interactive,
        } => {
            return stream_terminal(
                reader,
                &context.store,
                &context.terminals,
                job_id,
                session_id,
                replay_lines,
                interactive,
            )
            .await;
        }
        command => command,
    };

    let wants_shutdown = matches!(command, DaemonCommand::Shutdown { .. });
    let response = dispatch(
        command,
        peer_uid,
        &context.store,
        &context.inhibitor,
        &context.runtime,
    )
    .await;
    let delivery = write_message(reader.get_mut(), &response).await;
    if wants_shutdown && matches!(response, Response::Ok) {
        // Acceptance already fenced new work. A disconnected caller must not
        // leave that stopped runtime serving forever without its shutdown signal.
        let _ = context.shutdown_tx.send(()).await;
    }
    delivery?;
    Ok(())
}

fn peer_is_authorized(
    peer_uid: u32,
    peer_gid: u32,
    peer_pid: Option<i32>,
    socket_owner_uid: u32,
    socket_group_gid: u32,
) -> bool {
    if peer_uid == 0 || peer_uid == socket_owner_uid || peer_gid == socket_group_gid {
        return true;
    }
    let Some(peer_pid) = peer_pid.filter(|pid| *pid > 0) else {
        return false;
    };
    let Ok(status) = std::fs::read_to_string(format!("/proc/{peer_pid}/status")) else {
        return false;
    };
    proc_status_has_identity(&status, peer_uid, socket_group_gid)
}

fn proc_status_has_identity(status: &str, expected_uid: u32, required_gid: u32) -> bool {
    let real_uid_matches = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u32>().ok())
        == Some(expected_uid);
    if !real_uid_matches {
        return false;
    }
    status
        .lines()
        .find_map(|line| line.strip_prefix("Groups:"))
        .is_some_and(|groups| {
            groups
                .split_whitespace()
                .filter_map(|value| value.parse::<u32>().ok())
                .any(|gid| gid == required_gid)
        })
}

async fn dispatch(
    command: DaemonCommand,
    peer_uid: u32,
    store: &Arc<Mutex<StateStore>>,
    inhibitor: &Arc<Mutex<SleepInhibitor>>,
    runtime: &WorkerRuntime,
) -> Response {
    match dispatch_inner(command, peer_uid, store, inhibitor, runtime).await {
        Ok(response) => response,
        Err(DaemonRequestError::NotFound(message)) => error(ErrorCode::NotFound, message),
        Err(DaemonRequestError::InvalidRequest(message)) => {
            error(ErrorCode::InvalidRequest, message)
        }
        Err(DaemonRequestError::InvalidState(message)) => error(ErrorCode::InvalidState, message),
        Err(DaemonRequestError::ActiveJobs(message)) => error(ErrorCode::ShuttingDown, message),
        Err(DaemonRequestError::Storage(storage_error)) => {
            error(ErrorCode::Storage, storage_error.to_string())
        }
    }
}

async fn dispatch_inner(
    command: DaemonCommand,
    peer_uid: u32,
    store: &Arc<Mutex<StateStore>>,
    inhibitor: &Arc<Mutex<SleepInhibitor>>,
    runtime: &WorkerRuntime,
) -> Result<Response, DaemonRequestError> {
    match command {
        DaemonCommand::Ping => Ok(Response::Pong {
            protocol_version: IPC_PROTOCOL_VERSION,
        }),
        DaemonCommand::Diagnostics => {
            let active = inhibitor.lock().await.is_active();
            Ok(Response::Diagnostics {
                diagnostics: power::diagnostics(active).await,
            })
        }
        DaemonCommand::CreateJob { job } => {
            let (normalized_scopes, work_units) = validate_create_job(&job)?;
            let now = now_unix_ms();
            let job = ScanJob {
                schema_version: STATE_SCHEMA_VERSION,
                application_version: env!("CARGO_PKG_VERSION").into(),
                id: generate_job_id(now),
                name: job.name,
                created_at_unix_ms: now,
                updated_at_unix_ms: now,
                original_authorized_scopes: job.authorized_scopes.clone(),
                normalized_authorized_scopes: normalized_scopes,
                profile: job.profile,
                timing: job.timing,
                work_units,
                state: JobState::Created,
                resume_state: None,
                current_stage: None,
                current_task_id: None,
                tasks: BTreeMap::new(),
                parsed_live_hosts: Vec::new(),
                parsed_ports_and_services: Vec::new(),
                partial_results: Vec::new(),
                network: None,
                cancellation_requested: false,
                pause_requested: false,
                sleep_inhibitor_active: false,
                export_complete: false,
                error_category: None,
                last_error: None,
            };
            store.lock().await.save_job(&job)?;
            Ok(Response::Job { job: Box::new(job) })
        }
        DaemonCommand::StartJob {
            job_id,
            confirmed_authorized,
        } => {
            if !confirmed_authorized {
                return Err(DaemonRequestError::InvalidRequest(
                    "an immediate explicit authorization confirmation is required".into(),
                ));
            }
            let job = load_job(store, &job_id).await?;
            if !matches!(
                job.state,
                JobState::Created
                    | JobState::Interrupted
                    | JobState::RetryScheduled
                    | JobState::Recovering
            ) {
                return Err(DaemonRequestError::InvalidState(format!(
                    "job {} cannot start from {:?}",
                    job.id, job.state
                )));
            }
            if !register_job_runner(runtime, &job.id).await {
                return Err(DaemonRequestError::InvalidState(format!(
                    "job {} is already running",
                    job.id
                )));
            }
            Ok(Response::Job { job: Box::new(job) })
        }
        DaemonCommand::ListJobs => {
            let jobs = store.lock().await.list_jobs()?;
            Ok(Response::Jobs { jobs })
        }
        DaemonCommand::GetJob { job_id } => {
            let job = load_job(store, &job_id).await?;
            Ok(Response::Job { job: Box::new(job) })
        }
        DaemonCommand::GetProgress { job_id } => {
            let job = load_job(store, &job_id).await?;
            Ok(Response::Progress {
                progress: summarize_progress(&job),
            })
        }
        DaemonCommand::ExportJob { job_id } => {
            let job = load_job(store, &job_id).await?;
            tokio::fs::create_dir_all(&runtime.export_directory)
                .await
                .map_err(|error| {
                    DaemonRequestError::InvalidState(format!(
                        "create export directory failed: {error}"
                    ))
                })?;
            let path = runtime
                .export_directory
                .join(format!("{}-{}.json", job.id, now_unix_ms()));
            let temporary = path.with_extension("json.tmp");
            tokio::fs::write(
                &temporary,
                serde_json::to_vec_pretty(&job).map_err(StorageError::from)?,
            )
            .await
            .map_err(|error| {
                DaemonRequestError::InvalidState(format!("write export failed: {error}"))
            })?;
            tokio::fs::rename(&temporary, &path)
                .await
                .map_err(|error| {
                    DaemonRequestError::InvalidState(format!("commit export failed: {error}"))
                })?;
            Ok(Response::Exported {
                path: path.to_string_lossy().into_owned(),
            })
        }
        DaemonCommand::PauseJob { job_id } => {
            let response = mutate_job(store, &job_id, peer_uid, "pause", |job| {
                job.pause_requested = true;
                job.transition(JobState::Paused, now_unix_ms())
                    .map_err(|error| error.to_string())
            })
            .await?;
            apply_inhibitor(store, inhibitor, response, false, peer_uid).await
        }
        DaemonCommand::ResumeJob { job_id } => {
            let response = mutate_job(store, &job_id, peer_uid, "resume", |job| {
                let next = job
                    .resume_state
                    .ok_or_else(|| format!("job {} has no recorded state to resume", job.id))?;
                job.pause_requested = false;
                job.transition(next, now_unix_ms())
                    .map_err(|error| error.to_string())
            })
            .await?;
            // Created has never received StartJob's explicit authorization.
            // Resuming it only restores Created; it must not launch a scanner.
            let should_run =
                matches!(&response, Response::Job { job } if executable_job_state(job.state));
            let response =
                apply_inhibitor(store, inhibitor, response, should_run, peer_uid).await?;
            if should_run {
                register_job_runner(runtime, &job_id).await;
            }
            Ok(response)
        }
        DaemonCommand::CancelJob { job_id } => {
            let response = mutate_job(store, &job_id, peer_uid, "cancel", |job| {
                job.cancellation_requested = true;
                job.transition(JobState::Cancelled, now_unix_ms())
                    .map_err(|error| error.to_string())
            })
            .await?;
            if let Some(sender) = runtime.cancellations.lock().await.get(&job_id) {
                let _ = sender.send(true);
            }
            apply_inhibitor(store, inhibitor, response, false, peer_uid).await
        }
        DaemonCommand::RetryJob { job_id } => {
            mutate_job(store, &job_id, peer_uid, "retry", |job| {
                job.transition(JobState::RetryScheduled, now_unix_ms())
                    .map_err(|error| error.to_string())
            })
            .await
        }
        DaemonCommand::AttachTerminal { .. } => Err(DaemonRequestError::InvalidRequest(
            "terminal attachment must use a streaming connection".into(),
        )),
        DaemonCommand::Shutdown { force } => {
            let active = store.lock().await.list_nonterminal_jobs()?;
            if !force && !active.is_empty() {
                return Err(DaemonRequestError::ActiveJobs(format!(
                    "{} nonterminal job(s) remain; inspect them and retry with an explicit forced stop if interruption is intended",
                    active.len()
                )));
            }
            // Fence all new registrations before draining an accepted shutdown.
            // Rejected non-forced shutdown leaves the runtime unchanged.
            runtime.stopping.store(true, Ordering::SeqCst);
            if force {
                let senders = runtime
                    .cancellations
                    .lock()
                    .await
                    .values()
                    .cloned()
                    .collect::<Vec<_>>();
                for sender in senders {
                    let _ = sender.send(true);
                }
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                while !runtime.running.lock().await.is_empty()
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
            inhibitor.lock().await.release_all().await;
            Ok(Response::Ok)
        }
    }
}

async fn stream_terminal(
    mut reader: BufReader<UnixStream>,
    store: &Arc<Mutex<StateStore>>,
    terminals: &TerminalRegistry,
    job_id: String,
    session_id: String,
    replay_lines: usize,
    interactive: bool,
) -> Result<()> {
    if load_job(store, &job_id).await.is_err() {
        write_message(
            reader.get_mut(),
            &Response::Error {
                code: ErrorCode::NotFound,
                message: format!("job {job_id} does not exist"),
            },
        )
        .await?;
        return Ok(());
    }
    let hub = match terminals.get_or_open(&job_id).await {
        Ok(hub) => hub,
        Err(error) => {
            write_message(
                reader.get_mut(),
                &Response::Error {
                    code: ErrorCode::Storage,
                    message: error.to_string(),
                },
            )
            .await?;
            return Ok(());
        }
    };
    let mut attachment = match hub.attach(session_id, replay_lines.min(10_000), interactive) {
        Ok(attachment) => attachment,
        Err(error) => {
            write_message(
                reader.get_mut(),
                &Response::Error {
                    code: ErrorCode::InvalidState,
                    message: error.to_string(),
                },
            )
            .await?;
            return Ok(());
        }
    };
    write_message(
        reader.get_mut(),
        &Response::TerminalAttached {
            replay: std::mem::take(&mut attachment.replay),
            interactive,
            detach_key: "Ctrl+]".into(),
            input_forwarding: "none; pause, resume, and cancel are authenticated daemon commands"
                .into(),
        },
    )
    .await?;
    loop {
        tokio::select! {
            line = attachment.next_line() => {
                let Some(line) = line else { break };
                if write_message(reader.get_mut(), &Response::TerminalLine { line })
                    .await
                    .is_err()
                {
                    break;
                }
            }
            ready = reader.get_mut().readable() => {
                if ready.is_err() {
                    break;
                }
                let mut input = [0_u8; 1];
                match reader.get_mut().try_read(&mut input) {
                    Ok(_) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
        }
    }
    Ok(())
}

fn executable_job_state(state: JobState) -> bool {
    matches!(
        state,
        JobState::ValidatingScope
            | JobState::Queued
            | JobState::DiscoveringSubnets
            | JobState::DiscoveringHosts
            | JobState::ScanningPorts
            | JobState::DetectingServices
            | JobState::RunningApprovedChecks
            | JobState::ProcessingResults
            | JobState::ExportingResults
            | JobState::Interrupted
            | JobState::Recovering
            | JobState::RetryScheduled
    )
}

async fn register_job_runner(runtime: &WorkerRuntime, job_id: &str) -> bool {
    let mut running = runtime.running.lock().await;
    if runtime.stopping.load(Ordering::SeqCst) || !running.insert(job_id.into()) {
        return false;
    }
    let runtime = runtime.clone();
    let job_id = job_id.to_owned();
    tokio::spawn(async move { supervise_job(runtime, job_id).await });
    true
}

async fn supervise_job(runtime: WorkerRuntime, job_id: String) {
    loop {
        let result = run_job(runtime.clone(), job_id.clone()).await;
        if let Err(error) = &result {
            log_daemon(
                "error",
                "background_job_failed",
                Some(&job_id),
                Some(&format!("{error:#}")),
            );
        }
        match finish_runner_pass(&runtime, &job_id, result.is_ok()).await {
            Ok(true) => continue,
            Ok(false) => break,
            Err(error) => {
                runtime.running.lock().await.remove(&job_id);
                log_daemon(
                    "error",
                    "runner_finalization_failed",
                    Some(&job_id),
                    Some(&format!("{error:#}")),
                );
                break;
            }
        }
    }
}

// Registration and retirement use one lock order: running -> store. A resume
// committed before this check keeps the existing runner alive; one committed
// after removal registers a new runner. No await gap can strand active work.
async fn finish_runner_pass(
    runtime: &WorkerRuntime,
    job_id: &str,
    succeeded: bool,
) -> Result<bool> {
    let mut running = runtime.running.lock().await;
    let store = runtime.store.lock().await;
    let resume = succeeded
        && !runtime.stopping.load(Ordering::SeqCst)
        && store
            .load_job(job_id)?
            .is_some_and(|job| executable_job_state(job.state));
    if !resume {
        running.remove(job_id);
    }
    Ok(resume)
}

fn finish_job_if_ready(store: &mut StateStore, job: &mut ScanJob) -> Result<()> {
    if !executable_job_state(job.state) {
        return Ok(());
    }
    // A resume can win after the scheduler observed Paused and broke its loop.
    // Only current durable task outcomes may authorize final job completion.
    let all_terminal = job.tasks.values().all(|task| match task.state {
        TaskState::Completed => task.checkpoint.is_complete(),
        TaskState::Failed | TaskState::Cancelled => true,
        _ => false,
    });
    if !all_terminal {
        return Ok(());
    }
    let errors = job
        .tasks
        .values()
        .any(|task| task.state != TaskState::Completed);
    if job.state != JobState::ExportingResults {
        let previous = job.state;
        job.transition(JobState::ProcessingResults, now_unix_ms())?;
        store.record_transition(job, previous, None, Some("all bounded tasks processed"))?;
    }
    let previous = job.state;
    job.transition(
        if errors {
            JobState::CompletedWithErrors
        } else {
            JobState::Completed
        },
        now_unix_ms(),
    )?;
    job.sleep_inhibitor_active = false;
    store.record_transition(job, previous, None, Some("job scheduler finished"))?;
    Ok(())
}

async fn run_job(runtime: WorkerRuntime, job_id: String) -> Result<()> {
    if runtime.stopping.load(Ordering::SeqCst) {
        return Ok(());
    }
    let terminal = runtime.terminals.get_or_open(&job_id).await?;
    let _ = terminal.try_publish(format!("[job {job_id}] daemon scheduler started"));
    let event = runtime
        .inhibitor
        .lock()
        .await
        .require_for_job(&job_id)
        .await;
    let inhibitor_active = runtime.inhibitor.lock().await.is_active();
    let _ = terminal.try_publish(format!("[power] sleep inhibitor: {event:?}"));

    initialize_job_tasks(&runtime, &job_id, inhibitor_active).await?;
    let task_ids = {
        let store = runtime.store.lock().await;
        let job = store
            .load_job(&job_id)?
            .with_context(|| format!("job {job_id} disappeared"))?;
        job.tasks.keys().cloned().collect::<Vec<_>>()
    };
    for task_id in task_ids {
        let state = runtime
            .store
            .lock()
            .await
            .load_job(&job_id)?
            .map(|job| job.state);
        if runtime.stopping.load(Ordering::SeqCst) || !state.is_some_and(executable_job_state) {
            break;
        }
        run_task(&runtime, &job_id, &task_id, &terminal).await?;
    }

    runtime.cancellations.lock().await.remove(&job_id);
    let mut store = runtime.store.lock().await;
    let Some(mut job) = store.load_job(&job_id)? else {
        return Ok(());
    };
    if runtime.stopping.load(Ordering::SeqCst) {
        if executable_job_state(job.state) && job.state != JobState::Interrupted {
            let previous = job.state;
            job.transition(JobState::Interrupted, now_unix_ms())?;
            job.sleep_inhibitor_active = false;
            store.record_transition(
                &job,
                previous,
                None,
                Some("daemon shutdown interrupted scheduler"),
            )?;
        }
    } else {
        finish_job_if_ready(&mut store, &mut job)?;
    }
    drop(store);
    runtime
        .inhibitor
        .lock()
        .await
        .release_for_job(&job_id)
        .await;
    let _ = terminal.try_publish(format!("[job {job_id}] scheduler stopped"));
    Ok(())
}

async fn initialize_job_tasks(
    runtime: &WorkerRuntime,
    job_id: &str,
    inhibitor_active: bool,
) -> Result<()> {
    let mut store = runtime.store.lock().await;
    let mut job = store
        .load_job(job_id)?
        .with_context(|| format!("job {job_id} does not exist"))?;
    if job.state != JobState::Created && !executable_job_state(job.state) {
        return Ok(());
    }
    if job.state == JobState::Created {
        for next in [
            JobState::ValidatingScope,
            JobState::Queued,
            JobState::ScanningPorts,
        ] {
            let previous = job.state;
            job.transition(next, now_unix_ms())?;
            store.record_transition(&job, previous, None, Some("daemon scheduler startup"))?;
        }
    } else if matches!(job.state, JobState::Interrupted | JobState::RetryScheduled) {
        let previous = job.state;
        job.transition(JobState::Recovering, now_unix_ms())?;
        store.record_transition(&job, previous, None, Some("recover incomplete tasks"))?;
        let previous = job.state;
        job.transition(JobState::ScanningPorts, now_unix_ms())?;
        store.record_transition(&job, previous, None, Some("resume bounded tasks"))?;
    }
    job.current_stage = Some(JobState::ScanningPorts);
    job.sleep_inhibitor_active = inhibitor_active;
    for (index, work_unit) in job.work_units.clone().into_iter().enumerate() {
        let task_id = format!("{job_id}-task-{index:06}");
        job.tasks
            .entry(task_id.clone())
            .or_insert_with(|| ScanTask {
                id: task_id,
                work_unit,
                stage: JobState::ScanningPorts,
                state: TaskState::Pending,
                retry: RetryRecord {
                    count: 0,
                    last_retry_at_unix_ms: None,
                    next_retry_at_unix_ms: None,
                    category: None,
                },
                worker: None,
                nmap: None,
                nmap_executable_path: None,
                nmap_version: None,
                command_arguments: Vec::new(),
                output_paths: None,
                checkpoint: StageCheckpoint {
                    process_exited_successfully: false,
                    accepted_partial_result: false,
                    output_parsed_and_validated: false,
                    results_committed: false,
                    completed_at_unix_ms: None,
                },
                error_category: None,
                last_error: None,
            });
    }
    store.save_job(&job)?;
    for task in job.tasks.values() {
        if store.load_task(&task.id)?.is_none() {
            store.save_task(job_id, task)?;
        }
    }
    Ok(())
}

async fn run_task(
    runtime: &WorkerRuntime,
    job_id: &str,
    task_id: &str,
    terminal: &crate::terminal::TerminalHub,
) -> Result<bool> {
    let retry_policy = RetryPolicy {
        maximum_retries: 4,
        initial_backoff: std::time::Duration::from_secs(10),
        maximum_backoff: std::time::Duration::from_secs(300),
        jitter: true,
    };
    loop {
        let (job, mut task) = {
            let mut store = runtime.store.lock().await;
            let mut job = store
                .load_job(job_id)?
                .with_context(|| format!("job {job_id} disappeared"))?;
            let mut task = job
                .tasks
                .get(task_id)
                .cloned()
                .with_context(|| format!("task {task_id} disappeared"))?;
            if runtime.stopping.load(Ordering::SeqCst) || !executable_job_state(job.state) {
                return Ok(false);
            }
            if task.state == TaskState::Completed && task.checkpoint.is_complete() {
                return Ok(true);
            }
            job.current_task_id = Some(task_id.into());
            task.state = TaskState::Active;
            task.error_category = None;
            task.last_error = None;
            job.tasks.insert(task_id.into(), task.clone());
            store.save_job(&job)?;
            (job, task)
        };
        let _ = terminal.try_publish(format!(
            "[task {task_id}] scanning {} (attempt {})",
            task.work_unit,
            task.retry.count + 1
        ));

        let profile = ScanProfile::parse(&job.profile).context("validated profile disappeared")?;
        let timing = ScanTiming::parse(&job.timing).context("validated timing disappeared")?;
        let (cancel_sender, control) = WorkerControl::channel();
        let mut retry_cancel = cancel_sender.subscribe();
        runtime
            .cancellations
            .lock()
            .await
            .insert(job_id.into(), cancel_sender);
        let (process_sender, mut process_receiver) = mpsc::channel(1);
        let _global_permit = runtime
            .global_workers
            .clone()
            .acquire_owned()
            .await
            .context("global worker limiter closed")?;
        let _profile_permit = runtime
            .profile_workers
            .get(&profile)
            .context("profile worker limiter missing")?
            .clone()
            .acquire_owned()
            .await
            .context("profile worker limiter closed")?;
        {
            let mut store = runtime.store.lock().await;
            let mut current = store
                .load_job(job_id)?
                .with_context(|| format!("job {job_id} disappeared"))?;
            if runtime.stopping.load(Ordering::SeqCst) || !executable_job_state(current.state) {
                if !current.state.is_terminal() || current.state == JobState::Cancelled {
                    let cancelled = current.state == JobState::Cancelled;
                    if let Some(task) = current.tasks.get_mut(task_id) {
                        if task.state == TaskState::Active {
                            task.state = if cancelled {
                                TaskState::Cancelled
                            } else {
                                TaskState::Interrupted
                            };
                            store.save_job(&current)?;
                        }
                    }
                }
                return Ok(false);
            }
        }
        let spec = WorkerSpec {
            job_id: job_id.into(),
            task_id: task_id.into(),
            target: task.work_unit.clone(),
            profile,
            timing,
            nmap_executable: runtime.nmap_executable.clone(),
            output_directory: runtime.output_directory.join(job_id),
            timeout: std::time::Duration::from_secs(60 * 60),
            cancellation_grace: std::time::Duration::from_secs(15),
            minimum_free_disk_mb: 1024,
            terminal: Some(terminal.clone()),
            process_sender: Some(process_sender),
        };
        let worker = tokio::spawn(async move { crate::worker::execute(&spec, control).await });
        if let Some(identity) = process_receiver.recv().await {
            task.nmap_executable_path = Some(identity.executable_path.clone());
            task.nmap = Some(identity.clone());
            let mut store = runtime.store.lock().await;
            let mut current = store
                .load_job(job_id)?
                .with_context(|| format!("job {job_id} disappeared"))?;
            current.tasks.insert(task_id.into(), task.clone());
            store.save_job(&current)?;
            store.record_process(job_id, task_id, "nmap", &identity, now_unix_ms())?;
        }
        match worker.await.context("worker task panicked")? {
            Ok(outcome) => {
                task.nmap = Some(outcome.process);
                task.output_paths = Some(outcome.output_paths);
                task.state = TaskState::Completed;
                task.checkpoint.process_exited_successfully = true;
                task.checkpoint.output_parsed_and_validated = true;
                task.checkpoint.results_committed = true;
                task.checkpoint.mark_complete(now_unix_ms())?;
                let mut store = runtime.store.lock().await;
                let mut job = store
                    .load_job(job_id)?
                    .with_context(|| format!("job {job_id} disappeared"))?;
                job.tasks.insert(task_id.into(), task.clone());
                job.parsed_live_hosts.push(format!(
                    "{} host(s) up in {}",
                    outcome.summary.hosts_up, task.work_unit
                ));
                let result = StageResult {
                    id: format!("{task_id}-result"),
                    job_id: job_id.into(),
                    task_id: task_id.into(),
                    stage: task.stage,
                    recorded_at_unix_ms: now_unix_ms(),
                    payload: serde_json::json!({
                        "hosts_up": outcome.summary.hosts_up,
                        "hosts_down": outcome.summary.hosts_down,
                    }),
                };
                store.commit_completed_task(&job, &task, &result)?;
                let _ = terminal.try_publish(format!("[task {task_id}] checkpoint committed"));
                return Ok(true);
            }
            Err(failure) => {
                task.retry.category = Some(failure.category);
                task.error_category = Some(failure.category);
                task.last_error = Some(failure.message.clone());
                task.output_paths = failure.output_paths.map(|paths| *paths);
                task.nmap = failure.process.map(|process| *process);
                let mut store = runtime.store.lock().await;
                let mut job = store
                    .load_job(job_id)?
                    .with_context(|| format!("job {job_id} disappeared"))?;
                if runtime.stopping.load(Ordering::SeqCst) || !executable_job_state(job.state) {
                    task.state = if job.state == JobState::Cancelled {
                        TaskState::Cancelled
                    } else {
                        TaskState::Interrupted
                    };
                    job.tasks.insert(task_id.into(), task);
                    store.save_job(&job)?;
                    return Ok(false);
                }
                let decision = retry_policy.decide(failure.category, task.retry.count);
                match decision {
                    RetryDecision::RetryAfter(delay) => {
                        task.retry.count += 1;
                        task.retry.last_retry_at_unix_ms = Some(now_unix_ms());
                        task.retry.next_retry_at_unix_ms =
                            Some(now_unix_ms() + delay.as_millis() as i64);
                        task.state = TaskState::RetryScheduled;
                        job.tasks.insert(task_id.into(), task.clone());
                        store.save_job(&job)?;
                        drop(store);
                        let _ = terminal.try_publish(format!(
                            "[task {task_id}] {:?}; retrying in {}s",
                            failure.category,
                            delay.as_secs()
                        ));
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {},
                            _ = retry_cancel.changed() => {},
                        }
                    }
                    RetryDecision::PermanentlyFailed | RetryDecision::AwaitManualRetry => {
                        task.state = TaskState::Failed;
                        job.tasks.insert(task_id.into(), task.clone());
                        store.save_job(&job)?;
                        let _ = terminal
                            .try_publish(format!("[task {task_id}] failed: {}", failure.message));
                        return Ok(false);
                    }
                }
            }
        }
    }
}

async fn mutate_job<F>(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
    actor_uid: u32,
    action: &str,
    mutation: F,
) -> Result<Response, DaemonRequestError>
where
    F: FnOnce(&mut ScanJob) -> Result<(), String>,
{
    let mut store = store.lock().await;
    let mut job = store
        .load_job(job_id)?
        .ok_or_else(|| DaemonRequestError::NotFound(format!("job {job_id} does not exist")))?;
    let previous = job.state;
    mutation(&mut job).map_err(DaemonRequestError::InvalidState)?;
    store.record_transition(&job, previous, Some(actor_uid), Some(action))?;
    Ok(Response::Job { job: Box::new(job) })
}

async fn apply_inhibitor(
    store: &Arc<Mutex<StateStore>>,
    inhibitor: &Arc<Mutex<SleepInhibitor>>,
    response: Response,
    required: bool,
    actor_uid: u32,
) -> Result<Response, DaemonRequestError> {
    let Response::Job { job } = response else {
        return Ok(response);
    };
    let mut inhibitor = inhibitor.lock().await;
    let event = if required {
        inhibitor.require_for_job(&job.id).await
    } else {
        inhibitor.release_for_job(&job.id).await
    };
    let inhibitor_active = inhibitor.is_active();
    drop(inhibitor);

    let mut store = store.lock().await;
    let mut job = store
        .load_job(&job.id)?
        .ok_or_else(|| DaemonRequestError::NotFound(format!("job {} does not exist", job.id)))?;
    job.sleep_inhibitor_active = inhibitor_active;
    let detail = match &event {
        InhibitorEvent::Acquired => serde_json::json!({"state": "acquired"}),
        InhibitorEvent::Released => serde_json::json!({"state": "released"}),
        InhibitorEvent::AcquisitionFailed(message) => {
            job.last_error = Some(format!("sleep inhibitor unavailable: {message}"));
            serde_json::json!({"state": "acquisition_failed", "message": message})
        }
    };
    store.save_job(&job)?;
    store.record_audit_event(&AuditEvent {
        id: generate_audit_id("power", now_unix_ms()),
        job_id: Some(job.id.clone()),
        actor_uid: Some(actor_uid),
        action: "sleep_inhibitor".into(),
        recorded_at_unix_ms: now_unix_ms(),
        detail,
    })?;
    Ok(Response::Job { job: Box::new(job) })
}

async fn load_job(
    store: &Arc<Mutex<StateStore>>,
    job_id: &str,
) -> Result<ScanJob, DaemonRequestError> {
    validate_identifier(job_id)?;
    store
        .lock()
        .await
        .load_job(job_id)?
        .ok_or_else(|| DaemonRequestError::NotFound(format!("job {job_id} does not exist")))
}

fn validate_create_job(job: &CreateJob) -> Result<(Vec<String>, Vec<String>), DaemonRequestError> {
    validate_text("job name", &job.name, 128)?;
    validate_text("profile", &job.profile, 64)?;
    validate_text("timing", &job.timing, 16)?;
    if job.authorized_scopes.is_empty() || job.authorized_scopes.len() > 256 {
        return Err(DaemonRequestError::InvalidRequest(
            "authorized_scopes must contain between 1 and 256 entries".into(),
        ));
    }
    for scope in &job.authorized_scopes {
        validate_text("authorized scope", scope, 128)?;
        if scope.starts_with('-') {
            return Err(DaemonRequestError::InvalidRequest(
                "authorized scopes may not begin with '-'".into(),
            ));
        }
    }
    if crate::worker::ScanProfile::parse(&job.profile).is_none() {
        return Err(DaemonRequestError::InvalidRequest(
            "profile must be discovery, standard, deep_tcp, or cisco_management".into(),
        ));
    }
    if crate::worker::ScanTiming::parse(&job.timing).is_none() {
        return Err(DaemonRequestError::InvalidRequest(
            "timing must be between T1 and T5".into(),
        ));
    }
    let normalized = job
        .authorized_scopes
        .iter()
        .map(|scope| crate::scope::normalize_scope(scope).map(|scope| scope.to_string()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| DaemonRequestError::InvalidRequest(error.to_string()))?;
    if !job.allow_remote
        && normalized.iter().any(|scope| {
            crate::scope::normalize_scope(scope)
                .map(|scope| match scope {
                    ipnet::IpNet::V4(network) => {
                        !network.network().is_loopback() || !network.broadcast().is_loopback()
                    }
                    ipnet::IpNet::V6(network) => !network.network().is_loopback(),
                })
                .unwrap_or(true)
        })
    {
        return Err(DaemonRequestError::InvalidRequest(
            "remote scope refused; explicit allow_remote authorization is required".into(),
        ));
    }
    let work_units = crate::scope::bounded_work_units(&job.authorized_scopes)
        .map_err(|error| DaemonRequestError::InvalidRequest(error.to_string()))?
        .into_iter()
        .map(|unit| unit.to_string())
        .collect();
    Ok((normalized, work_units))
}

fn validate_identifier(value: &str) -> Result<(), DaemonRequestError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(DaemonRequestError::InvalidRequest(
            "invalid job identifier".into(),
        ));
    }
    Ok(())
}

fn validate_text(name: &str, value: &str, maximum: usize) -> Result<(), DaemonRequestError> {
    if value.trim().is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(DaemonRequestError::InvalidRequest(format!(
            "{name} must be nonempty, contain no control characters, and be at most {maximum} bytes"
        )));
    }
    Ok(())
}

fn error(code: ErrorCode, message: String) -> Response {
    Response::Error { code, message }
}

fn log_daemon(severity: &str, event: &str, job_id: Option<&str>, message: Option<&str>) {
    eprintln!(
        "{}",
        serde_json::json!({
            "timestamp_unix_ms": now_unix_ms(),
            "severity": severity,
            "event": event,
            "job_id": job_id,
            "message": message,
        })
    );
}

fn summarize_progress(job: &ScanJob) -> JobProgress {
    let count = |state| {
        job.tasks
            .values()
            .filter(|task| task.state == state)
            .count()
    };
    JobProgress {
        job_id: job.id.clone(),
        state: job.state,
        current_stage: job.current_stage,
        current_task_id: job.current_task_id.clone(),
        total_tasks: job.tasks.len(),
        completed_tasks: count(TaskState::Completed),
        active_tasks: count(TaskState::Active),
        pending_tasks: count(TaskState::Pending),
        failed_tasks: count(TaskState::Failed),
        retry_scheduled_tasks: count(TaskState::RetryScheduled),
        sleep_inhibitor_active: job.sleep_inhibitor_active,
    }
}

fn generate_audit_id(kind: &str, now: i64) -> String {
    let mut random = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut random);
    format!("{kind}-{now}-{}", hex::encode(random))
}

fn generate_job_id(now: i64) -> String {
    let mut random = [0_u8; 8];
    rand::thread_rng().fill_bytes(&mut random);
    format!("job-{now}-{}", hex::encode(random))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX)
}

fn prepare_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create runtime directory {}", parent.display()))?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

// Hold an OS lock for the entire daemon lifetime, before recovery can touch
// persisted workers. Keep the lock file: unlinking it permits split ownership.
fn acquire_daemon_ownership(database: &Path) -> Result<nix::fcntl::Flock<std::fs::File>> {
    let canonical = if database.exists() {
        std::fs::canonicalize(database)?
    } else {
        std::fs::canonicalize(database.parent().unwrap_or(Path::new(".")))?.join(
            database
                .file_name()
                .context("database path has no filename")?,
        )
    };
    let mut name = canonical.into_os_string();
    name.push(".daemon-lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(PathBuf::from(name))
        .context("open daemon ownership lock")?;
    nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock).map_err(
        |(_, error)| {
            anyhow::anyhow!(
                "state database already owned by another daemon, or cannot lock: {error}"
            )
        },
    )
}

async fn remove_stale_socket(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if UnixStream::connect(path).await.is_ok() {
        bail!("another daemon is already listening at {}", path.display());
    }
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        bail!(
            "refusing to replace non-socket control path {}",
            path.display()
        );
    }
    std::fs::remove_file(path)
        .with_context(|| format!("remove stale control socket {}", path.display()))?;
    Ok(())
}

#[derive(Debug)]
enum DaemonRequestError {
    NotFound(String),
    InvalidRequest(String),
    InvalidState(String),
    ActiveJobs(String),
    Storage(StorageError),
}

impl From<StorageError> for DaemonRequestError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use crate::ipc::{open_stream, send_request, DaemonCommand, Request, Response};

    use super::*;

    #[test]
    fn rejects_unbounded_or_control_character_input() {
        let invalid = CreateJob {
            name: "bad\nname".into(),
            authorized_scopes: vec!["127.0.0.1/32".into()],
            allow_remote: false,
            profile: "standard".into(),
            timing: "T3".into(),
        };
        assert!(validate_create_job(&invalid).is_err());
    }

    #[test]
    fn retry_is_allowed_only_from_supported_states() {
        let mut failed = test_job(JobState::Failed);
        failed
            .transition(JobState::RetryScheduled, now_unix_ms())
            .unwrap();
        let mut completed = test_job(JobState::Completed);
        assert!(completed
            .transition(JobState::RetryScheduled, now_unix_ms())
            .is_err());
    }

    #[test]
    fn supplementary_socket_group_authorizes_matching_peer_identity() {
        let status = "Name:\tnetsecops\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t20 27 157 1000\n";
        assert!(proc_status_has_identity(status, 1000, 157));
        assert!(!proc_status_has_identity(status, 1001, 157));
        assert!(!proc_status_has_identity(status, 1000, 999));
    }

    #[tokio::test]
    async fn surviving_worker_runtime_retains_database_ownership() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, _, _) = resume_fixture(directory.path()).await;
        let worker_runtime = runtime.clone();
        drop(runtime);
        assert!(acquire_daemon_ownership(&directory.path().join("resume.db")).is_err());
        drop(worker_runtime);
        assert!(acquire_daemon_ownership(&directory.path().join("resume.db")).is_ok());
    }

    #[test]
    fn daemon_ownership_releases_on_drop_without_removing_lock_file() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.sqlite3");
        let owner = acquire_daemon_ownership(&database).unwrap();
        assert!(acquire_daemon_ownership(&database).is_err());
        drop(owner);
        assert!(directory.path().join("state.sqlite3.daemon-lock").exists());
        let replacement = acquire_daemon_ownership(&database).unwrap();
        assert!(acquire_daemon_ownership(&database).is_err());
        drop(replacement);
    }

    #[test]
    fn same_millisecond_audit_events_retain_distinct_identities() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(directory.path().join("audit.sqlite3")).unwrap();
        let mut identities = HashSet::new();
        for _ in 0..100 {
            let id = generate_audit_id("power", 12345);
            assert!(identities.insert(id.clone()));
            store
                .record_audit_event(&AuditEvent {
                    id,
                    job_id: None,
                    actor_uid: None,
                    action: "sleep_inhibitor".into(),
                    recorded_at_unix_ms: 12345,
                    detail: serde_json::json!({"state":"released"}),
                })
                .unwrap();
        }
    }

    #[tokio::test]
    async fn daemon_rejects_excess_connections_and_recovers_capacity() {
        let directory = tempfile::tempdir().unwrap();
        let config = DaemonConfig {
            socket_path: directory.path().join("control.sock"),
            database_path: directory.path().join("state.sqlite3"),
            prevent_sleep_during_scan: false,
            output_directory: directory.path().join("results"),
            nmap_executable: PathBuf::from("/not-used"),
            export_directory: directory.path().join("exports"),
        };
        let task_config = config.clone();
        let daemon = tokio::spawn(async move { run(task_config).await });
        for _ in 0..100 {
            if config.socket_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut clients = Vec::new();
        for _ in 0..MAX_CONTROL_CONNECTIONS {
            clients.push(UnixStream::connect(&config.socket_path).await.unwrap());
        }
        let mut excess = UnixStream::connect(&config.socket_path).await.unwrap();
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::io::AsyncReadExt::read(&mut excess, &mut byte)
            )
            .await
            .unwrap()
            .unwrap(),
            0
        );
        drop(clients);
        let response = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if let Ok(response) =
                    send_request(&config.socket_path, &Request::new(DaemonCommand::Ping)).await
                {
                    break response;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(response, Response::Pong { .. }));
        let mut competitor = config.clone();
        competitor.socket_path = directory.path().join("second.sock");
        let failure =
            tokio::time::timeout(std::time::Duration::from_secs(2), run(competitor.clone()))
                .await
                .unwrap()
                .unwrap_err();
        assert!(failure.to_string().contains("already owned"));
        assert!(!competitor.socket_path.exists());
        send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::Shutdown { force: false }),
        )
        .await
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), daemon)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!config.socket_path.exists());
    }

    #[tokio::test]
    async fn daemon_shutdown_closes_idle_and_attached_clients() {
        let directory = tempfile::tempdir().unwrap();
        let config = DaemonConfig {
            socket_path: directory.path().join("control.sock"),
            database_path: directory.path().join("state.sqlite3"),
            prevent_sleep_during_scan: false,
            output_directory: directory.path().join("results"),
            nmap_executable: PathBuf::from("/not-used"),
            export_directory: directory.path().join("exports"),
        };
        let task_config = config.clone();
        let mut daemon = tokio::spawn(async move { run(task_config).await });
        for _ in 0..100 {
            if config.socket_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let idle = UnixStream::connect(&config.socket_path).await.unwrap();
        let response = send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::CreateJob {
                job: CreateJob {
                    name: "shutdown".into(),
                    authorized_scopes: vec!["127.0.0.1/32".into()],
                    allow_remote: false,
                    profile: "standard".into(),
                    timing: "T3".into(),
                },
            }),
        )
        .await
        .unwrap();
        let Response::Job { job } = response else {
            panic!("expected job")
        };
        let (attachment, response) = open_stream(
            &config.socket_path,
            &Request::new(DaemonCommand::AttachTerminal {
                job_id: job.id.clone(),
                session_id: "shutdown-test".into(),
                replay_lines: 10,
                interactive: true,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(response, Response::TerminalAttached { .. }));
        // A prior broken client must not poison successful shutdown or socket cleanup.
        let mut broken = UnixStream::connect(&config.socket_path).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut broken, b"invalid\n")
            .await
            .unwrap();
        drop(broken);
        assert!(matches!(
            send_request(
                &config.socket_path,
                &Request::new(DaemonCommand::Shutdown { force: true })
            )
            .await
            .unwrap(),
            Response::Ok
        ));
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), &mut daemon).await;
        if result.is_err() {
            daemon.abort();
        }
        result
            .expect("idle clients must not hold shutdown open")
            .unwrap()
            .unwrap();
        assert!(!config.socket_path.exists());
        drop((idle, attachment));
    }

    #[tokio::test]
    async fn daemon_round_trip_persists_and_controls_jobs() {
        let directory = tempfile::tempdir().unwrap();
        let config = DaemonConfig {
            socket_path: directory.path().join("control.sock"),
            database_path: directory.path().join("state.sqlite3"),
            prevent_sleep_during_scan: false,
            output_directory: directory.path().join("results"),
            nmap_executable: PathBuf::from("/usr/bin/nmap"),
            export_directory: directory.path().join("exports"),
        };
        let daemon_config = config.clone();
        let daemon = tokio::spawn(async move { run(daemon_config).await });
        for _ in 0..100 {
            if config.socket_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(config.socket_path.exists());
        assert_eq!(
            std::fs::metadata(&config.socket_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o660
        );

        let created = send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::CreateJob {
                job: CreateJob {
                    name: "integration".into(),
                    authorized_scopes: vec!["127.0.0.1/32".into()],
                    allow_remote: false,
                    profile: "standard".into(),
                    timing: "T3".into(),
                },
            }),
        )
        .await
        .unwrap();
        let Response::Job { job } = created else {
            panic!("expected created job");
        };
        let attach_request = || {
            Request::new(DaemonCommand::AttachTerminal {
                job_id: job.id.clone(),
                session_id: "integration-writer".into(),
                replay_lines: 10,
                interactive: true,
            })
        };
        let (attachment, attached) = open_stream(&config.socket_path, &attach_request())
            .await
            .unwrap();
        assert!(matches!(attached, Response::TerminalAttached { .. }));
        let (_, rejected) = open_stream(
            &config.socket_path,
            &Request::new(DaemonCommand::AttachTerminal {
                job_id: job.id.clone(),
                session_id: "second-writer".into(),
                replay_lines: 10,
                interactive: true,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            rejected,
            Response::Error {
                code: ErrorCode::InvalidState,
                ..
            }
        ));
        drop(attachment);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (reattached, response) = open_stream(
            &config.socket_path,
            &Request::new(DaemonCommand::AttachTerminal {
                job_id: job.id.clone(),
                session_id: "reattached-writer".into(),
                replay_lines: 10,
                interactive: true,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(response, Response::TerminalAttached { .. }));
        drop(reattached);

        let paused = send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::PauseJob {
                job_id: job.id.clone(),
            }),
        )
        .await
        .unwrap();
        assert!(matches!(paused, Response::Job { job } if job.state == JobState::Paused));
        let resumed = send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::ResumeJob {
                job_id: job.id.clone(),
            }),
        )
        .await
        .unwrap();
        assert!(matches!(resumed, Response::Job { job } if job.state == JobState::Created));
        let listed = send_request(&config.socket_path, &Request::new(DaemonCommand::ListJobs))
            .await
            .unwrap();
        assert!(matches!(listed, Response::Jobs { jobs } if jobs.len() == 1));
        assert!(matches!(
            send_request(
                &config.socket_path,
                &Request::new(DaemonCommand::Shutdown { force: false }),
            )
            .await
            .unwrap(),
            Response::Error {
                code: ErrorCode::ShuttingDown,
                ..
            }
        ));

        assert!(matches!(
            send_request(
                &config.socket_path,
                &Request::new(DaemonCommand::Shutdown { force: true }),
            )
            .await
            .unwrap(),
            Response::Ok
        ));
        daemon.await.unwrap().unwrap();
        assert!(!config.socket_path.exists());

        let reopened = StateStore::open(&config.database_path).unwrap();
        assert_eq!(reopened.list_jobs().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn confirmed_job_continues_after_starting_client_disconnects() {
        let directory = tempfile::tempdir().unwrap();
        let fake_nmap = directory.path().join("nmap");
        tokio::fs::write(
            &fake_nmap,
            b"#!/bin/sh\nxml=''; normal=''\nwhile [ \"$#\" -gt 0 ]; do\ncase \"$1\" in\n-oX) xml=\"$2\"; shift 2;;\n-oN) normal=\"$2\"; shift 2;;\n*) shift;;\nesac\ndone\necho fake-normal > \"$normal\"\necho '<nmaprun><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>' > \"$xml\"\necho fake-worker-output\n",
        )
        .await
        .unwrap();
        std::fs::set_permissions(&fake_nmap, std::fs::Permissions::from_mode(0o700)).unwrap();
        let config = DaemonConfig {
            socket_path: directory.path().join("control.sock"),
            database_path: directory.path().join("state.sqlite3"),
            prevent_sleep_during_scan: false,
            output_directory: directory.path().join("results"),
            nmap_executable: fake_nmap,
            export_directory: directory.path().join("exports"),
        };
        let daemon_config = config.clone();
        let daemon = tokio::spawn(async move { run(daemon_config).await });
        for _ in 0..100 {
            if config.socket_path.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let created = send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::CreateJob {
                job: CreateJob {
                    name: "background".into(),
                    authorized_scopes: vec!["127.0.0.1/32".into()],
                    allow_remote: false,
                    profile: "discovery".into(),
                    timing: "T4".into(),
                },
            }),
        )
        .await
        .unwrap();
        let Response::Job { job } = created else {
            panic!("expected job");
        };
        let job_id = job.id.clone();
        assert!(matches!(
            send_request(
                &config.socket_path,
                &Request::new(DaemonCommand::StartJob {
                    job_id: job_id.clone(),
                    confirmed_authorized: true,
                }),
            )
            .await
            .unwrap(),
            Response::Job { .. }
        ));

        let mut completed = false;
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let response = send_request(
                &config.socket_path,
                &Request::new(DaemonCommand::GetJob {
                    job_id: job_id.clone(),
                }),
            )
            .await
            .unwrap();
            if matches!(response, Response::Job { job } if job.state == JobState::Completed) {
                completed = true;
                break;
            }
        }
        assert!(completed, "daemon-owned fake scan did not complete");
        let progress = send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::GetProgress {
                job_id: job_id.clone(),
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            progress,
            Response::Progress { progress }
                if progress.completed_tasks == 1 && progress.total_tasks == 1
        ));
        let exported = send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::ExportJob {
                job_id: job_id.clone(),
            }),
        )
        .await
        .unwrap();
        let Response::Exported { path } = exported else {
            panic!("expected export");
        };
        assert!(Path::new(&path).is_file());
        send_request(
            &config.socket_path,
            &Request::new(DaemonCommand::Shutdown { force: false }),
        )
        .await
        .unwrap();
        daemon.await.unwrap().unwrap();
    }

    async fn run_control_change_during_worker(cancel: bool) {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("fake-nmap");
        tokio::fs::write(&executable, br##"#!/bin/sh
xml=''; normal=''
while [ "$#" -gt 0 ]; do
case "$1" in
-oX) xml="$2"; shift 2;;
-oN) normal="$2"; shift 2;;
*) shift;;
esac
done
touch "$0.started"
while [ ! -f "$0.release" ]; do sleep 0.01; done
echo fake-normal > "$normal"
echo '<nmaprun><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>' > "$xml"
"##).await.unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut store = StateStore::open(directory.path().join("state.db")).unwrap();
        let mut job = test_job(JobState::Created);
        job.profile = "discovery".into();
        job.work_units = vec!["127.0.0.1/32".into()];
        store.save_job(&job).unwrap();
        let store = Arc::new(Mutex::new(store));
        let runtime = WorkerRuntime {
            _ownership: Arc::new(
                acquire_daemon_ownership(&directory.path().join("state.db")).unwrap(),
            ),
            store: store.clone(),
            terminals: TerminalRegistry::new(
                directory.path().join("terminal"),
                TerminalConfig::default(),
            ),
            inhibitor: Arc::new(Mutex::new(SleepInhibitor::new(false))),
            cancellations: Arc::new(Mutex::new(HashMap::new())),
            running: Arc::new(Mutex::new(HashSet::new())),
            stopping: Arc::new(AtomicBool::new(false)),
            output_directory: directory.path().join("results"),
            nmap_executable: executable.clone(),
            export_directory: directory.path().join("exports"),
            global_workers: Arc::new(Semaphore::new(1)),
            profile_workers: Arc::new(HashMap::from([(
                ScanProfile::Discovery,
                Arc::new(Semaphore::new(1)),
            )])),
        };
        let runner = runtime.clone();
        let job_id = job.id.clone();
        let task = tokio::spawn(async move { run_job(runner, job_id).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !executable.with_extension("started").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("synthetic worker did not start");
        {
            let mut store = store.lock().await;
            let mut current = store.load_job(&job.id).unwrap().unwrap();
            let previous = current.state;
            current.pause_requested = !cancel;
            current.cancellation_requested = cancel;
            current
                .transition(
                    if cancel {
                        JobState::Cancelled
                    } else {
                        JobState::Paused
                    },
                    now_unix_ms(),
                )
                .unwrap();
            store
                .record_transition(&current, previous, None, Some("test operator control"))
                .unwrap();
        }
        if cancel {
            runtime
                .cancellations
                .lock()
                .await
                .get(&job.id)
                .unwrap()
                .send(true)
                .unwrap();
        } else {
            tokio::fs::write(executable.with_extension("release"), b"release")
                .await
                .unwrap();
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let current = store.lock().await.load_job(&job.id).unwrap().unwrap();
        assert_eq!(
            current.state,
            if cancel {
                JobState::Cancelled
            } else {
                JobState::Paused
            }
        );
        assert_eq!(current.cancellation_requested, cancel);
        assert_eq!(current.pause_requested, !cancel);
        assert_eq!(
            current.tasks.values().next().unwrap().state,
            if cancel {
                TaskState::Cancelled
            } else {
                TaskState::Completed
            }
        );
    }

    #[tokio::test]
    async fn worker_failure_preserves_operator_cancellation() {
        run_control_change_during_worker(true).await;
    }

    #[tokio::test]
    async fn worker_completion_preserves_operator_pause_and_evidence() {
        run_control_change_during_worker(false).await;
    }

    async fn resume_fixture(directory: &Path) -> (WorkerRuntime, String, PathBuf) {
        let executable = directory.join("resume-fake-nmap");
        tokio::fs::write(&executable, br##"#!/bin/sh
xml=''; normal=''
while [ "$#" -gt 0 ]; do
case "$1" in
-oX) xml="$2"; shift 2;;
-oN) normal="$2"; shift 2;;
*) shift;;
esac
done
echo started >> "$0.starts"
touch "$0.started"
while [ ! -f "$0.release" ]; do sleep 0.01; done
echo fake-normal > "$normal"
echo '<nmaprun><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>' > "$xml"
"##).await.unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut store = StateStore::open(directory.join("resume.db")).unwrap();
        let mut job = test_job(JobState::Created);
        job.profile = "discovery".into();
        job.work_units = vec!["127.0.0.1/32".into(), "127.0.0.2/32".into()];
        job.original_authorized_scopes = vec!["127.0.0.0/8".into()];
        job.normalized_authorized_scopes = job.original_authorized_scopes.clone();
        store.save_job(&job).unwrap();
        let runtime = WorkerRuntime {
            _ownership: Arc::new(acquire_daemon_ownership(&directory.join("resume.db")).unwrap()),
            store: Arc::new(Mutex::new(store)),
            terminals: TerminalRegistry::new(directory.join("terminal"), TerminalConfig::default()),
            inhibitor: Arc::new(Mutex::new(SleepInhibitor::new(false))),
            cancellations: Arc::new(Mutex::new(HashMap::new())),
            running: Arc::new(Mutex::new(HashSet::new())),
            stopping: Arc::new(AtomicBool::new(false)),
            output_directory: directory.join("results"),
            nmap_executable: executable.clone(),
            export_directory: directory.join("exports"),
            global_workers: Arc::new(Semaphore::new(1)),
            profile_workers: Arc::new(HashMap::from([(
                ScanProfile::Discovery,
                Arc::new(Semaphore::new(1)),
            )])),
        };
        (runtime, job.id, executable)
    }

    async fn command_for_test(runtime: &WorkerRuntime, command: DaemonCommand) -> Response {
        let response = dispatch(command, 0, &runtime.store, &runtime.inhibitor, runtime).await;
        assert!(!matches!(&response, Response::Error { .. }), "{response:?}");
        response
    }

    async fn wait_for_runner_stop(runtime: &WorkerRuntime, job_id: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while runtime.running.lock().await.contains(job_id) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("job runner did not stop");
    }

    #[tokio::test]
    async fn resume_after_paused_runner_exits_finishes_only_remaining_work() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        command_for_test(
            &runtime,
            DaemonCommand::StartJob {
                job_id: id.clone(),
                confirmed_authorized: true,
            },
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !executable.with_extension("started").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        command_for_test(&runtime, DaemonCommand::PauseJob { job_id: id.clone() }).await;
        tokio::fs::write(executable.with_extension("release"), b"release")
            .await
            .unwrap();
        wait_for_runner_stop(&runtime, &id).await;
        let paused = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        assert_eq!(paused.state, JobState::Paused);
        assert_eq!(
            paused
                .tasks
                .values()
                .filter(|t| t.state == TaskState::Completed)
                .count(),
            1
        );
        command_for_test(&runtime, DaemonCommand::ResumeJob { job_id: id.clone() }).await;
        wait_for_runner_stop(&runtime, &id).await;
        let store = runtime.store.lock().await;
        let completed = store.load_job(&id).unwrap().unwrap();
        assert_eq!(completed.state, JobState::Completed);
        assert!(completed
            .tasks
            .values()
            .all(|t| t.state == TaskState::Completed && t.checkpoint.is_complete()));
        for task in completed.tasks.values() {
            assert_eq!(store.result_count_for_task(&task.id).unwrap(), 1);
        }
        assert_eq!(
            std::fs::read_to_string(executable.with_extension("starts"))
                .unwrap()
                .lines()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn resume_before_runner_retirement_keeps_its_registration_alive() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        initialize_job_tasks(&runtime, &id, false).await.unwrap();
        command_for_test(&runtime, DaemonCommand::PauseJob { job_id: id.clone() }).await;
        // Model the exact window after a paused pass, before its supervisor
        // retires. Resume must not spawn a competing runner or lose this one.
        runtime.running.lock().await.insert(id.clone());
        command_for_test(&runtime, DaemonCommand::ResumeJob { job_id: id.clone() }).await;
        assert!(finish_runner_pass(&runtime, &id, true).await.unwrap());
        assert_eq!(runtime.running.lock().await.len(), 1);
        tokio::fs::write(executable.with_extension("release"), b"release")
            .await
            .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            supervise_job(runtime.clone(), id.clone()),
        )
        .await
        .unwrap();
        assert!(!runtime.running.lock().await.contains(&id));
        assert_eq!(
            runtime
                .store
                .lock()
                .await
                .load_job(&id)
                .unwrap()
                .unwrap()
                .state,
            JobState::Completed
        );
        assert_eq!(
            std::fs::read_to_string(executable.with_extension("starts"))
                .unwrap()
                .lines()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn resume_between_paused_break_and_finalization_cannot_skip_pending_tasks() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, _) = resume_fixture(directory.path()).await;
        initialize_job_tasks(&runtime, &id, false).await.unwrap();
        let mut store = runtime.store.lock().await;
        let mut job = store.load_job(&id).unwrap().unwrap();
        job.transition(JobState::Paused, now_unix_ms()).unwrap();
        store.save_job(&job).unwrap();
        // The task loop observed Paused. The operator resumes before its
        // finalization reads the latest aggregate; work is still pending.
        job.transition(JobState::ScanningPorts, now_unix_ms())
            .unwrap();
        store.save_job(&job).unwrap();
        finish_job_if_ready(&mut store, &mut job).unwrap();
        assert_eq!(
            store.load_job(&id).unwrap().unwrap().state,
            JobState::ScanningPorts
        );
        assert!(job.tasks.values().all(|t| t.state == TaskState::Pending));
    }

    #[tokio::test]
    async fn pausing_and_resuming_created_job_does_not_authorize_scanning() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        command_for_test(&runtime, DaemonCommand::PauseJob { job_id: id.clone() }).await;
        command_for_test(&runtime, DaemonCommand::ResumeJob { job_id: id.clone() }).await;
        assert_eq!(
            runtime
                .store
                .lock()
                .await
                .load_job(&id)
                .unwrap()
                .unwrap()
                .state,
            JobState::Created
        );
        assert!(runtime.running.lock().await.is_empty());
        assert!(!executable.with_extension("started").exists());
        assert_eq!(runtime.inhibitor.lock().await.required_job_count(), 0);
    }

    async fn network_fixture_snapshot(runtime: &WorkerRuntime, id: &str) -> ScanJob {
        let mut store = runtime.store.lock().await;
        let mut job = store.load_job(id).unwrap().unwrap();
        job.network = Some(crate::job::NetworkSnapshot {
            interface: "synthetic-interface".into(),
            source_ip: "192.0.2.10".into(),
            gateway: None,
        });
        store.save_job(&job).unwrap();
        job
    }

    #[tokio::test]
    async fn stale_network_observation_cannot_overwrite_terminal_operator_state() {
        for terminal in [JobState::Cancelled, JobState::Completed] {
            let directory = tempfile::tempdir().unwrap();
            let (runtime, id, _) = resume_fixture(directory.path()).await;
            let mut observed = network_fixture_snapshot(&runtime, &id).await;
            observed.state = JobState::ScanningPorts;
            runtime.store.lock().await.save_job(&observed).unwrap();
            let inhibitor = runtime.inhibitor.lock().await;
            let paused_runtime = runtime.clone();
            let pause = tokio::spawn(async move {
                apply_network_observation(
                    &paused_runtime,
                    &observed,
                    NetworkChange::InterfaceUnavailable,
                )
                .await
            });
            let mut current = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
            current.state = terminal;
            current.last_error = Some("newer durable operator decision".into());
            runtime.store.lock().await.save_job(&current).unwrap();
            drop(inhibitor);
            assert!(!pause.await.unwrap().unwrap());
            assert_eq!(
                runtime.store.lock().await.load_job(&id).unwrap().unwrap(),
                current
            );
        }
    }

    #[tokio::test]
    async fn network_pause_preserves_newer_task_progress_and_rejects_changed_context() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, _) = resume_fixture(directory.path()).await;
        initialize_job_tasks(&runtime, &id, false).await.unwrap();
        let observed = network_fixture_snapshot(&runtime, &id).await;
        let mut current = observed.clone();
        current.tasks.values_mut().next().unwrap().last_error =
            Some("newer task observation".into());
        current.parsed_live_hosts.push("newer evidence".into());
        runtime.store.lock().await.save_job(&current).unwrap();
        assert!(
            apply_network_observation(&runtime, &observed, NetworkChange::InterfaceDown)
                .await
                .unwrap()
        );
        let paused = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        assert_eq!(paused.state, JobState::WaitingForNetwork);
        assert_eq!(paused.tasks, current.tasks);
        assert_eq!(paused.parsed_live_hosts, current.parsed_live_hosts);
        current.network.as_mut().unwrap().source_ip = "192.0.2.20".into();
        runtime.store.lock().await.save_job(&current).unwrap();
        assert!(
            !apply_network_observation(&runtime, &observed, NetworkChange::InterfaceDown)
                .await
                .unwrap()
        );
        assert_eq!(
            runtime.store.lock().await.load_job(&id).unwrap().unwrap(),
            current
        );
    }

    #[tokio::test]
    async fn network_safety_pause_interrupts_active_worker_and_blocks_following_work() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        network_fixture_snapshot(&runtime, &id).await;
        command_for_test(
            &runtime,
            DaemonCommand::StartJob {
                job_id: id.clone(),
                confirmed_authorized: true,
            },
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !executable.with_extension("started").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let observed = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        assert!(apply_network_observation(
            &runtime,
            &observed,
            NetworkChange::InterfaceUnavailable
        )
        .await
        .unwrap());
        wait_for_runner_stop(&runtime, &id).await;
        let job = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        assert_eq!(job.state, JobState::WaitingForNetwork);
        assert_eq!(
            job.tasks
                .values()
                .filter(|t| t.state == TaskState::Interrupted)
                .count(),
            1
        );
        assert_eq!(
            job.tasks
                .values()
                .filter(|t| t.state == TaskState::Pending)
                .count(),
            1
        );
        assert!(job
            .last_error
            .as_deref()
            .unwrap()
            .starts_with("network safety pause"));
        // Even an already-queued scheduler cannot launch another scan while waiting.
        run_job(runtime.clone(), id.clone()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(executable.with_extension("starts"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(
            runtime
                .store
                .lock()
                .await
                .load_job(&id)
                .unwrap()
                .unwrap()
                .state,
            JobState::WaitingForNetwork
        );
    }

    #[tokio::test]
    async fn network_pause_while_waiting_for_worker_permit_prevents_launch() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        network_fixture_snapshot(&runtime, &id).await;
        let permit = runtime
            .global_workers
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        command_for_test(
            &runtime,
            DaemonCommand::StartJob {
                job_id: id.clone(),
                confirmed_authorized: true,
            },
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.cancellations.lock().await.contains_key(&id) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let observed = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        assert!(
            apply_network_observation(&runtime, &observed, NetworkChange::InterfaceDown)
                .await
                .unwrap()
        );
        drop(permit);
        wait_for_runner_stop(&runtime, &id).await;
        assert!(!executable.with_extension("started").exists());
        let job = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        assert_eq!(job.state, JobState::WaitingForNetwork);
        assert!(job.tasks.values().all(|t| t.state != TaskState::Active));
    }

    #[tokio::test]
    async fn network_pause_wakes_retry_backoff_without_starting_another_attempt() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        tokio::fs::write(
            &executable,
            b"#!/bin/sh\necho started >> \"$0.starts\"\nexit 1\n",
        )
        .await
        .unwrap();
        network_fixture_snapshot(&runtime, &id).await;
        command_for_test(
            &runtime,
            DaemonCommand::StartJob {
                job_id: id.clone(),
                confirmed_authorized: true,
            },
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let job = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
                if job
                    .tasks
                    .values()
                    .any(|t| t.state == TaskState::RetryScheduled)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let observed = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        assert!(
            apply_network_observation(&runtime, &observed, NetworkChange::InterfaceDown)
                .await
                .unwrap()
        );
        // The configured retry delay is at least five seconds. Safety control
        // must wake it immediately, not wait for another attempt to be launched.
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            wait_for_runner_stop(&runtime, &id),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(executable.with_extension("starts"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert_eq!(
            runtime
                .store
                .lock()
                .await
                .load_job(&id)
                .unwrap()
                .unwrap()
                .state,
            JobState::WaitingForNetwork
        );
    }

    #[tokio::test]
    async fn forced_shutdown_during_retry_backoff_does_not_restart_work() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        tokio::fs::write(
            &executable,
            b"#!/bin/sh\necho started >> \"$0.starts\"\nexit 1\n",
        )
        .await
        .unwrap();
        command_for_test(
            &runtime,
            DaemonCommand::StartJob {
                job_id: id.clone(),
                confirmed_authorized: true,
            },
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let job = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
                if job
                    .tasks
                    .values()
                    .any(|t| t.state == TaskState::RetryScheduled)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            command_for_test(&runtime, DaemonCommand::Shutdown { force: true }),
        )
        .await
        .unwrap();
        assert!(runtime.stopping.load(Ordering::SeqCst));
        assert!(runtime.running.lock().await.is_empty());
        assert_eq!(
            runtime
                .store
                .lock()
                .await
                .load_job(&id)
                .unwrap()
                .unwrap()
                .state,
            JobState::Interrupted
        );
        assert_eq!(
            std::fs::read_to_string(executable.with_extension("starts"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert!(!register_job_runner(&runtime, &id).await);
    }

    #[tokio::test]
    async fn shutdown_fence_is_set_only_after_acceptance_and_blocks_registration() {
        let directory = tempfile::tempdir().unwrap();
        let (runtime, id, executable) = resume_fixture(directory.path()).await;
        let rejected = dispatch(
            DaemonCommand::Shutdown { force: false },
            0,
            &runtime.store,
            &runtime.inhibitor,
            &runtime,
        )
        .await;
        assert!(matches!(rejected, Response::Error { .. }));
        assert!(!runtime.stopping.load(Ordering::SeqCst));
        let mut job = runtime.store.lock().await.load_job(&id).unwrap().unwrap();
        job.state = JobState::Cancelled;
        runtime.store.lock().await.save_job(&job).unwrap();
        command_for_test(&runtime, DaemonCommand::Shutdown { force: false }).await;
        assert!(runtime.stopping.load(Ordering::SeqCst));
        assert!(!register_job_runner(&runtime, &id).await);
        assert!(!executable.with_extension("started").exists());
    }

    #[tokio::test]
    async fn disconnected_shutdown_client_cannot_strand_an_accepted_stop() {
        for (force, nonterminal, accepted) in [
            (true, true, true),
            (false, false, true),
            (false, true, false),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (runtime, id, _) = resume_fixture(directory.path()).await;
            if !nonterminal {
                let mut store = runtime.store.lock().await;
                let mut job = store.load_job(&id).unwrap().unwrap();
                job.state = JobState::Cancelled;
                store.save_job(&job).unwrap();
            }
            let (server, mut client) = UnixStream::pair().unwrap();
            let credential = server.peer_cred().unwrap();
            let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
            let context = ConnectionContext {
                socket_owner_uid: credential.uid(),
                socket_group_gid: credential.gid(),
                store: runtime.store.clone(),
                terminals: runtime.terminals.clone(),
                inhibitor: runtime.inhibitor.clone(),
                runtime: runtime.clone(),
                shutdown_tx,
            };
            write_message(
                &mut client,
                &crate::ipc::Request::new(DaemonCommand::Shutdown { force }),
            )
            .await
            .unwrap();
            // The complete request is queued, but the peer cannot accept a reply.
            drop(client);
            assert!(handle_connection(server, context).await.is_err());
            assert_eq!(runtime.stopping.load(Ordering::SeqCst), accepted);
            assert_eq!(
                shutdown_rx.try_recv().is_ok(),
                accepted,
                "shutdown delivery must depend on acceptance, not response delivery"
            );
        }
    }

    fn test_job(state: JobState) -> ScanJob {
        ScanJob {
            schema_version: STATE_SCHEMA_VERSION,
            application_version: "test".into(),
            id: "job-test".into(),
            name: "test".into(),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            original_authorized_scopes: vec!["127.0.0.1/32".into()],
            normalized_authorized_scopes: vec!["127.0.0.1/32".into()],
            profile: "standard".into(),
            timing: "T3".into(),
            work_units: Vec::new(),
            state,
            resume_state: None,
            current_stage: None,
            current_task_id: None,
            tasks: BTreeMap::new(),
            parsed_live_hosts: Vec::new(),
            parsed_ports_and_services: Vec::new(),
            partial_results: Vec::new(),
            network: None,
            cancellation_requested: false,
            pause_requested: false,
            sleep_inhibitor_active: false,
            export_complete: false,
            error_category: None,
            last_error: None,
        }
    }
}
