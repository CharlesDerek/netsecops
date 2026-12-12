//! Bounded daemon-owned Nmap task execution.

use std::{
    collections::VecDeque,
    error::Error,
    fmt,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use nix::{
    sys::signal::{killpg, Signal},
    unistd::Pid,
};
use quick_xml::{events::Event, Reader};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    sync::watch,
    task::JoinHandle,
    time::{sleep, Instant},
};

use crate::job::{FailureCategory, OutputPaths, ProcessIdentity, ScanTask, TaskState};
use crate::terminal::TerminalHub;

const OUTPUT_TAIL_LINES: usize = 1_000;
const MAX_OUTPUT_LINE_BYTES: usize = 16 * 1024;
const MAX_OUTPUT_LOG_BYTES: u64 = 16 * 1024 * 1024;
const LOG_LIMIT_MARKER: &str = "\n[worker] output log byte limit reached; further output omitted\n";
const OUTPUT_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_NMAP_XML_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NMAP_XML_DEPTH: usize = 128;
const MAX_NMAP_XML_ATTRIBUTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfile {
    Discovery,
    Standard,
    DeepTcp,
    CiscoManagement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanTiming {
    T1,
    T2,
    T3,
    T4,
    T5,
}

impl ScanTiming {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "T1" => Some(Self::T1),
            "T2" => Some(Self::T2),
            "T3" => Some(Self::T3),
            "T4" => Some(Self::T4),
            "T5" => Some(Self::T5),
            _ => None,
        }
    }

    fn argument(self) -> &'static str {
        match self {
            Self::T1 => "-T1",
            Self::T2 => "-T2",
            Self::T3 => "-T3",
            Self::T4 => "-T4",
            Self::T5 => "-T5",
        }
    }
}

impl ScanProfile {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "discovery" => Some(Self::Discovery),
            "standard" => Some(Self::Standard),
            "deep_tcp" => Some(Self::DeepTcp),
            "cisco_management" => Some(Self::CiscoManagement),
            _ => None,
        }
    }

    pub fn nmap_arguments(self) -> Vec<String> {
        match self {
            Self::Discovery => strings(&["-sn", "--max-retries", "2"]),
            Self::Standard => strings(&[
                "-sT",
                "--top-ports",
                "1000",
                "-sV",
                "--max-retries",
                "2",
            ]),
            Self::DeepTcp => strings(&[
                "-sT",
                "-p-",
                "-sV",
                "--max-retries",
                "2",
            ]),
            Self::CiscoManagement => strings(&[
                "-sT",
                "-sU",
                "-p",
                "T:22,23,49,80,179,443,830,2000,4786,5000,8080,8443,U:53,67,68,69,123,161,162,500,514,1812,1813,4500",
                "--max-retries",
                "2",
            ]),
        }
    }

    pub fn maximum_concurrency(self) -> usize {
        match self {
            Self::Discovery => 4,
            Self::Standard => 2,
            Self::DeepTcp | Self::CiscoManagement => 1,
        }
    }
}

#[derive(Clone)]
pub struct WorkerSpec {
    pub job_id: String,
    pub task_id: String,
    pub target: String,
    pub profile: ScanProfile,
    pub timing: ScanTiming,
    pub nmap_executable: PathBuf,
    pub output_directory: PathBuf,
    pub timeout: Duration,
    pub cancellation_grace: Duration,
    pub minimum_free_disk_mb: u64,
    pub terminal: Option<TerminalHub>,
    pub process_sender: Option<tokio::sync::mpsc::Sender<ProcessIdentity>>,
}

#[derive(Debug, Clone)]
pub struct WorkerControl {
    cancellation: watch::Receiver<bool>,
}

impl WorkerControl {
    pub fn channel() -> (watch::Sender<bool>, Self) {
        let (sender, cancellation) = watch::channel(false);
        (sender, Self { cancellation })
    }

    async fn cancelled(&mut self) {
        loop {
            if *self.cancellation.borrow_and_update() {
                return;
            }
            if self.cancellation.changed().await.is_err() {
                // The daemon can detach its controller without cancelling execution.
                // Keep the caller's process/deadline select alive after channel closure.
                std::future::pending::<()>().await;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NmapSummary {
    pub hosts_up: u64,
    pub hosts_down: u64,
    pub finished_successfully: bool,
}

#[derive(Debug, Clone)]
pub struct WorkerOutcome {
    pub process: ProcessIdentity,
    pub output_paths: OutputPaths,
    pub summary: NmapSummary,
    pub recent_output: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    KeepCompleted,
    ReAdoptRunningProcess,
    RestartIncompleteTask,
}

#[derive(Debug)]
pub struct WorkerFailure {
    pub category: FailureCategory,
    pub message: String,
    pub process: Option<Box<ProcessIdentity>>,
    pub output_paths: Option<Box<OutputPaths>>,
}

impl fmt::Display for WorkerFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.category, self.message)
    }
}

impl Error for WorkerFailure {}

pub async fn execute(
    spec: &WorkerSpec,
    mut control: WorkerControl,
) -> Result<WorkerOutcome, WorkerFailure> {
    if *control.cancellation.borrow() {
        return Err(failure(
            FailureCategory::UserCancelled,
            "worker cancellation was requested before launch".into(),
            None,
            None,
        ));
    }
    validate_identifier(&spec.job_id)?;
    validate_identifier(&spec.task_id)?;
    crate::scope::normalize_scope(&spec.target).map_err(|error| {
        failure(
            FailureCategory::UnauthorizedScope,
            error.to_string(),
            None,
            None,
        )
    })?;
    let executable = std::fs::canonicalize(&spec.nmap_executable).map_err(|error| {
        failure(
            FailureCategory::NmapMissing,
            format!("cannot resolve {}: {error}", spec.nmap_executable.display()),
            None,
            None,
        )
    })?;
    let (paths, terminal_log) = prepare_output(spec).await?;
    append_structured_event(&paths, spec, "info", None, "worker task started").await;
    let mut arguments = spec.profile.nmap_arguments();
    arguments.push(spec.timing.argument().into());
    arguments.extend([
        "-oX".into(),
        paths.xml.clone(),
        "-oN".into(),
        paths.normal.clone(),
        spec.target.clone(),
    ]);
    let mut worker_token = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut worker_token);
    let worker_token = hex::encode(worker_token);

    let mut command = Command::new(&executable);
    command
        .args(&arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("NETSECOPS_WORKER_TOKEN", &worker_token)
        .kill_on_drop(false);
    command.process_group(0);
    let mut child = command.spawn().map_err(|error| {
        failure(
            FailureCategory::NmapExecutionFailure,
            format!("cannot execute {}: {error}", executable.display()),
            None,
            Some(paths.clone()),
        )
    })?;
    let pid = child.id().ok_or_else(|| {
        failure(
            FailureCategory::ProcessUnexpectedlyExited,
            "spawned Nmap has no process ID".into(),
            None,
            Some(paths.clone()),
        )
    })?;
    let identity =
        read_process_identity(pid, &executable, &arguments, worker_token).map_err(|error| {
            failure(
                FailureCategory::ProcessUnexpectedlyExited,
                error,
                None,
                Some(paths.clone()),
            )
        })?;
    if let Some(sender) = &spec.process_sender {
        let _ = sender.send(identity.clone()).await;
    }
    let stdout = child.stdout.take().ok_or_else(|| {
        failure(
            FailureCategory::NmapExecutionFailure,
            "Nmap stdout was not captured".into(),
            Some(identity.clone()),
            Some(paths.clone()),
        )
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        failure(
            FailureCategory::NmapExecutionFailure,
            "Nmap stderr was not captured".into(),
            Some(identity.clone()),
            Some(paths.clone()),
        )
    })?;
    let stdout_task = consume_output(
        stdout,
        terminal_log.clone(),
        "stdout",
        spec.terminal.clone(),
    );
    let stderr_task = consume_output(stderr, terminal_log, "stderr", spec.terminal.clone());

    let deadline = sleep(spec.timeout);
    tokio::pin!(deadline);
    let status = tokio::select! {
        status = child.wait() => status.map_err(|error| failure(
            FailureCategory::ProcessUnexpectedlyExited,
            format!("wait for Nmap failed: {error}"),
            Some(identity.clone()),
            Some(paths.clone()),
        ))?,
        _ = &mut deadline => {
            terminate_process_group(&mut child, pid, spec.cancellation_grace).await;
            append_structured_event(&paths, spec, "error", Some(FailureCategory::NmapTimeout), "worker timeout").await;
            return Err(failure(
                FailureCategory::NmapTimeout,
                format!("Nmap exceeded its {} second timeout", spec.timeout.as_secs()),
                Some(identity),
                Some(paths),
            ));
        }
        _ = control.cancelled() => {
            terminate_process_group(&mut child, pid, spec.cancellation_grace).await;
            append_structured_event(&paths, spec, "info", Some(FailureCategory::UserCancelled), "worker cancelled").await;
            return Err(failure(
                FailureCategory::UserCancelled,
                "worker cancellation was requested".into(),
                Some(identity),
                Some(paths),
            ));
        }
    };

    let drain_budget = OUTPUT_DRAIN_TIMEOUT.min(
        deadline
            .deadline()
            .saturating_duration_since(Instant::now()),
    );
    let recent_output = join_output(stdout_task, stderr_task, drain_budget).await;
    if !status.success() {
        append_structured_event(
            &paths,
            spec,
            "error",
            Some(FailureCategory::NmapExecutionFailure),
            "Nmap exited unsuccessfully",
        )
        .await;
        return Err(failure(
            FailureCategory::NmapExecutionFailure,
            format!("Nmap exited with status {status}"),
            Some(identity),
            Some(paths),
        ));
    }
    let summary = parse_nmap_xml(Path::new(&paths.xml))
        .await
        .map_err(|message| {
            failure(
                FailureCategory::OutputParseFailure,
                message,
                Some(identity.clone()),
                Some(paths.clone()),
            )
        })?;
    if !summary.finished_successfully {
        append_structured_event(
            &paths,
            spec,
            "error",
            Some(FailureCategory::CorruptOutput),
            "Nmap completion marker was invalid",
        )
        .await;
        return Err(failure(
            FailureCategory::CorruptOutput,
            "Nmap XML does not contain a successful run completion marker".into(),
            Some(identity),
            Some(paths),
        ));
    }
    append_structured_event(&paths, spec, "info", None, "worker checkpoint validated").await;
    Ok(WorkerOutcome {
        process: identity,
        output_paths: paths,
        summary,
        recent_output,
    })
}

async fn append_structured_event(
    paths: &OutputPaths,
    spec: &WorkerSpec,
    severity: &str,
    category: Option<FailureCategory>,
    message: &str,
) {
    let event = serde_json::json!({
        "timestamp_unix_ms": timestamp_unix_ms(),
        "job_id": spec.job_id,
        "task_id": spec.task_id,
        "stage": "scanning_ports",
        "severity": severity,
        "error_category": category,
        "message": message,
    });
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.structured_log)
        .await
    {
        if let Ok(mut encoded) = serde_json::to_vec(&event) {
            encoded.push(b'\n');
            let _ = file.write_all(&encoded).await;
        }
    }
}

pub fn verify_process_identity(expected: &ProcessIdentity) -> Result<bool, String> {
    let proc_root = PathBuf::from(format!("/proc/{}", expected.pid));
    if !proc_root.exists() {
        return Ok(false);
    }
    let actual_executable = std::fs::read_link(proc_root.join("exe"))
        .map_err(|error| format!("read process executable: {error}"))?;
    let actual_start = process_start_time(expected.pid)?;
    let actual_group = process_group_id(expected.pid)?;
    let command_line = std::fs::read(proc_root.join("cmdline"))
        .map_err(|error| format!("read process command line: {error}"))?;
    let environment = std::fs::read(proc_root.join("environ"))
        .map_err(|error| format!("read process environment: {error}"))?;
    let mut hasher = Sha256::new();
    hasher.update(&command_line);
    let actual_command_hash = hex::encode(hasher.finalize());
    Ok(
        actual_executable.as_path() == Path::new(&expected.executable_path)
            && actual_start == expected.start_time_ticks
            && actual_group == expected.process_group_id
            && actual_command_hash == expected.command_line_hash
            && environment.split(|byte| *byte == 0).any(|entry| {
                entry == format!("NETSECOPS_WORKER_TOKEN={}", expected.worker_token).as_bytes()
            }),
    )
}

pub fn recovery_action(task: &ScanTask) -> Result<RecoveryAction, String> {
    if task.state == TaskState::Completed && task.checkpoint.is_complete() {
        return Ok(RecoveryAction::KeepCompleted);
    }
    if let Some(process) = &task.nmap {
        if verify_process_identity(process)? {
            return Ok(RecoveryAction::ReAdoptRunningProcess);
        }
    }
    Ok(RecoveryAction::RestartIncompleteTask)
}

pub fn terminate_verified_process_group(expected: &ProcessIdentity) -> Result<bool, String> {
    if !verify_process_identity(expected)? {
        return Ok(false);
    }
    killpg(Pid::from_raw(expected.process_group_id), Signal::SIGTERM)
        .map_err(|error| format!("terminate verified process group: {error}"))?;
    Ok(true)
}

pub async fn parse_nmap_xml(path: &Path) -> Result<NmapSummary, String> {
    // Nonblocking open prevents a substituted FIFO from hanging before the
    // regular-file check. It does not change reads from ordinary output files.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .await
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    let metadata = file.metadata().await.map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("Nmap XML output must be a regular file".into());
    }
    if metadata.len() > MAX_NMAP_XML_BYTES {
        return Err("Nmap XML exceeds the 64 MiB output budget".into());
    }
    // Also cap the read itself: metadata alone cannot bound a growing file.
    let mut xml = Vec::new();
    file.take(MAX_NMAP_XML_BYTES + 1)
        .read_to_end(&mut xml)
        .await
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if xml.len() as u64 > MAX_NMAP_XML_BYTES {
        return Err("Nmap XML exceeds the 64 MiB output budget".into());
    }
    parse_nmap_document(&xml).map_err(|error| format!("parse {}: {error}", path.display()))
}

fn parse_nmap_document(xml: &[u8]) -> Result<NmapSummary, String> {
    std::str::from_utf8(xml).map_err(|_| "Nmap XML is not valid UTF-8")?;
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().expand_empty_elements = true;
    let mut stack: Vec<Vec<u8>> = Vec::new();
    let mut saw_root = false;
    let mut saw_runstats = false;
    let mut hosts = None;
    let mut finished = None;
    loop {
        match reader.read_event().map_err(|error| error.to_string())? {
            Event::Start(event) => {
                let name = event.name().as_ref().to_vec();
                if stack.is_empty() {
                    if saw_root || name != b"nmaprun" {
                        return Err("expected exactly one nmaprun document root".into());
                    }
                    saw_root = true;
                }
                if stack.len() >= MAX_NMAP_XML_DEPTH {
                    return Err("Nmap XML nesting exceeds the depth budget".into());
                }
                // Attribute iterator errors (including duplicate keys) are fatal,
                // rather than silently dropping malformed completion evidence.
                let attributes = event
                    .attributes()
                    .take(MAX_NMAP_XML_ATTRIBUTES + 1)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|error| error.to_string())?;
                if attributes.len() > MAX_NMAP_XML_ATTRIBUTES {
                    return Err("Nmap XML element exceeds the attribute budget".into());
                }
                if stack.len() == 1 && name == b"runstats" {
                    if saw_runstats {
                        return Err("duplicate Nmap runstats".into());
                    }
                    saw_runstats = true;
                }
                if stack.len() == 2 && stack[1] == b"runstats" {
                    if name == b"finished" {
                        if finished.is_some() {
                            return Err("duplicate Nmap completion marker".into());
                        }
                        let exit = attributes
                            .iter()
                            .find(|a| a.key.as_ref() == b"exit")
                            .ok_or("Nmap completion marker has no exit status")?;
                        finished = Some(exit.value.as_ref() == b"success");
                    } else if name == b"hosts" {
                        if hosts.is_some() {
                            return Err("duplicate Nmap host summary".into());
                        }
                        let count = |key: &[u8]| -> Result<u64, String> {
                            let value = attributes
                                .iter()
                                .find(|a| a.key.as_ref() == key)
                                .ok_or("Nmap host summary is missing a count")?;
                            std::str::from_utf8(value.value.as_ref())
                                .ok()
                                .and_then(|value| value.parse().ok())
                                .ok_or_else(|| "Nmap host summary contains an invalid count".into())
                        };
                        hosts = Some((count(b"up")?, count(b"down")?));
                    }
                }
                stack.push(name);
            }
            Event::End(event) => {
                if stack.pop().as_deref() != Some(event.name().as_ref()) {
                    return Err("Nmap XML contains an unmatched closing tag".into());
                }
            }
            Event::Text(text) if stack.is_empty() => {
                if !text.as_ref().iter().all(u8::is_ascii_whitespace) {
                    return Err("Nmap XML contains text outside its document root".into());
                }
            }
            Event::CData(_) if stack.is_empty() => {
                return Err("Nmap XML contains data outside its root".into())
            }
            Event::Decl(_) | Event::DocType(_) if saw_root => {
                return Err("Nmap XML declaration appears after the root".into())
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !saw_root || !stack.is_empty() {
        return Err("Nmap XML document root is missing or incomplete".into());
    }
    let (hosts_up, hosts_down) = hosts.ok_or("Nmap runstats host summary is missing")?;
    Ok(NmapSummary {
        hosts_up,
        hosts_down,
        finished_successfully: finished.ok_or("Nmap runstats completion marker is missing")?,
    })
}

async fn prepare_output(spec: &WorkerSpec) -> Result<(OutputPaths, PathBuf), WorkerFailure> {
    tokio::fs::create_dir_all(&spec.output_directory)
        .await
        .map_err(|error| failure(FailureCategory::DiskFull, error.to_string(), None, None))?;
    std::fs::set_permissions(
        &spec.output_directory,
        std::fs::Permissions::from_mode(0o700),
    )
    .map_err(|error| {
        failure(
            FailureCategory::PermissionFailure,
            error.to_string(),
            None,
            None,
        )
    })?;
    let root = std::fs::canonicalize(&spec.output_directory).map_err(|error| {
        failure(
            FailureCategory::PermissionFailure,
            error.to_string(),
            None,
            None,
        )
    })?;
    let filesystem = nix::sys::statvfs::statvfs(&root).map_err(|error| {
        failure(
            FailureCategory::InsufficientDiskSpace,
            format!("inspect free disk space: {error}"),
            None,
            None,
        )
    })?;
    let free_mb = filesystem
        .blocks_available()
        .saturating_mul(filesystem.block_size())
        / (1024 * 1024);
    if free_mb < spec.minimum_free_disk_mb {
        return Err(failure(
            FailureCategory::InsufficientDiskSpace,
            format!(
                "{} MiB free is below the configured {} MiB minimum",
                free_mb, spec.minimum_free_disk_mb
            ),
            None,
            None,
        ));
    }
    let base = root.join(format!("{}-{}", spec.job_id, spec.task_id));
    let xml = base.with_extension("xml");
    let normal = base.with_extension("nmap");
    let structured = base.with_extension("jsonl");
    let terminal = base.with_extension("terminal.log");
    for path in [&xml, &normal, &structured, &terminal] {
        if !path.starts_with(&root) {
            return Err(failure(
                FailureCategory::ConfigurationError,
                "output path escaped configured directory".into(),
                None,
                None,
            ));
        }
    }
    File::create(&structured)
        .await
        .map_err(|error| failure(FailureCategory::DiskFull, error.to_string(), None, None))?;
    File::create(&terminal)
        .await
        .map_err(|error| failure(FailureCategory::DiskFull, error.to_string(), None, None))?;
    Ok((
        OutputPaths {
            xml: path_string(&xml),
            normal: path_string(&normal),
            structured_log: path_string(&structured),
            terminal_log: path_string(&terminal),
        },
        terminal,
    ))
}

fn consume_output<R>(
    stream: R,
    log_path: PathBuf,
    label: &'static str,
    terminal: Option<TerminalHub>,
) -> OutputCollector
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    OutputCollector(tokio::spawn(async move {
        let mut tail = VecDeque::with_capacity(OUTPUT_TAIL_LINES);
        let mut reader = BufReader::new(stream);
        let mut log = BoundedOutputLog::open(&log_path, MAX_OUTPUT_LOG_BYTES)
            .await
            .ok();
        while let Ok(Some(line)) = read_bounded_output_line(&mut reader).await {
            let rendered = format!("[{label}] {line}");
            if let Some(terminal) = &terminal {
                let _ = terminal.try_publish(rendered.clone());
            }
            if let Some(log) = &mut log {
                let _ = log.append(&format!("{rendered}\n")).await;
            }
            if tail.len() == OUTPUT_TAIL_LINES {
                tail.pop_front();
            }
            tail.push_back(rendered);
        }
        tail.into()
    }))
}

// Keep diagnostic streams from exhausting disk across noisy runs/retries.
// Separate XML/normal scan artifacts are not truncated by this log budget.
struct BoundedOutputLog {
    file: File,
    remaining: u64,
}
impl BoundedOutputLog {
    async fn open(path: &Path, limit: u64) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await?;
        let remaining = limit.saturating_sub(file.metadata().await?.len());
        Ok(Self { file, remaining })
    }

    async fn append(&mut self, line: &str) -> std::io::Result<()> {
        if self.remaining == 0 {
            return Ok(());
        }
        let marker = LOG_LIMIT_MARKER.as_bytes();
        if line.len() as u64 + marker.len() as u64 <= self.remaining {
            // Charge before the write: partial I/O failures cannot renew budget.
            self.remaining -= line.len() as u64;
            self.file.write_all(line.as_bytes()).await?;
        } else {
            let budget = self.remaining;
            self.remaining = 0;
            if budget >= marker.len() as u64 {
                let mut end = (budget - marker.len() as u64).min(line.len() as u64) as usize;
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                self.file.write_all(&line.as_bytes()[..end]).await?;
                self.file.write_all(marker).await?;
            }
        }
        Ok(())
    }
}

// JoinHandle alone detaches on drop. Keep reader ownership tied to execution,
// including every early error, cancellation, or timeout path.
struct OutputCollector(JoinHandle<Vec<String>>);
impl Drop for OutputCollector {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn read_bounded_output_line<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut truncated = false;
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            if line.is_empty() && !truncated {
                return Ok(None);
            }
            break;
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let data_len = newline.unwrap_or(buffer.len());
        let keep = data_len.min(MAX_OUTPUT_LINE_BYTES - line.len());
        line.extend_from_slice(&buffer[..keep]);
        truncated |= keep < data_len;
        let consumed = data_len + usize::from(newline.is_some());
        reader.consume(consumed);
        if newline.is_some() {
            break;
        }
    }
    if !truncated && line.last() == Some(&b'\r') {
        line.pop();
    }
    let mut rendered = String::from_utf8_lossy(&line).into_owned();
    if rendered.len() > MAX_OUTPUT_LINE_BYTES {
        let mut end = MAX_OUTPUT_LINE_BYTES;
        while !rendered.is_char_boundary(end) {
            end -= 1;
        }
        rendered.truncate(end);
        truncated = true;
    }
    if truncated {
        rendered.push_str(" [line truncated]");
    }
    Ok(Some(rendered))
}

async fn join_output(
    mut stdout: OutputCollector,
    mut stderr: OutputCollector,
    budget: Duration,
) -> Vec<String> {
    let mut combined = Vec::new();
    let mut stdout_done = false;
    let mut stderr_done = false;
    let deadline = sleep(budget);
    tokio::pin!(deadline);
    while !stdout_done || !stderr_done {
        tokio::select! {
            result = &mut stdout.0, if !stdout_done => {
                stdout_done = true;
                combined.extend(result.unwrap_or_default());
            }
            result = &mut stderr.0, if !stderr_done => {
                stderr_done = true;
                combined.extend(result.unwrap_or_default());
            }
            _ = &mut deadline => {
                combined.push("[worker] output drain deadline reached; remaining output discarded".into());
                break;
            }
        }
    }
    // Dropping the collectors aborts any inherited pipe readers still waiting.
    if combined.len() > OUTPUT_TAIL_LINES {
        combined.drain(..combined.len() - OUTPUT_TAIL_LINES);
    }
    combined
}

async fn terminate_process_group(child: &mut Child, pid: u32, grace: Duration) {
    let group = Pid::from_raw(pid as i32);
    let _ = killpg(group, Signal::SIGTERM);
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => sleep(Duration::from_millis(50)).await,
            _ => break,
        }
    }
    let _ = killpg(group, Signal::SIGKILL);
    let _ = child.wait().await;
}

fn read_process_identity(
    pid: u32,
    executable: &Path,
    arguments: &[String],
    worker_token: String,
) -> Result<ProcessIdentity, String> {
    let mut command_line = Vec::new();
    command_line.extend(executable.as_os_str().as_encoded_bytes());
    command_line.push(0);
    for argument in arguments {
        command_line.extend(argument.as_bytes());
        command_line.push(0);
    }
    let mut hasher = Sha256::new();
    hasher.update(command_line);
    Ok(ProcessIdentity {
        pid,
        process_group_id: process_group_id(pid)?,
        start_time_ticks: process_start_time(pid)?,
        executable_path: path_string(executable),
        command_line_hash: hex::encode(hasher.finalize()),
        worker_token,
    })
}

fn process_start_time(pid: u32) -> Result<u64, String> {
    proc_stat_field(pid, 19)?
        .parse()
        .map_err(|error| format!("parse process start time: {error}"))
}

fn process_group_id(pid: u32) -> Result<i32, String> {
    proc_stat_field(pid, 2)?
        .parse()
        .map_err(|error| format!("parse process group: {error}"))
}

fn proc_stat_field(pid: u32, index_after_command: usize) -> Result<String, String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| format!("read process stat: {error}"))?;
    let command_end = stat
        .rfind(')')
        .ok_or_else(|| "process stat has no command terminator".to_owned())?;
    stat[command_end + 1..]
        .split_whitespace()
        .nth(index_after_command)
        .map(str::to_owned)
        .ok_or_else(|| "process stat is missing required identity fields".into())
}

fn validate_identifier(value: &str) -> Result<(), WorkerFailure> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(failure(
            FailureCategory::ConfigurationError,
            "job and task identifiers may contain only ASCII letters, digits, '-' and '_'".into(),
            None,
            None,
        ));
    }
    Ok(())
}

fn failure(
    category: FailureCategory,
    message: String,
    process: Option<ProcessIdentity>,
    output_paths: Option<OutputPaths>,
) -> WorkerFailure {
    WorkerFailure {
        category,
        message,
        process: process.map(Box::new),
        output_paths: output_paths.map(Box::new),
    }
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}

pub fn timestamp_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use crate::job::{JobState, RetryRecord, StageCheckpoint};

    use super::*;

    #[test]
    fn profiles_do_not_accept_unstructured_arguments() {
        let standard = ScanProfile::Standard.nmap_arguments();
        assert_eq!(standard[0], "-sT");
        assert!(standard.contains(&"--top-ports".into()));
        assert!(!standard.iter().any(|argument| argument.contains("script")));
    }

    #[tokio::test]
    async fn valid_and_corrupt_xml_are_distinguished() {
        let directory = tempfile::tempdir().unwrap();
        let valid = directory.path().join("valid.xml");
        tokio::fs::write(
            &valid,
            br#"<?xml version="1.0"?><nmaprun><runstats><finished exit="success"/><hosts up="2" down="3" total="5"/></runstats></nmaprun>"#,
        )
        .await
        .unwrap();
        assert_eq!(
            parse_nmap_xml(&valid).await.unwrap(),
            NmapSummary {
                hosts_up: 2,
                hosts_down: 3,
                finished_successfully: true
            }
        );
        let corrupt = directory.path().join("corrupt.xml");
        tokio::fs::write(&corrupt, b"<not-nmap/>").await.unwrap();
        assert!(parse_nmap_xml(&corrupt).await.is_err());
    }

    #[tokio::test]
    async fn incomplete_or_spoofed_completion_documents_cannot_be_checkpointed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("invalid.xml");
        let cases = [
            r#"<nmaprun><runstats><finished exit="success"/><hosts up="1" down="0"/></runstats>"#,
            r#"<nmaprun><runstats><finished exit="success"/><hosts up="1" down="0"/></runstats></nmaprun><extra/>"#,
            r#"<wrapper><nmaprun><runstats><finished exit="success"/><hosts up="1" down="0"/></runstats></nmaprun></wrapper>"#,
            r#"<nmaprun><host><finished exit="success"/><hosts up="1" down="0"/></host></nmaprun>"#,
            r#"<nmaprun><runstats><finished exit="error"/><finished exit="success"/><hosts up="1" down="0"/></runstats></nmaprun>"#,
            r#"<nmaprun><runstats><finished exit="success" exit="error"/><hosts up="1" down="0"/></runstats></nmaprun>"#,
            r#"<nmaprun><runstats><finished exit="success"/><hosts up="bad" down="0"/></runstats></nmaprun>"#,
        ];
        for document in cases {
            tokio::fs::write(&path, document).await.unwrap();
            assert!(
                parse_nmap_xml(&path).await.is_err(),
                "accepted invalid evidence: {document}"
            );
        }
    }

    #[tokio::test]
    async fn nmap_xml_size_and_depth_budgets_fail_closed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oversized.xml");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_NMAP_XML_BYTES + 1).unwrap();
        drop(file);
        assert!(parse_nmap_xml(&path).await.unwrap_err().contains("64 MiB"));
        let nested = format!("<nmaprun>{}{}<runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\"/></runstats></nmaprun>", "<host>".repeat(MAX_NMAP_XML_DEPTH), "</host>".repeat(MAX_NMAP_XML_DEPTH));
        assert!(parse_nmap_document(nested.as_bytes())
            .unwrap_err()
            .contains("depth budget"));
    }

    #[test]
    fn only_direct_run_statistics_authorize_completion() {
        let document = br#"<?xml version="1.0"?>
            <!DOCTYPE nmaprun>
            <nmaprun><host><script><finished exit="success"/><hosts up="999" down="999"/></script></host>
            <runstats><finished exit="error"></finished><hosts up="1" down="2"></hosts></runstats>
            </nmaprun><!-- normal trailing comment -->"#;
        assert_eq!(
            parse_nmap_document(document).unwrap(),
            NmapSummary {
                hosts_up: 1,
                hosts_down: 2,
                finished_successfully: false,
            }
        );
    }

    #[tokio::test]
    async fn nmap_xml_rejects_invalid_utf8_and_nonregular_output() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("invalid.xml");
        tokio::fs::write(&path, b"<nmaprun><host>\xff</host><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\"/></runstats></nmaprun>").await.unwrap();
        assert!(parse_nmap_xml(&path).await.unwrap_err().contains("UTF-8"));
        let fifo = directory.path().join("output.fifo");
        nix::unistd::mkfifo(
            &fifo,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), parse_nmap_xml(&fifo)).await;
        assert!(result.unwrap().unwrap_err().contains("regular file"));
        let attributes = (0..=MAX_NMAP_XML_ATTRIBUTES)
            .map(|i| format!("a{i}=\"x\" "))
            .collect::<String>();
        let xml = format!("<nmaprun {attributes}></nmaprun>");
        assert!(parse_nmap_document(xml.as_bytes())
            .unwrap_err()
            .contains("attribute budget"));
    }

    #[tokio::test]
    async fn diagnostic_disk_limit_does_not_stop_recent_output() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out.log");
        let cap = 16 * 1024 * 1024;
        File::create(&path)
            .await
            .unwrap()
            .set_len(cap - 128)
            .await
            .unwrap();
        let source = "diagnostic line\n".repeat(100);
        let stdout = consume_output(
            std::io::Cursor::new(source.into_bytes()),
            path.clone(),
            "stdout",
            None,
        );
        let stderr = consume_output(
            tokio::io::empty(),
            directory.path().join("err.log"),
            "stderr",
            None,
        );
        let output = join_output(stdout, stderr, Duration::from_secs(2)).await;
        assert_eq!(
            output.len(),
            100,
            "disk cap must not suppress recent diagnostics"
        );
        assert!(tokio::fs::metadata(&path).await.unwrap().len() <= cap);
    }

    #[tokio::test]
    async fn diagnostic_log_budget_survives_reopen_and_marks_truncation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bounded.log");
        let mut log = BoundedOutputLog::open(&path, 256).await.unwrap();
        log.append("first diagnostic\n").await.unwrap();
        log.append(&"é".repeat(1024)).await.unwrap();
        log.append("not written\n").await.unwrap();
        drop(log);
        let original = tokio::fs::read(&path).await.unwrap();
        assert!(original.len() <= 256);
        let text = std::str::from_utf8(&original).unwrap();
        assert!(text.starts_with("first diagnostic\n"));
        assert!(text.ends_with(LOG_LIMIT_MARKER));
        let mut reopened = BoundedOutputLog::open(&path, 256).await.unwrap();
        reopened.append(&"more".repeat(1024)).await.unwrap();
        assert_eq!(tokio::fs::read(&path).await.unwrap(), original);
    }

    #[tokio::test]
    async fn preexisting_oversized_log_is_preserved_without_further_growth() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("old.log");
        tokio::fs::write(&path, b"preexisting evidence")
            .await
            .unwrap();
        let mut log = BoundedOutputLog::open(&path, 4).await.unwrap();
        log.append("more output").await.unwrap();
        assert_eq!(
            tokio::fs::read(&path).await.unwrap(),
            b"preexisting evidence"
        );
    }

    #[tokio::test]
    async fn output_collection_bounds_oversized_lines_and_keeps_following_output() {
        let directory = tempfile::tempdir().unwrap();
        let (mut writer, reader) = tokio::io::duplex(1024);
        let producer = tokio::spawn(async move {
            writer.write_all(&vec![b'x'; 128 * 1024]).await.unwrap();
            writer.write_all(b"\nafter\n").await.unwrap();
        });
        let stdout = consume_output(reader, directory.path().join("out.log"), "stdout", None);
        let stderr = consume_output(
            tokio::io::empty(),
            directory.path().join("err.log"),
            "stderr",
            None,
        );
        let output = join_output(stdout, stderr, Duration::from_secs(1)).await;
        producer.await.unwrap();
        assert_eq!(output.len(), 2);
        assert!(output[0].len() <= 16 * 1024 + 64);
        assert!(output[0].contains("[line truncated]"));
        assert_eq!(output[1], "[stdout] after");
    }

    #[tokio::test]
    async fn open_output_pipe_does_not_hold_the_completed_worker_forever() {
        let directory = tempfile::tempdir().unwrap();
        let (_writer, reader) = tokio::io::duplex(1024);
        let stdout = consume_output(reader, directory.path().join("out.log"), "stdout", None);
        let stderr = consume_output(
            &b"useful error\n"[..],
            directory.path().join("err.log"),
            "stderr",
            None,
        );
        let output = tokio::time::timeout(
            Duration::from_millis(200),
            join_output(stdout, stderr, Duration::from_millis(50)),
        )
        .await;
        let output = output.expect("inherited open pipes must have a bounded drain");
        assert!(output.iter().any(|line| line == "[stderr] useful error"));
    }

    #[tokio::test]
    async fn dropping_output_collector_closes_its_pipe_instead_of_detaching() {
        let directory = tempfile::tempdir().unwrap();
        let (mut writer, reader) = tokio::io::duplex(1);
        let collector = consume_output(reader, directory.path().join("out.log"), "stdout", None);
        drop(collector);
        let write = tokio::time::timeout(Duration::from_secs(1), writer.write_all(b"xx")).await;
        assert!(
            write.unwrap().is_err(),
            "dropping execution must close the reader"
        );
    }

    fn cancellation_test_spec(directory: &Path, executable: PathBuf) -> WorkerSpec {
        WorkerSpec {
            job_id: "job-cancel".into(),
            task_id: "task-cancel".into(),
            target: "127.0.0.1/32".into(),
            profile: ScanProfile::Discovery,
            timing: ScanTiming::T4,
            nmap_executable: executable,
            output_directory: directory.join("output"),
            timeout: Duration::from_millis(30),
            cancellation_grace: Duration::from_millis(20),
            minimum_free_disk_mb: 0,
            terminal: None,
            process_sender: None,
        }
    }

    #[tokio::test]
    async fn cancellation_before_launch_has_no_process_or_output() {
        let directory = tempfile::tempdir().unwrap();
        let spec = cancellation_test_spec(directory.path(), directory.path().join("missing"));
        let (sender, control) = WorkerControl::channel();
        sender.send(true).unwrap();
        let failure = execute(&spec, control).await.unwrap_err();
        assert_eq!(failure.category, FailureCategory::UserCancelled);
        assert!(failure.process.is_none());
        assert!(!spec.output_directory.exists());
    }

    #[tokio::test]
    async fn closed_cancellation_channel_does_not_disable_deadline() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("synthetic-worker");
        tokio::fs::write(&executable, b"#!/bin/sh\nsleep 0.3\n")
            .await
            .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let spec = cancellation_test_spec(directory.path(), executable);
        let (sender, control) = WorkerControl::channel();
        drop(sender);
        let failure = execute(&spec, control).await.unwrap_err();
        assert_eq!(failure.category, FailureCategory::NmapTimeout);
        assert!(!verify_process_identity(failure.process.as_ref().unwrap()).unwrap());
    }

    #[tokio::test]
    async fn false_notification_does_not_disable_later_cancellation() {
        let (sender, mut control) = WorkerControl::channel();
        sender.send(false).unwrap();
        let waiting = tokio::spawn(async move { control.cancelled().await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        sender.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn cancellation_terminates_the_process_group() {
        let directory = tempfile::tempdir().unwrap();
        let fake_nmap = directory.path().join("nmap");
        tokio::fs::write(
            &fake_nmap,
            b"#!/bin/sh\ntrap 'exit 0' TERM\nwhile true; do echo running; sleep 1; done\n",
        )
        .await
        .unwrap();
        std::fs::set_permissions(&fake_nmap, std::fs::Permissions::from_mode(0o700)).unwrap();
        let spec = WorkerSpec {
            job_id: "job-test".into(),
            task_id: "task-test".into(),
            target: "127.0.0.1/32".into(),
            profile: ScanProfile::Discovery,
            timing: ScanTiming::T4,
            nmap_executable: fake_nmap,
            output_directory: directory.path().join("output"),
            timeout: Duration::from_secs(30),
            cancellation_grace: Duration::from_secs(2),
            minimum_free_disk_mb: 0,
            terminal: None,
            process_sender: None,
        };
        let (sender, control) = WorkerControl::channel();
        let worker = tokio::spawn(async move { execute(&spec, control).await });
        sleep(Duration::from_millis(100)).await;
        sender.send(true).unwrap();
        let failure = worker.await.unwrap().unwrap_err();
        assert_eq!(failure.category, FailureCategory::UserCancelled);
        let identity = failure.process.unwrap();
        assert!(!verify_process_identity(&identity).unwrap());
    }

    #[tokio::test]
    async fn detaching_viewer_does_not_stop_worker() {
        let directory = tempfile::tempdir().unwrap();
        let fake_nmap = directory.path().join("nmap");
        tokio::fs::write(
            &fake_nmap,
            b"#!/bin/sh\nxml=''; normal=''\nwhile [ \"$#\" -gt 0 ]; do\ncase \"$1\" in\n-oX) xml=\"$2\"; shift 2;;\n-oN) normal=\"$2\"; shift 2;;\n*) shift;;\nesac\ndone\necho before-detach\nsleep 0.1\necho normal > \"$normal\"\necho '<nmaprun><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>' > \"$xml\"\necho after-detach\n",
        )
        .await
        .unwrap();
        std::fs::set_permissions(&fake_nmap, std::fs::Permissions::from_mode(0o700)).unwrap();
        let terminal = TerminalHub::open(
            directory.path().join("terminal.log"),
            crate::terminal::TerminalConfig::default(),
        )
        .await
        .unwrap();
        let viewer = terminal.attach("viewer".into(), 0, false).unwrap();
        let spec = WorkerSpec {
            job_id: "job-detach".into(),
            task_id: "task-detach".into(),
            target: "127.0.0.1/32".into(),
            profile: ScanProfile::Discovery,
            timing: ScanTiming::T4,
            nmap_executable: fake_nmap,
            output_directory: directory.path().join("output"),
            timeout: Duration::from_secs(5),
            cancellation_grace: Duration::from_secs(1),
            minimum_free_disk_mb: 0,
            terminal: Some(terminal),
            process_sender: None,
        };
        let (_, control) = WorkerControl::channel();
        let worker = tokio::spawn(async move { execute(&spec, control).await });
        sleep(Duration::from_millis(25)).await;
        drop(viewer);
        let outcome = worker.await.unwrap().unwrap();
        assert!(outcome.summary.finished_successfully);
    }

    #[tokio::test]
    async fn unrelated_process_is_not_adopted_when_token_differs() {
        let executable = std::fs::canonicalize("/bin/sleep").unwrap();
        let arguments = vec!["5".to_owned()];
        let mut child = Command::new(&executable)
            .args(&arguments)
            .env("NETSECOPS_WORKER_TOKEN", "actual-token")
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let expected =
            read_process_identity(pid, &executable, &arguments, "different-token".into()).unwrap();
        assert!(!verify_process_identity(&expected).unwrap());
        child.kill().await.unwrap();
        child.wait().await.unwrap();
    }

    #[tokio::test]
    async fn insufficient_disk_space_fails_before_process_launch() {
        let directory = tempfile::tempdir().unwrap();
        let spec = WorkerSpec {
            job_id: "job-disk".into(),
            task_id: "task-disk".into(),
            target: "127.0.0.1/32".into(),
            profile: ScanProfile::Discovery,
            timing: ScanTiming::T4,
            nmap_executable: std::fs::canonicalize("/bin/true").unwrap(),
            output_directory: directory.path().join("output"),
            timeout: Duration::from_secs(1),
            cancellation_grace: Duration::from_secs(1),
            minimum_free_disk_mb: u64::MAX,
            terminal: None,
            process_sender: None,
        };
        let (_, control) = WorkerControl::channel();
        let failure = execute(&spec, control).await.unwrap_err();
        assert_eq!(failure.category, FailureCategory::InsufficientDiskSpace);
    }

    #[test]
    fn profile_concurrency_is_bounded() {
        assert_eq!(ScanProfile::Discovery.maximum_concurrency(), 4);
        assert_eq!(ScanProfile::Standard.maximum_concurrency(), 2);
        assert_eq!(ScanProfile::DeepTcp.maximum_concurrency(), 1);
        assert_eq!(ScanProfile::CiscoManagement.maximum_concurrency(), 1);
    }

    #[test]
    fn completed_checkpoint_is_never_restarted() {
        let task = ScanTask {
            id: "task-complete".into(),
            work_unit: "127.0.0.1/32".into(),
            stage: JobState::ScanningPorts,
            state: TaskState::Completed,
            retry: RetryRecord {
                count: 0,
                last_retry_at_unix_ms: None,
                next_retry_at_unix_ms: None,
                category: None,
            },
            worker: None,
            nmap: None,
            nmap_executable_path: Some("/usr/bin/nmap".into()),
            nmap_version: Some("test".into()),
            command_arguments: Vec::new(),
            output_paths: None,
            checkpoint: StageCheckpoint {
                process_exited_successfully: true,
                accepted_partial_result: false,
                output_parsed_and_validated: true,
                results_committed: true,
                completed_at_unix_ms: Some(10),
            },
            error_category: None,
            last_error: None,
        };
        assert_eq!(
            recovery_action(&task).unwrap(),
            RecoveryAction::KeepCompleted
        );
    }
}
