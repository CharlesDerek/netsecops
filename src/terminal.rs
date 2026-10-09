//! Daemon-owned, attachable output sessions.

use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock},
};

use tokio::{
    fs::{self, OpenOptions},
    io::AsyncWriteExt,
    sync::{broadcast, mpsc, Mutex},
};

#[derive(Debug, Clone)]
pub struct TerminalConfig {
    pub ring_buffer_lines: usize,
    pub subscriber_capacity: usize,
    pub writer_queue_capacity: usize,
    pub maximum_log_bytes: u64,
    pub retained_log_files: usize,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            ring_buffer_lines: 10_000,
            subscriber_capacity: 1_024,
            writer_queue_capacity: 2_048,
            maximum_log_bytes: 10 * 1024 * 1024,
            retained_log_files: 5,
        }
    }
}

#[derive(Debug)]
pub enum TerminalError {
    Io(std::io::Error),
    InvalidIdentifier,
    InteractiveWriterBusy,
    OutputQueueFull,
    SessionClosed,
}

impl fmt::Display for TerminalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "terminal log I/O error: {error}"),
            Self::InvalidIdentifier => write!(formatter, "invalid terminal session identifier"),
            Self::InteractiveWriterBusy => {
                write!(formatter, "another interactive writer is already attached")
            }
            Self::OutputQueueFull => write!(formatter, "terminal output queue is full"),
            Self::SessionClosed => write!(formatter, "terminal session is closed"),
        }
    }
}

impl Error for TerminalError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TerminalError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone)]
pub struct TerminalHub {
    inner: Arc<HubInner>,
}

struct HubInner {
    ring: Arc<StdRwLock<VecDeque<String>>>,
    live: broadcast::Sender<String>,
    output: mpsc::Sender<String>,
    writer: Arc<StdMutex<Option<String>>>,
}

pub struct TerminalAttachment {
    pub replay: Vec<String>,
    pub live: broadcast::Receiver<String>,
    pub interactive: bool,
    session_id: String,
    writer: Arc<StdMutex<Option<String>>>,
}

impl TerminalAttachment {
    pub async fn next_line(&mut self) -> Option<String> {
        match self.live.recv().await {
            Ok(line) => Some(line),
            Err(broadcast::error::RecvError::Lagged(count)) => Some(format!(
                "[terminal] viewer lagged; {count} line(s) were skipped"
            )),
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

impl Drop for TerminalAttachment {
    fn drop(&mut self) {
        if !self.interactive {
            return;
        }
        if let Ok(mut writer) = self.writer.lock() {
            if writer.as_deref() == Some(self.session_id.as_str()) {
                *writer = None;
            }
        }
    }
}

impl TerminalHub {
    pub async fn open(log_path: PathBuf, config: TerminalConfig) -> Result<Self, TerminalError> {
        if config.ring_buffer_lines == 0
            || config.subscriber_capacity == 0
            || config.writer_queue_capacity == 0
        {
            return Err(TerminalError::InvalidIdentifier);
        }
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let initial = read_recent_lines(&log_path, config.ring_buffer_lines).await?;
        let ring = Arc::new(StdRwLock::new(initial.into()));
        let (live, _) = broadcast::channel(config.subscriber_capacity);
        let (output, receiver) = mpsc::channel(config.writer_queue_capacity);
        tokio::spawn(output_actor(
            receiver,
            Arc::clone(&ring),
            live.clone(),
            log_path,
            config,
        ));
        Ok(Self {
            inner: Arc::new(HubInner {
                ring,
                live,
                output,
                writer: Arc::new(StdMutex::new(None)),
            }),
        })
    }

    /// Enqueues output without waiting for viewers or disk I/O.
    pub fn try_publish(&self, line: impl Into<String>) -> Result<(), TerminalError> {
        self.inner
            .output
            .try_send(line.into())
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => TerminalError::OutputQueueFull,
                mpsc::error::TrySendError::Closed(_) => TerminalError::SessionClosed,
            })
    }

    pub fn attach(
        &self,
        session_id: String,
        replay_lines: usize,
        interactive: bool,
    ) -> Result<TerminalAttachment, TerminalError> {
        validate_identifier(&session_id)?;
        if interactive {
            let mut writer = self
                .inner
                .writer
                .lock()
                .map_err(|_| TerminalError::SessionClosed)?;
            if writer.is_some() {
                return Err(TerminalError::InteractiveWriterBusy);
            }
            *writer = Some(session_id.clone());
        }
        let replay = self
            .inner
            .ring
            .read()
            .map_err(|_| TerminalError::SessionClosed)?
            .iter()
            .rev()
            .take(replay_lines)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        Ok(TerminalAttachment {
            replay,
            live: self.inner.live.subscribe(),
            interactive,
            session_id,
            writer: Arc::clone(&self.inner.writer),
        })
    }
}

#[derive(Clone)]
pub struct TerminalRegistry {
    root: PathBuf,
    config: TerminalConfig,
    sessions: Arc<Mutex<HashMap<String, TerminalHub>>>,
}

impl TerminalRegistry {
    pub fn new(root: PathBuf, config: TerminalConfig) -> Self {
        Self {
            root,
            config,
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn get_or_open(&self, job_id: &str) -> Result<TerminalHub, TerminalError> {
        validate_identifier(job_id)?;
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get(job_id) {
            return Ok(session.clone());
        }
        let session = TerminalHub::open(
            self.root.join(format!("{job_id}.terminal.log")),
            self.config.clone(),
        )
        .await?;
        sessions.insert(job_id.into(), session.clone());
        Ok(session)
    }
}

async fn output_actor(
    mut receiver: mpsc::Receiver<String>,
    ring: Arc<StdRwLock<VecDeque<String>>>,
    live: broadcast::Sender<String>,
    log_path: PathBuf,
    config: TerminalConfig,
) {
    while let Some(line) = receiver.recv().await {
        let sanitized = line.replace(['\r', '\0'], "");
        if rotate_if_needed(&log_path, &config).await.is_ok() {
            if let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .await
            {
                let _ = file.write_all(format!("{sanitized}\n").as_bytes()).await;
            }
        }
        if let Ok(mut buffer) = ring.write() {
            if buffer.len() == config.ring_buffer_lines {
                buffer.pop_front();
            }
            buffer.push_back(sanitized.clone());
        }
        let _ = live.send(sanitized);
    }
}

async fn rotate_if_needed(path: &Path, config: &TerminalConfig) -> Result<(), std::io::Error> {
    let size = fs::metadata(path)
        .await
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    if size < config.maximum_log_bytes {
        return Ok(());
    }
    for index in (1..config.retained_log_files).rev() {
        let source = rotated_path(path, index);
        let destination = rotated_path(path, index + 1);
        if source.exists() {
            let _ = fs::rename(source, destination).await;
        }
    }
    if config.retained_log_files > 0 && path.exists() {
        fs::rename(path, rotated_path(path, 1)).await?;
    } else if path.exists() {
        fs::remove_file(path).await?;
    }
    Ok(())
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    PathBuf::from(format!("{}.{}", path.to_string_lossy(), index))
}

async fn read_recent_lines(path: &Path, maximum: usize) -> Result<Vec<String>, std::io::Error> {
    let contents = match fs::read_to_string(path).await {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    Ok(contents
        .lines()
        .rev()
        .take(maximum)
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect())
}

fn validate_identifier(value: &str) -> Result<(), TerminalError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(TerminalError::InvalidIdentifier);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> TerminalConfig {
        TerminalConfig {
            ring_buffer_lines: 3,
            subscriber_capacity: 4,
            writer_queue_capacity: 16,
            maximum_log_bytes: 40,
            retained_log_files: 2,
        }
    }

    #[tokio::test]
    async fn reattach_replays_bounded_recent_output_then_live_output() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("job.log");
        let hub = TerminalHub::open(path.clone(), config()).await.unwrap();
        for line in ["one", "two", "three", "four"] {
            hub.try_publish(line).unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut attached = hub.attach("viewer-1".into(), 2, false).unwrap();
        assert_eq!(attached.replay, vec!["three", "four"]);
        hub.try_publish("five").unwrap();
        assert_eq!(attached.next_line().await.as_deref(), Some("five"));
        drop(attached);
        hub.try_publish("after-detach").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(fs::read_to_string(path)
            .await
            .unwrap()
            .contains("after-detach"));
    }

    #[tokio::test]
    async fn only_one_interactive_writer_is_allowed_and_drop_releases_it() {
        let directory = tempfile::tempdir().unwrap();
        let hub = TerminalHub::open(directory.path().join("job.log"), config())
            .await
            .unwrap();
        let writer = hub.attach("writer-1".into(), 0, true).unwrap();
        assert!(matches!(
            hub.attach("writer-2".into(), 0, true),
            Err(TerminalError::InteractiveWriterBusy)
        ));
        drop(writer);
        assert!(hub.attach("writer-2".into(), 0, true).is_ok());
    }

    #[tokio::test]
    async fn restart_reconstructs_replay_from_persistent_log() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("job.log");
        {
            let hub = TerminalHub::open(path.clone(), config()).await.unwrap();
            hub.try_publish("persisted-one").unwrap();
            hub.try_publish("persisted-two").unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let reopened = TerminalHub::open(path, config()).await.unwrap();
        let attached = reopened.attach("viewer".into(), 10, false).unwrap();
        assert_eq!(attached.replay, vec!["persisted-one", "persisted-two"]);
    }

    #[tokio::test]
    async fn absent_or_slow_viewers_never_block_publishers() {
        let directory = tempfile::tempdir().unwrap();
        let hub = TerminalHub::open(directory.path().join("job.log"), config())
            .await
            .unwrap();
        let _slow = hub.attach("slow".into(), 0, false).unwrap();
        for index in 0..16 {
            hub.try_publish(format!("line-{index}")).unwrap();
        }
        assert!(matches!(
            hub.try_publish("queue-overflow"),
            Err(TerminalError::OutputQueueFull)
        ));
    }
}
