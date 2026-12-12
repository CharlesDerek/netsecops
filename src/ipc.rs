//! Versioned local control protocol and Unix socket client.

use std::{error::Error, fmt, path::Path};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

use crate::{
    job::{JobState, ScanJob},
    power::PowerDiagnostics,
};

pub const IPC_PROTOCOL_VERSION: u16 = 1;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateJob {
    pub name: String,
    pub authorized_scopes: Vec<String>,
    pub allow_remote: bool,
    pub profile: String,
    pub timing: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobProgress {
    pub job_id: String,
    pub state: JobState,
    pub current_stage: Option<JobState>,
    pub current_task_id: Option<String>,
    pub total_tasks: usize,
    pub completed_tasks: usize,
    pub active_tasks: usize,
    pub pending_tasks: usize,
    pub failed_tasks: usize,
    pub retry_scheduled_tasks: usize,
    pub sleep_inhibitor_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum DaemonCommand {
    Ping,
    Diagnostics,
    CreateJob {
        job: CreateJob,
    },
    StartJob {
        job_id: String,
        confirmed_authorized: bool,
    },
    ListJobs,
    GetJob {
        job_id: String,
    },
    GetProgress {
        job_id: String,
    },
    ExportJob {
        job_id: String,
    },
    PauseJob {
        job_id: String,
    },
    ResumeJob {
        job_id: String,
    },
    CancelJob {
        job_id: String,
    },
    RetryJob {
        job_id: String,
    },
    AttachTerminal {
        job_id: String,
        session_id: String,
        replay_lines: usize,
        interactive: bool,
    },
    Shutdown {
        force: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub protocol_version: u16,
    #[serde(flatten)]
    pub command: DaemonCommand,
}

impl Request {
    pub fn new(command: DaemonCommand) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            command,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Pong {
        protocol_version: u16,
    },
    Diagnostics {
        diagnostics: PowerDiagnostics,
    },
    Job {
        job: Box<ScanJob>,
    },
    Jobs {
        jobs: Vec<ScanJob>,
    },
    Progress {
        progress: JobProgress,
    },
    Exported {
        path: String,
    },
    TerminalAttached {
        replay: Vec<String>,
        interactive: bool,
        detach_key: String,
        input_forwarding: String,
    },
    TerminalLine {
        line: String,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    IncompatibleProtocol,
    Unauthorized,
    NotFound,
    InvalidState,
    Storage,
    ShuttingDown,
}

#[derive(Debug)]
pub enum IpcError {
    Io(std::io::Error),
    Json(serde_json::Error),
    MessageTooLarge,
    ConnectionClosed,
    TruncatedMessage,
}

impl fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "IPC I/O error: {error}"),
            Self::Json(error) => write!(formatter, "invalid IPC JSON: {error}"),
            Self::MessageTooLarge => {
                write!(formatter, "IPC message exceeds {MAX_MESSAGE_BYTES} bytes")
            }
            Self::ConnectionClosed => write!(formatter, "daemon closed the IPC connection"),
            Self::TruncatedMessage => {
                write!(formatter, "IPC connection ended before the frame delimiter")
            }
        }
    }
}

impl Error for IpcError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for IpcError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for IpcError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

pub async fn send_request(socket_path: &Path, request: &Request) -> Result<Response, IpcError> {
    let mut stream = UnixStream::connect(socket_path).await?;
    write_message(&mut stream, request).await?;
    let mut reader = BufReader::new(stream);
    read_message(&mut reader).await
}

pub async fn open_stream(
    socket_path: &Path,
    request: &Request,
) -> Result<(BufReader<UnixStream>, Response), IpcError> {
    let mut stream = UnixStream::connect(socket_path).await?;
    write_message(&mut stream, request).await?;
    let mut reader = BufReader::new(stream);
    let response = read_message(&mut reader).await?;
    Ok((reader, response))
}

pub async fn write_message<T: Serialize>(
    stream: &mut UnixStream,
    message: &T,
) -> Result<(), IpcError> {
    let encoded = serde_json::to_vec(message)?;
    if encoded.len() > MAX_MESSAGE_BYTES {
        return Err(IpcError::MessageTooLarge);
    }
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        stream.write_all(&encoded).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write deadline exceeded")
    })??;
    Ok(())
}

pub async fn read_message<T: for<'de> Deserialize<'de>>(
    reader: &mut BufReader<UnixStream>,
) -> Result<T, IpcError> {
    let mut encoded = Vec::new();
    let bytes = reader
        .take((MAX_MESSAGE_BYTES + 1) as u64)
        .read_until(b'\n', &mut encoded)
        .await?;
    if bytes == 0 {
        return Err(IpcError::ConnectionClosed);
    }
    // The limit describes JSON payload bytes, excluding the frame delimiter,
    // exactly as write_message does. An EOF is not an implicit delimiter.
    if encoded.last() != Some(&b'\n') {
        return Err(if encoded.len() > MAX_MESSAGE_BYTES {
            IpcError::MessageTooLarge
        } else {
            IpcError::TruncatedMessage
        });
    }
    encoded.pop();
    Ok(serde_json::from_slice(&encoded)?)
}

pub fn resumable_state(job: &ScanJob) -> Option<JobState> {
    if job.state != JobState::Paused {
        return None;
    }
    job.resume_state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn maximum_payload_round_trips_without_consuming_the_next_frame() {
        let payload = "x".repeat(MAX_MESSAGE_BYTES - 2);
        let expected = payload.clone();
        let (mut writer, reader) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            write_message(&mut writer, &payload).await.unwrap();
            write_message(&mut writer, &"next").await.unwrap();
        });
        let mut reader = BufReader::new(reader);
        assert_eq!(read_message::<String>(&mut reader).await.unwrap(), expected);
        assert_eq!(read_message::<String>(&mut reader).await.unwrap(), "next");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn complete_json_without_newline_is_not_a_complete_request() {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        writer
            .write_all(br#"{"protocol_version":1,"command":"ping"}"#)
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
        assert!(matches!(
            read_message::<Request>(&mut BufReader::new(reader)).await,
            Err(IpcError::TruncatedMessage)
        ));
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_by_both_encoder_and_decoder() {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        assert!(matches!(
            write_message(&mut writer, &"x".repeat(MAX_MESSAGE_BYTES)).await,
            Err(IpcError::MessageTooLarge)
        ));
        let task = tokio::spawn(async move {
            let _ = writer.write_all(&vec![b'x'; MAX_MESSAGE_BYTES + 1]).await;
        });
        assert!(matches!(
            read_message::<String>(&mut BufReader::new(reader)).await,
            Err(IpcError::MessageTooLarge)
        ));
        task.await.unwrap();
    }

    #[test]
    fn protocol_is_tagged_and_versioned() {
        let encoded = serde_json::to_value(Request::new(DaemonCommand::GetJob {
            job_id: "job-1".into(),
        }))
        .unwrap();
        assert_eq!(encoded["protocol_version"], IPC_PROTOCOL_VERSION);
        assert_eq!(encoded["command"], "get_job");
        assert_eq!(encoded["job_id"], "job-1");
    }
}
