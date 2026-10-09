//! Durable, serialization-ready scan job model.
//!
//! Persistence deliberately lives outside this module. Keeping transition and
//! checkpoint invariants here lets SQLite and recovery code share one authority.

use std::{collections::BTreeMap, error::Error, fmt};

use serde::{Deserialize, Serialize};

pub const STATE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Created,
    ValidatingScope,
    Queued,
    DiscoveringSubnets,
    DiscoveringHosts,
    ScanningPorts,
    DetectingServices,
    RunningApprovedChecks,
    ProcessingResults,
    ExportingResults,
    Paused,
    WaitingForNetwork,
    RetryScheduled,
    Interrupted,
    Recovering,
    Completed,
    CompletedWithErrors,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::CompletedWithErrors | Self::Failed | Self::Cancelled
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Pending,
    Active,
    Interrupted,
    RetryScheduled,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    TemporaryNetworkFailure,
    InterfaceUnavailable,
    GatewayUnavailable,
    DnsFailure,
    PermissionFailure,
    NmapMissing,
    NmapExecutionFailure,
    NmapTimeout,
    OutputParseFailure,
    CorruptOutput,
    DatabaseBusy,
    DatabaseCorruption,
    DiskFull,
    InsufficientDiskSpace,
    ProcessUnexpectedlyExited,
    DaemonRestarted,
    SystemSuspended,
    ConfigurationError,
    UnauthorizedScope,
    PermanentTargetFailure,
    UserCancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub process_group_id: i32,
    pub start_time_ticks: u64,
    pub executable_path: String,
    pub command_line_hash: String,
    pub worker_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryRecord {
    pub count: u32,
    pub last_retry_at_unix_ms: Option<i64>,
    pub next_retry_at_unix_ms: Option<i64>,
    pub category: Option<FailureCategory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub interface: String,
    pub source_ip: String,
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputPaths {
    pub xml: String,
    pub normal: String,
    pub structured_log: String,
    pub terminal_log: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageCheckpoint {
    pub process_exited_successfully: bool,
    pub accepted_partial_result: bool,
    pub output_parsed_and_validated: bool,
    pub results_committed: bool,
    pub completed_at_unix_ms: Option<i64>,
}

impl StageCheckpoint {
    pub fn is_complete(&self) -> bool {
        (self.process_exited_successfully || self.accepted_partial_result)
            && self.output_parsed_and_validated
            && self.results_committed
            && self.completed_at_unix_ms.is_some()
    }

    pub fn mark_complete(&mut self, completed_at_unix_ms: i64) -> Result<(), ModelError> {
        if !(self.process_exited_successfully || self.accepted_partial_result) {
            return Err(ModelError::IncompleteCheckpoint("process outcome"));
        }
        if !self.output_parsed_and_validated {
            return Err(ModelError::IncompleteCheckpoint("validated output"));
        }
        if !self.results_committed {
            return Err(ModelError::IncompleteCheckpoint("committed results"));
        }
        self.completed_at_unix_ms = Some(completed_at_unix_ms);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanTask {
    pub id: String,
    pub work_unit: String,
    pub stage: JobState,
    pub state: TaskState,
    pub retry: RetryRecord,
    pub worker: Option<ProcessIdentity>,
    pub nmap: Option<ProcessIdentity>,
    pub nmap_executable_path: Option<String>,
    pub nmap_version: Option<String>,
    pub command_arguments: Vec<String>,
    pub output_paths: Option<OutputPaths>,
    pub checkpoint: StageCheckpoint,
    pub error_category: Option<FailureCategory>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanJob {
    pub schema_version: u32,
    pub application_version: String,
    pub id: String,
    pub name: String,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
    pub original_authorized_scopes: Vec<String>,
    pub normalized_authorized_scopes: Vec<String>,
    pub profile: String,
    pub timing: String,
    pub work_units: Vec<String>,
    pub state: JobState,
    pub resume_state: Option<JobState>,
    pub current_stage: Option<JobState>,
    pub current_task_id: Option<String>,
    pub tasks: BTreeMap<String, ScanTask>,
    pub parsed_live_hosts: Vec<String>,
    pub parsed_ports_and_services: Vec<String>,
    pub partial_results: Vec<String>,
    pub network: Option<NetworkSnapshot>,
    pub cancellation_requested: bool,
    pub pause_requested: bool,
    pub sleep_inhibitor_active: bool,
    pub export_complete: bool,
    pub error_category: Option<FailureCategory>,
    pub last_error: Option<String>,
}

impl ScanJob {
    pub fn transition(&mut self, next: JobState, at_unix_ms: i64) -> Result<(), ModelError> {
        if self.state == next {
            return Ok(());
        }
        if !can_transition(self.state, next) {
            return Err(ModelError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        if next == JobState::Paused {
            self.resume_state = Some(self.state);
        } else if self.state == JobState::Paused && next != JobState::Cancelled {
            self.resume_state = None;
        }
        self.state = next;
        self.updated_at_unix_ms = at_unix_ms;
        Ok(())
    }
}

fn can_transition(from: JobState, to: JobState) -> bool {
    use JobState::*;
    if matches!(
        (from, to),
        (Failed, RetryScheduled) | (CompletedWithErrors, RetryScheduled)
    ) {
        return true;
    }
    if from.is_terminal() {
        return false;
    }
    if matches!(to, Cancelled) {
        return true;
    }
    if matches!(
        to,
        Paused | WaitingForNetwork | RetryScheduled | Interrupted | Failed
    ) {
        return true;
    }
    matches!(
        (from, to),
        (Created, ValidatingScope)
            | (ValidatingScope, Queued)
            | (Queued, DiscoveringSubnets)
            | (Queued, DiscoveringHosts)
            | (Queued, ScanningPorts)
            | (DiscoveringSubnets, DiscoveringHosts)
            | (DiscoveringHosts, ScanningPorts)
            | (ScanningPorts, DetectingServices)
            | (DetectingServices, RunningApprovedChecks)
            | (ScanningPorts, ProcessingResults)
            | (DetectingServices, ProcessingResults)
            | (RunningApprovedChecks, ProcessingResults)
            | (ProcessingResults, ExportingResults)
            | (ProcessingResults, Completed)
            | (ProcessingResults, CompletedWithErrors)
            | (ExportingResults, Completed)
            | (ExportingResults, CompletedWithErrors)
            | (Paused, Created)
            | (Paused, ValidatingScope)
            | (Paused, Queued)
            | (Paused, DiscoveringSubnets)
            | (Paused, DiscoveringHosts)
            | (Paused, ScanningPorts)
            | (Paused, DetectingServices)
            | (Paused, RunningApprovedChecks)
            | (Paused, ProcessingResults)
            | (Paused, ExportingResults)
            | (Paused, WaitingForNetwork)
            | (Paused, RetryScheduled)
            | (Paused, Interrupted)
            | (Paused, Recovering)
            | (WaitingForNetwork, Queued)
            | (WaitingForNetwork, Recovering)
            | (RetryScheduled, Recovering)
            | (Interrupted, Recovering)
            | (Recovering, Queued)
            | (Recovering, DiscoveringSubnets)
            | (Recovering, DiscoveringHosts)
            | (Recovering, ScanningPorts)
            | (Recovering, DetectingServices)
            | (Recovering, RunningApprovedChecks)
            | (Recovering, ProcessingResults)
            | (Recovering, ExportingResults)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    InvalidTransition { from: JobState, to: JobState },
    IncompleteCheckpoint(&'static str),
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { from, to } => {
                write!(formatter, "invalid job transition from {from:?} to {to:?}")
            }
            Self::IncompleteCheckpoint(requirement) => {
                write!(formatter, "stage cannot complete without {requirement}")
            }
        }
    }
}

impl Error for ModelError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(state: JobState) -> ScanJob {
        ScanJob {
            schema_version: STATE_SCHEMA_VERSION,
            application_version: "test".into(),
            id: "job-1".into(),
            name: "test".into(),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 1,
            original_authorized_scopes: vec!["127.0.0.1/32".into()],
            normalized_authorized_scopes: vec!["127.0.0.1/32".into()],
            profile: "standard".into(),
            timing: "T3".into(),
            work_units: vec!["127.0.0.1/32".into()],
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

    #[test]
    fn validates_normal_lifecycle_and_rejects_skips() {
        let mut value = job(JobState::Created);
        value.transition(JobState::ValidatingScope, 2).unwrap();
        value.transition(JobState::Queued, 3).unwrap();
        assert!(value.transition(JobState::Completed, 4).is_err());
        value.transition(JobState::ScanningPorts, 5).unwrap();
        value.transition(JobState::ProcessingResults, 6).unwrap();
        value.transition(JobState::Completed, 7).unwrap();
        assert!(value.transition(JobState::Queued, 8).is_err());
    }

    #[test]
    fn pause_records_resume_point() {
        let mut value = job(JobState::ScanningPorts);
        value.transition(JobState::Paused, 2).unwrap();
        assert_eq!(value.resume_state, Some(JobState::ScanningPorts));
        value.transition(JobState::ScanningPorts, 3).unwrap();
        assert_eq!(value.resume_state, None);
    }

    #[test]
    fn checkpoint_requires_every_durable_condition() {
        let mut checkpoint = StageCheckpoint {
            process_exited_successfully: true,
            accepted_partial_result: false,
            output_parsed_and_validated: true,
            results_committed: false,
            completed_at_unix_ms: None,
        };
        assert_eq!(
            checkpoint.mark_complete(42),
            Err(ModelError::IncompleteCheckpoint("committed results"))
        );
        checkpoint.results_committed = true;
        checkpoint.mark_complete(42).unwrap();
        assert!(checkpoint.is_complete());
    }

    #[test]
    fn accepted_partial_result_can_checkpoint() {
        let mut checkpoint = StageCheckpoint {
            process_exited_successfully: false,
            accepted_partial_result: true,
            output_parsed_and_validated: true,
            results_committed: true,
            completed_at_unix_ms: None,
        };
        checkpoint.mark_complete(42).unwrap();
        assert!(checkpoint.is_complete());
    }
}
