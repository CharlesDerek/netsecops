//! Transactional SQLite persistence for durable scan jobs.

use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
};

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::job::{JobState, ProcessIdentity, ScanJob, ScanTask, TaskState, STATE_SCHEMA_VERSION};

const DATABASE_SCHEMA_VERSION: i64 = 1;

#[derive(Debug)]
pub enum StorageError {
    Sqlite(rusqlite::Error),
    Json(serde_json::Error),
    UnsupportedSchema { found: u32, supported: u32 },
    MissingJob(String),
    MissingTask(String),
    IncompleteCheckpoint(String),
    TaskOwnership { task_id: String, job_id: String },
    ConflictingCheckpoint(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "SQLite error: {error}"),
            Self::Json(error) => write!(formatter, "state serialization error: {error}"),
            Self::UnsupportedSchema { found, supported } => write!(
                formatter,
                "job schema version {found} is newer than supported version {supported}"
            ),
            Self::MissingJob(id) => write!(formatter, "job {id} does not exist"),
            Self::MissingTask(id) => write!(formatter, "task {id} does not exist"),
            Self::TaskOwnership { task_id, job_id } => {
                write!(formatter, "task {task_id} does not belong to job {job_id}")
            }
            Self::ConflictingCheckpoint(id) => {
                write!(formatter, "task {id} conflicts with its durable checkpoint")
            }
            Self::IncompleteCheckpoint(id) => {
                write!(formatter, "task {id} does not have a complete checkpoint")
            }
        }
    }
}

impl Error for StorageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<serde_json::Error> for StorageError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

pub type StorageResult<T> = Result<T, StorageError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageResult {
    pub id: String,
    pub job_id: String,
    pub task_id: String,
    pub stage: JobState,
    pub recorded_at_unix_ms: i64,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    pub id: String,
    pub job_id: String,
    pub task_id: String,
    pub attempt: u32,
    pub started_at_unix_ms: i64,
    pub ended_at_unix_ms: Option<i64>,
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub job_id: Option<String>,
    pub actor_uid: Option<u32>,
    pub action: String,
    pub recorded_at_unix_ms: i64,
    pub detail: serde_json::Value,
}

pub struct StateStore {
    connection: Connection,
    path: Option<PathBuf>,
}

impl StateStore {
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        let path = path.as_ref().to_path_buf();
        let connection = Connection::open(&path)?;
        let mut store = Self {
            connection,
            path: Some(path),
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    pub fn open_in_memory() -> StorageResult<Self> {
        let connection = Connection::open_in_memory()?;
        let mut store = Self {
            connection,
            path: None,
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn database_schema_version(&self) -> StorageResult<i64> {
        Ok(self
            .connection
            .pragma_query_value(None, "user_version", |row| row.get(0))?)
    }

    fn configure_and_migrate(&mut self) -> StorageResult<()> {
        // Switching a fresh file to WAL can return SQLITE_BUSY without invoking
        // SQLite's busy handler. Retry initialization as a unit; migrations are
        // transactional, and only transient lock errors are retried.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        self.connection
            .busy_timeout(std::time::Duration::from_millis(100))?;
        let result = loop {
            match self.try_configure_and_migrate() {
                Err(StorageError::Sqlite(error))
                    if matches!(
                        error.sqlite_error_code(),
                        Some(
                            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                        )
                    ) && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                result => break result,
            }
        };
        self.connection
            .busy_timeout(std::time::Duration::from_secs(5))?;
        result
    }

    fn try_configure_and_migrate(&mut self) -> StorageResult<()> {
        self.connection.pragma_update(None, "foreign_keys", "ON")?;
        if self.path.is_some() {
            self.connection.pragma_update(None, "journal_mode", "WAL")?;
            self.connection.pragma_update(None, "synchronous", "FULL")?;
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 =
            transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if current > DATABASE_SCHEMA_VERSION {
            return Err(StorageError::UnsupportedSchema {
                found: current as u32,
                supported: DATABASE_SCHEMA_VERSION as u32,
            });
        }
        if current < 1 {
            migrate_v1(&transaction)?;
            transaction.pragma_update(None, "user_version", 1_i64)?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn save_job(&mut self, job: &ScanJob) -> StorageResult<()> {
        validate_job_schema(job)?;
        let transaction = self.connection.transaction()?;
        upsert_job(&transaction, job)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn load_job(&self, id: &str) -> StorageResult<Option<ScanJob>> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT document FROM jobs WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|value| {
            let job = decode_document(&value)?;
            validate_job_schema(&job)?;
            Ok(job)
        })
        .transpose()
    }

    pub fn list_nonterminal_jobs(&self) -> StorageResult<Vec<ScanJob>> {
        self.list_jobs_with_filter(Some(
            "state NOT IN ('completed', 'completed_with_errors', 'failed', 'cancelled')",
        ))
    }

    pub fn list_jobs(&self) -> StorageResult<Vec<ScanJob>> {
        self.list_jobs_with_filter(None)
    }

    fn list_jobs_with_filter(&self, filter: Option<&str>) -> StorageResult<Vec<ScanJob>> {
        let query = match filter {
            Some(filter) => {
                format!("SELECT document FROM jobs WHERE {filter} ORDER BY updated_at_unix_ms")
            }
            None => "SELECT document FROM jobs ORDER BY updated_at_unix_ms".to_owned(),
        };
        let mut statement = self.connection.prepare(&query)?;
        let documents = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        documents
            .iter()
            .map(|document| {
                let job = decode_document(document)?;
                validate_job_schema(&job)?;
                Ok(job)
            })
            .collect()
    }

    pub fn record_transition(
        &mut self,
        job: &ScanJob,
        previous: JobState,
        actor_uid: Option<u32>,
        reason: Option<&str>,
    ) -> StorageResult<()> {
        validate_job_schema(job)?;
        let transaction = self.connection.transaction()?;
        upsert_job(&transaction, job)?;
        transaction.execute(
            "INSERT INTO job_transitions
                (job_id, from_state, to_state, recorded_at_unix_ms, actor_uid, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                job.id,
                enum_json(previous)?,
                enum_json(job.state)?,
                job.updated_at_unix_ms,
                actor_uid,
                reason
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn save_task(&mut self, job_id: &str, task: &ScanTask) -> StorageResult<()> {
        let transaction = self.connection.transaction()?;
        ensure_job_exists(&transaction, job_id)?;
        upsert_task(&transaction, job_id, task)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn load_task(&self, id: &str) -> StorageResult<Option<ScanTask>> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT document FROM tasks WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|value| decode_document(&value)).transpose()
    }

    pub fn commit_completed_task(
        &mut self,
        job: &ScanJob,
        task: &ScanTask,
        result: &StageResult,
    ) -> StorageResult<bool> {
        validate_job_schema(job)?;
        if !task.checkpoint.is_complete() || task.state != TaskState::Completed {
            return Err(StorageError::IncompleteCheckpoint(task.id.clone()));
        }
        if result.job_id != job.id
            || result.task_id != task.id
            || result.stage != task.stage
            || job.tasks.get(&task.id) != Some(task)
        {
            return Err(StorageError::IncompleteCheckpoint(task.id.clone()));
        }

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((owner, document)) = existing_task(&transaction, &task.id)? {
            if owner != job.id {
                return Err(StorageError::TaskOwnership {
                    task_id: task.id.clone(),
                    job_id: job.id.clone(),
                });
            }
            let previous: ScanTask = decode_document(&document)?;
            if previous.state == TaskState::Completed {
                let saved: Option<String> = transaction
                    .query_row(
                        "SELECT document FROM results WHERE task_id = ?1 AND stage = ?2",
                        params![task.id, enum_json(task.stage)?],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(saved) = saved {
                    let saved: StageResult = decode_document(&saved)?;
                    // A fresh transport envelope may carry the same evidence. Its
                    // generated ID/time do not change the checkpoint's meaning.
                    if previous == *task
                        && saved.job_id == result.job_id
                        && saved.task_id == result.task_id
                        && saved.stage == result.stage
                        && saved.payload == result.payload
                    {
                        return Ok(false);
                    }
                    return Err(StorageError::ConflictingCheckpoint(task.id.clone()));
                }
                // A completed task without its result is not a durable commit.
                // Accept repair only when the supplied checkpoint is identical.
                if previous != *task {
                    return Err(StorageError::ConflictingCheckpoint(task.id.clone()));
                }
            }
        }
        upsert_job(&transaction, job)?;
        upsert_task(&transaction, &job.id, task)?;
        transaction.execute(
            "INSERT INTO results
                (id, job_id, task_id, stage, recorded_at_unix_ms, document)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                result.id,
                result.job_id,
                result.task_id,
                enum_json(result.stage)?,
                result.recorded_at_unix_ms,
                serde_json::to_string(result)?
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    pub fn record_attempt(&mut self, attempt: &AttemptRecord) -> StorageResult<()> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_task_owner(&transaction, &attempt.job_id, &attempt.task_id)?;
        transaction.execute(
            "INSERT INTO attempts
                (id, job_id, task_id, attempt, started_at_unix_ms,
                 ended_at_unix_ms, outcome, document)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                attempt.id,
                attempt.job_id,
                attempt.task_id,
                attempt.attempt,
                attempt.started_at_unix_ms,
                attempt.ended_at_unix_ms,
                attempt.outcome,
                serde_json::to_string(attempt)?
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn record_process(
        &mut self,
        job_id: &str,
        task_id: &str,
        role: &str,
        process: &ProcessIdentity,
        observed_at_unix_ms: i64,
    ) -> StorageResult<()> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_task_owner(&transaction, job_id, task_id)?;
        transaction.execute(
            "INSERT INTO processes
                (job_id, task_id, role, pid, process_group_id, start_time_ticks,
                 executable_path, command_line_hash, worker_token,
                 observed_at_unix_ms, active)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1)
             ON CONFLICT(job_id, task_id, role) DO UPDATE SET
                pid = excluded.pid,
                process_group_id = excluded.process_group_id,
                start_time_ticks = excluded.start_time_ticks,
                executable_path = excluded.executable_path,
                command_line_hash = excluded.command_line_hash,
                worker_token = excluded.worker_token,
                observed_at_unix_ms = excluded.observed_at_unix_ms,
                active = 1",
            params![
                job_id,
                task_id,
                role,
                process.pid,
                process.process_group_id,
                process.start_time_ticks,
                process.executable_path,
                process.command_line_hash,
                process.worker_token,
                observed_at_unix_ms
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn record_audit_event(&mut self, event: &AuditEvent) -> StorageResult<()> {
        self.connection.execute(
            "INSERT INTO audit_events
                (id, job_id, actor_uid, action, recorded_at_unix_ms, document)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.id,
                event.job_id,
                event.actor_uid,
                event.action,
                event.recorded_at_unix_ms,
                serde_json::to_string(event)?
            ],
        )?;
        Ok(())
    }

    pub fn result_count_for_task(&self, task_id: &str) -> StorageResult<u64> {
        Ok(self.connection.query_row(
            "SELECT COUNT(*) FROM results WHERE task_id = ?1",
            params![task_id],
            |row| row.get(0),
        )?)
    }
}

fn validate_job_schema(job: &ScanJob) -> StorageResult<()> {
    if job.schema_version > STATE_SCHEMA_VERSION {
        return Err(StorageError::UnsupportedSchema {
            found: job.schema_version,
            supported: STATE_SCHEMA_VERSION,
        });
    }
    Ok(())
}

fn ensure_job_exists(transaction: &Transaction<'_>, job_id: &str) -> StorageResult<()> {
    let exists: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM jobs WHERE id = ?1)",
        params![job_id],
        |row| row.get(0),
    )?;
    if !exists {
        return Err(StorageError::MissingJob(job_id.into()));
    }
    Ok(())
}

fn upsert_job(transaction: &Transaction<'_>, job: &ScanJob) -> StorageResult<()> {
    for (id, task) in &job.tasks {
        if id != &task.id {
            return Err(StorageError::IncompleteCheckpoint(task.id.clone()));
        }
        validate_task_update(transaction, &job.id, task)?;
    }
    // A stale aggregate must not erase an already committed task on recovery.
    let mut statement =
        transaction.prepare("SELECT id FROM tasks WHERE job_id = ?1 AND state = 'completed'")?;
    let completed = statement
        .query_map(params![job.id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for id in completed {
        if !job.tasks.contains_key(&id) {
            return Err(StorageError::ConflictingCheckpoint(id));
        }
    }
    transaction.execute(
        "INSERT INTO jobs
            (id, schema_version, state, created_at_unix_ms, updated_at_unix_ms, document)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET
            schema_version = excluded.schema_version,
            state = excluded.state,
            updated_at_unix_ms = excluded.updated_at_unix_ms,
            document = excluded.document",
        params![
            job.id,
            job.schema_version,
            enum_json(job.state)?,
            job.created_at_unix_ms,
            job.updated_at_unix_ms,
            serde_json::to_string(job)?
        ],
    )?;
    for task in job.tasks.values() {
        upsert_task(transaction, &job.id, task)?;
    }
    Ok(())
}

fn existing_task(
    transaction: &Transaction<'_>,
    task_id: &str,
) -> StorageResult<Option<(String, String)>> {
    Ok(transaction
        .query_row(
            "SELECT job_id, document FROM tasks WHERE id = ?1",
            params![task_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

fn ensure_task_owner(
    transaction: &Transaction<'_>,
    job_id: &str,
    task_id: &str,
) -> StorageResult<()> {
    match existing_task(transaction, task_id)? {
        None => Err(StorageError::MissingTask(task_id.into())),
        Some((owner, _)) if owner != job_id => Err(StorageError::TaskOwnership {
            task_id: task_id.into(),
            job_id: job_id.into(),
        }),
        Some(_) => Ok(()),
    }
}

fn validate_task_update(
    transaction: &Transaction<'_>,
    job_id: &str,
    task: &ScanTask,
) -> StorageResult<()> {
    if let Some((owner, document)) = existing_task(transaction, &task.id)? {
        if owner != job_id {
            return Err(StorageError::TaskOwnership {
                task_id: task.id.clone(),
                job_id: job_id.into(),
            });
        }
        let previous: ScanTask = decode_document(&document)?;
        if previous.state == TaskState::Completed && previous != *task {
            return Err(StorageError::ConflictingCheckpoint(task.id.clone()));
        }
    }
    Ok(())
}

fn upsert_task(transaction: &Transaction<'_>, job_id: &str, task: &ScanTask) -> StorageResult<()> {
    validate_task_update(transaction, job_id, task)?;
    transaction.execute(
        "INSERT INTO tasks (id, job_id, stage, state, work_unit, document)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(id) DO UPDATE SET
            stage = excluded.stage,
            state = excluded.state,
            work_unit = excluded.work_unit,
            document = excluded.document",
        params![
            task.id,
            job_id,
            enum_json(task.stage)?,
            enum_json(task.state)?,
            task.work_unit,
            serde_json::to_string(task)?
        ],
    )?;
    Ok(())
}

fn enum_json<T: Serialize>(value: T) -> StorageResult<String> {
    let encoded = serde_json::to_string(&value)?;
    Ok(encoded.trim_matches('"').to_owned())
}

fn decode_document<T: DeserializeOwned>(value: &str) -> StorageResult<T> {
    Ok(serde_json::from_str(value)?)
}

fn migrate_v1(transaction: &Transaction<'_>) -> StorageResult<()> {
    transaction.execute_batch(
        "CREATE TABLE jobs (
            id TEXT PRIMARY KEY,
            schema_version INTEGER NOT NULL,
            state TEXT NOT NULL,
            created_at_unix_ms INTEGER NOT NULL,
            updated_at_unix_ms INTEGER NOT NULL,
            document TEXT NOT NULL
        );
        CREATE INDEX jobs_state_updated ON jobs(state, updated_at_unix_ms);

        CREATE TABLE tasks (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            stage TEXT NOT NULL,
            state TEXT NOT NULL,
            work_unit TEXT NOT NULL,
            document TEXT NOT NULL
        );
        CREATE INDEX tasks_job_state ON tasks(job_id, state);

        CREATE TABLE job_transitions (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            from_state TEXT NOT NULL,
            to_state TEXT NOT NULL,
            recorded_at_unix_ms INTEGER NOT NULL,
            actor_uid INTEGER,
            reason TEXT
        );

        CREATE TABLE attempts (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
            attempt INTEGER NOT NULL,
            started_at_unix_ms INTEGER NOT NULL,
            ended_at_unix_ms INTEGER,
            outcome TEXT,
            document TEXT NOT NULL,
            UNIQUE(task_id, attempt)
        );

        CREATE TABLE processes (
            job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK(role IN ('worker', 'nmap')),
            pid INTEGER NOT NULL,
            process_group_id INTEGER NOT NULL,
            start_time_ticks INTEGER NOT NULL,
            executable_path TEXT NOT NULL,
            command_line_hash TEXT NOT NULL,
            worker_token TEXT NOT NULL,
            observed_at_unix_ms INTEGER NOT NULL,
            active INTEGER NOT NULL CHECK(active IN (0, 1)),
            PRIMARY KEY(job_id, task_id, role)
        );

        CREATE TABLE results (
            id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
            task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
            stage TEXT NOT NULL,
            recorded_at_unix_ms INTEGER NOT NULL,
            document TEXT NOT NULL,
            UNIQUE(task_id, stage)
        );

        CREATE TABLE audit_events (
            id TEXT PRIMARY KEY,
            job_id TEXT REFERENCES jobs(id) ON DELETE SET NULL,
            actor_uid INTEGER,
            action TEXT NOT NULL,
            recorded_at_unix_ms INTEGER NOT NULL,
            document TEXT NOT NULL
        );
        CREATE INDEX audit_job_time ON audit_events(job_id, recorded_at_unix_ms);",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::job::{RetryRecord, StageCheckpoint};

    use super::*;

    fn task(state: TaskState, complete: bool) -> ScanTask {
        ScanTask {
            id: "task-1".into(),
            work_unit: "127.0.0.1/32".into(),
            stage: JobState::ScanningPorts,
            state,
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
            command_arguments: vec!["-sT".into(), "127.0.0.1".into()],
            output_paths: None,
            checkpoint: StageCheckpoint {
                process_exited_successfully: complete,
                accepted_partial_result: false,
                output_parsed_and_validated: complete,
                results_committed: complete,
                completed_at_unix_ms: complete.then_some(10),
            },
            error_category: None,
            last_error: None,
        }
    }

    fn job(task: ScanTask) -> ScanJob {
        let mut tasks = BTreeMap::new();
        tasks.insert(task.id.clone(), task);
        ScanJob {
            schema_version: STATE_SCHEMA_VERSION,
            application_version: "test".into(),
            id: "job-1".into(),
            name: "test".into(),
            created_at_unix_ms: 1,
            updated_at_unix_ms: 2,
            original_authorized_scopes: vec!["127.0.0.1/32".into()],
            normalized_authorized_scopes: vec!["127.0.0.1/32".into()],
            profile: "standard".into(),
            timing: "T3".into(),
            work_units: vec!["127.0.0.1/32".into()],
            state: JobState::ScanningPorts,
            resume_state: None,
            current_stage: Some(JobState::ScanningPorts),
            current_task_id: Some("task-1".into()),
            tasks,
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

    fn result(id: &str) -> StageResult {
        StageResult {
            id: id.into(),
            job_id: "job-1".into(),
            task_id: "task-1".into(),
            stage: JobState::ScanningPorts,
            recorded_at_unix_ms: 10,
            payload: serde_json::json!({"ports": [443]}),
        }
    }

    #[test]
    fn migrates_and_recovers_a_nonterminal_job() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.sqlite3");
        let pending = task(TaskState::Pending, false);
        let expected = job(pending);
        {
            let mut store = StateStore::open(&database).unwrap();
            assert_eq!(store.database_schema_version().unwrap(), 1);
            store.save_job(&expected).unwrap();
        }

        let store = StateStore::open(&database).unwrap();
        assert_eq!(store.load_job("job-1").unwrap(), Some(expected.clone()));
        assert_eq!(store.list_nonterminal_jobs().unwrap(), vec![expected]);
    }

    #[test]
    fn completed_task_is_not_committed_twice() {
        let mut store = StateStore::open_in_memory().unwrap();
        let complete = task(TaskState::Completed, true);
        let complete_job = job(complete.clone());
        store.save_job(&complete_job).unwrap();
        assert!(store
            .commit_completed_task(&complete_job, &complete, &result("result-1"))
            .unwrap());
        assert!(!store
            .commit_completed_task(&complete_job, &complete, &result("result-2"))
            .unwrap());
        assert_eq!(store.result_count_for_task("task-1").unwrap(), 1);
    }

    #[test]
    fn failed_result_insert_rolls_back_task_update() {
        let mut store = StateStore::open_in_memory().unwrap();
        let pending = task(TaskState::Pending, false);
        let pending_job = job(pending.clone());
        store.save_job(&pending_job).unwrap();
        store.save_task(&pending_job.id, &pending).unwrap();

        let complete = task(TaskState::Completed, true);
        let complete_job = job(complete.clone());
        store
            .connection
            .execute(
                "INSERT INTO results
                    (id, job_id, task_id, stage, recorded_at_unix_ms, document)
                 VALUES ('duplicate', 'job-1', 'task-1', 'discovering_hosts', 1, '{}')",
                [],
            )
            .unwrap();
        let duplicate = result("duplicate");
        assert!(store
            .commit_completed_task(&complete_job, &complete, &duplicate)
            .is_err());
        assert_eq!(
            store.load_task("task-1").unwrap().unwrap().state,
            TaskState::Pending
        );
    }

    #[test]
    fn rejects_checkpoint_before_all_conditions_are_durable() {
        let mut store = StateStore::open_in_memory().unwrap();
        let pending = task(TaskState::Active, false);
        let pending_job = job(pending.clone());
        store.save_job(&pending_job).unwrap();
        assert!(matches!(
            store.commit_completed_task(&pending_job, &pending, &result("result-1")),
            Err(StorageError::IncompleteCheckpoint(_))
        ));
        assert_eq!(store.result_count_for_task("task-1").unwrap(), 0);
    }
    #[test]
    fn conflicting_replay_preserves_the_original_evidence_and_job() {
        let mut store = StateStore::open_in_memory().unwrap();
        let complete = task(TaskState::Completed, true);
        let original = job(complete.clone());
        store
            .commit_completed_task(&original, &complete, &result("original"))
            .unwrap();
        let mut conflicting = result("retry");
        conflicting.payload = serde_json::json!({"ports": [22]});
        let mut changed_job = original.clone();
        changed_job.name = "must not replace durable job".into();
        assert!(matches!(
            store.commit_completed_task(&changed_job, &complete, &conflicting),
            Err(StorageError::ConflictingCheckpoint(_))
        ));
        assert_eq!(store.load_job(&original.id).unwrap(), Some(original));
        assert_eq!(store.result_count_for_task(&complete.id).unwrap(), 1);
    }

    #[test]
    fn task_ids_cannot_be_reassigned_between_jobs() {
        let mut store = StateStore::open_in_memory().unwrap();
        let pending = task(TaskState::Pending, false);
        let original = job(pending.clone());
        store.save_job(&original).unwrap();
        store.save_task(&original.id, &pending).unwrap();
        let mut other = original.clone();
        other.id = "job-2".into();
        assert!(matches!(
            store.save_job(&other),
            Err(StorageError::TaskOwnership { .. })
        ));
        other.tasks.clear();
        store.save_job(&other).unwrap();
        assert!(matches!(
            store.save_task(&other.id, &pending),
            Err(StorageError::TaskOwnership { .. })
        ));
        let complete = task(TaskState::Completed, true);
        other.tasks.insert(complete.id.clone(), complete.clone());
        let mut evidence = result("wrong-owner");
        evidence.job_id = other.id.clone();
        assert!(matches!(
            store.commit_completed_task(&other, &complete, &evidence),
            Err(StorageError::TaskOwnership { .. })
        ));
        assert_eq!(store.load_task(&pending.id).unwrap(), Some(pending));
        assert_eq!(store.result_count_for_task(&complete.id).unwrap(), 0);
    }

    #[test]
    fn completed_checkpoint_cannot_be_reopened_by_a_stale_save() {
        let mut store = StateStore::open_in_memory().unwrap();
        let complete = task(TaskState::Completed, true);
        let original = job(complete.clone());
        store
            .commit_completed_task(&original, &complete, &result("original"))
            .unwrap();
        let pending = task(TaskState::Pending, false);
        assert!(matches!(
            store.save_task(&original.id, &pending),
            Err(StorageError::ConflictingCheckpoint(_))
        ));
        assert!(matches!(
            store.save_job(&job(pending)),
            Err(StorageError::ConflictingCheckpoint(_))
        ));
        let mut missing = original.clone();
        missing.tasks.clear();
        assert!(matches!(
            store.save_job(&missing),
            Err(StorageError::ConflictingCheckpoint(_))
        ));
        assert_eq!(store.load_job(&original.id).unwrap(), Some(original));
    }

    #[test]
    fn completed_task_without_result_can_be_repaired() {
        let mut store = StateStore::open_in_memory().unwrap();
        let complete = task(TaskState::Completed, true);
        let original = job(complete.clone());
        store.save_job(&original).unwrap();
        store.save_task(&original.id, &complete).unwrap();
        assert!(store
            .commit_completed_task(&original, &complete, &result("repair"))
            .unwrap());
        assert!(!store
            .commit_completed_task(&original, &complete, &result("retry"))
            .unwrap());
        assert_eq!(store.result_count_for_task(&complete.id).unwrap(), 1);
    }

    #[test]
    fn evidence_requires_the_task_owner_not_merely_two_existing_foreign_keys() {
        let mut store = StateStore::open_in_memory().unwrap();
        let pending = task(TaskState::Pending, false);
        let original = job(pending.clone());
        store.save_job(&original).unwrap();
        store.save_task(&original.id, &pending).unwrap();
        let mut other = original.clone();
        other.id = "job-2".into();
        other.tasks.clear();
        store.save_job(&other).unwrap();
        let attempt = AttemptRecord {
            id: "attempt".into(),
            job_id: other.id.clone(),
            task_id: pending.id.clone(),
            attempt: 1,
            started_at_unix_ms: 1,
            ended_at_unix_ms: None,
            outcome: None,
        };
        assert!(matches!(
            store.record_attempt(&attempt),
            Err(StorageError::TaskOwnership { .. })
        ));
        let process = ProcessIdentity {
            pid: 1,
            process_group_id: 1,
            start_time_ticks: 1,
            executable_path: "/synthetic/nmap".into(),
            command_line_hash: "synthetic".into(),
            worker_token: "synthetic".into(),
        };
        assert!(matches!(
            store.record_process(&other.id, &pending.id, "nmap", &process, 1),
            Err(StorageError::TaskOwnership { .. })
        ));
        let attempt = AttemptRecord {
            job_id: original.id.clone(),
            ..attempt
        };
        store.record_attempt(&attempt).unwrap();
        store
            .record_process(&original.id, &pending.id, "nmap", &process, 1)
            .unwrap();
    }

    #[test]
    fn job_and_checkpoint_must_describe_the_same_task() {
        let mut store = StateStore::open_in_memory().unwrap();
        let complete = task(TaskState::Completed, true);
        let stale = job(task(TaskState::Pending, false));
        assert!(matches!(
            store.commit_completed_task(&stale, &complete, &result("result")),
            Err(StorageError::IncompleteCheckpoint(_))
        ));
        assert!(store.load_job(&stale.id).unwrap().is_none());
    }

    #[test]
    fn future_job_documents_are_rejected_on_load_and_listing() {
        let mut store = StateStore::open_in_memory().unwrap();
        let mut future = job(task(TaskState::Pending, false));
        store.save_job(&future).unwrap();
        future.schema_version = STATE_SCHEMA_VERSION + 1;
        store
            .connection
            .execute(
                "UPDATE jobs SET document = ?1",
                params![serde_json::to_string(&future).unwrap()],
            )
            .unwrap();
        assert!(matches!(
            store.load_job(&future.id),
            Err(StorageError::UnsupportedSchema { .. })
        ));
        assert!(matches!(
            store.list_nonterminal_jobs(),
            Err(StorageError::UnsupportedSchema { .. })
        ));
    }
    #[test]
    fn aggregate_save_materializes_and_fences_task_identity_atomically() {
        let mut store = StateStore::open_in_memory().unwrap();
        let pending = task(TaskState::Pending, false);
        let original = job(pending.clone());
        store.save_job(&original).unwrap();
        assert_eq!(store.load_task(&pending.id).unwrap(), Some(pending));
        let mut other = original.clone();
        other.id = "job-2".into();
        assert!(matches!(
            store.save_job(&other),
            Err(StorageError::TaskOwnership { .. })
        ));
        assert!(store.load_job(&other.id).unwrap().is_none());
    }
    #[test]
    fn concurrent_initializers_share_one_migration() {
        for _ in 0..4 {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("shared.db");
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let workers = (0..8)
                .map(|_| {
                    let path = path.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        let store = StateStore::open(path).unwrap();
                        assert_eq!(
                            store.database_schema_version().unwrap(),
                            DATABASE_SCHEMA_VERSION
                        );
                    })
                })
                .collect::<Vec<_>>();
            for worker in workers {
                worker.join().unwrap();
            }
        }
    }
}
