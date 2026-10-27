//! Synthetic durable-job replay using the application's model and SQLite store.
//! No worker is launched and no network requests are made.
#![allow(dead_code)]
#[path = "../src/job.rs"]
mod job;
#[path = "../src/storage.rs"]
mod storage;

use anyhow::{Context, Result};
use job::{JobState, ScanJob, ScanTask, TaskState};
use serde_json::json;
use storage::{StageResult, StateStore};

fn replay(path: &std::path::Path) -> Result<serde_json::Value> {
    // A new destination is required: demonstration data never replaces an existing database.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .context("choose a new database path in an existing directory")?;
    let mut store = StateStore::open(path)?;
    let mut task: ScanTask = serde_json::from_value(json!({
        "id":"synthetic-task", "work_unit":"127.0.0.1/32", "stage":"scanning_ports", "state":"pending",
        "retry":{"count":0,"last_retry_at_unix_ms":null,"next_retry_at_unix_ms":null,"category":null},
        "worker":null,"nmap":null,"nmap_executable_path":null,"nmap_version":null,
        "command_arguments":[],"output_paths":null,
        "checkpoint":{"process_exited_successfully":false,"accepted_partial_result":false,
            "output_parsed_and_validated":false,"results_committed":false,"completed_at_unix_ms":null},
        "error_category":null,"last_error":null
    }))?;
    let mut job: ScanJob = serde_json::from_value(json!({
        "schema_version":1,"application_version":env!("CARGO_PKG_VERSION"),"id":"synthetic-job",
        "name":"Offline synthetic replay","created_at_unix_ms":1,"updated_at_unix_ms":1,
        "original_authorized_scopes":["127.0.0.1/32"],"normalized_authorized_scopes":["127.0.0.1/32"],
        "profile":"standard","timing":"T3","work_units":["127.0.0.1/32"],"state":"created",
        "resume_state":null,"current_stage":null,"current_task_id":null,"tasks":{},
        "parsed_live_hosts":[],"parsed_ports_and_services":[],"partial_results":[],"network":null,
        "cancellation_requested":false,"pause_requested":false,"sleep_inhibitor_active":false,
        "export_complete":false,"error_category":null,"last_error":null
    }))?;
    let mut events = Vec::new();
    for (at, next) in [
        (2, JobState::ValidatingScope),
        (3, JobState::Queued),
        (4, JobState::ScanningPorts),
    ] {
        let previous = job.state;
        job.transition(next, at)?;
        store.record_transition(&job, previous, None, Some("synthetic replay; no execution"))?;
        events.push(json!({"event":"transition","state":job.state}));
    }
    task.state = TaskState::Active;
    job.tasks.insert(task.id.clone(), task.clone());
    store.save_job(&job)?;
    store.save_task(&job.id, &task)?;
    drop(store);
    let mut store = StateStore::open(path)?;
    let mut job = store.load_job(&job.id)?.context("durable job missing")?;
    events.push(json!({"event":"database_reopened","state":job.state,"incomplete_jobs":store.list_nonterminal_jobs()?.len()}));
    let previous = job.state;
    job.transition(JobState::Interrupted, 5)?;
    store.record_transition(&job, previous, None, Some("synthetic restart interruption"))?;
    job.transition(JobState::Recovering, 6)?;
    job.transition(JobState::ScanningPorts, 7)?;
    events.push(json!({"event":"explicit_recovery_transitions","state":job.state,"note":"Uses model transitions; does not start the daemon recovery scheduler"}));
    task.checkpoint.process_exited_successfully = true;
    task.checkpoint.output_parsed_and_validated = true;
    task.checkpoint.results_committed = true;
    task.checkpoint.mark_complete(8)?;
    task.state = TaskState::Completed;
    job.tasks.insert(task.id.clone(), task.clone());
    let result = StageResult {
        id: "synthetic-result".into(),
        job_id: job.id.clone(),
        task_id: task.id.clone(),
        stage: task.stage,
        recorded_at_unix_ms: 8,
        payload: json!({"synthetic":true,"ports":[443]}),
    };
    let first = store.commit_completed_task(&job, &task, &result)?;
    let replayed = store.commit_completed_task(&job, &task, &result)?;
    events.push(json!({"event":"durable_checkpoint","first_commit":first,"duplicate_commit":replayed,"result_count":store.result_count_for_task(&task.id)?}));
    job.transition(JobState::ProcessingResults, 9)?;
    let previous = job.state;
    job.transition(JobState::Completed, 10)?;
    store.record_transition(&job, previous, None, Some("synthetic replay complete"))?;
    events.push(json!({"event":"completed","state":store.load_job(&job.id)?.unwrap().state}));
    Ok(
        json!({"schema_version":1,"synthetic":true,"mode":"actual Rust model and SQLite persistence replay","network_access":false,"worker_execution":false,"events":events}),
    )
}

fn main() -> Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .context("usage: job_replay NEW_DATABASE_PATH")?;
    println!(
        "{}",
        serde_json::to_string_pretty(&replay(std::path::Path::new(&path))?)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn replay_is_durable_idempotent_and_preserves_existing_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.sqlite");
        let output = super::replay(&path).unwrap();
        let checkpoint = &output["events"][5];
        assert_eq!(checkpoint["first_commit"], true);
        assert_eq!(checkpoint["duplicate_commit"], false);
        assert_eq!(checkpoint["result_count"], 1);
        assert!(super::replay(&path).is_err());
        let store = super::StateStore::open(path).unwrap();
        assert_eq!(
            store.load_job("synthetic-job").unwrap().unwrap().state,
            super::JobState::Completed
        );
    }
}
