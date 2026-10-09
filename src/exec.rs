use anyhow::{anyhow, Result};
use tokio::process::Command;
use tokio::time::{timeout, Duration};

pub async fn run(program: &str, args: &[&str]) -> Result<String> {
    run_with_timeout(program, args, Duration::from_secs(30)).await
}

pub async fn run_with_timeout(program: &str, args: &[&str], dur: Duration) -> Result<String> {
    let fut = Command::new(program).args(args).output();

    let out = timeout(dur, fut)
        .await
        .map_err(|_| anyhow!("{program} timed out after {}s", dur.as_secs()))?
        .map_err(|e| anyhow!("failed to start {program}: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();

    if out.status.success() {
        Ok(stdout.trim().to_string())
    } else {
        Err(anyhow!(
            "{program} exited {}.\nstdout:\n{}\nstderr:\n{}",
            out.status,
            stdout.trim(),
            stderr.trim()
        ))
    }
}
