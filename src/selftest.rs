use std::{net::SocketAddr, path::PathBuf, process::Stdio};

use anyhow::{bail, Result};
use serde_json::json;
use tokio::{net::TcpListener, process::Command};

struct Check {
    name: &'static str,
    required: bool,
    passed: bool,
    detail: String,
}

pub async fn run() -> Result<()> {
    println!("NETSECOPS Security self-test (no network scan will run)\n");
    let mut checks = Vec::new();
    checks.push(command_check("Nmap executable", "nmap", &["--version"], true).await);
    checks.push(command_check("sudo executable", "sudo", &["--version"], true).await);
    checks.push(command_check("systemctl", "systemctl", &["--version"], true).await);
    checks.push(command_check("Docker (optional)", "docker", &["--version"], false).await);
    checks.push(write_check().await);
    checks.push(serialization_check());
    checks.push(bind_check().await);

    let mut required_failures = 0;
    for check in &checks {
        let status = if check.passed {
            "PASS"
        } else if check.required {
            required_failures += 1;
            "FAIL"
        } else {
            "SKIP"
        };
        println!("[{status}] {:<24} {}", check.name, check.detail);
    }
    println!("\nNo Nmap scan was executed.");
    if required_failures > 0 {
        bail!("{required_failures} required self-test check(s) failed; run `netsecops setup`, then retry")
    }
    println!("Self-test passed. Use `netsecops workflow dry-run` to preview a location scan.");
    Ok(())
}

async fn command_check(name: &'static str, program: &str, args: &[&str], required: bool) -> Check {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
    {
        Ok(output) if output.status.success() => {
            let text = if output.stdout.is_empty() {
                &output.stderr
            } else {
                &output.stdout
            };
            let first = String::from_utf8_lossy(text)
                .lines()
                .next()
                .unwrap_or("available")
                .to_string();
            Check {
                name,
                required,
                passed: true,
                detail: first,
            }
        }
        Ok(output) => Check {
            name,
            required,
            passed: false,
            detail: format!("exit status {}", output.status),
        },
        Err(error) => Check {
            name,
            required,
            passed: false,
            detail: error.to_string(),
        },
    }
}

async fn write_check() -> Check {
    let root = std::env::var_os("NETSECOPS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("net-audits"));
    let path = root.join(".self-test-write");
    let result = async {
        tokio::fs::create_dir_all(&root).await?;
        tokio::fs::write(&path, b"netsecops self-test").await?;
        let bytes = tokio::fs::read(&path).await?;
        tokio::fs::remove_file(&path).await?;
        anyhow::Ok(bytes.len())
    }
    .await;
    match result {
        Ok(size) => Check {
            name: "Report storage",
            required: true,
            passed: true,
            detail: format!("write/read/remove succeeded ({size} bytes)"),
        },
        Err(error) => Check {
            name: "Report storage",
            required: true,
            passed: false,
            detail: format!("{error:#}"),
        },
    }
}

fn serialization_check() -> Check {
    let passed =
        serde_json::to_vec(&json!({"location":"TEST","success":true,"timestamp":"dry-run"}))
            .is_ok();
    Check {
        name: "Report serialization",
        required: true,
        passed,
        detail: if passed {
            "JSON encoding succeeded".into()
        } else {
            "JSON encoding failed".into()
        },
    }
}

async fn bind_check() -> Check {
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("constant address is valid");
    match TcpListener::bind(addr).await {
        Ok(listener) => Check {
            name: "Local server socket",
            required: true,
            passed: true,
            detail: format!(
                "loopback bind succeeded on {}",
                listener.local_addr().unwrap_or(addr)
            ),
        },
        Err(error) => Check {
            name: "Local server socket",
            required: true,
            passed: false,
            detail: error.to_string(),
        },
    }
}
