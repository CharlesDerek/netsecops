use std::path::PathBuf;

use anyhow::{bail, Result};
use dialoguer::{theme::ColorfulTheme, Confirm};
use tokio::process::Command;

use crate::workflow;

pub async fn interactive() -> Result<()> {
    let theme = ColorfulTheme::default();
    let paths = retained_paths();
    println!(
        "This removes the netsecops package and stops its services.\n\
         network audit evidence and configuration will be preserved:\n{}",
        paths
            .iter()
            .map(|path| format!("  - {}", path.display()))
            .collect::<Vec<_>>()
            .join("\n")
    );
    if !Confirm::with_theme(&theme)
        .with_prompt("Uninstall netsecops while preserving these files?")
        .default(false)
        .interact()?
    {
        println!("Uninstall cancelled.");
        return Ok(());
    }

    stop_services().await;
    let status = Command::new("sudo")
        .args(["apt", "remove", "-y", "netsecops"])
        .status()
        .await?;
    if !status.success() {
        bail!("package removal failed; preserved data was not intentionally changed")
    }
    println!(
        "[ok] netsecops was removed.\n\
         Reports and settings remain available at the paths above.\n\
         Reinstalling a future package can reuse them. Exit this running menu now."
    );
    Ok(())
}

async fn stop_services() {
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", "netsecops-mesh.service"])
        .status()
        .await;
    let _ = Command::new("sudo")
        .args(["systemctl", "disable", "--now", "netsecops.service"])
        .status()
        .await;
}

fn retained_paths() -> Vec<PathBuf> {
    let mut paths = vec![workflow::data_root()];
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(PathBuf::from(home).join(".config/netsecops"));
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninstall_plan_preserves_report_root() {
        assert!(retained_paths().contains(&workflow::data_root()));
    }
}
