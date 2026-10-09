use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use chrono::Local;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Select};
use tokio::process::Command;

use crate::{mesh, uninstall, workflow};

pub async fn interactive() -> Result<()> {
    ensure_field_data_root()?;
    let theme = ColorfulTheme::default();
    loop {
        let selected = Select::with_theme(&theme)
            .with_prompt("Quick field workflow")
            .items(&[
                "1. Connect/deploy Mesh Mode",
                "2. Select network and run scans",
                "3. Sync all paired laptops now",
                "4. Retrieve/export reports",
                "5. Install an update package",
                "Uninstall application (preserve reports)",
                "Scan settings and custom profiles",
                "Advanced status and controls",
                "Back",
            ])
            .default(0)
            .interact()?;
        match selected {
            0 => mesh::quick_connect().await?,
            1 => workflow::interactive().await?,
            2 => {
                mesh::command(mesh::MeshCommand::Sync).await?;
                mesh::command(mesh::MeshCommand::Status).await?;
            }
            3 => export_reports(&theme).await?,
            4 => update_package(&theme).await?,
            5 => uninstall::interactive().await?,
            6 => workflow::command(workflow::WorkflowCommand::Settings).await?,
            7 => advanced_summary().await?,
            _ => return Ok(()),
        }
    }
}

fn ensure_field_data_root() -> Result<()> {
    if std::env::var_os("NETSECOPS_DATA_DIR").is_none() {
        let home = std::env::var_os("HOME").context("HOME is unavailable")?;
        std::env::set_var(
            "NETSECOPS_DATA_DIR",
            PathBuf::from(home).join("NetSecOps-Audits"),
        );
    }
    Ok(())
}

async fn advanced_summary() -> Result<()> {
    println!("Data directory: {}", workflow::data_root().display());
    workflow::command(workflow::WorkflowCommand::Status).await?;
    mesh::command(mesh::MeshCommand::Status).await
}

async fn export_reports(theme: &ColorfulTheme) -> Result<()> {
    let root = workflow::data_root();
    if tokio::fs::metadata(&root).await.is_err() {
        bail!("no report directory exists yet at {}", root.display())
    }
    let destinations = removable_destinations();
    let mut labels = destinations
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>();
    labels.extend(["Choose another directory".into(), "Back".into()]);
    let selected = Select::with_theme(theme)
        .with_prompt("Export destination")
        .items(&labels)
        .default(0)
        .interact()?;
    if selected == labels.len() - 1 {
        return Ok(());
    }
    let destination = if selected < destinations.len() {
        destinations[selected].clone()
    } else {
        let value: String = Input::with_theme(theme)
            .with_prompt("Existing destination directory")
            .interact_text()?;
        PathBuf::from(value)
    };
    if !destination.is_dir() {
        bail!(
            "destination is not an accessible directory: {}",
            destination.display()
        )
    }
    let archive = destination.join(format!(
        "netsecops-audits-{}.tar.gz",
        Local::now().format("%Y%m%d-%H%M%S")
    ));
    println!("Source: {}\nArchive: {}", root.display(), archive.display());
    if !Confirm::with_theme(theme)
        .with_prompt("Create this report archive?")
        .default(true)
        .interact()?
    {
        return Ok(());
    }
    let root = tokio::fs::canonicalize(root).await?;
    let parent = root.parent().context("report directory has no parent")?;
    let name = root.file_name().context("report directory has no name")?;
    let status = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg(format!("--exclude={}/.mesh", name.to_string_lossy()))
        .arg(format!(
            "--exclude={}/.mesh-incoming",
            name.to_string_lossy()
        ))
        .arg("-C")
        .arg(parent)
        .arg(name)
        .status()
        .await
        .context("run tar")?;
    if !status.success() {
        bail!("report archive creation failed")
    }
    let digest = command_output("sha256sum", &[archive.as_os_str()]).await?;
    println!("[ok] Export complete:\n{digest}");
    Ok(())
}

async fn update_package(theme: &ColorfulTheme) -> Result<()> {
    let packages = detected_packages();
    let mut labels = packages
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>();
    labels.extend(["Enter package path".into(), "Back".into()]);
    let selected = Select::with_theme(theme)
        .with_prompt("NETSECOPS Security update package")
        .items(&labels)
        .default(0)
        .interact()?;
    if selected == labels.len() - 1 {
        return Ok(());
    }
    let package = if selected < packages.len() {
        packages[selected].clone()
    } else {
        let value: String = Input::with_theme(theme)
            .with_prompt("Path to .deb file")
            .interact_text()?;
        PathBuf::from(value)
    };
    let package = tokio::fs::canonicalize(&package)
        .await
        .with_context(|| format!("open {}", package.display()))?;
    let metadata = command_output(
        "dpkg-deb",
        &[
            OsStr::new("-f"),
            package.as_os_str(),
            OsStr::new("Package"),
            OsStr::new("Version"),
            OsStr::new("Architecture"),
        ],
    )
    .await?;
    if metadata.lines().next() != Some("netsecops") {
        bail!("refusing package: expected Package: netsecops")
    }
    println!(
        "Running version: {}\nSelected package:\n{}",
        env!("CARGO_PKG_VERSION"),
        metadata
    );
    if !Confirm::with_theme(theme)
        .with_prompt("Install this Debian package and preserve existing data?")
        .default(false)
        .interact()?
    {
        return Ok(());
    }
    let status = Command::new("sudo")
        .arg("apt")
        .arg("install")
        .arg("-y")
        .arg(&package)
        .status()
        .await?;
    if !status.success() {
        bail!("package installation failed; report data was not intentionally removed")
    }
    let _ = Command::new("sudo")
        .args(["systemctl", "daemon-reload"])
        .status()
        .await;
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status()
        .await;
    let _ = Command::new("sudo")
        .args(["systemctl", "try-restart", "netsecops.service"])
        .status()
        .await;
    let _ = Command::new("systemctl")
        .args(["--user", "try-restart", "netsecops-mesh.service"])
        .status()
        .await;
    let version = command_output("netsecops", &[OsStr::new("--version")]).await?;
    println!("[ok] Update installed: {version}\nRestart this menu to load the new version.");
    Ok(())
}

fn removable_destinations() -> Vec<PathBuf> {
    let user = std::env::var("USER").unwrap_or_default();
    list_dirs(&PathBuf::from("/run/media").join(user))
}

fn detected_packages() -> Vec<PathBuf> {
    let mut packages = Vec::new();
    for mount in removable_destinations() {
        if let Ok(entries) = std::fs::read_dir(mount) {
            packages.extend(entries.filter_map(|entry| {
                let path = entry.ok()?.path();
                (path.extension().and_then(|value| value.to_str()) == Some("deb")).then_some(path)
            }));
        }
    }
    packages.sort();
    packages
}

fn list_dirs(parent: &Path) -> Vec<PathBuf> {
    let mut paths = std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            path.is_dir().then_some(path)
        })
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

async fn command_output(program: &str, args: &[&OsStr]) -> Result<String> {
    let output = Command::new(program).args(args).output().await?;
    if !output.status.success() {
        bail!(
            "{} failed: {}",
            program,
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
