use anyhow::{anyhow, Result};

#[cfg(target_os = "windows")]
fn isxmenu_path() -> &'static str {
    r"C:\Program Files (x86)\Imprivata\OneSign Agent\ISXMenu.exe"
}

#[cfg(target_os = "windows")]
pub async fn imprivata_state() -> Result<String> {
    let path = isxmenu_path();

    // quick sanity: does the file exist?
    if std::fs::metadata(path).is_err() {
        return Err(anyhow!(
            "ISXMenu.exe not found at:\n{}\n\nIs Imprivata OneSign Agent installed on this machine?",
            path
        ));
    }

    let output = crate::exec::run(path, &["state"]).await?;
    Ok(format!("== Imprivata (ISXMenu state) ==\n\n{}\n", output))
}

#[cfg(target_os = "windows")]
pub async fn imprivata_sync_update() -> Result<String> {
    let path = isxmenu_path();

    if std::fs::metadata(path).is_err() {
        return Err(anyhow!(
            "ISXMenu.exe not found at:\n{}\n\nIs Imprivata OneSign Agent installed on this machine?",
            path
        ));
    }

    let output = crate::exec::run(path, &["update"]).await?;
    Ok(format!("== Imprivata (ISXMenu update) ==\n\n{}\n", output))
}

#[cfg(not(target_os = "windows"))]
pub async fn imprivata_state() -> Result<String> {
    Err(anyhow!("Imprivata checks are Windows-only."))
}

#[cfg(not(target_os = "windows"))]
pub async fn imprivata_sync_update() -> Result<String> {
    Err(anyhow!("Imprivata checks are Windows-only."))
}
