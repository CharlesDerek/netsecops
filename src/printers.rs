use anyhow::Result;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
use anyhow::anyhow;

#[cfg(target_os = "linux")]
pub async fn list_printers() -> Result<String> {
    // Requires CUPS tools: lpstat
    // Ubuntu/Debian: sudo apt install cups-client
    let output = crate::exec::run("lpstat", &["-p", "-d"]).await?;
    Ok(format!("== Printers (Linux / CUPS) ==\n\n{}\n", output))
}

#[cfg(target_os = "windows")]
pub async fn list_printers() -> Result<String> {
    // PowerShell is available on Windows 11.
    // Format table for readability
    let ps = r#"Get-Printer | Select-Object Name,DriverName,PortName,Shared,Default | Format-Table -AutoSize | Out-String"#;

    let output = crate::exec::run("powershell", &["-NoProfile", "-Command", ps]).await?;

    Ok(format!("== Printers (Windows) ==\n\n{}\n", output))
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub async fn list_printers() -> Result<String> {
    Err(anyhow!("Printer listing not implemented for this OS."))
}
