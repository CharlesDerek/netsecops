use anyhow::{anyhow, Result};

#[cfg(target_os = "windows")]
pub async fn traceroute(target: &str) -> Result<String> {
    // tracert is built-in on Windows
    // -d: don't resolve hostnames (faster)
    // -h 20: max hops
    let out = crate::exec::run("tracert", &["-d", "-h", "20", target]).await?;

    Ok(format!(
        "== Traceroute (Windows tracert) ==\nTarget: {target}\n\n{out}\n"
    ))
}

#[cfg(target_os = "linux")]
pub async fn traceroute(target: &str) -> Result<String> {
    // Prefer traceroute; fallback to tracepath if traceroute missing.
    // traceroute -n: no DNS, faster; -m 20: max hops; -w 2: per-hop wait
    if which::which("traceroute").is_ok() {
        let out = crate::exec::run("traceroute", &["-n", "-m", "20", "-w", "2", target]).await?;
        return Ok(format!(
            "== Traceroute (Linux traceroute) ==\nTarget: {target}\n\n{out}\n"
        ));
    }

    // tracepath is often available on minimal distros; uses UDP and doesn't need root.
    if which::which("tracepath").is_ok() {
        let out = crate::exec::run("tracepath", &["-n", target]).await?;
        return Ok(format!(
            "== Traceroute (Linux tracepath) ==\nTarget: {target}\n\n{out}\n"
        ));
    }

    Err(anyhow!(
        "Neither 'traceroute' nor 'tracepath' found.\n\
         Install one:\n\
         - Debian/Ubuntu: sudo apt install traceroute\n\
         - RHEL/Fedora: sudo dnf install traceroute\n\
         - Arch: sudo pacman -S traceroute"
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub async fn traceroute(_target: &str) -> Result<String> {
    Err(anyhow!("Traceroute not implemented for this OS."))
}
