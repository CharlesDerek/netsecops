use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Local;
use quick_xml::{escape::escape, events::Event, Reader};

use crate::workflow;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct LegacyExportSummary {
    pub destination: PathBuf,
    pub converted: usize,
    pub missing_console_logs: usize,
}

/// Copy audit XML into a review export and embed each captured Nmap transcript
/// in the legacy interactive-output element understood by Zenmap.
pub async fn export_legacy_verbose() -> Result<LegacyExportSummary> {
    let root = workflow::data_root();
    if !root.is_dir() {
        bail!("no audit report directory exists at {}", root.display());
    }
    let exports = root.join("exports");
    tokio::fs::create_dir_all(&exports).await?;
    let destination = unique_destination(&exports);
    tokio::fs::create_dir(&destination).await?;

    let mut xml_files = Vec::new();
    collect_xml_files(&root, &mut xml_files).await?;
    xml_files.sort();
    let mut summary = LegacyExportSummary {
        destination,
        ..LegacyExportSummary::default()
    };

    for source in xml_files {
        let relative = source.strip_prefix(&root).context("resolve report path")?;
        let target = summary.destination.join(relative);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let xml = tokio::fs::read_to_string(&source)
            .await
            .with_context(|| format!("read {}", source.display()))?;
        validate_nmap_xml(&xml, &source)?;
        let console_path = source.with_extension("console.log");
        let console = match tokio::fs::read_to_string(&console_path).await {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                summary.missing_console_logs += 1;
                fallback_interactive_output(&xml)
            }
            Err(error) => {
                return Err(error).with_context(|| format!("read {}", console_path.display()))
            }
        };
        let converted = embed_interactive_output(&xml, &console)?;
        let temporary = target.with_extension("xml.tmp");
        tokio::fs::write(&temporary, converted).await?;
        tokio::fs::rename(&temporary, &target).await?;
        summary.converted += 1;
    }
    Ok(summary)
}

fn unique_destination(exports: &Path) -> PathBuf {
    let stem = format!("legacy-verbose-{}", Local::now().format("%Y%m%d-%H%M%S"));
    let initial = exports.join(&stem);
    if !initial.exists() {
        return initial;
    }
    for suffix in 2.. {
        let candidate = exports.join(format!("{stem}-{suffix}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

async fn collect_xml_files(root: &Path, found: &mut Vec<PathBuf>) -> Result<()> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(current) = pending.pop() {
        let mut entries = tokio::fs::read_dir(&current).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let kind = entry.file_type().await?;
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if path == root.join("exports")
                    || entry.file_name().to_string_lossy().starts_with('.')
                {
                    continue;
                }
                pending.push(path);
            } else if kind.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
            {
                found.push(path);
            }
        }
    }
    Ok(())
}

fn validate_nmap_xml(xml: &str, source: &Path) -> Result<()> {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(event)) if event.name().as_ref() == b"nmaprun" => return Ok(()),
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => bail!("invalid XML in {}: {error}", source.display()),
        }
    }
    bail!("{} is XML but is not an Nmap report", source.display())
}

fn embed_interactive_output(xml: &str, console: &str) -> Result<String> {
    if xml.contains("<output type=\"interactive\"") || xml.contains("<output type='interactive'") {
        return Ok(xml.to_owned());
    }
    let insertion = find_debugging_end(xml).context("Nmap XML has no debugging element")?;
    let output = format!(
        "\n<output type=\"interactive\">{}</output>",
        escape(console)
    );
    let mut converted = String::with_capacity(xml.len() + output.len());
    converted.push_str(&xml[..insertion]);
    converted.push_str(&output);
    converted.push_str(&xml[insertion..]);
    Ok(converted)
}

fn find_debugging_end(xml: &str) -> Option<usize> {
    let start = xml.find("<debugging")?;
    let tag_end = xml[start..].find('>')? + start + 1;
    if xml[start..tag_end].trim_end().ends_with("/>") {
        Some(tag_end)
    } else {
        Some(xml[tag_end..].find("</debugging>")? + tag_end + "</debugging>".len())
    }
}

fn fallback_interactive_output(xml: &str) -> String {
    let mut reader = Reader::from_str(xml);
    loop {
        match reader.read_event() {
            Ok(Event::Start(event)) | Ok(Event::Empty(event))
                if event.name().as_ref() == b"finished" =>
            {
                if let Some(summary) = event
                    .attributes()
                    .flatten()
                    .find(|a| a.key.as_ref() == b"summary")
                {
                    if let Ok(value) = summary.unescape_value() {
                        return format!("{}\n", value);
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
    }
    "Nmap scan imported from XML; the original console transcript was not available.\n".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_escaped_console_after_debugging() {
        let xml = "<nmaprun><debugging level=\"0\"/><host/></nmaprun>";
        let converted = embed_interactive_output(xml, "Host <up> & ready\n").unwrap();
        assert!(converted.contains("<debugging level=\"0\"/>\n<output type=\"interactive\">Host &lt;up&gt; &amp; ready\n</output><host/>"));
    }

    #[test]
    fn does_not_duplicate_existing_interactive_output() {
        let xml = "<nmaprun><output type=\"interactive\">saved</output></nmaprun>";
        assert_eq!(embed_interactive_output(xml, "new").unwrap(), xml);
    }

    #[test]
    fn fallback_uses_modern_nmap_summary() {
        let xml =
            r#"<nmaprun><runstats><finished summary="Nmap done: 1 host up"/></runstats></nmaprun>"#;
        assert_eq!(fallback_interactive_output(xml), "Nmap done: 1 host up\n");
    }
}
