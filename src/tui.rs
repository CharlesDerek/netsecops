use std::{
    io::{self, Read, Write},
    sync::mpsc,
    thread,
    time::Duration,
};

use anyhow::Result;
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use portable_pty::{native_pty_system, Child, CommandBuilder, PtySize};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect, Size},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};

#[derive(Clone, Copy)]
enum Action {
    Submenu(&'static str, &'static [Item]),
    Task(Task),
    Back,
    Exit,
}

#[derive(Clone, Copy)]
struct Item {
    label: &'static str,
    description: &'static str,
    action: Action,
}

#[derive(Clone, Copy)]
enum Task {
    Command(&'static str, &'static [&'static str]),
    Connectivity,
    Interfaces,
    Printers,
    Trace(&'static str),
    CustomTrace,
    ImprivataState,
    ImprivataSync,
    SelfTest,
    Info(&'static str),
}

const TRACE_ITEMS: &[Item] = &[
    Item {
        label: "Cloudflare DNS (1.1.1.1)",
        description: "Trace the route to a public resolver.",
        action: Action::Task(Task::Trace("1.1.1.1")),
    },
    Item {
        label: "Google DNS (8.8.8.8)",
        description: "Trace the route to a public resolver.",
        action: Action::Task(Task::Trace("8.8.8.8")),
    },
    Item {
        label: "cloudflare.com",
        description: "Trace a public hostname.",
        action: Action::Task(Task::Trace("cloudflare.com")),
    },
    Item {
        label: "google.com",
        description: "Trace a public hostname.",
        action: Action::Task(Task::Trace("google.com")),
    },
    Item {
        label: "microsoft.com",
        description: "Trace a public hostname.",
        action: Action::Task(Task::Trace("microsoft.com")),
    },
    Item {
        label: "Custom target…",
        description: "Enter an authorized hostname or IP address.",
        action: Action::Task(Task::CustomTrace),
    },
    Item {
        label: "Back",
        description: "Return to More Diagnostics.",
        action: Action::Back,
    },
];

const MORE_DIAGNOSTICS_ITEMS: &[Item] = &[
    Item {
        label: "ARP Table (planned)",
        description: "Reserved for local neighbor-table inspection.",
        action: Action::Task(Task::Info(
            "ARP table inspection is planned and has not been implemented yet.",
        )),
    },
    Item {
        label: "Traceroute",
        description: "Open route-tracing targets.",
        action: Action::Submenu("Traceroute", TRACE_ITEMS),
    },
    Item {
        label: "Back",
        description: "Return to Network Diagnostics.",
        action: Action::Back,
    },
];

const NETWORK_ITEMS: &[Item] = &[
    Item {
        label: "Connectivity Summary (DNS + TCP + HTTPS)",
        description: "Check real-world connectivity without elevated privileges.",
        action: Action::Task(Task::Connectivity),
    },
    Item {
        label: "List Interfaces (IPs per NIC)",
        description: "Show local interface names and addresses.",
        action: Action::Task(Task::Interfaces),
    },
    Item {
        label: "More",
        description: "Open additional and planned diagnostics.",
        action: Action::Submenu("More Diagnostics", MORE_DIAGNOSTICS_ITEMS),
    },
    Item {
        label: "Back",
        description: "Return to the previous menu.",
        action: Action::Back,
    },
];

const WINDOWS_DEVICE_ITEMS: &[Item] = &[
    Item {
        label: "Imprivata: State",
        description: "Run ISXMenu.exe state on Windows.",
        action: Action::Task(Task::ImprivataState),
    },
    Item {
        label: "Imprivata: Sync",
        description: "Run ISXMenu.exe update on Windows.",
        action: Action::Task(Task::ImprivataSync),
    },
    Item {
        label: "NetMotion (planned)",
        description: "Reserved for NetMotion status and repair tooling.",
        action: Action::Task(Task::Info(
            "NetMotion tooling is planned and has not been implemented yet.",
        )),
    },
    Item {
        label: "LTE Components (planned)",
        description: "Reserved for LTE modem and connection diagnostics.",
        action: Action::Task(Task::Info(
            "LTE component tooling is planned and has not been implemented yet.",
        )),
    },
    Item {
        label: "Back",
        description: "Return to Devices.",
        action: Action::Back,
    },
];

const DEVICE_ITEMS: &[Item] = &[
    Item {
        label: "Printers (installed / known)",
        description: "List locally configured printers.",
        action: Action::Task(Task::Printers),
    },
    Item {
        label: "Windows 11 Field Devices — Dell / Toughbook",
        description: "Open Windows endpoint and connectivity tools.",
        action: Action::Submenu("Windows 11 Field Devices", WINDOWS_DEVICE_ITEMS),
    },
    Item {
        label: "General Network Diagnostics",
        description: "Open shared connectivity and interface checks.",
        action: Action::Submenu("Network Diagnostics", NETWORK_ITEMS),
    },
    Item {
        label: "Back",
        description: "Return to the main menu.",
        action: Action::Back,
    },
];

const AUDIT_ITEMS: &[Item] = &[
    Item {
        label: "Quick Field Workflow",
        description: "Guided connect, scan, sync, retrieve, and update workflow.",
        action: Action::Task(Task::Command("Quick Field Workflow", &["field"])),
    },
    Item {
        label: "Location Workflows",
        description: "Start, preview, inspect, and configure three-scan workflows.",
        action: Action::Submenu("Location Workflows", AUDIT_WORKFLOW_ITEMS),
    },
    Item {
        label: "One-Off Scan",
        description: "Open the guided authorized target scanner.",
        action: Action::Task(Task::Command("One-Off Scan", &["guided-scan"])),
    },
    Item {
        label: "War-Driving Scans",
        description: "Guided authorized passive wireless surveys (Kali Linux only).",
        action: Action::Submenu("War-Driving Scans", WAR_DRIVING_ITEMS),
    },
    Item {
        label: "Review Server",
        description: "Run, deploy, inspect, or stop the local review server.",
        action: Action::Submenu("Review Server", AUDIT_SERVER_ITEMS),
    },
    Item {
        label: "Mesh Mode",
        description: "Initialize, inspect, or synchronize encrypted evidence peers.",
        action: Action::Submenu("Mesh Mode", AUDIT_MESH_ITEMS),
    },
    Item {
        label: "Background Jobs",
        description: "Inspect the durable scan daemon and its jobs.",
        action: Action::Submenu("Background Jobs", AUDIT_JOB_ITEMS),
    },
    Item {
        label: "Report Exports",
        description: "Create review-compatible copies of audit evidence.",
        action: Action::Submenu("Report Exports", AUDIT_REPORT_ITEMS),
    },
    Item {
        label: "Built-in Self-Test",
        description: "Validate audit prerequisites without scanning.",
        action: Action::Task(Task::SelfTest),
    },
    Item {
        label: "Doctor",
        description: "Inspect runtime dependencies and configuration.",
        action: Action::Task(Task::Command("Doctor", &["doctor"])),
    },
    Item {
        label: "Setup / Repair",
        description: "Install missing Debian/Kali runtime tools after confirmation.",
        action: Action::Task(Task::Command("Setup / Repair", &["setup"])),
    },
    Item {
        label: "Uninstall (preserve data)",
        description: "Run the confirmed uninstaller without deleting audit evidence.",
        action: Action::Task(Task::Command("Uninstall", &["uninstall"])),
    },
    Item {
        label: "Back",
        description: "Return to the main menu.",
        action: Action::Back,
    },
];

const WAR_DRIVING_ITEMS: &[Item] = &[
    Item {
        label: "Overview",
        description: "Show platform, wireless hardware, current state, history, and storage.",
        action: Action::Task(Task::Command(
            "War-Driving Overview",
            &["war-driving", "overview"],
        )),
    },
    Item {
        label: "Conduct Guided Scan",
        description: "Complete the authorized passive-survey questionnaire.",
        action: Action::Task(Task::Command(
            "Conduct Guided Scan",
            &["war-driving", "guided"],
        )),
    },
    Item {
        label: "Active Scan",
        description: "Open or reattach the active passive-survey workspace.",
        action: Action::Task(Task::Command(
            "Active War-Driving Scan",
            &["war-driving", "active"],
        )),
    },
    Item {
        label: "Past War Drives",
        description: "Discover and inspect filesystem-backed survey evidence.",
        action: Action::Task(Task::Command(
            "Past War Drives",
            &["war-driving", "history"],
        )),
    },
    Item {
        label: "Interrupted Scans",
        description: "Inspect incomplete workflows and recovery recommendations.",
        action: Action::Task(Task::Command(
            "Interrupted War-Driving Scans",
            &["war-driving", "interrupted"],
        )),
    },
    Item {
        label: "Repair Wireless Networking",
        description: "Inspect recovery snapshots and safely restore known adapters.",
        action: Action::Task(Task::Command(
            "Repair Wireless Networking",
            &["war-driving", "repair"],
        )),
    },
    Item {
        label: "Manage Scan Storage",
        description: "Review storage and safely delete selected scan evidence.",
        action: Action::Task(Task::Command(
            "Manage War-Driving Storage",
            &["war-driving", "storage"],
        )),
    },
    Item {
        label: "Settings",
        description: "Review passive-discovery, duration, disk, and hashing settings.",
        action: Action::Task(Task::Command(
            "War-Driving Settings",
            &["war-driving", "settings"],
        )),
    },
    Item {
        label: "Back",
        description: "Return to Net-Audits.",
        action: Action::Back,
    },
];

const AUDIT_WORKFLOW_ITEMS: &[Item] = &[
    Item {
        label: "Start / Resume",
        description: "Select location, direction, network, and confirm scans.",
        action: Action::Task(Task::Command(
            "Start / Resume Audit",
            &["workflow", "start"],
        )),
    },
    Item {
        label: "Dry Run",
        description: "Preview the exact workflow without invoking Nmap.",
        action: Action::Task(Task::Command("Audit Dry Run", &["workflow", "dry-run"])),
    },
    Item {
        label: "Completion Checklist",
        description: "Show location and direction completion state.",
        action: Action::Task(Task::Command(
            "Completion Checklist",
            &["workflow", "status"],
        )),
    },
    Item {
        label: "Edit Locations",
        description: "Add, rename, or remove saved audit locations.",
        action: Action::Task(Task::Command("Edit Locations", &["workflow", "locations"])),
    },
    Item {
        label: "Scan Profiles",
        description: "Configure scan timing, depth, and the pause between scans.",
        action: Action::Task(Task::Command("Scan Profiles", &["workflow", "settings"])),
    },
    Item {
        label: "Duration Metrics",
        description: "Show successful scan durations and medians.",
        action: Action::Task(Task::Command("Duration Metrics", &["workflow", "metrics"])),
    },
    Item {
        label: "Failure / Recovery Tree",
        description: "Inspect structured failures and retry guidance.",
        action: Action::Task(Task::Command(
            "Failure / Recovery Tree",
            &["workflow", "failures"],
        )),
    },
    Item {
        label: "Back",
        description: "Return to Net-Audits.",
        action: Action::Back,
    },
];

const AUDIT_SERVER_ITEMS: &[Item] = &[
    Item {
        label: "Run Native Server",
        description: "Run the loopback review server in this task pane.",
        action: Action::Task(Task::Command("Native Review Server", &["server", "run"])),
    },
    Item {
        label: "Deploy Compose",
        description: "Build and deploy the loopback Docker Compose service.",
        action: Action::Task(Task::Command("Deploy Review Server", &["server", "deploy"])),
    },
    Item {
        label: "Status",
        description: "Show Docker Compose review-server status.",
        action: Action::Task(Task::Command("Review Server Status", &["server", "status"])),
    },
    Item {
        label: "Stop",
        description: "Stop the Docker Compose review server.",
        action: Action::Task(Task::Command("Stop Review Server", &["server", "stop"])),
    },
    Item {
        label: "Back",
        description: "Return to Net-Audits.",
        action: Action::Back,
    },
];

const AUDIT_MESH_ITEMS: &[Item] = &[
    Item {
        label: "Initialize Identity",
        description: "Create or display this device's mesh identity.",
        action: Action::Task(Task::Command("Initialize Mesh", &["mesh", "init"])),
    },
    Item {
        label: "Status",
        description: "Show identity, peers, and staged evidence.",
        action: Action::Task(Task::Command("Mesh Status", &["mesh", "status"])),
    },
    Item {
        label: "Synchronize Peers",
        description: "Synchronize evidence with remembered peers.",
        action: Action::Task(Task::Command("Mesh Synchronization", &["mesh", "sync"])),
    },
    Item {
        label: "Disable Autostart",
        description: "Disable the per-user mesh service.",
        action: Action::Task(Task::Command("Disable Mesh", &["mesh", "disable"])),
    },
    Item {
        label: "Back",
        description: "Return to Net-Audits.",
        action: Action::Back,
    },
];

const AUDIT_JOB_ITEMS: &[Item] = &[
    Item {
        label: "Daemon Ping",
        description: "Check whether the durable scan service is reachable.",
        action: Action::Task(Task::Command("Daemon Ping", &["daemon", "ping"])),
    },
    Item {
        label: "Diagnostics",
        description: "Inspect daemon, power, inhibitor, and network state.",
        action: Action::Task(Task::Command(
            "Daemon Diagnostics",
            &["daemon", "diagnostics"],
        )),
    },
    Item {
        label: "List Jobs",
        description: "List durable background audit jobs.",
        action: Action::Task(Task::Command("Background Jobs", &["daemon", "list"])),
    },
    Item {
        label: "Back",
        description: "Return to Net-Audits.",
        action: Action::Back,
    },
];

const AUDIT_REPORT_ITEMS: &[Item] = &[
    Item {
        label: "Zenmap Legacy-Verbose XML",
        description: "Copy all scan XML with captured verbose Nmap output embedded.",
        action: Action::Task(Task::Command(
            "Legacy-Verbose XML Export",
            &["reports", "legacy-verbose"],
        )),
    },
    Item {
        label: "Back",
        description: "Return to Net-Audits.",
        action: Action::Back,
    },
];

const ABOUT_ITEMS: &[Item] = &[
    Item {
        label: "NetSecOps Information",
        description: "Show the project purpose and safety boundary.",
        action: Action::Task(Task::Info(
            "NetSecOps is an open-source Rust operations suite for network diagnostics, endpoint tooling, and explicitly authorized defensive audits.\n\nAudit output is evidence, not certification.",
        )),
    },
    Item { label: "Back", description: "Return to the main menu.", action: Action::Back },
];

const ROOT_ITEMS: &[Item] = &[
    Item {
        label: "Devices",
        description: "Printers, Windows field devices, and device-specific operations.",
        action: Action::Submenu("Devices", DEVICE_ITEMS),
    },
    Item {
        label: "Network Diagnostics",
        description: "Day-to-day connectivity, interfaces, and route tracing.",
        action: Action::Submenu("Network Diagnostics", NETWORK_ITEMS),
    },
    Item {
        label: "Net-Audits",
        description: "Nested authorized scanner, evidence, mesh, and durable-job workflows.",
        action: Action::Submenu("Net-Audits", AUDIT_ITEMS),
    },
    Item {
        label: "About",
        description: "Project information and safety boundaries.",
        action: Action::Submenu("About", ABOUT_ITEMS),
    },
    Item {
        label: "Exit",
        description: "Close NetSecOps.",
        action: Action::Exit,
    },
];

struct Menu {
    title: &'static str,
    items: &'static [Item],
    selected: usize,
}

struct TaskSession {
    title: String,
    output: String,
    focused: bool,
    child: Option<Box<dyn Child + Send + Sync>>,
    writer: Box<dyn Write + Send>,
    receiver: mpsc::Receiver<Vec<u8>>,
    parser: vt100::Parser,
    exit_status: Option<String>,
    safe_finish_owned: bool,
}

impl TaskSession {
    fn spawn_self_test(rows: u16, cols: u16) -> Result<Self> {
        Self::spawn("Self-Test", &["self-test"], rows, cols)
    }

    fn spawn(title: &str, args: &[&str], rows: u16, cols: u16) -> Result<Self> {
        let pty = native_pty_system();
        let pair = pty.openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })?;
        let executable = std::env::current_exe()?;
        let mut command = CommandBuilder::new(executable);
        command.args(args);
        let child = pair.slave.spawn_command(command)?;
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut buffer = [0_u8; 4096];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        if sender.send(buffer[..count].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(format!("\n[output error] {error}\n").into_bytes());
                        break;
                    }
                }
            }
        });
        Ok(Self {
            title: title.into(),
            output: format!("Starting {title}…\n"),
            focused: true,
            child: Some(child),
            writer,
            receiver,
            parser: vt100::Parser::new(rows, cols, 0),
            exit_status: None,
            safe_finish_owned: args.first() == Some(&"war-driving"),
        })
    }

    fn refresh(&mut self) {
        while let Ok(bytes) = self.receiver.try_recv() {
            self.parser.process(&bytes);
            self.output = self.parser.screen().contents();
        }
        if self.exit_status.is_none() {
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        self.exit_status = Some(if status.success() {
                            "completed successfully".into()
                        } else {
                            format!("finished with {status}")
                        });
                        self.child = None;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        self.exit_status = Some(format!("status error: {error}"));
                        self.child = None;
                    }
                }
            }
        }
    }

    fn status(&self) -> &str {
        self.exit_status.as_deref().unwrap_or("running")
    }

    fn send_key(&mut self, key: crossterm::event::KeyEvent) {
        let bytes: &[u8] = match key.code {
            KeyCode::Enter => b"\n",
            KeyCode::Backspace => b"\x7f",
            KeyCode::Up => b"\x1b[A",
            KeyCode::Down => b"\x1b[B",
            KeyCode::Right => b"\x1b[C",
            KeyCode::Left => b"\x1b[D",
            KeyCode::Esc => b"\x1b",
            KeyCode::Tab => b"\t",
            KeyCode::Char(character) => {
                let mut encoded = [0_u8; 4];
                let text = character.encode_utf8(&mut encoded);
                let _ = self.writer.write_all(text.as_bytes());
                let _ = self.writer.flush();
                return;
            }
            _ => return,
        };
        let _ = self.writer.write_all(bytes);
        let _ = self.writer.flush();
    }

    fn close(mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub async fn run(_retries: u8) -> Result<()> {
    let mut terminal = start_terminal()?;
    let mut stack = vec![Menu {
        title: "Main Menu",
        items: ROOT_ITEMS,
        selected: 0,
    }];
    let mut output = String::from(
        "NetSecOps is ready.\n\nDevices and Network Diagnostics are the primary operations areas. \
Net-Audits is a nested tool.\n\n↑/↓ navigate  •  Enter select  •  Esc/Backspace back  •  q quit",
    );
    let mut custom_target: Option<String> = None;
    let mut task_session: Option<TaskSession> = None;

    let result = async {
        loop {
            if let Some(session) = task_session.as_mut() {
                session.refresh();
            }
            terminal.draw(|frame| {
                draw(
                    frame,
                    &stack,
                    &output,
                    custom_target.as_deref(),
                    task_session.as_ref(),
                )
            })?;
            if !event::poll(Duration::from_millis(100))? {
                continue;
            }
            let Event::Key(key) = event::read()? else {
                continue;
            };
            if key.kind != KeyEventKind::Press {
                continue;
            }

            if task_session.as_ref().is_some_and(|session| session.focused) {
                let detach = matches!(key.code, KeyCode::Char('x'))
                    && key.modifiers.contains(KeyModifiers::CONTROL)
                    && key.modifiers.contains(KeyModifiers::ALT);
                if detach {
                    if let Some(session) = task_session.as_mut() {
                        session.focused = false;
                    }
                } else if matches!(key.code, KeyCode::Char('q'))
                    && !task_session
                        .as_ref()
                        .is_some_and(|session| session.safe_finish_owned)
                {
                    if let Some(session) = task_session.take() {
                        session.close();
                    }
                    output = "Task session closed. NetSecOps remains active.".into();
                } else if let Some(session) = task_session.as_mut() {
                    session.send_key(key);
                }
                continue;
            }

            if let Some(buffer) = custom_target.as_mut() {
                match key.code {
                    KeyCode::Esc => custom_target = None,
                    KeyCode::Backspace => {
                        buffer.pop();
                    }
                    KeyCode::Enter => {
                        let target = buffer.trim().to_string();
                        custom_target = None;
                        output = if target.is_empty() {
                            "Enter a hostname or IP address.".into()
                        } else {
                            super::traceroute::traceroute(&target).await?
                        };
                    }
                    KeyCode::Char(character) => buffer.push(character),
                    _ => {}
                }
                continue;
            }

            match key.code {
                KeyCode::Char('q') => {
                    if let Some(session) = task_session.as_mut().filter(|session| {
                        session.safe_finish_owned && session.exit_status.is_none()
                    }) {
                        session.focused = true;
                        output = "A wireless scan is still running. Press q in the focused scan pane to request its safe finish-and-restore path, or Ctrl+Alt+X to detach and continue using NetSecOps.".into();
                    } else {
                        break;
                    }
                }
                KeyCode::Up => {
                    let menu = stack.last_mut().expect("root menu");
                    menu.selected = if menu.selected == 0 {
                        menu.items.len() - 1
                    } else {
                        menu.selected - 1
                    };
                }
                KeyCode::Down => {
                    let menu = stack.last_mut().expect("root menu");
                    menu.selected = (menu.selected + 1) % menu.items.len();
                }
                KeyCode::Backspace | KeyCode::Esc => {
                    if stack.len() > 1 {
                        stack.pop();
                    } else {
                        break;
                    }
                }
                KeyCode::Enter => {
                    let menu = stack.last().expect("root menu");
                    let item = menu.items[menu.selected];
                    match item.action {
                        Action::Submenu(title, items) => stack.push(Menu {
                            title,
                            items,
                            selected: 0,
                        }),
                        Action::Back => {
                            if stack.len() > 1 {
                                stack.pop();
                            }
                        }
                        Action::Exit => break,
                        Action::Task(task) => {
                            output = "Running…".into();
                            terminal.draw(|frame| {
                                draw(frame, &stack, &output, None, task_session.as_ref())
                            })?;
                            match task {
                                Task::Command(title, args) => {
                                    if let Some(session) = task_session.as_mut().filter(|session| {
                                        session.safe_finish_owned
                                            && session.exit_status.is_none()
                                    }) {
                                        session.focused = true;
                                        output = if title == "Active War-Driving Scan" {
                                            "Reattached the active wireless scan workspace."
                                                .into()
                                        } else {
                                            "A wireless scan owns the Output workspace. Finish it safely or wait for timed completion before starting another task."
                                                .into()
                                        };
                                        continue;
                                    }
                                    if let Some(session) = task_session.take() {
                                        session.close();
                                    }
                                    let (rows, cols) = task_pane_size(terminal.size()?);
                                    task_session =
                                        Some(TaskSession::spawn(title, args, rows, cols)?);
                                }
                                Task::Connectivity => {
                                    output = super::diagnostics::connectivity_summary().await?
                                }
                                Task::Interfaces => {
                                    output = super::diagnostics::list_interfaces().await?
                                }
                                Task::Printers => output = super::printers::list_printers().await?,
                                Task::Trace(target) => {
                                    output = super::traceroute::traceroute(target).await?
                                }
                                Task::CustomTrace => custom_target = Some(String::new()),
                                Task::ImprivataState => {
                                    output = super::imprivata::imprivata_state().await?
                                }
                                Task::ImprivataSync => {
                                    output = super::imprivata::imprivata_sync_update().await?
                                }
                                Task::SelfTest => {
                                    if let Some(session) = task_session.as_mut() {
                                        session.focused = true;
                                    } else {
                                        let (rows, cols) = task_pane_size(terminal.size()?);
                                        task_session =
                                            Some(TaskSession::spawn_self_test(rows, cols)?);
                                    }
                                }
                                Task::Info(message) => output = message.into(),
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Some(session) = task_session.take() {
        session.close();
    }
    stop_terminal(&mut terminal)?;
    result
}

fn start_terminal() -> Result<Terminal<CrosstermBackend<io::Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    terminal.clear()?;
    Ok(terminal)
}

fn stop_terminal(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn draw(
    frame: &mut Frame,
    stack: &[Menu],
    output: &str,
    custom_target: Option<&str>,
    task_session: Option<&TaskSession>,
) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(frame.area());
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(outer[1]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                " NETSECOPS ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  Open-source network and endpoint operations suite"),
        ]))
        .block(Block::default().borders(Borders::ALL)),
        outer[0],
    );

    let menu = stack.last().expect("root menu");
    let items = menu
        .items
        .iter()
        .map(|item| {
            ListItem::new(vec![
                Line::from(item.label),
                Line::styled(item.description, Style::default().fg(Color::DarkGray)),
            ])
        })
        .collect::<Vec<_>>();
    let mut state = ListState::default().with_selected(Some(menu.selected));
    let breadcrumb = stack
        .iter()
        .map(|entry| entry.title)
        .collect::<Vec<_>>()
        .join(" › ");
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(breadcrumb))
        .highlight_symbol("➤ ")
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, body[0], &mut state);
    if let Some(session) = task_session {
        let border_style = if session.focused {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::Cyan)
        };
        let focus = if session.focused {
            "FOCUSED"
        } else {
            "DETACHED"
        };
        let visible_lines = body[1].height.saturating_sub(2) as usize;
        let scroll = session
            .output
            .lines()
            .count()
            .saturating_sub(visible_lines)
            .min(u16::MAX as usize) as u16;
        frame.render_widget(
            Paragraph::new(session.output.as_str())
                .wrap(Wrap { trim: false })
                .scroll((scroll, 0))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(border_style)
                        .title(format!(
                            "{} — {} — {}",
                            session.title,
                            session.status(),
                            focus
                        ))
                        .title_bottom(if session.safe_finish_owned {
                            " Ctrl+Alt+X detach • q finish active capture safely "
                        } else {
                            " Ctrl+Alt+X detach • q stop/close "
                        }),
                ),
            body[1],
        );
    } else {
        frame.render_widget(
            Paragraph::new(output)
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL).title("Output")),
            body[1],
        );
    }
    frame.render_widget(
        Paragraph::new(" ↑/↓ Navigate   Enter Select   Esc/Backspace Back   q Quit ")
            .style(Style::default().fg(Color::DarkGray)),
        outer[2],
    );

    if let Some(target) = custom_target {
        let area = centered_rect(70, 30, frame.area());
        frame.render_widget(Clear, area);
        frame.render_widget(
            Paragraph::new(format!(
                "Enter an authorized hostname or IP address.\n\nTarget:\n{target}\n\nEnter: run  •  Esc: cancel"
            ))
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title("Custom Traceroute")),
            area,
        );
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn task_pane_size(area: Size) -> (u16, u16) {
    let rows = area.height.saturating_sub(7).max(6);
    let cols = area
        .width
        .saturating_mul(60)
        .saturating_div(100)
        .saturating_sub(2)
        .max(24);
    (rows, cols)
}
