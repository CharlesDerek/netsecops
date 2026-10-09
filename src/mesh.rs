use std::{
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use axum::{
    body::Body,
    extract::{Path as AxumPath, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use clap::{Args, Subcommand};
use dialoguer::{theme::ColorfulTheme, Confirm, Select};
use hmac::{Hmac, Mac};
use rand::{distributions::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    sync::Mutex,
    time::{sleep, Duration},
};

use crate::workflow;

const MESH_PORT: u16 = 8788;

#[derive(Subcommand)]
pub enum MeshCommand {
    /// Create this laptop's persistent mesh identity.
    Init,
    /// Run the authenticated mesh service and automatic sync loop.
    Run(RunArgs),
    /// Synchronize all remembered peers once.
    Sync,
    /// Show identity, peers, and staged evidence.
    Status,
    /// Forget a peer by its ID or exact name.
    Forget { peer: String },
    /// Enable automatic Mesh Mode startup for this user.
    Enable(RunArgs),
    /// Disable automatic Mesh Mode startup for this user.
    Disable,
    /// Remove a peer ID from the automatic-enrollment denylist.
    Allow { peer_id: String },
}

#[derive(Args)]
pub struct RunArgs {
    /// Explicit address belonging to the operator-selected interface.
    #[arg(long)]
    bind: IpAddr,
    #[arg(long, default_value_t = MESH_PORT)]
    port: u16,
}

#[derive(Clone, Serialize, Deserialize)]
struct Peer {
    id: String,
    name: String,
    url: String,
    inbound_token: String,
    outbound_token: String,
    #[serde(default)]
    certificate_pem: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Config {
    id: String,
    name: String,
    peers: Vec<Peer>,
    #[serde(default)]
    certificate_pem: String,
    #[serde(default)]
    private_key_pem: String,
    #[serde(default)]
    advertised_url: String,
    #[serde(default)]
    build_fingerprint: String,
    #[serde(default)]
    denied_peer_ids: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct AutoPairRequest {
    id: String,
    name: String,
    callback: String,
    certificate_pem: String,
    build_fingerprint: String,
    inbound_token: String,
}

#[derive(Serialize, Deserialize)]
struct AutoPairResponse {
    id: String,
    name: String,
    certificate_pem: String,
    inbound_token: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Evidence {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Discovery {
    id: String,
    name: String,
    url: String,
    signatures: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    build_fingerprint: String,
}

#[derive(Clone)]
struct MeshState {
    config: Arc<Mutex<Config>>,
}

pub async fn command(command: MeshCommand) -> Result<()> {
    match command {
        MeshCommand::Init => {
            let config = load_or_init().await?;
            println!("[ok] Mesh identity: {} ({})", config.name, config.id);
            Ok(())
        }
        MeshCommand::Run(args) => run(args).await,
        MeshCommand::Sync => sync_all().await,
        MeshCommand::Status => status().await,
        MeshCommand::Forget { peer } => forget(&peer).await,
        MeshCommand::Enable(args) => enable_service(args).await,
        MeshCommand::Disable => disable_service().await,
        MeshCommand::Allow { peer_id } => allow_peer(&peer_id).await,
    }
}

pub async fn interactive() -> Result<()> {
    let theme = ColorfulTheme::default();
    loop {
        let action = Select::with_theme(&theme)
            .with_prompt("Mesh mode")
            .items(&[
                "Initialize/show identity",
                "Enable automatic same-build mesh",
                "Sync now",
                "Status",
                "Forget a peer",
                "Run mesh service in foreground (advanced)",
                "Disable automatic startup",
                "Back",
            ])
            .default(0)
            .interact()?;
        match action {
            0 => command(MeshCommand::Init).await?,
            1 => {
                let addresses = interface_addresses().await?;
                if addresses.is_empty() {
                    bail!("no connected non-loopback IPv4 interface was detected")
                }
                let selected = Select::with_theme(&theme)
                    .with_prompt("Interface address for Mesh Mode")
                    .items(&addresses)
                    .default(0)
                    .interact()?;
                enable_service(RunArgs {
                    bind: addresses[selected].parse()?,
                    port: MESH_PORT,
                })
                .await?;
                println!("Matching NetSecOps scanners will enroll and synchronize automatically.");
            }
            2 => sync_all().await?,
            3 => status().await?,
            4 => {
                let config = load_or_init().await?;
                if config.peers.is_empty() {
                    println!("No remembered peers.");
                    continue;
                }
                let labels = config
                    .peers
                    .iter()
                    .map(|peer| format!("{} ({})", peer.name, peer.id))
                    .collect::<Vec<_>>();
                let selected = Select::with_theme(&theme)
                    .with_prompt("Peer to forget")
                    .items(&labels)
                    .interact()?;
                if Confirm::with_theme(&theme)
                    .with_prompt("Forget this peer and revoke its stored credentials?")
                    .default(false)
                    .interact()?
                {
                    forget(&config.peers[selected].id).await?;
                }
            }
            5 => {
                let addresses = interface_addresses().await?;
                if addresses.is_empty() {
                    bail!("no connected non-loopback IPv4 interface was detected")
                }
                let selected = Select::with_theme(&theme)
                    .with_prompt("Interface address for automatic Mesh Mode")
                    .items(&addresses)
                    .default(0)
                    .interact()?;
                run(RunArgs {
                    bind: addresses[selected].parse()?,
                    port: MESH_PORT,
                })
                .await?;
            }
            6 => disable_service().await?,
            _ => return Ok(()),
        }
    }
}

pub async fn quick_connect() -> Result<()> {
    let theme = ColorfulTheme::default();
    let addresses = interface_addresses().await?;
    if addresses.is_empty() {
        bail!("no connected non-loopback IPv4 interface was detected")
    }
    let selected = Select::with_theme(&theme)
        .with_prompt("Connected interface address for this laptop")
        .items(&addresses)
        .default(0)
        .interact()?;
    let bind: IpAddr = addresses[selected].parse()?;
    enable_service(RunArgs {
        bind,
        port: MESH_PORT,
    })
    .await?;
    println!(
        "Automatic encrypted mesh is active.\n\
         Any NetSecOps scanner running this identical build on the selected network will be enrolled.\n\
         Waiting briefly for nearby scanners..."
    );
    sleep(Duration::from_secs(5)).await;
    sync_all().await?;
    status().await?;
    Ok(())
}

async fn interface_addresses() -> Result<Vec<String>> {
    let output = tokio::process::Command::new("ip")
        .args(["-o", "-4", "addr", "show", "up", "scope", "global"])
        .output()
        .await
        .context("run `ip`; install iproute2")?;
    if !output.status.success() {
        bail!("could not enumerate connected interfaces")
    }
    let mut addresses = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let inet = fields.iter().position(|field| *field == "inet")?;
            fields.get(inet + 1)?.split('/').next().map(str::to_string)
        })
        .collect::<Vec<_>>();
    addresses.sort();
    addresses.dedup();
    Ok(addresses)
}

async fn run(args: RunArgs) -> Result<()> {
    if args.bind.is_loopback() || args.bind.is_unspecified() {
        bail!("mesh --bind must be the explicit IPv4/IPv6 address of the selected interface")
    }
    let mut config = load_or_init().await?;
    refresh_build_fingerprint(&mut config).await?;
    config.advertised_url = format!("https://{}:{}", args.bind, args.port);
    save_config(&config).await?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        config.certificate_pem.as_bytes().to_vec(),
        config.private_key_pem.as_bytes().to_vec(),
    )
    .await?;
    let state = MeshState {
        config: Arc::new(Mutex::new(config)),
    };
    let app = Router::new()
        .route("/mesh/auto-pair", post(accept_auto_pair))
        .route("/mesh/manifest", get(manifest))
        .route("/mesh/file/*path", get(file))
        .with_state(state.clone());
    let address = SocketAddr::new(args.bind, args.port);
    println!(
        "Mesh service listening on https://{}:{}",
        args.bind, args.port
    );
    tokio::spawn(discovery_loop(args.bind, args.port));
    tokio::spawn(async move {
        loop {
            if let Err(error) = sync_all().await {
                eprintln!("[mesh] automatic sync: {error:#}");
            }
            sleep(Duration::from_secs(5)).await;
        }
    });
    axum_server::bind_rustls(address, tls)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

async fn discovery_loop(bind: IpAddr, port: u16) {
    let discovery_port = port.saturating_add(1);
    let socket = match tokio::net::UdpSocket::bind(SocketAddr::new(
        "0.0.0.0".parse().expect("IPv4 unspecified"),
        discovery_port,
    ))
    .await
    {
        Ok(socket) => socket,
        Err(error) => {
            eprintln!("[mesh] discovery unavailable on UDP {discovery_port}: {error}");
            return;
        }
    };
    if let Err(error) = socket.set_broadcast(true) {
        eprintln!("[mesh] could not enable discovery broadcast: {error}");
        return;
    }
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    let mut buffer = vec![0_u8; 65_507];
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Ok(config) = load_or_init().await {
                    let url = format!("https://{bind}:{port}");
                    let payload = format!("{}|{}|{}", config.id, config.name, url);
                    let signatures = config.peers.iter().map(|peer| {
                        (peer.id.clone(), sign(&peer.outbound_token, payload.as_bytes()))
                    }).collect();
                    let message = Discovery {
                        id: config.id,
                        name: config.name,
                        url,
                        signatures,
                        build_fingerprint: config.build_fingerprint,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&message) {
                        let target = SocketAddr::new(
                            "255.255.255.255".parse().expect("IPv4 broadcast"),
                            discovery_port,
                        );
                        let _ = socket.send_to(&bytes, target).await;
                    }
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let Ok((length, _)) = received else { continue };
                let Ok(message) = serde_json::from_slice::<Discovery>(&buffer[..length]) else { continue };
                let Ok(mut config) = load_or_init().await else { continue };
                if message.id == config.id { continue; }
                if should_initiate_auto_enrollment(&config, &message) {
                    match auto_pair_discovered(&message).await {
                        Ok(()) => {
                            println!("[mesh] automatically enrolled {}", message.name);
                        }
                        Err(error) => eprintln!("[mesh] automatic enrollment: {error:#}"),
                    }
                    continue;
                }
                let payload = format!("{}|{}|{}", message.id, message.name, message.url);
                let Some(peer) = config.peers.iter_mut().find(|peer| peer.id == message.id) else { continue };
                let Some(signature) = message.signatures.get(&config.id) else { continue };
                if !verify(&peer.inbound_token, payload.as_bytes(), signature) { continue; }
                if peer.url != message.url {
                    peer.url = normalize_url(&message.url);
                    if save_config(&config).await.is_ok() {
                        let _ = append_audit(&format!("rediscovered authenticated peer {} at {}", message.id, message.url)).await;
                    }
                }
            }
        }
    }
}

fn should_initiate_auto_enrollment(config: &Config, discovery: &Discovery) -> bool {
    !config.peers.iter().any(|peer| peer.id == discovery.id)
        && !config.denied_peer_ids.contains(&discovery.id)
        && !config.build_fingerprint.is_empty()
        && config.build_fingerprint == discovery.build_fingerprint
        && config.id < discovery.id
}

fn sign(key: &str, message: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key");
    mac.update(message);
    hex::encode(mac.finalize().into_bytes())
}

fn device_certificate(id: &str) -> Result<(String, String)> {
    let certified = rcgen::generate_simple_self_signed(vec![
        format!("{id}.netsecops-mesh"),
        "localhost".to_string(),
    ])?;
    Ok((certified.cert.pem(), certified.key_pair.serialize_pem()))
}

fn peer_client(peer: &Peer) -> Result<reqwest::Client> {
    if peer.certificate_pem.is_empty() {
        bail!(
            "peer {} predates TLS support; forget it and allow automatic re-enrollment",
            peer.name
        )
    }
    let certificate = reqwest::Certificate::from_pem(peer.certificate_pem.as_bytes())?;
    Ok(reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(certificate)
        .danger_accept_invalid_hostnames(true)
        .build()?)
}

fn verify(key: &str, message: &[u8], signature: &str) -> bool {
    let Ok(signature) = hex::decode(signature) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key");
    mac.update(message);
    mac.verify_slice(&signature).is_ok()
}

async fn auto_pair_discovered(discovery: &Discovery) -> Result<()> {
    let mut config = load_or_init().await?;
    if config.peers.iter().any(|peer| peer.id == discovery.id) {
        return Ok(());
    }
    if config.build_fingerprint != discovery.build_fingerprint {
        bail!("build fingerprint does not match")
    }
    if config.advertised_url.is_empty() {
        bail!("local mesh address is not ready")
    }
    let inbound = random_string(48);
    let request = AutoPairRequest {
        id: config.id.clone(),
        name: config.name.clone(),
        callback: config.advertised_url.clone(),
        certificate_pem: config.certificate_pem.clone(),
        build_fingerprint: config.build_fingerprint.clone(),
        inbound_token: inbound.clone(),
    };
    let response = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()?
        .post(format!("{}/mesh/auto-pair", normalize_url(&discovery.url)))
        .json(&request)
        .send()
        .await?
        .error_for_status()?
        .json::<AutoPairResponse>()
        .await?;
    if response.id != discovery.id {
        bail!("discovered device identity changed during enrollment")
    }
    upsert_peer(
        &mut config,
        Peer {
            id: response.id,
            name: response.name,
            url: normalize_url(&discovery.url),
            inbound_token: inbound,
            outbound_token: response.inbound_token,
            certificate_pem: response.certificate_pem,
        },
    );
    save_config(&config).await?;
    append_audit(&format!(
        "automatically enrolled same-build peer {} at {}",
        discovery.id, discovery.url
    ))
    .await?;
    Ok(())
}

async fn accept_auto_pair(
    State(state): State<MeshState>,
    Json(request): Json<AutoPairRequest>,
) -> std::result::Result<Json<AutoPairResponse>, StatusCode> {
    let mut config = state.config.lock().await;
    if let Ok(latest) = load_or_init().await {
        *config = latest;
    }
    if request.build_fingerprint.is_empty()
        || request.build_fingerprint != config.build_fingerprint
        || request.id == config.id
        || config.denied_peer_ids.contains(&request.id)
        || request.certificate_pem.is_empty()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let inbound = random_string(48);
    upsert_peer(
        &mut config,
        Peer {
            id: request.id,
            name: request.name,
            url: normalize_url(&request.callback),
            inbound_token: inbound.clone(),
            outbound_token: request.inbound_token,
            certificate_pem: request.certificate_pem,
        },
    );
    save_config(&config)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(AutoPairResponse {
        id: config.id.clone(),
        name: config.name.clone(),
        certificate_pem: config.certificate_pem.clone(),
        inbound_token: inbound,
    }))
}

async fn manifest(
    State(state): State<MeshState>,
    headers: HeaderMap,
) -> std::result::Result<Json<Vec<Evidence>>, StatusCode> {
    authorize(&state, &headers).await?;
    evidence_manifest(&workflow::data_root())
        .await
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn file(
    State(state): State<MeshState>,
    headers: HeaderMap,
    AxumPath(path): AxumPath<String>,
) -> std::result::Result<Response, StatusCode> {
    authorize(&state, &headers).await?;
    let relative = safe_relative(&path).ok_or(StatusCode::BAD_REQUEST)?;
    let bytes = tokio::fs::read(workflow::data_root().join(relative))
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(bytes))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn authorize(_state: &MeshState, headers: &HeaderMap) -> std::result::Result<(), StatusCode> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let config = load_or_init()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if config.peers.iter().any(|peer| peer.inbound_token == token) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn sync_all() -> Result<()> {
    let config = load_or_init().await?;
    for peer in &config.peers {
        if let Err(error) = sync_peer(peer).await {
            eprintln!("[mesh] {}: {error:#}", peer.name);
        }
    }
    let promoted = reconcile_best_three().await?;
    if promoted > 0 {
        append_audit(&format!(
            "promoted {promoted} location/direction set(s) using deterministic best-three ranking"
        ))
        .await?;
    }
    Ok(())
}

async fn reconcile_best_three() -> Result<usize> {
    let root = workflow::data_root();
    tokio::task::spawn_blocking(move || {
        #[derive(Clone)]
        struct Candidate {
            location: String,
            direction: String,
            json: serde_json::Value,
            base: PathBuf,
            valid_files: u8,
            bytes: u64,
            finished: String,
            digest: String,
        }
        fn collect(dir: &Path, output: &mut Vec<PathBuf>) -> Result<()> {
            if !dir.exists() {
                return Ok(());
            }
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    collect(&path, output)?;
                } else if path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .is_some_and(|name| name.starts_with("scan-") && name.ends_with(".json"))
                {
                    output.push(path);
                }
            }
            Ok(())
        }
        let mut paths = Vec::new();
        collect(&root, &mut paths)?;
        let mut candidates = Vec::new();
        for path in paths {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                continue;
            };
            if json.get("success").and_then(|v| v.as_bool()) != Some(true) {
                continue;
            }
            let Some(location) = json.get("location").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(direction) = json.get("direction").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(base_name) = json
                .get("output_base")
                .and_then(|v| v.as_str())
                .and_then(|v| Path::new(v).file_name())
            else {
                continue;
            };
            let base = path.parent().unwrap_or(&root).join(base_name);
            let mut valid_files = 0;
            let mut total = 0;
            let mut hasher = Sha256::new();
            for extension in ["nmap", "gnmap", "xml"] {
                let evidence = base.with_extension(extension);
                if let Ok(data) = std::fs::read(evidence) {
                    if !data.is_empty() {
                        valid_files += 1;
                        total += data.len() as u64;
                        hasher.update(&data);
                    }
                }
            }
            if valid_files != 3 {
                continue;
            }
            candidates.push(Candidate {
                location: location.to_string(),
                direction: direction.to_string(),
                json,
                base,
                valid_files,
                bytes: total,
                finished: serde_json::from_slice::<serde_json::Value>(&bytes)?
                    .get("finished_at")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                digest: hex::encode(hasher.finalize()),
            });
        }
        let mut groups = std::collections::BTreeMap::<(String, String), Vec<Candidate>>::new();
        for candidate in candidates {
            groups
                .entry((candidate.location.clone(), candidate.direction.clone()))
                .or_default()
                .push(candidate);
        }
        let mut promoted = 0;
        for ((location, direction), mut group) in groups {
            group.sort_by(|a, b| {
                b.valid_files
                    .cmp(&a.valid_files)
                    .then_with(|| b.bytes.cmp(&a.bytes))
                    .then_with(|| b.finished.cmp(&a.finished))
                    .then_with(|| a.digest.cmp(&b.digest))
            });
            group.dedup_by(|a, b| a.digest == b.digest);
            let destination = root.join(&location).join(&direction);
            std::fs::create_dir_all(&destination)?;
            for (index, candidate) in group.into_iter().take(3).enumerate() {
                let number = index + 1;
                let base_name = format!("mesh-{}-scan{}", &candidate.digest[..12], number);
                let output_base = destination.join(&base_name);
                for extension in ["nmap", "gnmap", "xml"] {
                    std::fs::copy(
                        candidate.base.with_extension(extension),
                        output_base.with_extension(extension),
                    )?;
                }
                let mut json = candidate.json;
                json["scan_number"] = serde_json::json!(number);
                json["output_base"] = serde_json::json!(output_base.to_string_lossy().to_string());
                let final_path = destination.join(format!("scan-{number}.json"));
                let temporary = final_path.with_extension("json.mesh-part");
                std::fs::write(&temporary, serde_json::to_vec_pretty(&json)?)?;
                std::fs::rename(temporary, final_path)?;
            }
            if std::fs::read_dir(&destination)?
                .filter_map(|entry| entry.ok())
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("scan-") && name.ends_with(".json"))
                })
                .count()
                >= 3
            {
                std::fs::write(destination.join("COMPLETE"), format!("mesh {}\n", now()))?;
            }
            promoted += 1;
        }
        Ok(promoted)
    })
    .await?
}

async fn sync_peer(peer: &Peer) -> Result<()> {
    let client = peer_client(peer)?;
    let manifest = client
        .get(format!("{}/mesh/manifest", peer.url))
        .bearer_auth(&peer.outbound_token)
        .send()
        .await?
        .error_for_status()?
        .json::<Vec<Evidence>>()
        .await?;
    let stage = workflow::data_root().join(".mesh-incoming").join(&peer.id);
    let mut received = 0;
    for evidence in manifest {
        let relative = safe_relative(&evidence.path).context("unsafe peer manifest path")?;
        let destination = stage.join(&relative);
        if file_matches(&destination, &evidence.sha256).await {
            continue;
        }
        let bytes = client
            .get(format!("{}/mesh/file/{}", peer.url, evidence.path))
            .bearer_auth(&peer.outbound_token)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        if bytes.len() as u64 != evidence.bytes || sha256(&bytes) != evidence.sha256 {
            bail!("checksum mismatch for {}", evidence.path)
        }
        if let Some(parent) = destination.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let temporary = destination.with_extension("mesh-part");
        tokio::fs::write(&temporary, &bytes).await?;
        tokio::fs::rename(temporary, destination).await?;
        received += 1;
    }
    if received > 0 {
        append_audit(&format!(
            "received {received} verified file(s) from {} ({})",
            peer.name, peer.id
        ))
        .await?;
    }
    Ok(())
}

async fn evidence_manifest(root: &Path) -> Result<Vec<Evidence>> {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        fn visit(root: &Path, dir: &Path, output: &mut Vec<Evidence>) -> Result<()> {
            if !dir.exists() {
                return Ok(());
            }
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().and_then(|v| v.to_str()) != Some(".mesh-incoming") {
                        visit(root, &path, output)?;
                    }
                } else if matches!(
                    path.extension().and_then(|v| v.to_str()),
                    Some("json" | "nmap" | "gnmap" | "xml")
                ) {
                    let bytes = std::fs::read(&path)?;
                    output.push(Evidence {
                        path: path
                            .strip_prefix(root)?
                            .to_string_lossy()
                            .replace('\\', "/"),
                        bytes: bytes.len() as u64,
                        sha256: sha256(&bytes),
                    });
                }
            }
            Ok(())
        }
        let mut output = Vec::new();
        visit(&root, &root, &mut output)?;
        output.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(output)
    })
    .await?
}

async fn file_matches(path: &Path, expected: &str) -> bool {
    tokio::fs::read(path)
        .await
        .map(|bytes| sha256(&bytes) == expected)
        .unwrap_or(false)
}

fn safe_relative(value: &str) -> Option<PathBuf> {
    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        None
    } else {
        Some(path.to_path_buf())
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

async fn status() -> Result<()> {
    let config = load_or_init().await?;
    println!(
        "Device: {} ({})\nBuild fingerprint: {}\nTrust mode: automatic same-build enrollment\nRemembered peers: {}",
        config.name,
        config.id,
        config
            .build_fingerprint
            .get(..16)
            .unwrap_or(&config.build_fingerprint),
        config.peers.len()
    );
    for peer in &config.peers {
        let health = match peer_client(peer)?
            .get(format!("{}/mesh/manifest", peer.url))
            .bearer_auth(&peer.outbound_token)
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => "reachable/authenticated",
            Ok(response) if response.status() == StatusCode::UNAUTHORIZED => {
                "reachable/credential rejected"
            }
            _ => "offline",
        };
        println!("- {} ({}) {} [{health}]", peer.name, peer.id, peer.url);
    }
    if !config.denied_peer_ids.is_empty() {
        println!("Denied peer IDs: {}", config.denied_peer_ids.join(", "));
    }
    println!("Peer evidence is checksum-verified under {}/.mesh-incoming and is not promoted until merge validation.", workflow::data_root().display());
    Ok(())
}

async fn forget(value: &str) -> Result<()> {
    let mut config = load_or_init().await?;
    let before = config.peers.len();
    let denied = config
        .peers
        .iter()
        .filter(|peer| peer.id == value || peer.name == value)
        .map(|peer| peer.id.clone())
        .collect::<Vec<_>>();
    config
        .peers
        .retain(|peer| peer.id != value && peer.name != value);
    if config.peers.len() == before {
        bail!("no peer matched {value}")
    }
    for id in denied {
        if !config.denied_peer_ids.contains(&id) {
            config.denied_peer_ids.push(id);
        }
    }
    save_config(&config).await?;
    append_audit(&format!(
        "forgot peer {value} and revoked its local credentials"
    ))
    .await?;
    println!("[ok] Forgot peer {value}.");
    Ok(())
}

async fn allow_peer(peer_id: &str) -> Result<()> {
    let mut config = load_or_init().await?;
    let before = config.denied_peer_ids.len();
    config.denied_peer_ids.retain(|id| id != peer_id);
    if config.denied_peer_ids.len() == before {
        bail!("peer ID is not denied: {peer_id}")
    }
    save_config(&config).await?;
    println!("[ok] Peer {peer_id} may enroll automatically again.");
    Ok(())
}

async fn enable_service(args: RunArgs) -> Result<()> {
    if args.bind.is_loopback() || args.bind.is_unspecified() {
        bail!("select an explicit connected-interface address")
    }
    let root = workflow::data_root();
    tokio::fs::create_dir_all(&root).await?;
    let root = tokio::fs::canonicalize(&root).await?;
    let home = std::env::var_os("HOME").context("HOME is unavailable")?;
    let environment = PathBuf::from(home).join(".config/netsecops/mesh.env");
    tokio::fs::create_dir_all(environment.parent().expect("mesh environment parent")).await?;
    let contents = format!(
        "MESH_BIND={}\nMESH_PORT={}\nNETSECOPS_DATA_DIR={:?}\n",
        args.bind,
        args.port,
        root.to_string_lossy()
    );
    tokio::fs::write(&environment, contents).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&environment, std::fs::Permissions::from_mode(0o600)).await?;
    }
    user_systemctl(&["daemon-reload"]).await?;
    user_systemctl(&["enable", "--now", "netsecops-mesh.service"]).await?;
    println!(
        "[ok] Mesh Mode will restart automatically for this user on {} using {}.",
        args.bind,
        root.display()
    );
    Ok(())
}

async fn disable_service() -> Result<()> {
    user_systemctl(&["disable", "--now", "netsecops-mesh.service"]).await?;
    println!("[ok] Automatic Mesh Mode startup disabled; peer credentials were retained.");
    Ok(())
}

async fn user_systemctl(args: &[&str]) -> Result<()> {
    let output = tokio::process::Command::new("systemctl")
        .arg("--user")
        .args(args)
        .output()
        .await
        .context("run systemctl --user")?;
    if !output.status.success() {
        bail!(
            "systemctl --user {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )
    }
    Ok(())
}

fn upsert_peer(config: &mut Config, peer: Peer) {
    config.peers.retain(|existing| existing.id != peer.id);
    config.peers.push(peer);
}

async fn load_or_init() -> Result<Config> {
    let path = config_path();
    if let Ok(bytes) = tokio::fs::read(&path).await {
        let mut config: Config =
            serde_json::from_slice(&bytes).context("read mesh configuration")?;
        if config.certificate_pem.is_empty() || config.private_key_pem.is_empty() {
            let (certificate, key) = device_certificate(&config.id)?;
            config.certificate_pem = certificate;
            config.private_key_pem = key;
            config.peers.clear();
            save_config(&config).await?;
            eprintln!(
                "[mesh] upgraded device identity to TLS; existing peers will re-enroll automatically."
            );
        }
        return Ok(config);
    }
    let name = std::env::var("HOSTNAME").unwrap_or_else(|_| "netsecops-laptop".into());
    let id = random_string(24);
    let (certificate_pem, private_key_pem) = device_certificate(&id)?;
    let config = Config {
        id,
        name,
        peers: Vec::new(),
        certificate_pem,
        private_key_pem,
        advertised_url: String::new(),
        build_fingerprint: current_build_fingerprint().await?,
        denied_peer_ids: Vec::new(),
    };
    save_config(&config).await?;
    Ok(config)
}

async fn save_config(config: &Config) -> Result<()> {
    let path = config_path();
    tokio::fs::create_dir_all(path.parent().expect("mesh config parent")).await?;
    let temporary = path.with_extension("json.tmp");
    tokio::fs::write(&temporary, serde_json::to_vec_pretty(config)?).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600)).await?;
    }
    tokio::fs::rename(temporary, path).await?;
    Ok(())
}

async fn append_audit(message: &str) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let path = workflow::data_root().join("mesh-audit.log");
    tokio::fs::create_dir_all(path.parent().expect("audit parent")).await?;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    file.write_all(format!("{} {message}\n", now()).as_bytes())
        .await?;
    Ok(())
}

fn config_path() -> PathBuf {
    workflow::data_root().join(".mesh/config.json")
}

async fn current_build_fingerprint() -> Result<String> {
    let executable = std::env::current_exe()?;
    let bytes = tokio::fs::read(&executable)
        .await
        .with_context(|| format!("fingerprint {}", executable.display()))?;
    Ok(sha256(&bytes))
}

async fn refresh_build_fingerprint(config: &mut Config) -> Result<()> {
    let fingerprint = current_build_fingerprint().await?;
    if config.build_fingerprint != fingerprint {
        config.build_fingerprint = fingerprint;
        save_config(config).await?;
    }
    Ok(())
}

fn normalize_url(value: &str) -> String {
    let value = value.trim().trim_end_matches('/');
    if value.starts_with("https://") {
        value.to_string()
    } else {
        format!("https://{}", value.trim_start_matches("http://"))
    }
}

fn random_string(length: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(length)
        .map(char::from)
        .collect::<String>()
        .to_ascii_uppercase()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_peer_path_traversal() {
        assert!(safe_relative("../secret").is_none());
        assert!(safe_relative("/etc/passwd").is_none());
        assert!(safe_relative("Sample-Site-A/audit-to-external/scan-1.json").is_some());
    }

    #[test]
    fn normalizes_peer_urls() {
        assert_eq!(normalize_url("192.0.2.4:8788/"), "https://192.0.2.4:8788");
        assert_eq!(
            normalize_url("https://mesh.example/"),
            "https://mesh.example"
        );
    }

    #[test]
    fn discovery_signatures_are_authenticated() {
        let signature = sign("peer-secret", b"device|name|url");
        assert!(verify("peer-secret", b"device|name|url", &signature));
        assert!(!verify("other-secret", b"device|name|url", &signature));
        assert!(!verify("peer-secret", b"changed", &signature));
    }

    #[test]
    fn automatic_enrollment_requires_same_build_and_one_initiator() {
        let mut config = Config {
            id: "A".into(),
            name: "one".into(),
            peers: Vec::new(),
            certificate_pem: String::new(),
            private_key_pem: String::new(),
            advertised_url: String::new(),
            build_fingerprint: "same-build".into(),
            denied_peer_ids: Vec::new(),
        };
        let discovery = Discovery {
            id: "B".into(),
            name: "two".into(),
            url: "https://192.0.2.2:8788".into(),
            signatures: Default::default(),
            build_fingerprint: "same-build".into(),
        };
        assert!(should_initiate_auto_enrollment(&config, &discovery));
        config.denied_peer_ids.push("B".into());
        assert!(!should_initiate_auto_enrollment(&config, &discovery));
        config.denied_peer_ids.clear();
        config.build_fingerprint = "different".into();
        assert!(!should_initiate_auto_enrollment(&config, &discovery));
    }
}
