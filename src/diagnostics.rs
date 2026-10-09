use anyhow::{anyhow, Result};
use if_addrs::get_if_addrs;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use trust_dns_resolver::TokioAsyncResolver;

pub async fn connectivity_summary() -> Result<String> {
    let mut out = String::new();
    out.push_str("== Connectivity Summary ==\n\n");

    // Init DNS resolver once
    let resolver = TokioAsyncResolver::tokio_from_system_conf()
        .map_err(|e| anyhow!("DNS resolver init failed: {e}"))?;

    // Targets
    let ip_targets = ["1.1.1.1", "8.8.8.8"];
    let domain_targets = ["cloudflare.com", "google.com", "microsoft.com"];

    out.push_str("IP reachability (TCP 443):\n");

    // Run IP checks concurrently
    let ip_futs = ip_targets.iter().map(|ip| async move {
        let addr: SocketAddr = format!("{ip}:443").parse().unwrap();
        let r = tcp_connect_timeout(addr, Duration::from_secs(2)).await;
        (*ip, r)
    });

    let ip_results = futures_join_all(ip_futs).await;
    for (ip, r) in ip_results {
        match r {
            Ok(ms) => out.push_str(&format!("  - {ip}: OK (~{ms}ms)\n")),
            Err(e) => out.push_str(&format!("  - {ip}: FAIL ({e})\n")),
        }
    }

    out.push_str("\nDomain reachability (DNS + TCP 443 + HTTPS):\n");

    // Run domain checks concurrently
    let domain_futs = domain_targets.iter().map(|domain| {
        let domain = *domain;
        let resolver = resolver.clone();
        async move {
            let dns = resolve_ips(&resolver, domain).await;
            let tcp = tcp_connect_domain(domain, Duration::from_secs(2)).await;
            let https = https_head(domain).await;
            (domain, dns, tcp, https)
        }
    });

    let results = futures_join_all(domain_futs).await;
    for (domain, dns, tcp, https) in results {
        out.push_str(&format!("  - {domain}\n"));
        match dns {
            Ok(ips) => out.push_str(&format!("      DNS: OK {:?}\n", ips)),
            Err(e) => out.push_str(&format!("      DNS: FAIL {e}\n")),
        }
        match tcp {
            Ok(ms) => out.push_str(&format!("      TCP: OK (~{ms}ms)\n")),
            Err(e) => out.push_str(&format!("      TCP: FAIL {e}\n")),
        }
        match https {
            Ok(status) => out.push_str(&format!("     HTTPS: OK {status}\n")),
            Err(e) => out.push_str(&format!("     HTTPS: FAIL {e}\n")),
        }
    }

    out.push_str("\nNotes:\n");
    out.push_str(
        "- This uses TCP/HTTPS instead of ICMP ping (no admin needed; more real-world).\n",
    );
    out.push_str("- If a site blocks HEAD, we fall back to GET.\n");

    Ok(out)
}

async fn resolve_ips(resolver: &TokioAsyncResolver, domain: &str) -> Result<Vec<std::net::IpAddr>> {
    let lookup = resolver.lookup_ip(domain).await?;
    Ok(lookup.iter().collect())
}

async fn tcp_connect_domain(domain: &str, dur: Duration) -> Result<u128> {
    // Try port 443 on the domain name directly (lets OS resolver handle it)
    let start = std::time::Instant::now();
    let res = timeout(dur, TcpStream::connect((domain, 443))).await;

    match res {
        Ok(Ok(_stream)) => Ok(start.elapsed().as_millis()),
        Ok(Err(e)) => Err(anyhow!("connect error: {e}")),
        Err(_) => Err(anyhow!("timeout after {}ms", dur.as_millis())),
    }
}

async fn https_head(domain: &str) -> Result<String> {
    let url = format!("https://{domain}");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()?;

    // HEAD first (fast); if blocked, fallback to GET.
    match client.head(&url).send().await {
        Ok(resp) => Ok(resp.status().to_string()),
        Err(_) => {
            let resp = client.get(&url).send().await?;
            Ok(resp.status().to_string())
        }
    }
}

// Small convenience: futures::future::join_all
async fn futures_join_all<I, F, T>(futs: I) -> Vec<T>
where
    I: IntoIterator<Item = F>,
    F: std::future::Future<Output = T>,
{
    futures::future::join_all(futs).await
}

pub async fn list_interfaces() -> Result<String> {
    let mut out = String::new();
    out.push_str("== Interfaces ==\n\n");

    let ifs = get_if_addrs()?;
    for iface in ifs {
        out.push_str(&format!(
            "- {}  |  ip: {}  |  loopback: {}\n",
            iface.name,
            iface.ip(),
            iface.is_loopback()
        ));
    }

    out.push_str("\nTip:\n");
    out.push_str("- “Device breakdown” can grow from here: routes/default gateway, ARP neighbors, DNS suffix, etc.\n");

    Ok(out)
}

async fn tcp_connect_timeout(addr: SocketAddr, dur: Duration) -> Result<u128> {
    let start = std::time::Instant::now();
    let res = timeout(dur, TcpStream::connect(addr)).await;

    match res {
        Ok(Ok(_stream)) => Ok(start.elapsed().as_millis()),
        Ok(Err(e)) => Err(anyhow!("connect error: {e}")),
        Err(_elapsed) => Err(anyhow!("timeout after {}ms", dur.as_millis())),
    }
}
