//! Local SOCKS5 → system TUN adapter.
//!
//! Some tools (nipovpn, shadowsocks, v2ray agents) expose only a loopback
//! SOCKS5 proxy. To share them as a VPN uplink we spawn a managed
//! `sing-box` child: a `tun` inbound feeding a `socks` outbound. With
//! `auto_route`/`strict_route` the child takes the default route, so
//! forwarded LAN packets flow onto the utun exactly like a real VPN — the
//! existing pf NAT and sharing pipeline need no changes.
//!
//! The child is owned by [`ProxyTun`]; dropping it kills sing-box, which
//! removes the utun and restores routes.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::{run_cmd, InterfaceInfo};
use crate::error::{Result, TunshareError};

/// utun name the managed sing-box claims for the share-uplink path. Fixed
/// so detection is a single `ifconfig` instead of a snapshot diff — and
/// so a stale one is obvious. Named exits use `utun9{index}` (0 → utun90).
pub const PROXY_TUN_IFACE: &str = "utun98";

/// Sentinel `InterfaceInfo.name` for the "create a TUN from a local proxy"
/// row in the VPN picker. Not a real interface — the Enter handler branches
/// on it before DNS discovery.
pub const PROXY_SENTINEL_NAME: &str = "local-proxy";

/// Point-to-point address assigned to the share-uplink utun. Reserved
/// CGNAT space that never collides with a real LAN.
const PROXY_TUN_ADDR: &str = "172.19.0.5/30";

/// sing-box TUN MTU. 1280 survives PPPoE + encapsulation overhead; matches
/// the proven tunctrl setup.
const PROXY_TUN_MTU: u32 = 1280;

/// How long to wait for the utun to come up after spawning sing-box.
const TUN_UP_TIMEOUT: Duration = Duration::from_secs(8);

/// SOCKS5 probe timeout per candidate port.
const SOCKS_PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// A loopback SOCKS5 listener that can be wrapped in a TUN.
#[derive(Debug, Clone)]
pub struct SocksEndpoint {
    /// `host:port` as shown to the user and passed to sing-box.
    pub addr: String,
    /// Heuristic label for known ports (nipovpn, tor, …). `None` = unknown.
    pub label: Option<String>,
}

/// Parse a `host:port` endpoint the user typed. Accepts IPv4 and hostnames;
/// anything else is rejected before it reaches a spawn.
pub fn parse_endpoint(input: &str) -> Result<SocketAddr> {
    let trimmed = input.trim();
    trimmed
        .parse::<SocketAddr>()
        .map_err(|_| {
            TunshareError::ParseError(format!(
                "invalid SOCKS endpoint '{trimmed}' — expected host:port like 127.0.0.1:1080"
            ))
        })
        .and_then(|addr| {
            if addr.port() == 0 {
                Err(TunshareError::ParseError(
                    "SOCKS endpoint port must be 1–65535".into(),
                ))
            } else {
                Ok(addr)
            }
        })
}

/// One TCP connect + SOCKS5 greeting. Returns true if the peer answers
/// `0x05` (protocol version) — the cheapest reliable SOCKS probe.
async fn probe_socks5(port: u16) -> bool {
    const NO_AUTH_GREETING: [u8; 3] = [0x05, 0x01, 0x00];
    let probe = async {
        let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .ok()?;
        stream.write_all(&NO_AUTH_GREETING).await.ok()?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await.ok()?;
        (reply[0] == 0x05).then_some(())
    };
    timeout(SOCKS_PROBE_TIMEOUT, probe)
        .await
        .ok()
        .flatten()
        .is_some()
}

/// Extract candidate TCP ports from `lsof -nP -iTCP -sTCP:LISTEN -F n`.
/// Keeps loopback and wildcard binds (a container-published proxy binds
/// `*` but is still reachable via 127.0.0.1).
fn parse_listen_ports(lsof_out: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = lsof_out
        .lines()
        .filter_map(|line| {
            let name = line.strip_prefix('n')?;
            let addr = name.rsplit(':').next()?;
            let host = name.rsplit_once(':')?.0;
            let loopbackish = host.contains("127.0.0.1")
                || host == "*"
                || host.contains("::1")
                || host.contains("[::]");
            if !loopbackish {
                return None;
            }
            addr.parse::<u16>().ok().filter(|p| *p > 1023)
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Best-guess label for a SOCKS listener by port.
fn label_for(port: u16) -> Option<String> {
    match port {
        1080 => Some("nipovpn / socks agent".into()),
        7890 => Some("clash / mihomo".into()),
        10808 => Some("v2ray".into()),
        9150 => Some("tor".into()),
        _ => None,
    }
}

/// Find loopback SOCKS5 proxies: enumerate local listeners, then handshake-
/// probe each port. Slow enough parts run in parallel; typically <1s total.
pub async fn detect_socks_endpoints() -> Result<Vec<SocksEndpoint>> {
    let output = run_cmd("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "n"]).await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let ports = parse_listen_ports(&stdout);

    let probes = ports
        .iter()
        .map(|p| async move { (*p, probe_socks5(*p).await) });
    let mut endpoints = Vec::new();
    for (port, is_socks) in futures::future::join_all(probes).await {
        if is_socks {
            endpoints.push(SocksEndpoint {
                addr: format!("127.0.0.1:{port}"),
                label: label_for(port),
            });
        }
    }
    // Most likely first: nipovpn-style agents.
    endpoints.sort_by_key(|e| if e.addr.ends_with(":1080") { 0 } else { 1 });
    Ok(endpoints)
}

/// Build the sing-box config wrapping `endpoint` in the share-uplink
/// utun. `auto_route`/`strict_route` are REQUIRED — tunshare steers
/// forwarded LAN traffic through the default route, so without them the
/// utun never receives a packet.
fn build_singbox_config(endpoint: &SocketAddr) -> serde_json::Value {
    json!({
        "log": { "level": "warn", "timestamp": true },
        "dns": {
            "servers": [
                // TCP DNS rides a CONNECT through the socks — plain UDP DNS
                // dies on TCP-only proxies (nipovpn rejects UDP ASSOCIATE).
                { "type": "tcp", "tag": "remote", "server": "1.1.1.1", "detour": "proxy" },
                { "type": "local", "tag": "local-dns" }
            ],
            "rules": [
                { "domain_suffix": ["local", "home", "lan", "internal"], "server": "local-dns" }
            ],
            "final": "remote",
            "strategy": "ipv4_only"
        },
        "route": {
            // sing-box 1.12+ requires an explicit resolver for outbound
            // dial fields; the socks endpoint is already an IP literal.
            "default_domain_resolver": "local-dns"
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": PROXY_TUN_IFACE,
            "address": [PROXY_TUN_ADDR],
            "mtu": PROXY_TUN_MTU,
            "auto_route": true,
            "strict_route": true,
            "stack": "mixed"
        }],
        "outbounds": [
            {
                "type": "socks",
                "tag": "proxy",
                "server": endpoint.ip().to_string(),
                "server_port": endpoint.port(),
                "version": "5"
            },
            { "type": "direct", "tag": "direct" }
        ]
    })
}

/// The synthetic picker row that opens the SOCKS endpoint screen.
/// `ipv4_address: None` renders as name+description only.
pub fn sentinel_interface() -> InterfaceInfo {
    InterfaceInfo {
        name: PROXY_SENTINEL_NAME.to_string(),
        ipv4_address: None,
        ipv4_netmask: None,
        description: Some("local SOCKS5 proxy → new TUN".into()),
        is_up: true,
    }
}

/// A running sing-box child wrapping a SOCKS endpoint in a utun.
/// Dropping kills the child (which drops the utun and its routes).
pub struct ProxyTun {
    child: Child,
    config_path: PathBuf,
    iface: String,
    ipv4: Ipv4Addr,
}

impl std::fmt::Debug for ProxyTun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyTun")
            .field("iface", &self.iface)
            .field("pid", &self.child.id())
            .finish()
    }
}

impl ProxyTun {
    /// Resolve the sing-box binary: PATH first, then the Homebrew prefixes
    /// (root shells don't inherit the user's PATH tweaks).
    fn find_singbox() -> Result<PathBuf> {
        for candidate in ["/opt/homebrew/bin/sing-box", "/usr/local/bin/sing-box"] {
            let path = PathBuf::from(candidate);
            if path.exists() {
                return Ok(path);
            }
        }
        if let Ok(output) = Command::new("which").arg("sing-box").output() {
            if output.status.success() {
                let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !path.is_empty() {
                    return Ok(PathBuf::from(path));
                }
            }
        }
        Err(TunshareError::ParseError(
            "sing-box not found — install it with `brew install sing-box`".into(),
        ))
    }

    /// Wrap `endpoint` in `PROXY_TUN_IFACE` (utun98) with `auto_route` —
    /// the child takes the default route. On any failure after spawn the
    /// child is killed before returning.
    pub async fn start(endpoint: &SocketAddr) -> Result<Self> {
        let bin = Self::find_singbox()?;
        let config_dir = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("tunshare");
        std::fs::create_dir_all(&config_dir)?;
        let config_path = config_dir.join(format!("proxy-tun-{PROXY_TUN_IFACE}.json"));
        let pretty = serde_json::to_string_pretty(&build_singbox_config(endpoint))
            .map_err(|e| TunshareError::ParseError(format!("sing-box config: {e}")))?;
        std::fs::write(&config_path, pretty)?;

        let log_path = config_dir.join(format!("proxy-tun-{PROXY_TUN_IFACE}.log"));
        let log_file = std::fs::File::create(&log_path)?;
        let log_err = log_file.try_clone()?;

        let mut child = Command::new(&bin)
            .args(["run", "-c"])
            .arg(&config_path)
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| TunshareError::CommandFailed {
                command: format!("{} run -c {}", bin.display(), config_path.display()),
                message: e.to_string(),
            })?;

        let ipv4: Ipv4Addr = PROXY_TUN_ADDR
            .split('/')
            .next()
            .unwrap_or(PROXY_TUN_ADDR)
            .parse()
            .map_err(|_| {
                TunshareError::ParseError(format!("bad proxy-tun address '{PROXY_TUN_ADDR}'"))
            })?;
        match Self::wait_for_utun(&mut child, PROXY_TUN_IFACE, ipv4).await {
            Ok(()) => Ok(Self {
                child,
                config_path,
                iface: PROXY_TUN_IFACE.to_string(),
                ipv4,
            }),
            Err(e) => {
                let _ = child.kill();
                let _ = std::fs::remove_file(&config_path);
                Err(e)
            }
        }
    }

    /// Poll until the utun is up with our address, or the child dies.
    /// Bounded — a config sing-box rejects leaves no interface at all.
    async fn wait_for_utun(child: &mut Child, iface: &str, ipv4: Ipv4Addr) -> Result<()> {
        let deadline = Instant::now() + TUN_UP_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                return Err(TunshareError::CommandFailed {
                    command: "sing-box run (proxy TUN)".into(),
                    message: format!(
                        "exited with {status} — see proxy-tun-{iface}.log in the config dir"
                    ),
                });
            }
            let output = run_cmd("ifconfig", &[iface]).await?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.contains(ipv4.to_string().as_str()) && stdout.contains("UP") {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        Err(TunshareError::CommandFailed {
            command: format!("wait for {iface}"),
            message: format!("{iface} did not come up within {TUN_UP_TIMEOUT:?}"),
        })
    }

    /// The interface this adapter exposes, for the rest of the pipeline.
    pub fn interface_info(&self) -> InterfaceInfo {
        InterfaceInfo {
            name: self.iface.clone(),
            ipv4_address: Some(self.ipv4),
            ipv4_netmask: Some("255.255.255.252".parse().unwrap()),
            description: Some("local SOCKS5 proxy (sing-box)".into()),
            is_up: true,
        }
    }

    /// Kill the child and drop the generated config.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config_path);
    }
}

impl Drop for ProxyTun {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoint_accepts_host_port() {
        let addr = parse_endpoint("127.0.0.1:1080").unwrap();
        assert_eq!(addr.port(), 1080);
        assert_eq!(addr.ip().to_string(), "127.0.0.1");
    }

    #[test]
    fn parse_endpoint_rejects_junk() {
        for bad in ["", "1080", "127.0.0.1", "127.0.0.1:0", "x:y:z", " :0"] {
            assert!(parse_endpoint(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn parse_listen_ports_keeps_loopback_and_wildcard() {
        let out = "n127.0.0.1:1080\nn*:7890\nn[::1]:9150\nn192.168.2.1:53\nn10.0.0.5:8080\nn127.0.0.1:80\n";
        let ports = parse_listen_ports(out);
        assert!(ports.contains(&1080));
        assert!(ports.contains(&7890));
        assert!(ports.contains(&9150));
        assert!(!ports.contains(&53), "LAN-bound listen must not be probed");
        assert!(
            !ports.contains(&8080),
            "non-loopback bind must not be probed"
        );
        assert!(!ports.contains(&80), "privileged ports are skipped");
    }

    #[test]
    fn singbox_config_routes_everything_into_the_utun() {
        let ep: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let cfg = build_singbox_config(&ep);
        let tun = &cfg["inbounds"][0];
        // The whole design depends on these — without auto_route the utun
        // never receives forwarded traffic.
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["strict_route"], true);
        assert_eq!(tun["interface_name"], PROXY_TUN_IFACE);
        let socks = &cfg["outbounds"][0];
        assert_eq!(socks["type"], "socks");
        assert_eq!(socks["server"], "127.0.0.1");
        assert_eq!(socks["server_port"], 1080);
        // TCP-only proxies reject UDP — the tunnel DNS must ride TCP
        // through the proxy or every lookup dies inside the tun.
        assert_eq!(cfg["dns"]["servers"][0]["type"], "tcp");
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "proxy");
    }
}
