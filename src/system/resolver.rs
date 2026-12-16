//! In-process DNS server for LAN clients.
//!
//! Binds the LAN IPv4 on :53 (UDP + TCP). Decision tree:
//! block suffix → NXDOMAIN; allow suffix → WAN gateway :53 (`BoundIf`), then
//! pf table add, then answer; else → VPN-path upstream (`BoundIf` on the active
//! `utun`).
//!
//! Transport failures never fabricate SOA-less `SERVFAIL`, because Apple
//! `mDNSResponder` caches SOA-less `SERVFAIL` as `PacketNegative` for 60s
//! doubling to 3600s (+25% grace = 75m). Warm VPN records serve stale with a
//! 5s TTL (RFC 8767) while the tunnel recovers; cold misses drop the reply so
//! clients time out without poisoning their negative cache.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::{DnsError, NetError, NoRecords};
use hickory_resolver::proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_resolver::Resolver;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Mutex as AsyncMutex, RwLock, Semaphore};
use tokio::task::JoinSet;
use tokio::time::interval;

use crate::error::{Result, TunshareError};
use crate::system::bound_if::BoundIfProvider;
use crate::system::firewall::Firewall;
use crate::system::lists::DomainSet;
use crate::system::WanUplink;

/// Flat pf-table lifetime. Real DNS TTLs are a later-work nicety.
const BYPASS_TTL: Duration = Duration::from_secs(3600);
const EVICT_TICK: Duration = Duration::from_secs(60);
const UDP_BUF: usize = 4096;
/// One lost reply must not occupy every slot the house is using.
const IN_FLIGHT_LOOKUPS: usize = 32;
const VPN_LOOKUP_TIMEOUT: Duration = Duration::from_secs(1);
const VPN_LOOKUP_ATTEMPTS: usize = 2;
const VPN_CACHE_SIZE: u64 = 4096;
const VPN_NEGATIVE_MAX_TTL: Duration = Duration::from_secs(30);
/// RFC 8767 recommends 1–30s so clients re-query promptly once the tunnel heals.
const STALE_TTL_SECS: u32 = 5;
const STALE_MAX_AGE: Duration = Duration::from_secs(3600);
const STALE_MAX_ENTRIES: usize = 2048;

/// Transport protocols allowed on the VPN-path upstream resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnTransport {
    /// Standard tunnel carrying both UDP and TCP :53.
    UdpAndTcp,
    /// TCP-only SOCKS proxy wrapped in a TUN (`ProxyTun`), where UDP :53 dies
    /// inside the tunnel.
    TcpOnly,
}

/// VPN-path resolver binding and upstream server configuration.
#[derive(Debug, Clone)]
pub struct VpnUpstream {
    pub iface: String,
    pub servers: Vec<String>,
    pub transport: VpnTransport,
}

/// Live matching state, swapped on toggle/refresh without rebinding :53.
#[derive(Clone, Default)]
pub struct ResolverLists {
    pub block: DomainSet,
    pub allow: DomainSet,
    pub block_enabled: bool,
    pub allow_enabled: bool,
}

pub struct DnsServer {
    shutdown_tx: watch::Sender<bool>,
    lists: Arc<RwLock<ResolverLists>>,
    vpn_upstream: Arc<StdRwLock<Resolver<BoundIfProvider>>>,
    wan_upstream: Arc<StdRwLock<Option<Resolver<BoundIfProvider>>>>,
    blocked_queries: Arc<AtomicU64>,
}

impl DnsServer {
    /// Bind LAN:53 and spawn UDP/TCP/evict tasks. Fails if :53 is taken.
    pub async fn start(
        lan_ip: Ipv4Addr,
        vpn: VpnUpstream,
        wan: Option<&WanUplink>,
        lists: ResolverLists,
    ) -> Result<Self> {
        let bind = SocketAddrV4::new(lan_ip, 53);
        let udp = UdpSocket::bind(bind)
            .await
            .map_err(|error| TunshareError::Resolver(format!("bind UDP {bind}: {error}")))?;
        let tcp = TcpListener::bind(SocketAddr::from(bind))
            .await
            .map_err(|error| TunshareError::Resolver(format!("bind TCP {bind}: {error}")))?;

        let vpn_resolver = build_vpn_resolver(&vpn)?;
        let vpn_upstream = Arc::new(StdRwLock::new(vpn_resolver));
        let wan_resolver = match wan {
            Some(wan) => Some(build_wan_resolver(wan)?),
            None => None,
        };
        let wan_upstream = Arc::new(StdRwLock::new(wan_resolver));

        let lists = Arc::new(RwLock::new(lists));
        let bypass = Arc::new(AsyncMutex::new(HashMap::<Ipv4Addr, Instant>::new()));
        let stale_cache = Arc::new(StdMutex::new(StaleCache::default()));
        let blocked_queries = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let shared = Arc::new(ServerInner {
            lists: lists.clone(),
            vpn_upstream: vpn_upstream.clone(),
            wan_upstream: wan_upstream.clone(),
            bypass: bypass.clone(),
            stale_cache: stale_cache.clone(),
            blocked_queries: blocked_queries.clone(),
        });

        tokio::spawn(udp_loop(udp, shared.clone(), shutdown_rx.clone()));
        tokio::spawn(tcp_loop(tcp, shared.clone(), shutdown_rx.clone()));
        tokio::spawn(evict_loop(bypass, stale_cache, shutdown_rx));

        Ok(Self {
            shutdown_tx,
            lists,
            vpn_upstream,
            wan_upstream,
            blocked_queries,
        })
    }

    pub fn lists(&self) -> Arc<RwLock<ResolverLists>> {
        self.lists.clone()
    }

    /// DNS queries answered NXDOMAIN this session because they hit Block.
    pub fn blocked_queries(&self) -> u64 {
        self.blocked_queries.load(Ordering::Relaxed)
    }

    /// Swap the VPN-path resolver when the active `utun` changes name.
    pub fn attach_vpn(&self, vpn: &VpnUpstream) -> Result<()> {
        let resolver = build_vpn_resolver(vpn)?;
        let mut slot = self
            .vpn_upstream
            .write()
            .map_err(|_| TunshareError::Resolver("VPN resolver lock poisoned".into()))?;
        *slot = resolver;
        Ok(())
    }

    /// Bind a WAN-path resolver. Needed when allowlist turns on after sharing started.
    pub fn attach_wan(&self, wan: &WanUplink) -> Result<()> {
        let resolver = build_wan_resolver(wan)?;
        let mut slot = self
            .wan_upstream
            .write()
            .map_err(|_| TunshareError::Resolver("WAN resolver lock poisoned".into()))?;
        *slot = Some(resolver);
        Ok(())
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ServerInner {
    lists: Arc<RwLock<ResolverLists>>,
    vpn_upstream: Arc<StdRwLock<Resolver<BoundIfProvider>>>,
    wan_upstream: Arc<StdRwLock<Option<Resolver<BoundIfProvider>>>>,
    bypass: Arc<AsyncMutex<HashMap<Ipv4Addr, Instant>>>,
    stale_cache: Arc<StdMutex<StaleCache>>,
    blocked_queries: Arc<AtomicU64>,
}

#[derive(Debug, PartialEq, Eq)]
enum QueryReply {
    Packet(Vec<u8>),
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StaleKey {
    qname: String,
    qtype: RecordType,
}

impl StaleKey {
    fn new(qname: &str, qtype: RecordType) -> Self {
        Self {
            qname: qname.trim_end_matches('.').to_ascii_lowercase(),
            qtype,
        }
    }
}

#[derive(Clone)]
struct StaleEntry {
    message: Message,
    stored_at: Instant,
}

struct StaleCache {
    entries: HashMap<StaleKey, StaleEntry>,
    max_entries: usize,
    max_age: Duration,
}

impl Default for StaleCache {
    fn default() -> Self {
        Self::new(STALE_MAX_ENTRIES, STALE_MAX_AGE)
    }
}

impl StaleCache {
    fn new(max_entries: usize, max_age: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            max_age,
        }
    }

    fn record(&mut self, qname: &str, qtype: RecordType, message: &Message, now: Instant) {
        if message.answers.is_empty() || self.max_entries == 0 {
            return;
        }
        let key = StaleKey::new(qname, qtype);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.max_entries {
            self.evict_expired(now);
            if self.entries.len() >= self.max_entries {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.stored_at)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }
        self.entries.insert(
            key,
            StaleEntry {
                message: message.clone(),
                stored_at: now,
            },
        );
    }

    fn get(&mut self, qname: &str, qtype: RecordType, now: Instant) -> Option<Message> {
        let key = StaleKey::new(qname, qtype);
        let expired = self
            .entries
            .get(&key)
            .is_some_and(|entry| now.saturating_duration_since(entry.stored_at) > self.max_age);
        if expired {
            self.entries.remove(&key);
            return None;
        }
        self.entries.get(&key).map(|entry| entry.message.clone())
    }

    fn remove(&mut self, qname: &str, qtype: RecordType) {
        self.entries.remove(&StaleKey::new(qname, qtype));
    }

    fn evict_expired(&mut self, now: Instant) {
        let max_age = self.max_age;
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.stored_at) <= max_age);
    }
}

fn name_server_ips(servers: &[String]) -> Vec<IpAddr> {
    let ips: Vec<IpAddr> = servers
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|ip| ip.is_ipv4())
        .collect();
    if ips.is_empty() {
        vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
    } else {
        ips
    }
}

fn resolver_config(servers: &[String], transport: VpnTransport) -> ResolverConfig {
    let name_servers = name_server_ips(servers)
        .into_iter()
        .map(|ip| {
            let connections = match transport {
                VpnTransport::TcpOnly => vec![ConnectionConfig::tcp()],
                VpnTransport::UdpAndTcp => {
                    vec![ConnectionConfig::udp(), ConnectionConfig::tcp()]
                }
            };
            NameServerConfig::new(ip, true, connections)
        })
        .collect();
    let mut config = ResolverConfig::default();
    config.name_servers = name_servers;
    config
}

fn build_vpn_resolver(vpn: &VpnUpstream) -> Result<Resolver<BoundIfProvider>> {
    let provider = BoundIfProvider::for_tunnel(&vpn.iface)?;
    let mut builder =
        Resolver::builder_with_config(resolver_config(&vpn.servers, vpn.transport), provider);
    apply_vpn_lookup_bounds(builder.options_mut());
    builder
        .build()
        .map_err(|error| TunshareError::Resolver(error.to_string()))
}

fn apply_vpn_lookup_bounds(options: &mut ResolverOpts) {
    options.ndots = 0;
    options.timeout = VPN_LOOKUP_TIMEOUT;
    options.attempts = VPN_LOOKUP_ATTEMPTS;
    options.num_concurrent_reqs = 1;
    options.cache_size = VPN_CACHE_SIZE;
    options.negative_max_ttl = Some(VPN_NEGATIVE_MAX_TTL);
}

fn build_wan_resolver(wan: &WanUplink) -> Result<Resolver<BoundIfProvider>> {
    // Some WAN uplinks block public resolvers (1.1.1.1, 8.8.8.8) and DoH.
    // The default-route gateway is the DNS that still answers.
    let provider = BoundIfProvider::new(&wan.iface, wan.ip)?;
    let mut builder = Resolver::builder_with_config(
        resolver_config(&[wan.gateway.to_string()], VpnTransport::UdpAndTcp),
        provider,
    );
    builder.options_mut().ndots = 0;
    builder
        .build()
        .map_err(|error| TunshareError::Resolver(error.to_string()))
}

async fn udp_loop(socket: UdpSocket, inner: Arc<ServerInner>, mut shutdown: watch::Receiver<bool>) {
    let mut buf = [0u8; UDP_BUF];
    // Blocking on one slow lookup fills the socket buffer and stalls every
    // shared device on the LAN.
    let socket = Arc::new(socket);
    let slots = Arc::new(Semaphore::new(IN_FLIGHT_LOOKUPS));
    let mut in_flight = JoinSet::new();
    loop {
        while in_flight.try_join_next().is_some() {}
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    in_flight.abort_all();
                    break;
                }
            }
            result = socket.recv_from(&mut buf) => {
                let Ok((len, from)) = result else { continue };
                let bytes = buf[..len].to_vec();
                let permit = tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            in_flight.abort_all();
                            break;
                        }
                        continue;
                    }
                    result = slots.clone().acquire_owned() => result,
                };
                let Ok(permit) = permit else {
                    in_flight.abort_all();
                    break;
                };
                let inner = inner.clone();
                let reply_socket = Arc::clone(&socket);
                in_flight.spawn(async move {
                    let _permit = permit;
                    match handle_query(&inner, &bytes).await {
                        QueryReply::Packet(response) => {
                            let _ = reply_socket.send_to(&response, from).await;
                        }
                        QueryReply::Drop => {}
                    }
                });
            }
        }
    }
}

async fn tcp_loop(
    listener: TcpListener,
    inner: Arc<ServerInner>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            result = listener.accept() => {
                let Ok((mut stream, _)) = result else { continue };
                let inner = inner.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len == 0 || len > 16 * 1024 {
                        return;
                    }
                    let mut body = vec![0u8; len];
                    if stream.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    if let QueryReply::Packet(response) = handle_query(&inner, &body).await {
                        let n = response.len() as u16;
                        let mut framed = Vec::with_capacity(2 + response.len());
                        framed.extend_from_slice(&n.to_be_bytes());
                        framed.extend_from_slice(&response);
                        let _ = stream.write_all(&framed).await;
                    }
                });
            }
        }
    }
}

async fn evict_loop(
    bypass: Arc<AsyncMutex<HashMap<Ipv4Addr, Instant>>>,
    stale_cache: Arc<StdMutex<StaleCache>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tick = interval(EVICT_TICK);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                let mut map = bypass.lock().await;
                let stale: Vec<Ipv4Addr> = map
                    .iter()
                    .filter(|(_, expiry)| now >= **expiry)
                    .map(|(ip, _)| *ip)
                    .collect();
                for ip in &stale {
                    map.remove(ip);
                }
                drop(map);
                if !stale.is_empty() {
                    let _ = Firewall::table_delete(&stale);
                }
                if let Ok(mut cache) = stale_cache.lock() {
                    cache.evict_expired(now);
                }
            }
        }
    }
}

async fn handle_query(inner: &ServerInner, bytes: &[u8]) -> QueryReply {
    let request = match Message::from_bytes(bytes) {
        Ok(request) => request,
        Err(error) => {
            tracing::debug!("[Resolver] malformed query dropped: <{error}>");
            return QueryReply::Drop;
        }
    };
    let Some(query) = request.queries.first() else {
        return QueryReply::Drop;
    };
    let qname = query.name().to_string();
    let qtype = query.query_type();

    let lists = inner.lists.read().await.clone();
    let decision = classify(&qname, &lists);

    match decision {
        Decision::Block => {
            inner.blocked_queries.fetch_add(1, Ordering::Relaxed);
            packet_or_drop(encode_nxdomain(&request, Vec::new()))
        }
        Decision::Allow => {
            if qtype == RecordType::AAAA {
                return packet_or_drop(encode_nodata(&request, Vec::new()));
            }
            let wan = inner
                .wan_upstream
                .read()
                .ok()
                .and_then(|guard| guard.clone());
            let Some(wan) = wan else {
                tracing::debug!(
                    "[Resolver] WAN resolver missing for allowlisted <{qname}> <{qtype}>; dropping"
                );
                return QueryReply::Drop;
            };
            match wan.lookup(&qname, qtype).await {
                Ok(lookup) => {
                    if let Err(error) = install_bypass(inner, lookup.answers()).await {
                        tracing::debug!(
                            "[Resolver] bypass table add failed for <{qname}> <{qtype}>: <{error}>"
                        );
                        return QueryReply::Drop;
                    }
                    packet_or_drop(encode_answers(&request, lookup.answers().to_vec()))
                }
                Err(error) => reply_from_lookup_error(&request, &qname, qtype, error),
            }
        }
        Decision::Vpn => {
            let vpn = inner.vpn_upstream.read().ok().map(|guard| guard.clone());
            let Some(vpn) = vpn else {
                return QueryReply::Drop;
            };
            match vpn.lookup(&qname, qtype).await {
                Ok(lookup) => {
                    if let Ok(mut cache) = inner.stale_cache.lock() {
                        cache.record(&qname, qtype, lookup.message(), Instant::now());
                    }
                    packet_or_drop(encode_lookup(&request, lookup.message()))
                }
                Err(error) => {
                    if is_authoritative_negative(&error) {
                        if let Ok(mut cache) = inner.stale_cache.lock() {
                            cache.remove(&qname, qtype);
                        }
                    } else {
                        let cached = inner
                            .stale_cache
                            .lock()
                            .ok()
                            .and_then(|mut cache| cache.get(&qname, qtype, Instant::now()));
                        if let Some(cached) = cached {
                            tracing::debug!(
                                "[Resolver] serving stale <{qname}> <{qtype}> after upstream error: <{error}>"
                            );
                            return packet_or_drop(encode_stale_lookup(&request, &cached));
                        }
                    }
                    reply_from_lookup_error(&request, &qname, qtype, error)
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Block,
    Allow,
    Vpn,
}

fn classify(qname: &str, lists: &ResolverLists) -> Decision {
    let name = qname.trim_end_matches('.');
    if lists.block_enabled && lists.block.contains_suffix(name) {
        return Decision::Block;
    }
    if lists.allow_enabled && lists.allow.contains_suffix(name) {
        return Decision::Allow;
    }
    Decision::Vpn
}

async fn install_bypass(inner: &ServerInner, records: &[Record]) -> Result<()> {
    let ips: Vec<Ipv4Addr> = records
        .iter()
        .filter_map(|record| match record.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect();
    if ips.is_empty() {
        return Ok(());
    }
    Firewall::table_add(&ips)?;
    let expiry = Instant::now() + BYPASS_TTL;
    let mut map = inner.bypass.lock().await;
    for ip in ips {
        map.insert(ip, expiry);
    }
    Ok(())
}

fn is_authoritative_negative(error: &NetError) -> bool {
    matches!(
        error,
        NetError::Dns(DnsError::NoRecordsFound(NoRecords {
            response_code: ResponseCode::NXDomain | ResponseCode::NoError,
            ..
        }))
    )
}

fn reply_from_lookup_error(
    request: &Message,
    qname: &str,
    qtype: RecordType,
    error: NetError,
) -> QueryReply {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
            let code = no_records.response_code;
            let authorities = authorities_from_no_records(no_records);
            match code {
                ResponseCode::NXDomain => packet_or_drop(encode_nxdomain(request, authorities)),
                ResponseCode::NoError => packet_or_drop(encode_nodata(request, authorities)),
                ResponseCode::ServFail => packet_or_drop(encode_servfail(request)),
                code => {
                    tracing::debug!(
                        "[Resolver] dropping unexpected NoRecordsFound code <{code}> for <{qname}> <{qtype}>"
                    );
                    QueryReply::Drop
                }
            }
        }
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => {
            packet_or_drop(encode_servfail(request))
        }
        error => {
            tracing::debug!(
                "[Resolver] dropping reply on upstream failure for <{qname}> <{qtype}>: <{error}>"
            );
            QueryReply::Drop
        }
    }
}

fn packet_or_drop(encoded: Result<Vec<u8>>) -> QueryReply {
    match encoded {
        Ok(bytes) => QueryReply::Packet(bytes),
        Err(error) => {
            tracing::debug!("[Resolver] failed to encode response: <{error}>");
            QueryReply::Drop
        }
    }
}

fn authorities_from_no_records(no_records: NoRecords) -> Vec<Record> {
    if let Some(authorities) = no_records.authorities {
        return authorities.to_vec();
    }
    no_records
        .soa
        .map(|soa| vec![soa.into_record_of_rdata()])
        .unwrap_or_default()
}

fn encode_lookup(request: &Message, upstream: &Message) -> Result<Vec<u8>> {
    let mut response = upstream.clone();
    response.metadata.id = request.metadata.id;
    response.metadata.message_type = MessageType::Response;
    encode(&response)
}

fn encode_stale_lookup(request: &Message, cached: &Message) -> Result<Vec<u8>> {
    let mut response = cached.clone();
    response.metadata.id = request.metadata.id;
    response.metadata.message_type = MessageType::Response;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    response.edns = None;
    for record in response
        .answers
        .iter_mut()
        .chain(response.authorities.iter_mut())
        .chain(response.additionals.iter_mut())
    {
        if record.record_type() != RecordType::OPT {
            record.ttl = STALE_TTL_SECS;
        }
    }
    encode(&response)
}

fn encode_answers(request: &Message, answers: Vec<Record>) -> Result<Vec<u8>> {
    let mut response = base_response(request);
    response.answers = answers;
    encode(&response)
}

fn encode_nxdomain(request: &Message, authorities: Vec<Record>) -> Result<Vec<u8>> {
    let mut response = base_response(request);
    response.metadata.response_code = ResponseCode::NXDomain;
    response.authorities = authorities;
    encode(&response)
}

fn encode_nodata(request: &Message, authorities: Vec<Record>) -> Result<Vec<u8>> {
    let mut response = base_response(request);
    response.authorities = authorities;
    encode(&response)
}

fn encode_servfail(request: &Message) -> Result<Vec<u8>> {
    let mut response = base_response(request);
    response.metadata.response_code = ResponseCode::ServFail;
    encode(&response)
}

fn base_response(request: &Message) -> Message {
    let mut response = Message::response(request.metadata.id, OpCode::Query);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.queries = request.queries.clone();
    response
}

fn encode(message: &Message) -> Result<Vec<u8>> {
    message
        .to_bytes()
        .map_err(|error| TunshareError::Resolver(format!("encode: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::lists::parse_list_body;
    use hickory_resolver::proto::op::Query;
    use hickory_resolver::proto::rr::rdata::{A, SOA};
    use hickory_resolver::proto::rr::Name;
    use std::collections::HashSet;
    use std::str::FromStr;

    fn lists(block: &[&str], allow: &[&str]) -> ResolverLists {
        let mut block_set = HashSet::new();
        let mut allow_set = HashSet::new();
        parse_list_body(&block.join("\n"), &mut block_set);
        parse_list_body(&allow.join("\n"), &mut allow_set);
        ResolverLists {
            block: DomainSet::new(block_set),
            allow: DomainSet::new(allow_set),
            block_enabled: true,
            allow_enabled: true,
        }
    }

    fn name(value: &str) -> Name {
        Name::from_str(value).expect("test name")
    }

    fn query_message(qname: &str, qtype: RecordType) -> Message {
        let mut request = Message::query();
        request.queries.push(Query::query(name(qname), qtype));
        request
    }

    fn no_records_error(qname: &str, qtype: RecordType, code: ResponseCode) -> NetError {
        let mut no_records = NoRecords::new(Query::query(name(qname), qtype), code);
        let soa = SOA::new(
            name("ns.example."),
            name("hostmaster.example."),
            1,
            3600,
            600,
            86400,
            1800,
        );
        no_records.soa = Some(Box::new(Record::from_rdata(name("example."), 1800, soa)));
        NetError::from(no_records)
    }

    fn decode(bytes: &[u8]) -> Message {
        Message::from_bytes(bytes).expect("response decodes")
    }

    fn respond_packet(qname: &str, qtype: RecordType, error: NetError) -> Message {
        let request = query_message(qname, qtype);
        match reply_from_lookup_error(&request, qname, qtype, error) {
            QueryReply::Packet(bytes) => decode(&bytes),
            QueryReply::Drop => panic!("expected packet response for {qname}"),
        }
    }

    #[test]
    fn classify_block_wins_over_allow() {
        let lists = lists(&["ads.example.com"], &["example.com"]);
        assert_eq!(classify("ads.example.com.", &lists), Decision::Block);
        assert_eq!(classify("shop.example.com.", &lists), Decision::Allow);
        assert_eq!(classify("google.com.", &lists), Decision::Vpn);
    }

    #[test]
    fn classify_respects_enabled_flags() {
        let mut lists = lists(&["ads.example.com"], &["digikala.com"]);
        lists.block_enabled = false;
        assert_eq!(classify("ads.example.com", &lists), Decision::Vpn);
        lists.allow_enabled = false;
        assert_eq!(classify("shop.digikala.com", &lists), Decision::Vpn);
    }

    #[test]
    fn no_records_noerror_is_nodata_with_soa() {
        let qname = "gym.example.";
        let response = respond_packet(
            qname,
            RecordType::CNAME,
            no_records_error(qname, RecordType::CNAME, ResponseCode::NoError),
        );
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.is_empty());
        assert_eq!(response.authorities.len(), 1);
        assert!(matches!(response.authorities[0].data, RData::SOA(_)));
    }

    #[test]
    fn no_records_noerror_without_soa_is_nodata() {
        let qname = "gym.example.";
        let error = NetError::from(NoRecords::new(
            Query::query(name(qname), RecordType::CNAME),
            ResponseCode::NoError,
        ));
        let response = respond_packet(qname, RecordType::CNAME, error);
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.is_empty());
        assert!(response.authorities.is_empty());
    }

    #[test]
    fn no_records_nxdomain_is_nxdomain_with_soa() {
        let qname = "missing.example.";
        let response = respond_packet(
            qname,
            RecordType::A,
            no_records_error(qname, RecordType::A, ResponseCode::NXDomain),
        );
        assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
        assert!(response.answers.is_empty());
        assert_eq!(response.authorities.len(), 1);
        assert!(matches!(response.authorities[0].data, RData::SOA(_)));
    }

    #[test]
    fn transport_errors_drop_while_upstream_servfail_forwards() {
        let qname = "gym.example.";
        let request = query_message(qname, RecordType::A);
        for transport_error in [
            NetError::Timeout,
            NetError::from(std::io::Error::other("upstream closed")),
            NetError::Busy,
            NetError::NoConnections,
            NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)),
        ] {
            assert_eq!(
                reply_from_lookup_error(&request, qname, RecordType::A, transport_error),
                QueryReply::Drop
            );
        }

        for upstream_servfail in [
            NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
            no_records_error(qname, RecordType::A, ResponseCode::ServFail),
        ] {
            let response = respond_packet(qname, RecordType::A, upstream_servfail);
            assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
            assert!(response.answers.is_empty());
        }
    }

    #[test]
    fn stale_cache_expires_and_caps_entries() {
        let start = Instant::now();
        let mut cache = StaleCache::new(2, Duration::from_secs(60));
        let make_msg = |qname: &str, ip: Ipv4Addr| {
            let mut msg = Message::response(1, OpCode::Query);
            msg.answers
                .push(Record::from_rdata(name(qname), 300, RData::A(A(ip))));
            msg
        };

        cache.record(
            "first.example.",
            RecordType::A,
            &make_msg("first.example.", Ipv4Addr::new(198, 51, 100, 1)),
            start,
        );
        cache.record(
            "second.example.",
            RecordType::A,
            &make_msg("second.example.", Ipv4Addr::new(198, 51, 100, 2)),
            start + Duration::from_secs(10),
        );
        // Inserting a third entry evicts the oldest (`first.example.`).
        cache.record(
            "third.example.",
            RecordType::A,
            &make_msg("third.example.", Ipv4Addr::new(198, 51, 100, 3)),
            start + Duration::from_secs(20),
        );
        assert!(cache
            .get(
                "first.example",
                RecordType::A,
                start + Duration::from_secs(25)
            )
            .is_none());
        assert!(cache
            .get(
                "SECOND.EXAMPLE.",
                RecordType::A,
                start + Duration::from_secs(25)
            )
            .is_some());
        // Past max_age (60s from stored_at = t+10s -> expired at t+71s).
        assert!(cache
            .get(
                "second.example.",
                RecordType::A,
                start + Duration::from_secs(71)
            )
            .is_none());
    }

    fn a_record_with_ttl(request: &Message, address: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        response.queries = request.queries.clone();
        let qname = request.queries[0].name().clone();
        response.answers = vec![Record::from_rdata(qname, ttl, RData::A(A(address)))];
        response.to_bytes().expect("encode answer")
    }

    fn resolver_at_with_timeout(
        addr: SocketAddr,
        timeout: Duration,
        attempts: usize,
    ) -> Resolver<BoundIfProvider> {
        let mut connection = ConnectionConfig::udp();
        connection.port = addr.port();
        let mut config = ResolverConfig::default();
        config.name_servers = vec![NameServerConfig::new(addr.ip(), true, vec![connection])];
        let provider = BoundIfProvider::for_tunnel("lo0").expect("lo0 BoundIfProvider");
        let mut builder = Resolver::builder_with_config(config, provider);
        apply_vpn_lookup_bounds(builder.options_mut());
        builder.options_mut().timeout = timeout;
        builder.options_mut().attempts = attempts;
        builder.build().expect("resolver")
    }

    fn test_server_inner(upstream: Resolver<BoundIfProvider>) -> Arc<ServerInner> {
        Arc::new(ServerInner {
            lists: Arc::new(RwLock::new(ResolverLists::default())),
            vpn_upstream: Arc::new(StdRwLock::new(upstream)),
            wan_upstream: Arc::new(StdRwLock::new(None)),
            bypass: Arc::new(AsyncMutex::new(HashMap::new())),
            stale_cache: Arc::new(StdMutex::new(StaleCache::default())),
            blocked_queries: Arc::new(AtomicU64::new(0)),
        })
    }

    #[tokio::test]
    async fn vpn_blackhole_serves_stale_for_warm_names_and_drops_cold_names() {
        use std::sync::atomic::AtomicBool;

        let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("upstream"));
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let blackhole = Arc::new(AtomicBool::new(false));
        let blackhole_flag = Arc::clone(&blackhole);

        tokio::spawn(async move {
            let mut buf = [0u8; UDP_BUF];
            loop {
                let Ok((len, from)) = upstream.recv_from(&mut buf).await else {
                    return;
                };
                if blackhole_flag.load(Ordering::SeqCst) {
                    continue;
                }
                let Ok(request) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                // TTL=0 keeps Hickory's positive cache from masking the blackhole
                // on the immediate follow-up query without sleeping.
                let response = a_record_with_ttl(&request, Ipv4Addr::new(198, 51, 100, 7), 0);
                let _ = upstream.send_to(&response, from).await;
            }
        });

        let listen = UdpSocket::bind("127.0.0.1:0").await.expect("listen");
        let listen_addr = listen.local_addr().expect("listen addr");
        let inner = test_server_inner(resolver_at_with_timeout(
            upstream_addr,
            Duration::from_millis(60),
            2,
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(udp_loop(listen, inner, shutdown_rx));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        let mut buf = [0u8; UDP_BUF];

        // 1. Warm `api.example.com.` while tunnel is healthy.
        let mut warm_req = query_message("api.example.com.", RecordType::A);
        warm_req.metadata.id = 0x1111;
        client
            .send_to(&warm_req.to_bytes().expect("encode"), listen_addr)
            .await
            .expect("send warm");
        let (len, _) = tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buf))
            .await
            .expect("warm reply")
            .expect("recv warm");
        let warm_resp = decode(&buf[..len]);
        assert_eq!(warm_resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(warm_resp.answers.len(), 1);

        // 2. Blackhole the tunnel: cold domain must drop (no SERVFAIL packet),
        //    while warm `API.EXAMPLE.COM.` serves stale with TTL=5s.
        blackhole.store(true, Ordering::SeqCst);

        let mut cold_req = query_message("cold.example.com.", RecordType::A);
        cold_req.metadata.id = 0x2222;
        client
            .send_to(&cold_req.to_bytes().expect("encode"), listen_addr)
            .await
            .expect("send cold");
        let cold_recv =
            tokio::time::timeout(Duration::from_millis(220), client.recv_from(&mut buf)).await;
        assert!(
            cold_recv.is_err(),
            "cold timeout must drop reply instead of fabricating SERVFAIL"
        );

        let mut stale_req = query_message("API.EXAMPLE.COM.", RecordType::A);
        stale_req.metadata.id = 0x3333;
        client
            .send_to(&stale_req.to_bytes().expect("encode"), listen_addr)
            .await
            .expect("send stale");
        let (len, _) = tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buf))
            .await
            .expect("stale reply")
            .expect("recv stale");
        let stale_resp = decode(&buf[..len]);
        assert_eq!(stale_resp.metadata.id, 0x3333);
        assert_eq!(stale_resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(stale_resp.answers.len(), 1);
        assert_eq!(stale_resp.answers[0].ttl, STALE_TTL_SECS);
        assert!(matches!(
            stale_resp.answers[0].data,
            RData::A(addr) if addr.0 == Ipv4Addr::new(198, 51, 100, 7)
        ));

        let _ = shutdown_tx.send(true);
    }

    /// The VPN lookup timeout is 1s. A serial receive loop cannot answer the
    /// second name before that, because it is still waiting on the first.
    #[tokio::test]
    async fn held_lookup_does_not_block_the_next_query() {
        let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("upstream"));
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut seen_tx = Some(seen_tx);
            let mut release_rx = Some(release_rx);
            let mut buf = [0u8; UDP_BUF];
            loop {
                let Ok((len, from)) = upstream.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(request) = Message::from_bytes(&buf[..len]) else {
                    continue;
                };
                let held = request
                    .queries
                    .first()
                    .is_some_and(|query| query.name().to_ascii().starts_with("held."));
                if held {
                    if let Some(seen_tx) = seen_tx.take() {
                        let _ = seen_tx.send(());
                    }
                    let Some(release_rx) = release_rx.take() else {
                        continue;
                    };
                    let upstream = Arc::clone(&upstream);
                    let response = a_record_with_ttl(&request, Ipv4Addr::new(203, 0, 113, 1), 60);
                    tokio::spawn(async move {
                        let _ = release_rx.await;
                        let _ = upstream.send_to(&response, from).await;
                    });
                    continue;
                }
                let response = a_record_with_ttl(&request, Ipv4Addr::new(203, 0, 113, 2), 60);
                let _ = upstream.send_to(&response, from).await;
            }
        });

        let listen = UdpSocket::bind("127.0.0.1:0").await.expect("listen");
        let listen_addr = listen.local_addr().expect("listen addr");
        let inner = test_server_inner(resolver_at_with_timeout(
            upstream_addr,
            VPN_LOOKUP_TIMEOUT,
            VPN_LOOKUP_ATTEMPTS,
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(udp_loop(listen, inner, shutdown_rx));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
        let held = query_message("held.example.com.", RecordType::A)
            .to_bytes()
            .expect("held query");
        client.send_to(&held, listen_addr).await.expect("send held");
        seen_rx.await.expect("upstream saw the held query");

        let next = query_message("next.example.com.", RecordType::A)
            .to_bytes()
            .expect("next query");
        client.send_to(&next, listen_addr).await.expect("send next");
        let mut buf = [0u8; UDP_BUF];
        let (len, _) = tokio::time::timeout(Duration::from_millis(400), client.recv_from(&mut buf))
            .await
            .expect("second query answered while the first lookup is still held")
            .expect("recv");
        let response = Message::from_bytes(&buf[..len]).expect("response");
        let name = response
            .queries
            .first()
            .expect("question")
            .name()
            .to_ascii();
        assert!(
            name.starts_with("next."),
            "answered <{name}> while held.example.com was still outstanding"
        );
        assert!(matches!(
            response.answers.first().map(|record| &record.data),
            Some(RData::A(address)) if address.0 == Ipv4Addr::new(203, 0, 113, 2)
        ));

        let _ = release_tx.send(());
        let _ = shutdown_tx.send(true);
    }
}
