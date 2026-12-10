use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::meter::{Counters, Meter};
use crate::{
    Config,
    config::{Inbound, Outbound},
    vless,
    wire::{Target, invalid},
};
use mvpn_hysteria2 as hy;
pub(crate) const DEADLINE: Duration = Duration::from_secs(10);
pub(crate) const UDP_IDLE: Duration = Duration::from_secs(60);
pub(crate) trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}
pub(crate) type Stream = Box<dyn IoStream>;
type Pool = (hy::ClientConfig, tokio::sync::Mutex<Option<hy::Client>>);

pub(crate) struct Snapshot {
    pub refresh_tasks: TaskTracker,
    pub refresh_stop: CancellationToken,
    pub sets: crate::ruleset::Table,
    owners: crate::process::Owners,
    pub egress: crate::platform::Egress,
    pub cfg: Config,
    clients: HashMap<String, Pool>,
    pub groups: HashMap<String, crate::urltest::Group>,
    pub resolver: Option<crate::dns::Resolver>,
}
impl Snapshot {
    async fn prepare_sets(
        self: &Arc<Self>,
        choices: Arc<HashMap<String, String>>,
        mode: &'static str,
        epoch: u64,
    ) -> io::Result<Vec<crate::ruleset::PendingSet>> {
        let ctx = crate::resolve::Context {
            snapshot: self.clone(),
            choices,
            mode,
            epoch,
        };
        self.sets.prepare(&ctx).await
    }

    fn new(
        cfg: Config,
        egress: crate::platform::Egress,
        refresh_tasks: TaskTracker,
    ) -> io::Result<Self> {
        let clients = cfg
            .outbounds
            .iter()
            .filter(|o| o.kind == "hysteria2")
            .map(|o| {
                let client = o.hy_client()?;
                Ok((o.tag.clone(), (client, tokio::sync::Mutex::new(None))))
            })
            .collect::<io::Result<_>>()?;
        let groups = cfg
            .outbounds
            .iter()
            .filter(|o| o.kind == "urltest")
            .map(|o| {
                Ok((
                    o.tag.clone(),
                    crate::urltest::Group::new(o, "outbound").map_err(io::Error::other)?,
                ))
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            sets: crate::ruleset::Table::new(&cfg.route.rule_set),
            owners: Default::default(),
            refresh_tasks,
            refresh_stop: CancellationToken::new(),
            egress,
            groups,
            resolver: cfg
                .dns
                .clone()
                .or_else(|| egress.managed().then(crate::dns::DnsConfig::system))
                .map(crate::dns::Resolver::new)
                .transpose()?,
            cfg,
            clients,
        })
    }
    pub async fn tcp(&self, peers: &[SocketAddr]) -> io::Result<TcpStream> {
        self.egress.tcp(peers, Default::default()).await
    }
    pub async fn hy(
        &self,
        ctx: &crate::resolve::Context,
        out: &Outbound,
    ) -> io::Result<hy::Client> {
        let (cfg, lock) = &self.clients[&out.tag];
        let mut current = lock.lock().await;
        if let Some(client) = current.as_ref().filter(|c| !c.is_closed()) {
            return Ok(client.clone());
        }
        let peers = ctx.endpoint_ips(out).await?;
        let mut last = invalid("no reachable QUIC endpoint");
        for ip in peers {
            let peer = SocketAddr::new(ip, out.server_port);
            let socket = match self.egress.udp(peer) {
                Ok(s) => s,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match cfg.connect_on(peer, socket).await {
                Ok(client) => {
                    *current = Some(client.clone());
                    return Ok(client);
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}
impl Outbound {
    pub(crate) fn reality(&self) -> io::Result<vless::reality::Reality> {
        let keys = self
            .tls
            .reality
            .as_ref()
            .ok_or_else(|| invalid("missing REALITY keys"))?;
        let browser = vless::reality::Browser::from_alias(&self.tls.utls.fingerprint)
            .ok_or_else(|| invalid("unsupported TLS profile"))?;
        vless::reality::Reality::new(
            &self.tls.server_name,
            &keys.public_key,
            keys.short_id.first().map_or("", String::as_str),
            browser,
        )
    }
    pub async fn dial_vless(
        &self,
        ctx: &crate::resolve::Context,
        dst: &Target,
        command: vless::Command,
    ) -> io::Result<Stream> {
        let stream = ctx.endpoint_tcp(self).await?;
        let user = vless::parse_uuid(&self.uuid)?;
        if self.tls.reality.is_some() {
            Ok(Box::new(
                vless::reality::connect(
                    stream,
                    &self.reality()?,
                    &user,
                    command,
                    &dst.host,
                    dst.port,
                )
                .await?,
            ))
        } else {
            Ok(Box::new(
                vless::client(stream, &user, command, &dst.host, dst.port).await?,
            ))
        }
    }
    pub(crate) fn hy_client(&self) -> io::Result<hy::ClientConfig> {
        let ca = (!self.tls.certificate.is_empty()).then(|| self.tls.certificate.join("\n"));
        hy::ClientConfig::new(
            self.server.clone(),
            self.server_port,
            self.tls.server_name.clone(),
            self.password.clone(),
            ca,
        )?
        .with_bbr_profile(&self.bbr_profile)?
        .with_down_mbps(self.down_mbps as u64)?
        .with_up_mbps(self.up_mbps as u64)
    }
}
impl Inbound {
    pub(crate) fn reality_server(&self) -> io::Result<mvpn_reality_server::Server> {
        let keys = self
            .tls
            .reality
            .as_ref()
            .ok_or_else(|| invalid("missing server keys"))?;
        if !crate::wire::valid_host(&keys.handshake.server) {
            return Err(invalid("invalid handshake server"));
        }
        mvpn_reality_server::Server::new(
            &self.tls.server_name,
            &keys.handshake.server,
            keys.handshake.server_port,
            &keys.private_key,
            &keys.short_id,
        )
    }
    pub(crate) fn hy_server(&self) -> io::Result<hy::ServerConfig> {
        hy::ServerConfig::new(
            &self.tls.certificate.join("\n"),
            &self.tls.key.join("\n"),
            self.users.iter().map(|u| u.password.clone()).collect(),
        )?
        .with_bbr_profile(&self.bbr_profile)?
        .with_bandwidth(
            self.up_mbps as u64,
            self.down_mbps as u64,
            self.ignore_client_bandwidth,
        )
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Rule,
    Direct,
}
impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "Rule",
            Self::Direct => "Direct",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub generation: u64,
    pub running: bool,
    pub revision: u64,
    pub connections: usize,
    pub mode: Mode,
}
#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub id: u64,
    pub revision: u64,
    pub inbound: String,
    pub outbound: String,
    pub network: &'static str,
    pub sent_bytes: u64,
    pub received_bytes: u64,
}
struct Active {
    info: ConnectionInfo,
    bytes: Arc<Counters>,
    selectors: Vec<String>,
    cancel: CancellationToken,
}
struct Live {
    snapshot: Arc<Snapshot>,
    generation: u64,
    running: bool,
    revision: u64,
    probes: CancellationToken,
    network_changed: CancellationToken,
    choices: Arc<HashMap<String, String>>,
    epoch: u64,
    mode: Mode,
    next: u64,
    connections: HashMap<u64, Active>,
}
impl Live {
    fn advance_network(&mut self) {
        self.epoch += 1;
        std::mem::take(&mut self.network_changed).cancel();
    }

    fn context(&self) -> crate::resolve::Context {
        crate::resolve::Context {
            snapshot: self.snapshot.clone(),
            choices: self.choices.clone(),
            mode: self.mode.as_str(),
            epoch: self.epoch,
        }
    }
    fn status(&self) -> Status {
        Status {
            generation: self.generation,
            running: self.running,
            revision: self.revision,
            connections: self.connections.len(),
            mode: self.mode,
        }
    }
    fn resolve_group<'a>(
        &'a self,
        mut tag: &'a str,
        network: &str,
    ) -> io::Result<(Option<usize>, Vec<String>)> {
        let cfg = &self.snapshot.cfg;
        let mut selectors = Vec::new();
        loop {
            let index = *cfg
                .indices
                .get(tag)
                .ok_or_else(|| invalid("unknown outbound"))?;
            let out = &cfg.outbounds[index];
            if out.kind == "urltest" {
                selectors.push(tag.to_owned());
                let member = self.snapshot.groups[tag].choice(&self.snapshot, out, network)?;
                tag = &cfg.outbounds[cfg.indices[&member]].tag;
                continue;
            }
            if out.kind != "selector" {
                if out.kind == "block" || (!out.network.is_empty() && out.network != network) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "outbound rejected",
                    ));
                }
                return Ok((Some(index), selectors));
            }
            selectors.push(tag.to_owned());
            tag = self
                .choices
                .get(tag)
                .map(String::as_str)
                .unwrap_or_else(|| {
                    if out.default.is_empty() {
                        &out.outbounds[0]
                    } else {
                        &out.default
                    }
                });
        }
    }
}

pub(crate) struct Shared {
    live: Mutex<Live>,
    state: watch::Sender<Status>,
    pub stop: CancellationToken,
    pub tasks: TaskTracker,
    pub slots: Arc<Semaphore>,
    pub totals: Arc<Counters>,
}
impl Shared {
    fn active(snapshot: Arc<Snapshot>, tasks: TaskTracker) -> (Arc<Self>, CancellationToken) {
        static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let probes = CancellationToken::new();
        let live = Live {
            snapshot,
            generation: GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            running: true,
            revision: 1,
            probes: probes.clone(),
            network_changed: CancellationToken::new(),
            choices: Arc::default(),
            epoch: 0,
            mode: Mode::Rule,
            next: 1,
            connections: HashMap::new(),
        };
        let shared = Arc::new(Self {
            state: watch::channel(live.status()).0,
            live: Mutex::new(live),
            stop: CancellationToken::new(),
            tasks,
            slots: Arc::new(Semaphore::new(256)),
            totals: Arc::default(),
        });
        (shared, probes)
    }
    pub async fn cover_tcp(&self, host: &str, port: u16) -> io::Result<TcpStream> {
        let ctx = self.live.lock().unwrap().context();
        let ips = ctx.direct_ips(None, host).await?;
        ctx.snapshot
            .tcp(
                &ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect::<Vec<_>>(),
            )
            .await
    }

    fn start_probes(self: &Arc<Self>, snapshot: &Arc<Snapshot>, token: &CancellationToken) {
        for spec in snapshot.sets.remote(&snapshot.cfg.route.rule_set) {
            let (spec, snap, owner, cancel) =
                (spec.clone(), snapshot.clone(), self.clone(), token.clone());
            self.tasks.spawn(async move {
                let worker = async {
                    let mut wait = snap.sets.due(&spec);
                    loop {
                        tokio::time::sleep(wait).await;
                        let (ctx,changed)={let live=owner.live.lock().unwrap();(live.context(),live.network_changed.clone())};
                        if !Arc::ptr_eq(&ctx.snapshot,&snap) {break;}
                        let prepared=tokio::select!{biased;_=changed.cancelled()=>{wait=Duration::ZERO;continue;},r=crate::ruleset::Table::fetch(&ctx,&spec)=>r};
                        let live=owner.live.lock().unwrap();
                        if !Arc::ptr_eq(&live.snapshot,&snap) || owner.stop.is_cancelled(){break;}
                        if changed.is_cancelled(){wait=Duration::ZERO;continue;}
                        wait=match prepared.and_then(|set|snap.sets.publish([set])) {
                            Ok(())=>snap.sets.due(&spec),Err(_)=>{tracing::warn!("rule-set refresh failed; retaining previous data");snap.sets.retry(&spec)}
                        };
                    }
                };
                tokio::select! {_=owner.stop.cancelled()=>{},_=cancel.cancelled()=>{},_=worker=>{}}
            });
        }
        for tag in snapshot.groups.keys() {
            let tag = tag.clone();
            let owner = self.clone();
            let snap = snapshot.clone();
            let cancel = token.clone();
            self.tasks.spawn(async move {
                let group = &snap.groups[&tag];
                let outbound = &snap.cfg.outbounds[snap.cfg.indices[&tag]];
                let worker = async {
                    loop {
                        let ctx = owner.live.lock().unwrap().context();
                        if !Arc::ptr_eq(&ctx.snapshot, &snap) {
                            break;
                        }
                        let result = group.measure(&ctx, outbound).await;
                        {
                            let mut live = owner.live.lock().unwrap();
                            if !Arc::ptr_eq(&live.snapshot, &snap) {
                                break;
                            }
                            if ctx.epoch == live.epoch {
                                let (tcp, udp) = group.update(&snap, outbound, result);
                                if tcp || udp {
                                    live.advance_network();
                                    if outbound.interrupt_exist_connections {
                                        for active in live.connections.values().filter(|a| {
                                            a.selectors.contains(&tag)
                                                && ((tcp && a.info.network == "tcp")
                                                    || (udp && a.info.network == "udp"))
                                        }) {
                                            active.cancel.cancel();
                                        }
                                    }
                                }
                            }
                        }
                        group.wait_next().await;
                    }
                };
                tokio::select! {_=owner.stop.cancelled()=>{},_=cancel.cancelled()=>{},_=worker=>{}}
            });
        }
    }
    pub async fn flow(
        self: &Arc<Self>,
        inbound: &str,
        dst: &Target,
        network: &'static str,
        forced: Option<&str>,
    ) -> io::Result<Flow> {
        self.flow_with(
            inbound,
            dst,
            network,
            forced,
            None,
            &mut crate::sniff::Found::default(),
        )
        .await
    }
    pub async fn flow_with(
        self: &Arc<Self>,
        inbound: &str,
        dst: &Target,
        network: &'static str,
        forced: Option<&str>,
        peer: Option<crate::process::Peer>,
        source: &mut dyn crate::sniff::Source,
    ) -> io::Result<Flow> {
        tokio::select! {_=self.stop.cancelled()=>Err(io::Error::other("engine stopped")),r=timeout(DEADLINE,self.route_flow(inbound,dst,network,forced,peer,source))=>r?}
    }
    async fn route_flow(
        self: &Arc<Self>,
        inbound: &str,
        dst: &Target,
        network: &'static str,
        forced: Option<&str>,
        peer: Option<crate::process::Peer>,
        source: &mut dyn crate::sniff::Source,
    ) -> io::Result<Flow> {
        let mut process = None;
        loop {
            let ctx = self.live.lock().unwrap().context();
            let mut target = dst.clone();
            if let (Ok(ip), Some(resolver)) = (dst.host.parse(), &ctx.snapshot.resolver)
                && let Some(host) = resolver.reverse(ip)?
            {
                target.host = host;
            }
            let cfg = &ctx.snapshot.cfg;
            let mut tag = Some(forced.unwrap_or(&cfg.route.default));
            let mut addresses = vec![];
            let mut found = crate::sniff::Found::default();
            let set_view = ctx.snapshot.sets.view();
            let hijack = forced.is_none()
                && dst.port == 53
                && cfg.inbounds.iter().any(|e| {
                    e.tag == inbound
                        && e.dns_mode == "hijack"
                        && (e.hijack_by_port
                            || dst.host.parse().is_ok_and(|ip| e.dns_address.contains(&ip)))
                });
            if hijack {
                tag = None;
            } else if forced.is_none() {
                for rule in &cfg.route.rules {
                    if rule.predicate.needs_process() && process.is_none() {
                        process = Some(match peer {
                            Some(peer) => ctx.snapshot.owners.name(peer).await,
                            None => None,
                        });
                    }
                    let facts = crate::route::Facts {
                        inbound,
                        host: &target.host,
                        port: target.port,
                        network,
                        mode: ctx.mode,
                        resolved: &addresses,
                        found: &found,
                        process: process.as_ref().and_then(|v| v.as_deref()),
                        sets: &set_view,
                    };
                    if !rule.predicate.matches(&facts) {
                        continue;
                    }
                    match rule.action.as_str() {
                        "sniff" => {
                            if found.protocol.is_empty() {
                                found = source.sniff(&rule.sniffer, rule.wait).await?;
                            }
                        }
                        "hijack-dns" => {
                            tag = None;
                            break;
                        }
                        "reject" => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "route rejected",
                            ));
                        }
                        "resolve" if target.host.parse::<std::net::IpAddr>().is_err() => {
                            let server = (!rule.server.is_empty()).then_some(rule.server.as_str());
                            let strategy =
                                (!rule.strategy.is_empty()).then_some(rule.strategy.as_str());
                            addresses = ctx
                                .snapshot
                                .resolver
                                .as_ref()
                                .ok_or_else(|| invalid("missing resolver"))?
                                .lookup_with_strategy(
                                    &target.host,
                                    server,
                                    ctx.mode,
                                    ctx.epoch,
                                    strategy,
                                    &ctx,
                                )
                                .await?;
                        }
                        "resolve" => {}
                        _ => {
                            tag = Some(&rule.outbound);
                            break;
                        }
                    }
                }
            }
            let mut live = self.live.lock().unwrap();
            if self.stop.is_cancelled() {
                return Err(io::Error::other("engine stopped"));
            }
            if live.connections.len() >= 512 {
                return Err(io::Error::other("connection limit"));
            }
            if !Arc::ptr_eq(&ctx.snapshot, &live.snapshot) || ctx.epoch != live.epoch {
                continue;
            }
            let (index, selectors) = match tag {
                Some(tag) => live.resolve_group(tag, network)?,
                None => (None, Vec::new()),
            };
            let id = live.next;
            live.next += 1;
            let cancel = self.stop.child_token();
            let bytes: Arc<Counters> = Arc::default();
            let info = ConnectionInfo {
                id,
                sent_bytes: 0,
                received_bytes: 0,
                revision: live.revision,
                inbound: inbound.into(),
                outbound: index.map_or_else(
                    || "hijack-dns".into(),
                    |i| live.snapshot.cfg.outbounds[i].tag.clone(),
                ),
                network,
            };
            live.connections.insert(
                id,
                Active {
                    info,
                    bytes: bytes.clone(),
                    selectors,
                    cancel: cancel.clone(),
                },
            );
            self.state.send_replace(live.status());
            return Ok(Flow {
                bytes,
                target,
                addresses,
                context: ctx,
                shared: self.clone(),
                snapshot: live.snapshot.clone(),
                index,
                id,
                cancel,
            });
        }
    }
}
pub(crate) struct Flow {
    pub context: crate::resolve::Context,
    pub shared: Arc<Shared>,
    pub bytes: Arc<Counters>,
    pub snapshot: Arc<Snapshot>,
    pub target: Target,
    pub addresses: Vec<std::net::IpAddr>,
    index: Option<usize>,
    id: u64,
    pub cancel: CancellationToken,
}
impl Flow {
    pub fn out(&self) -> Option<&Outbound> {
        self.index.map(|i| &self.snapshot.cfg.outbounds[i])
    }
    pub async fn open_tcp(&self) -> io::Result<Stream> {
        let dst = &self.target;
        let Some(out) = self.out() else {
            let (r, w) = tokio::io::duplex(65536);
            let ctx = self.context.clone();
            let cancel = self.cancel.clone();
            self.shared.tasks.spawn(async move {
                tokio::select! {_=cancel.cancelled()=>{},_=ctx.serve_dns_tcp(w)=>{}}
            });
            return Ok(Box::new(r));
        };
        let dial = async {
            if out.kind == "direct" {
                let peers = if self.addresses.is_empty() {
                    self.context.direct_ips(Some(out), &dst.host).await?
                } else {
                    self.addresses.clone()
                };
                let addrs: Vec<_> = peers
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, dst.port))
                    .collect();
                return Ok(
                    Box::new(self.snapshot.egress.tcp(&addrs, out.tcp_options).await?) as Stream,
                );
            }
            if self.addresses.is_empty() {
                return crate::resolve::dial_proxy(&self.context, out, dst).await;
            }
            let mut last = invalid("no reachable destination address");
            for ip in &self.addresses {
                let concrete = Target::new(&ip.to_string(), dst.port)?;
                match crate::resolve::dial_proxy(&self.context, out, &concrete).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last = e,
                }
            }
            Err(last)
        };
        tokio::select! { _=self.cancel.cancelled()=>Err(io::Error::other("connection cancelled")), r=timeout(DEADLINE.max(out.tcp_options.connect),dial)=>Ok(Box::new(Meter{stream:r??,totals:self.shared.totals.clone(),session:self.bytes.clone()}) as Stream) }
    }
    pub async fn relay(&self, mut incoming: impl IoStream, mut outgoing: Stream) -> io::Result<()> {
        tokio::select! {
            _=self.cancel.cancelled()=>Ok(()),
            r=tokio::io::copy_bidirectional(&mut incoming,&mut outgoing)=>{
                r.map(|_|())
            }
        }
    }
}
impl Drop for Flow {
    fn drop(&mut self) {
        let mut live = self.shared.live.lock().unwrap();
        live.connections.remove(&self.id);
        self.shared.state.send_replace(live.status());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    Applied(u64),
    RestartRequired,
}
pub struct Engine {
    pub(crate) shared: Arc<Shared>,
    listeners: Vec<(String, SocketAddr)>,
    tun_names: Vec<(String, String)>,
}

enum Listener {
    Tcp(TcpListener),
    Hy(hy::Server),
}
impl Engine {
    pub async fn start(cfg: Config) -> io::Result<Self> {
        Self::start_inner(cfg, None).await
    }

    /// Run with interfaces already configured by the host or a privileged helper.
    /// Each TUN tag must have exactly one handle. The provider owns OS policy and
    /// egress exceptions; configure manual routes and disabled OS DNS in this mode.
    pub async fn start_with_tun(
        cfg: Config,
        devices: HashMap<String, tun_rs::AsyncDevice>,
    ) -> io::Result<Self> {
        let tuns: Vec<_> = cfg.inbounds.iter().filter(|i| i.kind == "tun").collect();
        if devices.len() != tuns.len() || tuns.iter().any(|i| !devices.contains_key(&i.tag)) {
            return Err(invalid(
                "provided TUN handles must match the configured inbound tags",
            ));
        }
        if tuns
            .iter()
            .any(|i| i.auto_route || i.dns_mode != "disabled")
        {
            return Err(invalid(
                "the external TUN owner manages routes and interface DNS",
            ));
        }
        Self::start_inner(cfg, Some(devices)).await
    }
    async fn start_inner(
        cfg: Config,
        mut devices: Option<HashMap<String, tun_rs::AsyncDevice>>,
    ) -> io::Result<Self> {
        let mut egress = if cfg.route.auto_detect_interface {
            crate::platform::Egress::detected()
        } else {
            crate::platform::Egress::default()
        };
        let mut listeners = vec![];
        let mut bound = vec![];
        let mut tuns = vec![];
        let mut tun_names = vec![];
        for entry in &cfg.inbounds {
            if entry.kind == "tun" {
                let tun = crate::tun::Prepared::open(
                    entry,
                    devices.as_mut().and_then(|d| d.remove(&entry.tag)),
                )
                .await?;
                if entry.auto_route || entry.dns_mode != "disabled" {
                    egress = crate::platform::Egress::tun(tun.index()?);
                }
                tun_names.push((entry.tag.clone(), tun.name()?));
                tuns.push((entry.tag.clone(), tun));
                continue;
            }
            let (socket, addr) = if entry.kind == "hysteria2" {
                let s = hy::Server::bind(entry.addr(), entry.hy_server()?)?;
                let addr = s.local_addr()?;
                (Listener::Hy(s), addr)
            } else {
                let s = TcpListener::bind(entry.addr()).await?;
                let addr = s.local_addr()?;
                (Listener::Tcp(s), addr)
            };
            bound.push((entry.clone(), socket));
            listeners.push((entry.tag.clone(), addr));
        }
        let tasks = TaskTracker::new();
        let snapshot = Arc::new(Snapshot::new(cfg, egress, tasks.clone())?);
        let initial_sets = snapshot.prepare_sets(Arc::default(), "Rule", 0).await?;
        snapshot.sets.publish(initial_sets)?;
        let (shared, probes) = Shared::active(snapshot.clone(), tasks);
        for (inbound, socket) in bound {
            let owner = shared.clone();
            shared.tasks.spawn(async move {
                let inbound=Arc::new(inbound);
                loop {
                    let permit=tokio::select!{_=owner.stop.cancelled()=>break,p=owner.slots.clone().acquire_owned()=>p.unwrap()};
                    let accepted=tokio::select!{
                        _=owner.stop.cancelled()=>break,
                        a=async { match &socket{
                            Listener::Tcp(s)=>s.accept().await.map(|(s,_)|crate::proxy::Accepted::Tcp(s)),
                            Listener::Hy(s)=>s.accept().await.map(crate::proxy::Accepted::Hy)
                        }}=>a
                    };
                    let accepted=match accepted { Ok(s)=>s,Err(_)=>{tokio::time::sleep(Duration::from_millis(100)).await;continue;} };
                    let engine=owner.clone();let inbound=inbound.clone();
                    owner.tasks.spawn(async move {
                        let _permit=permit;
                        tokio::select!{_=engine.stop.cancelled()=>{},r=crate::proxy::serve(&engine,&inbound,accepted)=>{
                            if let Err(e)=r{tracing::debug!(kind=?e.kind(),"proxy request ended");}
                        }}
                    });
                }
            });
        }
        for (tag, tun) in tuns {
            let owner = shared.clone();
            shared.tasks.spawn(async move {
                tokio::select! {_=owner.stop.cancelled()=>{},r=tun.run(&owner,&tag)=>{
                    if let Err(e)=r{tracing::error!(kind=?e.kind(),"TUN stopped");}
                    owner.stop.cancel();
                }}
            });
        }
        shared.start_probes(&snapshot, &probes);
        Ok(Self {
            shared,
            listeners,
            tun_names,
        })
    }
    pub async fn lookup(
        &self,
        name: &str,
        server: Option<&str>,
    ) -> io::Result<Vec<std::net::IpAddr>> {
        let context = self.shared.live.lock().unwrap().context();
        tokio::select! {_=self.shared.stop.cancelled()=>Err(io::Error::other("engine stopped")),r=timeout(DEADLINE,context.lookup(name,server))=>r?}
    }
    pub fn tun_interfaces(&self) -> &[(String, String)] {
        &self.tun_names
    }
    pub async fn wait_stopped(&self) {
        self.shared.stop.cancelled().await;
    }
    pub fn listeners(&self) -> &[(String, SocketAddr)] {
        &self.listeners
    }
    pub fn subscribe(&self) -> watch::Receiver<Status> {
        self.shared.state.subscribe()
    }
    pub fn probe_delays(&self, group: &str) -> Option<HashMap<String, Duration>> {
        self.shared
            .live
            .lock()
            .unwrap()
            .snapshot
            .groups
            .get(group)
            .map(|g| g.history())
    }
    pub fn status(&self) -> Status {
        *self.shared.state.borrow()
    }
    pub fn connections(&self) -> Vec<ConnectionInfo> {
        self.shared
            .live
            .lock()
            .unwrap()
            .connections
            .values()
            .map(|a| {
                let mut i = a.info.clone();
                (i.sent_bytes, i.received_bytes) = a.bytes.bytes();
                i
            })
            .collect()
    }
    pub fn close(&self, id: u64) -> bool {
        self.shared
            .live
            .lock()
            .unwrap()
            .connections
            .get(&id)
            .is_some_and(|a| {
                a.cancel.cancel();
                true
            })
    }
    pub fn close_all(&self) {
        for a in self.shared.live.lock().unwrap().connections.values() {
            a.cancel.cancel();
        }
    }
    pub fn transferred_bytes(&self) -> (u64, u64) {
        self.shared.totals.bytes()
    }
    pub fn set_mode(&self, mode: Mode) {
        let mut l = self.shared.live.lock().unwrap();
        if l.mode != mode {
            l.advance_network();
        }
        l.mode = mode;
        self.shared.state.send_replace(l.status());
    }
    pub fn select(&self, tag: &str, member: &str) -> io::Result<()> {
        let mut l = self.shared.live.lock().unwrap();
        let cfg = &l.snapshot.cfg;
        let out = cfg
            .indices
            .get(tag)
            .map(|i| &cfg.outbounds[*i])
            .ok_or_else(|| invalid("unknown selector"))?;
        if out.kind != "selector" || !out.outbounds.iter().any(|m| m == member) {
            return Err(invalid("unknown selector member"));
        }
        let default = if out.default.is_empty() {
            &out.outbounds[0]
        } else {
            &out.default
        };
        let interrupt =
            out.interrupt_exist_connections && l.choices.get(tag).unwrap_or(default) != member;
        if l.choices.get(tag).is_none_or(|s| s != member) {
            l.advance_network();
        }
        Arc::make_mut(&mut l.choices).insert(tag.into(), member.into());
        if interrupt {
            for a in l
                .connections
                .values()
                .filter(|a| a.selectors.iter().any(|s| s == tag))
            {
                a.cancel.cancel();
            }
        }
        Ok(())
    }
    /// Atomically replace routing and outbound resources. A different listener needs a new engine.
    pub async fn apply(&self, cfg: Config) -> io::Result<Apply> {
        self.apply_revision(cfg, None).await
    }
    pub async fn apply_revision(&self, cfg: Config, expected: Option<u64>) -> io::Result<Apply> {
        let (base, changed) = {
            let live = self.shared.live.lock().unwrap();
            let old = &live.snapshot.cfg;
            if self.shared.stop.is_cancelled() {
                return Err(io::Error::other("engine stopped"));
            }
            if expected.is_some_and(|r| r != live.revision) {
                return Err(io::Error::other("stale revision"));
            }
            if cfg.dns.as_ref().and_then(|d| d.fake_identity())
                != old.dns.as_ref().and_then(|d| d.fake_identity())
                || cfg.inbounds != old.inbounds
                || cfg.route.auto_detect_interface != old.route.auto_detect_interface
                || cfg.log.timestamp != old.log.timestamp
                || cfg.log.level != old.log.level
                || cfg.log.disabled != old.log.disabled
            {
                return Ok(Apply::RestartRequired);
            }
            (live.context(), live.network_changed.clone())
        };
        let next = Arc::new(Snapshot::new(
            cfg,
            base.snapshot.egress,
            self.shared.tasks.clone(),
        )?);
        let staged_dns = next.refresh_stop.clone().drop_guard();
        next.sets.inherit(&base.snapshot, &next.cfg.route.rule_set);
        let stale =
            || io::Error::other("stale revision or network context during rule-set preparation");
        let pending = if next.sets.missing(&next.cfg.route.rule_set) {
            tokio::select! {biased;_=self.shared.stop.cancelled()=>return Err(io::Error::other("engine stopped")),_=changed.cancelled()=>return Err(stale()),r=next.prepare_sets(base.choices,base.mode,base.epoch)=>r?}
        } else {
            Vec::new()
        };
        let mut l = self.shared.live.lock().unwrap();
        if self.shared.stop.is_cancelled() {
            return Err(io::Error::other("engine stopped"));
        }
        if expected.is_some_and(|r| r != l.revision) {
            return Err(io::Error::other("stale revision"));
        }
        if next.cfg.dns.as_ref().and_then(|d| d.fake_identity())
            != l.snapshot.cfg.dns.as_ref().and_then(|d| d.fake_identity())
            || next.cfg.inbounds != l.snapshot.cfg.inbounds
            || next.cfg.route.auto_detect_interface != l.snapshot.cfg.route.auto_detect_interface
            || next.cfg.log.timestamp != l.snapshot.cfg.log.timestamp
            || next.cfg.log.level != l.snapshot.cfg.log.level
            || next.cfg.log.disabled != l.snapshot.cfg.log.disabled
        {
            return Ok(Apply::RestartRequired);
        }
        if !pending.is_empty() && changed.is_cancelled() {
            return Err(stale());
        }
        // Serialize the last validity check, cache publication and revision swap
        // with selector/mode changes. Failed or cancelled downloads own no live files.
        next.sets.publish(pending)?;
        let changed: Vec<_> = next
            .cfg
            .outbounds
            .iter()
            .filter(|o| o.kind == "selector" && o.interrupt_exist_connections)
            .filter_map(|out| {
                let old = l
                    .snapshot
                    .cfg
                    .indices
                    .get(&out.tag)
                    .map(|i| &l.snapshot.cfg.outbounds[*i])?;
                if old.kind != "selector" {
                    return None;
                }
                let effective = |o: &Outbound| {
                    l.choices
                        .get(&o.tag)
                        .filter(|m| o.outbounds.contains(m))
                        .cloned()
                        .unwrap_or_else(|| {
                            if o.default.is_empty() {
                                o.outbounds[0].clone()
                            } else {
                                o.default.clone()
                            }
                        })
                };
                (effective(old) != effective(out)).then(|| out.tag.clone())
            })
            .collect();
        for active in l
            .connections
            .values()
            .filter(|a| changed.iter().any(|tag| a.selectors.contains(tag)))
        {
            active.cancel.cancel();
        }
        Arc::make_mut(&mut l.choices).retain(|tag, choice| {
            next.cfg
                .indices
                .get(tag)
                .is_some_and(|i| next.cfg.outbounds[*i].outbounds.contains(choice))
        });
        l.probes.cancel();
        l.probes = CancellationToken::new();
        let probes = l.probes.clone();
        l.snapshot.refresh_stop.cancel();
        l.advance_network();
        staged_dns.disarm();
        l.snapshot = next.clone();
        l.revision += 1;
        let revision = l.revision;
        self.shared.state.send_replace(l.status());
        drop(l);
        self.shared.start_probes(&next, &probes);
        Ok(Apply::Applied(revision))
    }
    /// Time until a TCP stream through this exact outbound can exchange caller-supplied bytes.
    pub async fn probe(
        &self,
        tag: &str,
        host: &str,
        port: u16,
        request: &[u8],
        expected: &[u8],
    ) -> io::Result<Duration> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if expected.is_empty() || expected.len() > 65536 || request.len() > 65536 {
            return Err(invalid("invalid probe size"));
        }
        let dst = Target::new(host, port)?;
        let flow = self.shared.flow("probe", &dst, "tcp", Some(tag)).await?;
        let start = std::time::Instant::now();
        tokio::select! {_=flow.cancel.cancelled()=>Err(io::Error::other("probe cancelled")),r=timeout(DEADLINE,async {
            let mut s=flow.open_tcp().await?;s.write_all(request).await?;
            let mut read=vec![0;expected.len()];s.read_exact(&mut read).await?;
            if read!=expected{return Err(invalid("unexpected probe response"));} Ok(start.elapsed())
        })=>r?}
    }
    pub async fn shutdown(&self) {
        self.shared.stop.cancel();
        {
            let mut live = self.shared.live.lock().unwrap();
            live.snapshot.refresh_stop.cancel();
            live.running = false;
            self.shared.state.send_replace(live.status());
        }
        self.shared.tasks.close();
        self.shared.tasks.wait().await;
        let snapshot = self.shared.live.lock().unwrap().snapshot.clone();
        for (_, client) in snapshot.clients.values() {
            client.lock().await.take();
        }
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.shared.stop.cancel();
        let mut l = self.shared.live.lock().unwrap();
        l.snapshot.refresh_stop.cancel();
        l.running = false;
        self.shared.state.send_replace(l.status());
    }
}

#[cfg(test)]
mod profile_tests;
