//! DNS transports have explicit egress. Selection and cache entries belong to
//! one configuration snapshot and never fall back to the OS resolver.
mod fakeip;
mod transport;
use hickory_proto::rr::{Record, rdata::A};
use ipnet::Ipv4Net;
use std::sync::Arc;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use serde::Deserialize;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::{config::ConfigError, engine::Stream, wire::invalid};

pub(crate) trait DnsDial: Sync {
    fn tcp<'a>(
        &'a self,
        destination: SocketAddr,
        detour: Option<&'a str>,
    ) -> impl Future<Output = io::Result<Stream>> + Send + 'a;
    fn udp<'a>(
        &'a self,
        destination: SocketAddr,
        detour: Option<&'a str>,
        request: &'a [u8],
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send + 'a;
}

#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct DnsConfig {
    servers: Vec<Server>,
    rules: Vec<DnsRule>,
    #[serde(rename = "final")]
    default: String,
    strategy: String,
    disable_cache: bool,
    #[serde(skip)]
    cache_path: Option<PathBuf>,
}

#[derive(Clone, PartialEq, Deserialize)]
struct Server {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default = "unspecified")]
    server: IpAddr,
    #[serde(default)]
    inet4_range: Option<Ipv4Net>,
    #[serde(default)]
    server_port: u16,
    #[serde(default)]
    detour: String,
    #[serde(default)]
    tls: DnsTls,
    #[serde(default = "default_path")]
    path: String,
}
fn unspecified() -> IpAddr {
    std::net::Ipv4Addr::UNSPECIFIED.into()
}
fn default_path() -> String {
    "/dns-query".to_owned()
}

#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
struct DnsTls {
    server_name: String,
    #[serde(deserialize_with = "strings")]
    certificate: Vec<String>,
    certificate_path: Option<PathBuf>,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
struct DnsRule {
    #[serde(rename = "type")]
    kind: String,
    mode: String,
    rules: Vec<DnsRule>,
    invert: bool,
    #[serde(deserialize_with = "strings")]
    domain_regex: Vec<String>,
    #[serde(skip)]
    patterns: Option<Patterns>,
    #[serde(deserialize_with = "strings")]
    domain: Vec<String>,
    #[serde(deserialize_with = "strings")]
    domain_suffix: Vec<String>,
    #[serde(deserialize_with = "strings")]
    query_type: Vec<String>,
    action: String,
    clash_mode: String,
    server: String,
}
#[derive(Clone)]
struct Patterns(regex::RegexSet);
impl PartialEq for Patterns {
    fn eq(&self, other: &Self) -> bool {
        self.0.patterns() == other.0.patterns()
    }
}
fn strings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(one) => vec![one],
        OneOrMany::Many(many) => many,
    })
}
fn config_error(path: String, message: &'static str) -> ConfigError {
    ConfigError { path, message }
}
impl DnsConfig {
    pub(crate) fn has_server(&self, tag: &str) -> bool {
        self.servers.iter().any(|s| s.tag == tag)
    }
    pub(crate) fn configure_cache(&mut self, path: Option<PathBuf>) {
        self.cache_path = path;
    }
    pub(crate) fn fake_identity(&self) -> Option<(Ipv4Net, &Path)> {
        Some((
            self.servers.iter().find_map(|s| s.inet4_range)?,
            self.cache_path.as_deref()?,
        ))
    }

    pub(crate) fn validate(
        &mut self,
        outbounds: &HashMap<String, usize>,
        base: &Path,
    ) -> Result<(), ConfigError> {
        let mut tags = HashSet::new();
        let mut fake = false;
        for (i, s) in self.servers.iter_mut().enumerate() {
            let p = format!("$/dns/servers/{i}");
            if s.tag.is_empty() {
                s.tag = i.to_string();
            }
            if !tags.insert(s.tag.clone()) {
                return Err(config_error(format!("{p}/tag"), "duplicate DNS server tag"));
            }
            if s.kind == "fakeip" {
                if fake {
                    return Err(config_error(
                        format!("{p}/type"),
                        "only one IPv4 FakeIP pool is supported",
                    ));
                }
                fake = true;
                if self.cache_path.is_none() {
                    return Err(config_error(
                        format!("{p}/type"),
                        "FakeIP requires enabled persistent cache_file with store_fakeip",
                    ));
                }
                let pool = s.inet4_range.ok_or_else(|| {
                    config_error(format!("{p}/inet4_range"), "FakeIP requires IPv4 pool")
                })?;
                if pool.prefix_len() > 30 || pool.prefix_len() < 8 || pool.addr() != pool.network()
                {
                    return Err(config_error(
                        format!("{p}/inet4_range"),
                        "expected aligned IPv4 prefix /8 through /30",
                    ));
                }
                continue;
            }
            if !s.detour.is_empty() && !outbounds.contains_key(&s.detour) {
                return Err(config_error(format!("{p}/detour"), "unknown DNS outbound"));
            }
            if s.server_port == 0 {
                s.server_port = match s.kind.as_str() {
                    "https" => 443,
                    "tls" => 853,
                    _ => 53,
                };
            }
            if matches!(s.kind.as_str(), "tls" | "https") {
                if s.tls.server_name.is_empty() {
                    s.tls.server_name = s.server.to_string();
                }
                ServerName::try_from(s.tls.server_name.as_str()).map_err(|_| {
                    config_error(format!("{p}/tls/server_name"), "invalid TLS server name")
                })?;
                if let Some(path) = s.tls.certificate_path.take() {
                    if !s.tls.certificate.is_empty() {
                        return Err(config_error(
                            format!("{p}/tls/certificate"),
                            "choose either inline CA or certificate path",
                        ));
                    }
                    let mut pem = String::new();
                    use std::io::Read;
                    std::fs::File::open(base.join(path))
                        .and_then(|f| f.take(1_048_577).read_to_string(&mut pem))
                        .map_err(|_| {
                            config_error(
                                format!("{p}/tls/certificate_path"),
                                "cannot read DNS CA file",
                            )
                        })?;
                    if pem.len() > 1_048_576 {
                        return Err(config_error(
                            format!("{p}/tls/certificate_path"),
                            "DNS CA file exceeds size limit",
                        ));
                    }
                    s.tls.certificate.push(pem);
                }
                s.tls.client(s.kind == "https").map_err(|_| {
                    config_error(format!("{p}/tls/certificate"), "invalid DNS trust anchors")
                })?;
            }
            if s.kind == "https"
                && (!s.path.starts_with('/')
                    || s.path.starts_with("//")
                    || s.path.parse::<hyper::http::uri::PathAndQuery>().is_err())
            {
                return Err(config_error(
                    format!("{p}/path"),
                    "invalid DNS-over-HTTPS path",
                ));
            }
        }
        if self.default.is_empty() {
            self.default = self
                .servers
                .first()
                .ok_or_else(|| {
                    config_error("$/dns/servers".into(), "at least one DNS server required")
                })?
                .tag
                .clone();
        }
        if !tags.contains(&self.default) {
            return Err(config_error("$/dns/final".into(), "unknown DNS server"));
        }
        for (i, r) in self.rules.iter_mut().enumerate() {
            if r.action != "predefined" && !tags.contains(&r.server) {
                return Err(config_error(
                    format!("$/dns/rules/{i}/server"),
                    "unknown DNS server",
                ));
            }
            r.validate(&format!("$/dns/rules/{i}"), 0)?;
        }
        Ok(())
    }
}

impl DnsRule {
    fn validate(&mut self, p: &str, depth: usize) -> Result<(), ConfigError> {
        if depth >= 16 {
            return Err(config_error(
                p.to_owned(),
                "logical DNS rule is nested too deeply",
            ));
        }
        if self.kind == "logical" {
            for (i, rule) in self.rules.iter_mut().enumerate() {
                rule.validate(&format!("{p}/rules/{i}"), depth + 1)?;
            }
            return Ok(());
        }
        if !self.domain_regex.is_empty() {
            self.patterns = Some(Patterns(
                regex::RegexSetBuilder::new(&self.domain_regex)
                    .size_limit(128 * 1024)
                    .dfa_size_limit(128 * 1024)
                    .build()
                    .map_err(|_| {
                        config_error(
                            format!("{p}/domain_regex"),
                            "invalid or oversized DNS regular expression",
                        )
                    })?,
            ));
        }
        for (field, values) in [
            ("domain", &mut self.domain),
            ("domain_suffix", &mut self.domain_suffix),
        ] {
            for (j, v) in values.iter_mut().enumerate() {
                v.make_ascii_lowercase();
                let canonical = v.strip_suffix('.').unwrap_or(v);
                let hostname = if field == "domain_suffix" {
                    canonical.strip_prefix('.').unwrap_or(canonical)
                } else {
                    canonical
                };
                if hostname.is_empty() || !crate::wire::valid_host(hostname) {
                    return Err(config_error(
                        format!("{p}/{field}/{j}"),
                        "invalid DNS rule name",
                    ));
                }
                v.truncate(canonical.len());
            }
        }
        if self.clash_mode.is_empty()
            && self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.query_type.is_empty()
            && self.domain_regex.is_empty()
        {
            return Err(config_error(p.to_owned(), "empty DNS rule"));
        }
        Ok(())
    }
    fn matches(&self, name: &str, mode: &str, ty: RecordType) -> bool {
        if self.kind == "logical" {
            let matches = |r: &DnsRule| r.matches(name, mode, ty);
            let matched = if self.mode == "and" {
                self.rules.iter().all(matches)
            } else {
                self.rules.iter().any(matches)
            };
            return matched != self.invert;
        }
        let domain_match =
            self.domain.is_empty() && self.domain_suffix.is_empty() && self.patterns.is_none()
                || self.patterns.as_ref().is_some_and(|p| p.0.is_match(name))
                || self.domain.iter().any(|d| d == name)
                || self.domain_suffix.iter().any(|s| {
                    if s.starts_with('.') {
                        return name.ends_with(s);
                    }
                    name == s || name.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
                });
        let matched = (self.clash_mode.is_empty() || self.clash_mode.eq_ignore_ascii_case(mode))
            && domain_match
            && (self.query_type.is_empty()
                || self.query_type.iter().any(|kind| kind == &ty.to_string()));
        matched != self.invert
    }
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: Name,
    ty: RecordType,
    server: usize,
    epoch: u64,
}
struct Entry {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

pub(crate) struct Resolver {
    config: DnsConfig,
    fake: Option<Arc<fakeip::FakeIp>>,
    cache: Mutex<HashMap<CacheKey, Entry>>,
}
impl Resolver {
    pub(crate) fn new(config: DnsConfig) -> io::Result<Self> {
        let fake = config
            .fake_identity()
            .map(|(pool, path)| fakeip::FakeIp::open(path, pool).map(Arc::new))
            .transpose()?;
        Ok(Self {
            config,
            fake,
            cache: Mutex::default(),
        })
    }
    pub(crate) fn reverse(&self, ip: IpAddr) -> io::Result<Option<String>> {
        match &self.fake {
            Some(store) => store.reverse(ip),
            None => Ok(None),
        }
    }
    fn select(
        &self,
        name: &str,
        ty: RecordType,
        explicit: Option<&str>,
        mode: &str,
        inbound_dns: bool,
    ) -> io::Result<Option<usize>> {
        let cfg = &self.config;
        let mut tag = explicit;
        if tag.is_none() {
            for rule in &cfg.rules {
                if !rule.matches(name, mode, ty) {
                    continue;
                }
                if rule.action == "predefined" {
                    return Ok(None);
                }
                if !inbound_dns
                    && cfg
                        .servers
                        .iter()
                        .any(|s| s.tag == rule.server && s.kind == "fakeip")
                {
                    continue;
                }
                tag = Some(&rule.server);
                break;
            }
        }
        let selected = tag.unwrap_or(&cfg.default);
        let idx = cfg
            .servers
            .iter()
            .position(|s| s.tag == selected)
            .ok_or_else(|| invalid("unknown DNS server"))?;
        if cfg.servers[idx].kind == "fakeip" && !inbound_dns {
            return Err(invalid("FakeIP cannot resolve an outbound destination"));
        }
        Ok(Some(idx))
    }
    pub(crate) async fn lookup(
        &self,
        name: &str,
        explicit_server: Option<&str>,
        mode: &str,
        context_epoch: u64,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<IpAddr>> {
        self.lookup_with_strategy(name, explicit_server, mode, context_epoch, None, dial)
            .await
    }
    pub(crate) async fn lookup_with_strategy(
        &self,
        name: &str,
        explicit_server: Option<&str>,
        mode: &str,
        context_epoch: u64,
        strategy: Option<&str>,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = name.parse() {
            return Ok(vec![ip]);
        }
        let normalized = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        if !crate::wire::valid_host(&normalized) {
            return Err(invalid("invalid DNS name"));
        }
        let mut name = Name::from_ascii(&normalized).map_err(|_| invalid("invalid DNS name"))?;
        name.set_fqdn(true);
        let cfg = &self.config;
        let lookup = async |ty| {
            let Some(server) = self.select(&normalized, ty, explicit_server, mode, false)? else {
                return Ok(Vec::new());
            };
            self.family(
                CacheKey {
                    name: name.clone(),
                    ty,
                    server,
                    epoch: context_epoch,
                },
                dial,
            )
            .await
        };
        let strategy = strategy.filter(|s| !s.is_empty()).unwrap_or(&cfg.strategy);
        let values = match strategy {
            "ipv4_only" => lookup(RecordType::A).await?,
            "ipv6_only" => lookup(RecordType::AAAA).await?,
            _ => {
                let (v4, v6) = tokio::join!(lookup(RecordType::A), lookup(RecordType::AAAA));
                let (preferred, other) = if strategy == "prefer_ipv6" {
                    (v6, v4)
                } else {
                    (v4, v6)
                };
                match (preferred, other) {
                    (Ok(mut a), Ok(b)) => {
                        a.extend(b);
                        a
                    }
                    (Ok(a), Err(_)) | (Err(_), Ok(a)) if !a.is_empty() => a,
                    (Err(e), _) | (_, Err(e)) => return Err(e),
                }
            }
        };
        if values.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "DNS name has no address records",
            ));
        }
        Ok(values)
    }
    pub(crate) async fn exchange(
        &self,
        packet: &[u8],
        mode: &str,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<u8>> {
        self.exchange_packet(packet, mode, dial, false).await
    }
    pub(crate) async fn exchange_udp(
        &self,
        packet: &[u8],
        mode: &str,
        dial: &impl DnsDial,
    ) -> io::Result<Vec<u8>> {
        self.exchange_packet(packet, mode, dial, true).await
    }
    async fn exchange_packet(
        &self,
        packet: &[u8],
        mode: &str,
        dial: &impl DnsDial,
        udp: bool,
    ) -> io::Result<Vec<u8>> {
        if packet.len() > 65535 {
            return Err(invalid("oversize DNS request"));
        }
        let mut request =
            Message::from_vec(packet).map_err(|_| invalid("malformed DNS request"))?;
        let [q] = request.queries() else {
            return Err(invalid("DNS requires exactly one question"));
        };
        if request.message_type() != MessageType::Query
            || request.op_code() != OpCode::Query
            || q.query_class() != DNSClass::IN
        {
            return Err(invalid("unsupported DNS question"));
        }
        let q = q.clone();
        let name = q
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let ty = q.query_type();
        let mut reply = Message::new();
        reply
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(request.recursion_desired())
            .set_recursion_available(true)
            .add_query(q.clone());
        let filtered = (self.config.strategy == "ipv4_only" && ty == RecordType::AAAA)
            || (self.config.strategy == "ipv6_only" && ty == RecordType::A);
        if !filtered && let Some(server) = self.select(&name, ty, None, mode, true)? {
            let server = &self.config.servers[server];
            if server.kind == "fakeip" {
                if ty == RecordType::A {
                    if !crate::wire::valid_host(&name) {
                        return Err(invalid("invalid FakeIP domain"));
                    }
                    let store = self
                        .fake
                        .clone()
                        .ok_or_else(|| invalid("FakeIP cache unavailable"))?;
                    let address = tokio::task::spawn_blocking(move || store.allocate(&name))
                        .await
                        .map_err(io::Error::other)??;
                    reply.add_answer(Record::from_rdata(
                        q.name().clone(),
                        600,
                        RData::A(A(address)),
                    ));
                } else if ty != RecordType::AAAA {
                    return Err(invalid("FakeIP supports address queries only"));
                }
            } else {
                let id = getrandom::u32()
                    .map_err(|_| io::Error::other("DNS query ID unavailable"))?
                    as u16;
                let original_id = request.id();
                request.set_id(id);
                let packet = request
                    .to_vec()
                    .map_err(|_| invalid("cannot encode DNS query"))?;
                reply = tokio::time::timeout(Duration::from_secs(8), async {
                    let mut reply = server.exchange(dial, &packet, false).await?;
                    check_envelope(&reply, id, &q)?;
                    if reply.truncated() && server.kind == "udp" {
                        reply = server.exchange(dial, &packet, true).await?;
                        check_envelope(&reply, id, &q)?;
                    }
                    Ok::<_, io::Error>(reply)
                })
                .await??;
                reply.set_id(original_id);
            }
        }
        let wire = reply
            .to_vec()
            .map_err(|_| invalid("cannot encode DNS response"))?;
        if udp && wire.len() > usize::from(request.max_payload()) {
            return reply
                .truncate()
                .to_vec()
                .map_err(|_| invalid("cannot truncate DNS response"));
        }
        Ok(wire)
    }
    async fn family(&self, key: CacheKey, dial: &impl DnsDial) -> io::Result<Vec<IpAddr>> {
        let now = Instant::now();
        if !self.config.disable_cache
            && let Some(entry) = self
                .cache
                .lock()
                .unwrap()
                .get(&key)
                .filter(|e| e.expires > now)
        {
            return Ok(entry.addresses.clone());
        }
        let (addresses, ttl) = tokio::time::timeout(
            Duration::from_secs(8),
            query(&self.config.servers[key.server], &key.name, key.ty, dial),
        )
        .await??;
        if !self.config.disable_cache && ttl > 0 && !addresses.is_empty() {
            let mut cache = self.cache.lock().unwrap();
            if cache.len() >= 1024 {
                cache.retain(|_, entry| entry.expires > now);
                if cache.len() >= 1024
                    && let Some(old) = cache
                        .iter()
                        .min_by_key(|(_, entry)| entry.expires)
                        .map(|(k, _)| k.clone())
                {
                    cache.remove(&old);
                }
            }
            cache.insert(
                key,
                Entry {
                    addresses: addresses.clone(),
                    expires: now + Duration::from_secs(u64::from(ttl)),
                },
            );
        }
        Ok(addresses)
    }
}
async fn query(
    server: &Server,
    start: &Name,
    ty: RecordType,
    dial: &impl DnsDial,
) -> io::Result<(Vec<IpAddr>, u32)> {
    let mut name = start.clone();
    let mut seen = HashSet::new();
    let mut ttl = u32::MAX;
    loop {
        let q = Query::query(name.clone(), ty);
        let mut request = Message::new();
        let id = getrandom::u32().map_err(|_| io::Error::other("DNS query ID unavailable"))? as u16;
        request
            .set_id(id)
            .set_recursion_desired(true)
            .add_query(q.clone());
        let packet = request
            .to_vec()
            .map_err(|_| invalid("cannot encode DNS query"))?;
        let mut response = server.exchange(dial, &packet, false).await?;
        check_envelope(&response, id, &q)?;
        if response.truncated() && server.kind == "udp" {
            response = server.exchange(dial, &packet, true).await?;
            check_envelope(&response, id, &q)?;
        }
        if response.truncated() {
            return Err(invalid("truncated DNS response"));
        }
        match response.response_code() {
            ResponseCode::NoError => {}
            ResponseCode::NXDomain => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "DNS name does not exist",
                ));
            }
            _ => return Err(io::Error::other("DNS server returned failure")),
        };
        let queried = name.clone();
        loop {
            let records = || {
                response
                    .answers()
                    .iter()
                    .filter(|r| r.name() == &name && r.dns_class() == DNSClass::IN)
            };
            let mut addresses = Vec::new();
            for r in records().filter(|r| r.record_type() == ty) {
                let ip = match r.data() {
                    RData::A(v) => IpAddr::V4(v.0),
                    RData::AAAA(v) => IpAddr::V6(v.0),
                    _ => continue,
                };
                ttl = ttl.min(r.ttl());
                if !addresses.contains(&ip) {
                    addresses.push(ip);
                }
                if addresses.len() >= 256 {
                    break;
                }
            }
            if !addresses.is_empty() {
                return Ok((addresses, ttl));
            }
            let Some(alias) = records().find_map(|r| {
                if let RData::CNAME(c) = r.data() {
                    Some((c.0.clone(), r.ttl()))
                } else {
                    None
                }
            }) else {
                if name == queried {
                    return Ok((Vec::new(), 0));
                }
                break;
            };
            if !seen.insert(name.clone()) || seen.len() > 8 {
                return Err(invalid("DNS alias cycle or depth limit"));
            }
            name = alias.0;
            ttl = ttl.min(alias.1);
        }
    }
}
fn check_envelope(resp: &Message, id: u16, q: &Query) -> io::Result<()> {
    if resp.message_type() != MessageType::Response
        || resp.op_code() != OpCode::Query
        || resp.id() != id
        || resp.queries() != std::slice::from_ref(q)
    {
        return Err(invalid("mismatched DNS response"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
