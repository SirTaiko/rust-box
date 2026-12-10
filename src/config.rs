use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use ipnet::IpNet;
use jsonschema::error::ValidationErrorKind;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::Value;

pub const SCHEMA: &str = include_str!("../doc/config.schema.json");
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
static VALIDATOR: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    jsonschema::validator_for(&serde_json::from_str(SCHEMA).expect("bundled schema JSON"))
        .expect("bundled schema compiles")
});

#[derive(thiserror::Error, Debug)]
#[error("{path}: {message}")]
pub struct ConfigError {
    pub path: String,
    pub message: &'static str,
}

fn error(path: impl Into<String>, message: &'static str) -> ConfigError {
    ConfigError {
        path: path.into(),
        message,
    }
}

fn one_many<'de, T, D>(de: D) -> Result<Vec<T>, D::Error>
where
    T: DeserializeOwned,
    D: Deserializer<'de>,
{
    let v = Value::deserialize(de)?;
    if v.is_array() {
        serde_json::from_value(v).map_err(serde::de::Error::custom)
    } else {
        serde_json::from_value(v)
            .map(|v| vec![v])
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct User {
    pub username: String,
    pub password: String,
    pub uuid: String,
    pub flow: String,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Handshake {
    pub server: String,
    pub server_port: u16,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct RealityKeys {
    pub public_key: String,
    #[serde(deserialize_with = "one_many")]
    pub short_id: Vec<String>,
    pub private_key: String,
    pub handshake: Handshake,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Utls {
    pub fingerprint: String,
}
#[derive(Clone, PartialEq, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Tls {
    pub reality: Option<RealityKeys>,
    pub utls: Utls,
    pub server_name: String,
    #[serde(deserialize_with = "one_many")]
    pub certificate: Vec<String>,
    pub certificate_path: Option<PathBuf>,
    #[serde(deserialize_with = "one_many")]
    pub key: Vec<String>,
    pub key_path: Option<PathBuf>,
}
impl Tls {
    fn load(&mut self, base: &Path, path: &str, server: bool) -> Result<(), ConfigError> {
        for (inline, file, field, required) in [
            (
                &mut self.certificate,
                &self.certificate_path,
                "certificate",
                server,
            ),
            (&mut self.key, &self.key_path, "key", server),
        ] {
            if let Some(file) = file {
                if !inline.is_empty() {
                    return Err(error(
                        format!("{path}/{field}"),
                        "choose inline PEM or file",
                    ));
                }
                let filename = base.join(file);
                let bad_file = || {
                    error(
                        format!("{path}/{field}_path"),
                        "cannot read PEM file within size limit",
                    )
                };
                if !filename
                    .metadata()
                    .is_ok_and(|m| m.is_file() && m.len() <= 1_048_576)
                {
                    return Err(bad_file());
                }
                use std::io::Read;
                let mut content = String::new();
                std::fs::File::open(filename)
                    .and_then(|f| f.take(1_048_577).read_to_string(&mut content))
                    .map_err(|_| bad_file())?;
                if content.len() > 1_048_576 {
                    return Err(bad_file());
                }
                inline.push(content);
            }
            if required && inline.is_empty() {
                return Err(error(format!("{path}/{field}"), "required PEM missing"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Deserialize)]
pub(crate) struct Inbound {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default = "loopback")]
    pub listen: IpAddr,
    #[serde(default)]
    pub interface_name: String,
    #[serde(default, deserialize_with = "one_many")]
    pub address: Vec<IpNet>,
    #[serde(default = "tun_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub listen_port: u16,
    #[serde(default)]
    pub up_mbps: u32,
    #[serde(default)]
    pub down_mbps: u32,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub tls: Tls,
}
fn tun_mtu() -> u16 {
    u16::MAX
}
fn loopback() -> IpAddr {
    Ipv4Addr::LOCALHOST.into()
}
impl Inbound {
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.listen, self.listen_port)
    }
}

#[derive(Clone, Deserialize, Default)]
#[serde(default)]
pub(crate) struct Outbound {
    #[serde(rename = "type")]
    pub kind: String,
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub uuid: String,
    pub tls: Tls,
    pub network: String,
    pub packet_encoding: Option<String>,
    pub flow: String,
    pub down_mbps: u32,
    pub up_mbps: u32,
    pub outbounds: Vec<String>,
    pub default: String,
    pub interrupt_exist_connections: bool,
    pub url: String,
    pub interval: String,
    pub idle_timeout: String,
    pub tolerance: u16,
    pub probe_domain_resolvers: HashMap<String, crate::urltest::ProbeResolver>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Rule {
    pub action: String,
    pub server: String,
    pub strategy: String,
    pub outbound: String,
    #[serde(deserialize_with = "one_many")]
    pub inbound: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    pub domain: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    pub domain_suffix: Vec<String>,
    #[serde(deserialize_with = "one_many")]
    pub ip_cidr: Vec<String>,
    #[serde(skip)]
    pub prefixes: Vec<IpNet>,
    #[serde(deserialize_with = "one_many")]
    pub port: Vec<u16>,
    #[serde(deserialize_with = "one_many")]
    pub network: Vec<String>,
    pub clash_mode: String,
    pub invert: bool,
}

impl Rule {
    pub fn matches(
        &self,
        inbound: &str,
        host: &str,
        port: u16,
        network: &str,
        mode: &str,
        resolved: &[IpAddr],
    ) -> bool {
        let address: Option<IpAddr> = host.parse().ok();
        let domain = host.trim_end_matches('.').to_ascii_lowercase();
        let addr_match =
            (self.domain.is_empty() && self.domain_suffix.is_empty() && self.prefixes.is_empty())
                || address
                    .iter()
                    .chain(resolved)
                    .any(|ip| self.prefixes.iter().any(|net| net.contains(ip)))
                || (address.is_none()
                    && (self.domain.contains(&domain)
                        || self.domain_suffix.iter().any(|suffix| {
                            let base = suffix.trim_start_matches('.');
                            (domain == base && !suffix.starts_with('.'))
                                || domain.strip_suffix(base).is_some_and(|s| s.ends_with('.'))
                        })));
        let matched = addr_match
            && (self.inbound.is_empty() || self.inbound.iter().any(|v| v == inbound))
            && (self.port.is_empty() || self.port.contains(&port))
            && (self.network.is_empty() || self.network.iter().any(|n| n == network))
            && (self.clash_mode.is_empty() || self.clash_mode == mode);
        matched != self.invert
    }
}
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Route {
    pub rules: Vec<Rule>,
    #[serde(rename = "final")]
    pub default: String,
}
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Log {
    pub disabled: bool,
    pub level: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CacheFile {
    enabled: bool,
    store_fakeip: bool,
    path: Option<PathBuf>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Experimental {
    cache_file: CacheFile,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Input {
    experimental: Experimental,
    log: Log,
    dns: Option<crate::dns::DnsConfig>,
    inbounds: Vec<Inbound>,
    outbounds: Vec<Outbound>,
    route: Route,
}

#[derive(Clone)]
pub struct Config {
    pub(crate) log: Log,
    pub(crate) dns: Option<crate::dns::DnsConfig>,
    pub(crate) inbounds: Vec<Inbound>,
    pub(crate) outbounds: Vec<Outbound>,
    pub(crate) route: Route,
    pub(crate) indices: HashMap<String, usize>,
}

impl Config {
    pub fn parse(json: &str) -> Result<Self, ConfigError> {
        Self::parse_at(json, Path::new("."))
    }

    /// Relative PEM paths use this directory. Validation never opens a socket.
    pub fn parse_at(json: &str, base: &Path) -> Result<Self, ConfigError> {
        if json.len() > MAX_CONFIG_BYTES {
            return Err(error("$", "configuration exceeds size limit"));
        }
        let value: Value = crate::json::parse(json).map_err(|e| {
            error(
                format!("line {}, column {}", e.line(), e.column()),
                "invalid JSON or duplicate member",
            )
        })?;
        if let Err(e) = VALIDATOR.validate(&value) {
            let mut path = format!("${}", e.instance_path());
            let message = match e.kind() {
                ValidationErrorKind::AdditionalProperties { unexpected } => {
                    if let Some(key) = unexpected.first() {
                        path.push('/');
                        path.push_str(&key.escape_default().to_string());
                    }
                    "unsupported field"
                }
                ValidationErrorKind::Required { property } => {
                    path.push('/');
                    path.push_str(property.as_str().unwrap_or("?"));
                    "required field missing"
                }
                _ => "invalid or unsupported value",
            };
            return Err(error(path, message));
        }
        let mut input: Input = serde_path_to_error::deserialize(value)
            .map_err(|e| error(format!("$.{}", e.path()), "invalid typed field"))?;
        let cache = input.experimental.cache_file;
        if let Some(dns) = &mut input.dns {
            let path = (cache.enabled && cache.store_fakeip)
                .then(|| base.join(cache.path.unwrap_or_else(|| PathBuf::from("cache.db"))));
            dns.configure_cache(path);
        }
        let mut cfg = Config {
            dns: input.dns,
            log: input.log,
            inbounds: input.inbounds,
            outbounds: input.outbounds,
            route: input.route,
            indices: HashMap::new(),
        };
        cfg.validate(base)?;
        Ok(cfg)
    }

    pub fn log_level(&self) -> &str {
        if self.log.disabled {
            "off"
        } else if self.log.level.is_empty() {
            "info"
        } else {
            &self.log.level
        }
    }

    fn validate(&mut self, base: &Path) -> Result<(), ConfigError> {
        let mut inbound_tags = HashSet::new();
        let mut tun_names = HashSet::new();
        let mut sockets = Vec::new();
        for (i, listener) in self.inbounds.iter_mut().enumerate() {
            let p = format!("$/inbounds/{i}");
            if listener.tag.is_empty() {
                listener.tag = i.to_string();
            }
            if !inbound_tags.insert(listener.tag.clone()) {
                return Err(error(format!("{p}/tag"), "duplicate inbound tag"));
            }
            if listener.kind == "tun" {
                if listener.mtu == 0 {
                    listener.mtu = tun_mtu();
                }
                if !listener.interface_name.is_empty() {
                    if cfg!(windows) {
                        return Err(error(
                            format!("{p}/interface_name"),
                            "Windows TUN requires automatic adapter naming",
                        ));
                    }
                    if !tun_names.insert(listener.interface_name.clone()) {
                        return Err(error(
                            format!("{p}/interface_name"),
                            "duplicate TUN interface name",
                        ));
                    }
                }
                let v4 = listener
                    .address
                    .iter()
                    .filter(|a| a.addr().is_ipv4())
                    .count();
                if v4 > 1
                    || listener.address.is_empty()
                    || listener
                        .address
                        .iter()
                        .any(|net| net.prefix_len() == 0 || net.addr().is_unspecified())
                {
                    return Err(error(
                        format!("{p}/address"),
                        "expected interface prefix, at most one IPv4 address",
                    ));
                }
                continue;
            }
            let udp = listener.kind == "hysteria2";
            if listener.listen_port != 0
                && sockets.iter().any(|(is_udp, addr): &(bool, SocketAddr)| {
                    let addr_ip = addr.ip();
                    let ip = listener.listen;
                    let wildcard = (addr_ip.is_unspecified() || ip.is_unspecified())
                        && (ip.is_ipv6() == addr_ip.is_ipv6()
                            || (ip.is_ipv6() && ip.is_unspecified())
                            || (addr_ip.is_ipv6() && addr_ip.is_unspecified()));
                    *is_udp == udp
                        && addr.port() == listener.listen_port
                        && (addr_ip == ip || wildcard)
                })
            {
                return Err(error(format!("{p}/listen_port"), "conflicting listener"));
            }
            sockets.push((udp, listener.addr()));
            if listener.kind == "vless" {
                if listener.tls.reality.is_some() {
                    listener.reality_server().map_err(|_| {
                        error(
                            format!("{p}/tls/reality"),
                            "invalid REALITY server configuration",
                        )
                    })?;
                }
                for (u, user) in listener.users.iter().enumerate() {
                    if (listener.tls.reality.is_some() && user.flow != "xtls-rprx-vision")
                        || (listener.tls.reality.is_none() && !user.flow.is_empty())
                    {
                        return Err(error(
                            format!("{p}/users/{u}/flow"),
                            "Vision flow requires REALITY on every user",
                        ));
                    }
                    if crate::vless::parse_uuid(&user.uuid).is_err() {
                        return Err(error(format!("{p}/users/{u}/uuid"), "invalid UUID"));
                    }
                }
            }
            if udp {
                listener.tls.load(base, &format!("{p}/tls"), true)?;
                listener.hy_server().map_err(|_| {
                    error(
                        format!("{p}/tls"),
                        "invalid Hysteria2 certificate, key or credentials",
                    )
                })?;
            }
        }
        if self.outbounds.is_empty() {
            self.outbounds.push(Outbound {
                kind: "direct".into(),
                tag: "direct".into(),
                ..Outbound::default()
            });
        }
        for (i, out) in self.outbounds.iter_mut().enumerate() {
            let p = format!("$/outbounds/{i}");
            if out.tag.is_empty() {
                out.tag = i.to_string();
            }
            if self.indices.insert(out.tag.clone(), i).is_some() {
                return Err(error(format!("{p}/tag"), "duplicate outbound tag"));
            }
            if !out.server.is_empty() && !crate::wire::valid_host(&out.server) {
                return Err(error(format!("{p}/server"), "expected IP or hostname"));
            }
            if out.kind == "vless" {
                if crate::vless::parse_uuid(&out.uuid).is_err() {
                    return Err(error(format!("{p}/uuid"), "invalid UUID"));
                }
                if out.tls.reality.is_some() {
                    if out.flow != "xtls-rprx-vision" {
                        return Err(error(format!("{p}/flow"), "expected Vision flow"));
                    }
                    if out.packet_encoding.as_deref() == Some("") {
                        return Err(error(
                            format!("{p}/packet_encoding"),
                            "Vision UDP requires XUDP",
                        ));
                    }
                    out.reality().map_err(|_| {
                        error(format!("{p}/tls/reality"), "invalid REALITY settings")
                    })?;
                } else if !out.flow.is_empty() || out.packet_encoding.as_deref() == Some("xudp") {
                    return Err(error(
                        format!("{p}/tls"),
                        "REALITY TLS required for Vision/XUDP",
                    ));
                } else if out.packet_encoding.is_none() && out.network != "tcp" {
                    return Err(error(
                        format!("{p}/packet_encoding"),
                        "default XUDP unavailable; explicit legacy encoding or TCP-only required",
                    ));
                }
            }
            if out.kind == "hysteria2" {
                out.tls.load(base, &format!("{p}/tls"), false)?;
                out.hy_client().map_err(|_| {
                    error(format!("{p}/tls"), "invalid Hysteria2 TLS or credentials")
                })?;
            }
            if out.kind == "socks"
                && (out.username.len() > 255
                    || out.password.len() > 255
                    || (out.username.is_empty() != out.password.is_empty()))
            {
                return Err(error(format!("{p}/username"), "invalid SOCKS5 credentials"));
            }
        }
        if let Some(dns) = &mut self.dns {
            dns.validate(&self.indices, base)?;
            for (i, out) in self.outbounds.iter().enumerate() {
                if !out.server.is_empty() && out.server.parse::<IpAddr>().is_err() {
                    return Err(error(
                        format!("$/outbounds/{i}/server"),
                        "an IP endpoint is required with explicit DNS until bootstrap is configured",
                    ));
                }
            }
        }
        for (i, out) in self.outbounds.iter().enumerate() {
            for (j, tag) in out.outbounds.iter().enumerate() {
                if !self.indices.contains_key(tag) {
                    return Err(error(
                        format!("$/outbounds/{i}/outbounds/{j}"),
                        "unknown outbound",
                    ));
                }
            }
            if out.kind == "urltest" {
                let path = format!("$/outbounds/{i}");
                crate::urltest::Group::new(out, &path)?;
                for (j, tag) in out.outbounds.iter().enumerate() {
                    let member = &self.outbounds[self.indices[tag]];
                    if matches!(member.kind.as_str(), "urltest" | "selector" | "block")
                        || member.network == "udp"
                    {
                        return Err(error(
                            format!("{path}/outbounds/{j}"),
                            "probe requires a concrete TCP-capable outbound",
                        ));
                    }
                }
                for (member, r) in &out.probe_domain_resolvers {
                    if !out.outbounds.contains(member)
                        || !self.dns.as_ref().is_some_and(|d| d.has_server(&r.server))
                    {
                        return Err(error(
                            format!("{path}/probe_domain_resolvers"),
                            "unknown probe member or DNS server",
                        ));
                    }
                }
            }
            if !out.default.is_empty() && !out.outbounds.contains(&out.default) {
                return Err(error(
                    format!("$/outbounds/{i}/default"),
                    "not a selector member",
                ));
            }
        }
        // Three-colour traversal also checks inactive selector alternatives.
        let mut marks = vec![0; self.outbounds.len()];
        for i in 0..marks.len() {
            self.visit(i, &mut marks)?;
        }
        if self.route.default.is_empty() {
            self.route.default.clone_from(&self.outbounds[0].tag);
        }
        if !self.indices.contains_key(&self.route.default) {
            return Err(error("$/route/final", "unknown outbound"));
        }
        for (i, rule) in self.route.rules.iter_mut().enumerate() {
            let p = format!("$/route/rules/{i}");
            if rule.action != "resolve" && (!rule.server.is_empty() || !rule.strategy.is_empty()) {
                return Err(error(
                    format!("{p}/action"),
                    "DNS lookup options require resolve",
                ));
            }
            if !rule.server.is_empty()
                && !self
                    .dns
                    .as_ref()
                    .is_some_and(|d| d.has_server(&rule.server))
            {
                return Err(error(format!("{p}/server"), "unknown DNS server"));
            }
            if matches!(rule.action.as_str(), "hijack-dns" | "resolve") && self.dns.is_none() {
                return Err(error(format!("{p}/action"), "DNS configuration required"));
            }
            if matches!(rule.action.as_str(), "reject" | "hijack-dns" | "resolve") {
                if !rule.outbound.is_empty() {
                    return Err(error(
                        format!("{p}/outbound"),
                        "this action has no outbound",
                    ));
                }
            } else if !self.indices.contains_key(&rule.outbound) {
                return Err(error(
                    format!("{p}/outbound"),
                    "unknown or missing outbound",
                ));
            }
            for (j, tag) in rule.inbound.iter().enumerate() {
                if !inbound_tags.contains(tag) {
                    return Err(error(format!("{p}/inbound/{j}"), "unknown inbound"));
                }
            }
            for (j, cidr) in rule.ip_cidr.iter().enumerate() {
                rule.prefixes.push(
                    cidr.parse()
                        .or_else(|_| cidr.parse::<IpAddr>().map(IpNet::from))
                        .map_err(|_| error(format!("{p}/ip_cidr/{j}"), "invalid IP prefix"))?,
                );
            }
            for domain in rule.domain.iter_mut().chain(rule.domain_suffix.iter_mut()) {
                domain.make_ascii_lowercase();
            }
        }
        Ok(())
    }
    fn visit(&self, i: usize, marks: &mut [u8]) -> Result<(), ConfigError> {
        if marks[i] == 2 {
            return Ok(());
        }
        if marks[i] == 1 {
            return Err(error(
                format!("$/outbounds/{i}/outbounds"),
                "selector cycle",
            ));
        }
        marks[i] = 1;
        for tag in &self.outbounds[i].outbounds {
            self.visit(self.indices[tag], marks)?;
        }
        marks[i] = 2;
        Ok(())
    }
}
