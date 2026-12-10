mod egress;
mod lease;
mod redirect;
use super::*;
use std::{
    fs,
    os::linux::net::SocketAddrExt,
    os::unix::{
        fs::MetadataExt,
        net::{SocketAddr as UnixAddr, UnixListener},
    },
    process::Command,
};

const IP: &str = "/usr/sbin/ip";
const BUS: &str = "/usr/bin/busctl";
const RESOLVE: &str = "/usr/bin/resolvectl";
const MANAGER: &str = "org.freedesktop.resolve1";

fn cmd(program: &str, args: &[&str]) -> io::Result<std::process::Output> {
    Command::new(program).args(args).env("LC_ALL", "C").output()
}
fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let output = cmd(program, args)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "network operation {} {} failed: {}",
            program,
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}
const MARK_PREFIX: u32 = 0x4d560000;
const MARK_MASK: u32 = 0xffff0000;
fn mark(index: u32) -> u32 {
    MARK_PREFIX | (index & !MARK_MASK)
}
pub(super) fn udp_path(peer: SocketAddr, tun: Option<u32>) -> io::Result<NetworkPath> {
    let own = tun.filter(|i| *i != 0 && !peer.ip().is_loopback());
    let path = egress::path(peer.ip(), own.map(mark).unwrap_or(0))?;
    if own == Some(path.interface) {
        return Err(invalid("egress route re-enters its own TUN interface"));
    }
    Ok(path)
}

pub(super) fn protect(socket: &Socket, peer: SocketAddr, index: u32) -> io::Result<()> {
    if peer.ip().is_loopback() {
        return Ok(());
    }
    protect_path(socket, peer, index, udp_path(peer, Some(index))?)
}
pub(super) fn protect_path(
    socket: &Socket,
    peer: SocketAddr,
    index: u32,
    path: NetworkPath,
) -> io::Result<()> {
    if peer.ip().is_loopback() {
        return Ok(());
    }
    if index == 0 {
        egress::bind_interface(socket, path.interface)
    } else {
        socket.set_mark(mark(index))
    }
}

pub(super) fn protect_dns_link(socket: &Socket, tun: u32, link: u32) -> io::Result<()> {
    if link == tun {
        return Err(invalid("physical DNS points at the TUN"));
    }
    if tun != 0 {
        socket.set_mark(mark(tun))?;
    }
    egress::bind_interface(socket, link)
}

fn resolved_in_namespace() -> io::Result<()> {
    // The D-Bus socket can be bind-mounted into a different network namespace.
    // Verify the live resolver's namespace before addressing any link by ifindex.
    let response = cmd(
        BUS,
        &[
            "--system",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixProcessID",
            "s",
            MANAGER,
        ],
    )?;
    let pid = std::str::from_utf8(&response.stdout)
        .ok()
        .and_then(|s| s.trim().strip_prefix("u "))
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| invalid("systemd-resolved unavailable in this namespace"))?;
    let own = fs::metadata("/proc/self/ns/net")?;
    let owner = fs::metadata(format!("/proc/{pid}/ns/net"))?;
    if own.ino() != owner.ino() || own.dev() != owner.dev() {
        return Err(invalid(
            "systemd-resolved belongs to a different network namespace",
        ));
    }
    Ok(())
}
fn property<T: serde::de::DeserializeOwned>(
    path: &str,
    interface: &str,
    field: &str,
) -> io::Result<T> {
    let out = cmd(
        BUS,
        &[
            "--system",
            "--json=short",
            "get-property",
            MANAGER,
            path,
            interface,
            field,
        ],
    )?;
    if !out.status.success() {
        return Err(invalid("systemd-resolved property unavailable"));
    }
    #[derive(serde::Deserialize)]
    struct Property<T> {
        data: T,
    }
    serde_json::from_slice::<Property<T>>(&out.stdout)
        .map(|p| p.data)
        .map_err(|_| invalid("invalid systemd-resolved property"))
}
pub(super) fn physical_dns(index: u32, question: &str) -> io::Result<Vec<(u32, IpAddr)>> {
    if index != 0 && resolved_in_namespace().is_ok() {
        let path = "/org/freedesktop/resolve1";
        let manager = "org.freedesktop.resolve1.Manager";
        let mut available = Vec::<(u32, IpAddr)>::new();
        for (link, af, data) in property::<Vec<(u32, i32, Vec<u8>)>>(path, manager, "DNS")? {
            if link == index {
                continue;
            }
            let ip = match af {
                libc::AF_INET => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
                libc::AF_INET6 => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
                _ => None,
            };
            if let Some(ip) = ip {
                available.push((link, ip));
            }
        }
        let name = question.trim_end_matches('.').to_ascii_lowercase();
        let mut best = None;
        let mut links = Vec::new();
        for (link, domain, _) in property::<Vec<(u32, String, bool)>>(path, manager, "Domains")? {
            if !available.iter().any(|(i, _)| *i == link) {
                continue;
            }
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if !domain.is_empty()
                && name != domain
                && !name.strip_suffix(&domain).is_some_and(|p| p.ends_with('.'))
            {
                continue;
            }
            if best.is_none_or(|n| domain.len() > n) {
                links.clear();
                best = Some(domain.len());
            }
            if best == Some(domain.len()) {
                links.push(link);
            }
        }
        if best.is_none() {
            for (link, _) in &available {
                if links.contains(link) {
                    continue;
                }
                if *link == 0 {
                    links.push(*link);
                    continue;
                }
                let digits = link.to_string();
                let bytes = digits.as_bytes();
                let object = format!(
                    "/org/freedesktop/resolve1/link/_{:02x}{}",
                    bytes[0],
                    &digits[1..]
                );
                if property::<bool>(&object, "org.freedesktop.resolve1.Link", "DefaultRoute")? {
                    links.push(*link);
                }
            }
        }
        let mut servers = Vec::new();
        for (link, ip) in available {
            if links.contains(&link) && !servers.contains(&(link, ip)) {
                servers.push((link, ip));
            }
        }
        return Ok(servers);
    }
    let conf = fs::read_to_string("/etc/resolv.conf")?;
    let servers = conf
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("nameserver") {
                return None;
            }
            let text = parts.next()?;
            if let Some((address, zone)) = text.split_once('%') {
                let ip = address.parse::<std::net::Ipv6Addr>().ok()?;
                let link = zone.parse::<u32>().ok().or_else(|| {
                    let name = std::ffi::CString::new(zone).ok()?;
                    // The NUL-terminated name lives throughout the libc call.
                    Some(unsafe { libc::if_nametoindex(name.as_ptr()) })
                })?;
                (link != 0 && link != index).then_some((link, ip.into()))
            } else {
                text.parse::<IpAddr>().ok().map(|ip| (0, ip))
            }
        })
        .filter(|(_, ip)| index == 0 || !ip.is_loopback())
        .collect();
    Ok(servers)
}

pub(crate) struct Routes {
    pub(super) redirect: Option<redirect::Redirect>,
    worker: Option<lease::Lease>,
    undo: Vec<Vec<String>>,
    dns_link: Option<String>,
    _lease: UnixListener,
}
impl Routes {
    fn add(&mut self, mut args: Vec<String>) -> io::Result<()> {
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        run(IP, &refs)?;
        // Both route and rule commands use the same exact selector for deletion.
        args[2] = "del".into();
        self.undo.push(args);
        Ok(())
    }
    pub fn install(cfg: &Inbound, device: &tun_rs::AsyncDevice) -> io::Result<Self> {
        let idx = device.if_index()?;
        let name = device.name()?;
        let table = cfg.iproute2_table_index.to_string();
        let lease = UnixListener::bind_addr(&UnixAddr::from_abstract_name(
            format!("rust-box.route-table.{table}").as_bytes(),
        )?)?;
        let worker = cfg.auto_route.then(lease::Lease::spawn).transpose()?;
        let mut owner = Self {
            redirect: None,
            worker,
            undo: Vec::new(),
            dns_link: None,
            _lease: lease,
        };
        let prefixes = captured_prefixes(cfg)?;
        let mark = format!("{MARK_PREFIX:#x}/{MARK_MASK:#x}");
        for (family, v4) in [("-4", true), ("-6", false)] {
            if !cfg.auto_route {
                break;
            }
            let enabled = cfg.address.iter().any(|a| a.addr().is_ipv4() == v4);
            if !enabled && !cfg.strict_route {
                continue;
            }
            let rules = cmd(IP, &["-j", family, "rule", "show"])?;
            let records: Vec<serde_json::Value> = serde_json::from_slice(&rules.stdout)
                .map_err(|_| invalid("cannot inspect policy rules"))?;
            let first = u64::from(cfg.iproute2_rule_index);
            if records.iter().any(|r| {
                r["priority"]
                    .as_u64()
                    .is_some_and(|p| (first..=first + 2).contains(&p))
                    || r["table"].as_str() == Some(&table)
                    || r["table"].as_u64() == Some(u64::from(cfg.iproute2_table_index))
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "TUN policy rule or table in use",
                ));
            }
            let existing = cmd(IP, &["-j", family, "route", "show", "table", &table])?;
            if !existing.status.success()
                && !String::from_utf8_lossy(&existing.stderr).contains("FIB table does not exist")
            {
                return Err(invalid("cannot inspect routing table"));
            }
            if existing.status.success()
                && !serde_json::from_slice::<Vec<serde_json::Value>>(&existing.stdout)
                    .is_ok_and(|v| v.is_empty())
            {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "TUN routing table in use",
                ));
            }

            if !enabled {
                owner
                    .worker
                    .as_mut()
                    .unwrap()
                    .request(&format!("rule {family} {first} {mark} unreachable"))?;
                continue;
            }
            // One route per captured prefix. All routes have our unique device and dedicated table.
            for net in prefixes.iter().filter(|n| n.addr().is_ipv4() == v4) {
                owner.add(
                    [
                        family,
                        "route",
                        "add",
                        &net.to_string(),
                        "dev",
                        &name,
                        "table",
                        &table,
                    ]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                )?;
            }
            // Preserve explicit local/connected routes in the normal full-tunnel case.
            if cfg.route_address.is_empty() {
                owner
                    .worker
                    .as_mut()
                    .unwrap()
                    .request(&format!("rule {family} {first} {mark} main"))?;
            }
            owner
                .worker
                .as_mut()
                .unwrap()
                .request(&format!("rule {family} {} {mark} {table}", first + 1))?;
        }
        if cfg.auto_redirect {
            owner.redirect = Some(redirect::Redirect::install(
                owner.worker.as_mut().unwrap(),
                cfg,
                &name,
                idx,
            )?);
        }
        if cfg.dns_mode != "disabled" {
            resolved_in_namespace()?;
            let link = idx.to_string();
            let addresses: Vec<String> = cfg.dns_address.iter().map(ToString::to_string).collect();
            let mut args = vec!["dns", link.as_str()];
            args.extend(addresses.iter().map(String::as_str));
            run(RESOLVE, &args)?;
            owner.dns_link = Some(link.clone());
            run(RESOLVE, &["domain", &link, "~."])?;
            run(RESOLVE, &["default-route", &link, "yes"])?;
        }
        Ok(owner)
    }
}
impl Drop for Routes {
    fn drop(&mut self) {
        if let Some(link) = &self.dns_link
            && resolved_in_namespace().is_ok()
        {
            let _ = run(RESOLVE, &["revert", link]);
        }
        drop(self.worker.take());
        for args in self.undo.iter().rev() {
            let refs: Vec<_> = args.iter().map(String::as_str).collect();
            if run(IP, &refs).is_err() {
                tracing::warn!("failed to remove owned Linux TUN policy");
            }
        }
    }
}
