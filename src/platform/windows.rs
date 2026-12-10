//! Routes and DNS belong to the newly created Wintun interface. The physical
//! egress is resolved from current Windows state on each dial.
use crate::config::Inbound;
use ipnet::IpNet;
use socket2::Socket;
use std::{
    cmp::Reverse,
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::io::AsRawSocket,
    ptr,
};
use tun_rs::AsyncDevice;
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA},
    NetworkManagement::{
        IpHelper::*,
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::*,
};

mod host;
pub(crate) use host::rename_interface;
mod tcp_ingress;
mod wfp;
pub(crate) use tcp_ingress::TcpIngress;

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

fn interface_luid(index: u32) -> io::Result<NET_LUID_LH> {
    let mut luid = NET_LUID_LH::default();
    // The local variable receives a copy, independent of the adapter list.
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })?;
    Ok(luid)
}

pub(crate) struct Routes {
    rows: Vec<MIB_IPFORWARD_ROW2>,
    _firewall: Option<wfp::Session>,
}

impl Routes {
    pub fn install(cfg: &Inbound, device: &AsyncDevice) -> io::Result<Self> {
        let index = device.if_index()?;
        let luid = interface_luid(index)?;
        let mut routes = Self {
            rows: Vec::new(),
            _firewall: if cfg.strict_route {
                Some(wfp::Session::install(cfg, luid)?)
            } else {
                None
            },
        };
        if cfg.auto_route {
            for (family, present) in [
                (AF_INET, cfg.address.iter().any(|a| a.addr().is_ipv4())),
                (AF_INET6, cfg.address.iter().any(|a| a.addr().is_ipv6())),
            ] {
                if !present {
                    continue;
                }
                let mut row = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceLuid: luid,
                    ..Default::default()
                };
                // Query and modify only this interface's metric. On removal the
                // driver removes the whole interface, including this setting.
                check(unsafe { GetIpInterfaceEntry(&mut row) })?;
                row.UseAutomaticMetric = false;
                row.Metric = 0;
                row.DisableDefaultRoutes = false;
                row.SitePrefixLength = 0;
                check(unsafe { SetIpInterfaceEntry(&mut row) })?;
            }
            for net in super::captured_prefixes(cfg)? {
                // A connected subnet already has an on-link route owned by Windows.
                if cfg.address.iter().any(|a| a.trunc() == net) {
                    continue;
                }
                routes.add(luid, net)?;
            }
        }
        if cfg.dns_mode != "disabled" {
            host::configure_dns(device, &cfg.dns_address)?;
        }
        Ok(routes)
    }

    fn add(&mut self, luid: NET_LUID_LH, net: IpNet) -> io::Result<()> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // Windows initializes route lifetimes and default policy fields here.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: sockaddr(net.network()),
            PrefixLength: net.prefix_len(),
        };
        row.NextHop = sockaddr(if net.addr().is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        });
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        check(unsafe { CreateIpForwardEntry2(&row) })?;
        self.rows.push(row);
        Ok(())
    }
}
impl Drop for Routes {
    fn drop(&mut self) {
        for row in self.rows.iter().rev() {
            // The key includes the Wintun LUID. A reused interface index cannot
            // match another adapter's route. The OS may already have removed it.
            unsafe { DeleteIpForwardEntry2(row) };
        }
    }
}

struct Adapter {
    v4: u32,
    v6: u32,
    metric4: u32,
    metric6: u32,
    dns: Vec<IpAddr>,
}

// Windows owns the linked pointers inside caller-supplied storage. Convert all
// results into owned values before releasing the backing allocation.
fn adapters(tun_index: u32) -> io::Result<Vec<Adapter>> {
    let mut size = 15 * 1024u32;
    let flags = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_FRIENDLY_NAME
        | GAA_FLAG_SKIP_UNICAST;
    for _ in 0..4 {
        let mut buffer = vec![0u64; (size as usize).div_ceil(size_of::<u64>())];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status =
            unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, flags, ptr::null(), first, &mut size) };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if status == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        check(status)?;
        let mut adapters = Vec::new();
        let mut node = first;
        // The successful OS call initialized a chain in the aligned live buffer.
        while let Some(a) = unsafe { node.as_ref() } {
            node = a.Next;
            let v4 = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let v6 = a.Ipv6IfIndex;
            if a.OperStatus != IfOperStatusUp
                || (tun_index != 0 && (v4 == tun_index || v6 == tun_index))
                || matches!(
                    a.IfType,
                    IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL
                )
            {
                continue;
            }
            let mut dns = Vec::new();
            let mut item = a.FirstDnsServerAddress;
            while let Some(entry) = unsafe { item.as_ref() } {
                item = entry.Next;
                let addr = entry.Address.lpSockaddr;
                if addr.is_null() {
                    continue;
                }
                let len = entry.Address.iSockaddrLength;
                // DNS server addresses can point to 16-byte sockaddr_in structs;
                // read only the declared family's actual structure.
                let ip = unsafe {
                    match (*addr).sa_family {
                        AF_INET if len >= size_of::<SOCKADDR_IN>() as i32 => {
                            IpAddr::V4(Ipv4Addr::from(
                                (*addr.cast::<SOCKADDR_IN>())
                                    .sin_addr
                                    .S_un
                                    .S_addr
                                    .to_ne_bytes(),
                            ))
                        }
                        AF_INET6 if len >= size_of::<SOCKADDR_IN6>() as i32 => IpAddr::V6(
                            Ipv6Addr::from((*addr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte),
                        ),
                        _ => continue,
                    }
                };
                if !ip.is_unspecified() && !ip.is_multicast() && !dns.contains(&ip) {
                    dns.push(ip);
                }
            }
            adapters.push(Adapter {
                v4,
                v6,
                metric4: a.Ipv4Metric,
                metric6: a.Ipv6Metric,
                dns,
            });
        }
        return Ok(adapters);
    }
    Err(io::Error::other(
        "Windows adapter list changed during enumeration",
    ))
}

fn route_ip(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // The address family is the union discriminator in IP Helper's selected route.
    unsafe {
        match address.si_family {
            AF_INET => Some(Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

pub(super) fn udp_path(peer: SocketAddr, tun: Option<u32>) -> io::Result<super::NetworkPath> {
    let mut address = sockaddr(peer.ip());
    if let SocketAddr::V6(v6) = peer {
        address.Ipv6.Anonymous.sin6_scope_id = v6.scope_id();
    }
    let best_on = |index: u32| {
        let mut route = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        let status = unsafe {
            GetBestRoute2(
                ptr::null(),
                index,
                ptr::null(),
                &address,
                0,
                &mut route,
                &mut source,
            )
        };
        (status == 0).then(|| {
            (
                route.DestinationPrefix.PrefixLength,
                route.Metric,
                super::NetworkPath {
                    interface: route.InterfaceIndex,
                    gateway: route_ip(&route.NextHop),
                    source: route_ip(&source),
                },
            )
        })
    };
    let no_route = || {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no usable Windows egress",
        )
    };
    let Some(tun_index) = tun.filter(|_| !peer.ip().is_loopback()) else {
        return best_on(0).map(|(_, _, path)| path).ok_or_else(no_route);
    };
    let mut best = None;
    for a in adapters(tun_index)? {
        let (index, metric) = if peer.is_ipv4() {
            (a.v4, a.metric4)
        } else {
            (a.v6, a.metric6)
        };
        if index == 0
            || matches!(peer,SocketAddr::V6(v6) if v6.scope_id()!=0 && v6.scope_id()!=index)
        {
            continue;
        }
        if let Some((prefix, route_metric, path)) = best_on(index) {
            let rank = (
                Reverse(prefix),
                u64::from(route_metric) + u64::from(metric),
                index,
            );
            if best.is_none_or(|(current, _)| rank < current) {
                best = Some((rank, path));
            }
        }
    }
    best.map(|(_, path)| path).ok_or_else(no_route)
}

pub(super) fn protect(socket: &Socket, peer: SocketAddr, tun_index: u32) -> io::Result<()> {
    if peer.ip().is_loopback() {
        return Ok(());
    }
    protect_path(socket, peer, tun_index, udp_path(peer, Some(tun_index))?)
}
pub(super) fn protect_path(
    socket: &Socket,
    peer: SocketAddr,
    _tun_index: u32,
    path: super::NetworkPath,
) -> io::Result<()> {
    if peer.ip().is_loopback() {
        return Ok(());
    }
    let index = path.interface;
    // Winsock requires network byte order for IPv4 and host byte order for IPv6.
    let (level, opt) = if peer.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF)
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF)
    };
    let value = if peer.is_ipv4() { index.to_be() } else { index };
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            opt,
            (&value as *const u32).cast(),
            size_of::<u32>() as i32,
        )
    } == SOCKET_ERROR
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

pub(super) fn physical_dns(tun_index: u32) -> io::Result<Vec<IpAddr>> {
    let mut table = ptr::null_mut();
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    let mut defaults = Vec::new();
    if !table.is_null() {
        // IP Helper returns a variable-length MIB_IPFORWARD_TABLE2 allocation;
        // Table is its first element, not a separate Rust allocation.
        let rows = unsafe {
            std::slice::from_raw_parts(
                ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*table).NumEntries as usize,
            )
        };
        for r in rows
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0 && r.InterfaceIndex != tun_index)
        {
            defaults.push((
                r.InterfaceIndex,
                unsafe { r.DestinationPrefix.Prefix.si_family },
                r.Metric,
            ));
        }
        unsafe { FreeMibTable(table.cast()) };
    }
    let mut choices = adapters(tun_index)?;
    choices.sort_by_key(|a| {
        defaults
            .iter()
            .filter_map(|&(idx, family, metric)| {
                let lane = match family {
                    AF_INET if idx == a.v4 => a.metric4,
                    AF_INET6 if idx == a.v6 => a.metric6,
                    _ => return None,
                };
                Some(u64::from(metric) + u64::from(lane))
            })
            .min()
            .unwrap_or(u64::MAX)
    });
    let mut result = Vec::new();
    for a in choices {
        for ip in a.dns {
            if !result.contains(&ip) {
                result.push(ip);
            }
        }
    }
    if result.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no physical Windows DNS servers",
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::NetworkPath;

    // Fixed TEST-NET-3 destination. Never install a default route or edit an existing route.
    const HOST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 237);

    fn gateway(var: &str) -> io::Result<Ipv4Addr> {
        std::env::var(var)
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|ip: &Ipv4Addr| {
                *ip != HOST
                    && !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("set {var} to an on-link IPv4 next hop"),
                )
            })
    }

    fn has_host_route() -> io::Result<bool> {
        let mut table = ptr::null_mut();
        check(unsafe { GetIpForwardTable2(AF_INET, &mut table) })?;
        if table.is_null() {
            return Err(io::Error::other("missing IPv4 route table"));
        }
        // IP Helper owns the variable-size array until FreeMibTable.
        let found = unsafe {
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        }
        .iter()
        .any(|r| {
            r.DestinationPrefix.PrefixLength == 32
                && route_ip(&r.DestinationPrefix.Prefix) == Some(HOST.into())
        });
        unsafe { FreeMibTable(table.cast()) };
        Ok(found)
    }

    fn sample(index: u32, via: Ipv4Addr) -> io::Result<NetworkPath> {
        if has_host_route()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "TEST-NET host route already exists",
            ));
        }
        let mut owner = Routes {
            rows: Vec::with_capacity(1),
            _firewall: None,
        };
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = interface_luid(index)?;
        row.DestinationPrefix = IP_ADDRESS_PREFIX {
            Prefix: sockaddr(HOST.into()),
            PrefixLength: 32,
        };
        row.NextHop = sockaddr(via.into());
        row.Metric = 1;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.ValidLifetime = 60;
        row.PreferredLifetime = 60;
        check(unsafe { CreateIpForwardEntry2(&row) })?;
        owner.rows.push(row); // cleanup is keyed by this LUID, prefix and next hop, including on panic
        let peer = SocketAddr::new(HOST.into(), 443);
        let selected = udp_path(peer, Some(0))?;
        let ordinary = udp_path(peer, None)?;
        assert!(
            selected == ordinary,
            "ordinary and detected egress selected different routes"
        );
        assert!(
            selected.interface == index && selected.gateway == Some(via.into()),
            "wrong host route selected"
        );
        drop(owner);
        assert!(!has_host_route()?, "temporary TEST-NET host route remains");
        Ok(selected)
    }

    #[test]
    #[ignore = "administrator on a dedicated Windows machine; set MVPN_ROUTE_GATEWAY_A and MVPN_ROUTE_GATEWAY_B"]
    fn quic_route_key_changes_with_next_hop() -> io::Result<()> {
        let a = gateway("MVPN_ROUTE_GATEWAY_A")?;
        let b = gateway("MVPN_ROUTE_GATEWAY_B")?;
        assert!(a != b, "two distinct next hops are required");
        let lan = udp_path(SocketAddr::new(a.into(), 443), Some(0))?;
        let other = udp_path(SocketAddr::new(b.into(), 443), Some(0))?;
        assert!(
            lan == other
                && lan.source.is_some_and(|s| !s.is_unspecified()
                    && s != IpAddr::V4(a)
                    && s != IpAddr::V4(b))
                && lan.gateway.is_none_or(|ip| ip.is_unspecified()),
            "next hops must be directly on the same physical LAN"
        );
        let first = sample(lan.interface, a)?;
        let second = sample(lan.interface, b)?;
        assert!(
            first.interface == second.interface
                && first.source == second.source
                && first.source == lan.source,
            "source IP or physical interface changed between samples"
        );
        assert!(
            first != second,
            "next-hop change did not invalidate the QUIC route key"
        );
        Ok(())
    }
}
