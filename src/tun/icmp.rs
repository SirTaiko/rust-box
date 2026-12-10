use super::ip::{Ip, base_packet, checksum, transport_sum, u16be, unicast, update_v4_checksum};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const MAX_PATHS: usize = 256;
const RECENT: Duration = Duration::from_secs(60);
const PATH_TTL: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(super) struct UdpPaths {
    paths: HashMap<(SocketAddr, SocketAddr), Path>,
}
struct Path {
    recent: VecDeque<Sent>,
    last: Instant,
    learned: Option<(usize, Instant)>,
}
struct Sent {
    when: Instant,
    prefix: [u8; 8],
    wire_len: usize,
    frag: Option<u32>,
}

impl UdpPaths {
    /// Record what actually went towards the application. Plain transport sockets
    /// and other clients cannot change this path's estimate by sending an ICMP quote.
    pub fn sending(&mut self, ip: Ip, b: &[u8], link: usize, id: u32, now: Instant) -> usize {
        let Some(key) = ip.ports(b) else {
            return link;
        };
        if !self.paths.contains_key(&key)
            && self.paths.len() >= MAX_PATHS
            && let Some(old) = self
                .paths
                .iter()
                .min_by_key(|(_, p)| p.last)
                .map(|(k, _)| *k)
        {
            self.paths.remove(&old);
        }
        let path = self.paths.entry(key).or_insert_with(|| Path {
            recent: VecDeque::with_capacity(4),
            last: now,
            learned: None,
        });
        path.last = now;
        if path
            .learned
            .is_some_and(|(_, time)| now.duration_since(time) >= PATH_TTL)
        {
            path.learned = None;
        }
        let mtu = path.learned.map_or(link, |(mtu, _)| mtu.min(link));
        let h = ip.header + if ip.src.is_ipv6() { 8 } else { 0 };
        let frag = (b.len() > mtu).then_some(if ip.src.is_ipv4() { id & 0xffff } else { id });
        let wire_len = if frag.is_some() {
            h + (mtu - h) / 8 * 8
        } else {
            b.len()
        };
        if path.recent.len() == 4 {
            path.recent.pop_front();
        }
        path.recent.push_back(Sent {
            when: now,
            prefix: b[ip.header..ip.header + 8].try_into().unwrap(),
            wire_len,
            frag,
        });
        mtu
    }
    fn learn(&mut self, ip: Ip, b: &[u8], mtu: usize, now: Instant) {
        let Some(path) = ip.ports(b).and_then(|k| self.paths.get_mut(&k)) else {
            return;
        };
        let quoted = &b[ip.header..ip.header + 8];
        if !path.recent.iter().any(|sent| {
            now.duration_since(sent.when) <= RECENT
                && sent.prefix == quoted
                && sent.wire_len == ip.length
                && sent.frag == ip.fragment.map(|f| f.id)
        }) {
            return;
        }
        if path
            .learned
            .is_none_or(|(old, t)| mtu < old || now.duration_since(t) >= PATH_TTL)
        {
            path.learned = Some((mtu, now));
        }
    }
}

pub(super) struct Controls {
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
    tokens: u32,
    epoch: Instant,
}
impl Controls {
    pub fn new(addresses: &[ipnet::IpNet]) -> Self {
        Self {
            v4: crate::system_stack::control_peer(addresses, false),
            v6: crate::system_stack::control_peer(addresses, true),
            tokens: 64,
            epoch: Instant::now(),
        }
    }
    fn permit(&mut self, now: Instant) -> bool {
        if now.duration_since(self.epoch) >= Duration::from_secs(1) {
            self.epoch = now;
            self.tokens = 64;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
    pub fn error(&mut self, quote: &[u8], ptb: Option<usize>, now: Instant) -> Option<Vec<u8>> {
        let ip = Ip::parse(quote, true)?;
        let eligible = match ip.protocol {
            6 | 17 => true,
            1 => ip.src.is_ipv4() && quote.get(ip.header) == Some(&8),
            58 => ip.src.is_ipv6() && quote.get(ip.header) == Some(&128),
            _ => false,
        };
        if !eligible
            || !unicast(ip.src)
            || !unicast(ip.dst)
            || ip.fragment.is_some_and(|f| f.offset != 0)
            || !self.permit(now)
        {
            return None;
        }
        let (source, kind, code, limit) = if ip.src.is_ipv4() {
            (
                self.v4?,
                if ptb.is_some() { 3 } else { 11 },
                if ptb.is_some() { 4 } else { 1 },
                548,
            )
        } else {
            (
                self.v6?,
                if ptb.is_some() { 2 } else { 3 },
                u8::from(ptb.is_none()),
                1232,
            )
        };
        let mut body = vec![kind, code, 0, 0, 0, 0, 0, 0];
        if let Some(mtu) = ptb {
            body[4..8].copy_from_slice(&(mtu as u32).to_be_bytes());
        }
        body.extend_from_slice(&quote[..quote.len().min(limit)]);
        Some(icmp_packet(source, ip.src, body))
    }
    pub fn incoming(
        &mut self,
        b: &[u8],
        ip: Ip,
        system: Option<&crate::system_stack::System>,
        paths: &std::sync::Mutex<UdpPaths>,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let body = b.get(ip.header..)?;
        if body.len() < 8 || !unicast(ip.src) || !unicast(ip.dst) || ip.fragment.is_some() {
            return None;
        }
        let v4 = ip.src.is_ipv4();
        if if v4 {
            ip.protocol != 1 || checksum(body) != 0
        } else {
            ip.protocol != 58 || transport_sum(ip.src, ip.dst, 58, body) != 0
        } {
            return None;
        }
        let (ty, code) = (body[0], body[1]);
        if (v4 && ty == 8 || !v4 && ty == 128) && code == 0 {
            if Some(ip.dst) != self.v4
                && Some(ip.dst) != self.v6
                && !system.is_some_and(|s| s.local_peer(ip.dst))
            {
                return None;
            }
            if !self.permit(now) {
                return None;
            }
            let mut answer = body.to_vec();
            answer[0] = if v4 { 0 } else { 129 };
            return Some(icmp_packet(ip.dst, ip.src, answer));
        }
        // Only relay packet-too-big/fragmentation-needed and transport errors
        // carrying a live TCP quote. Redirects and unrelated messages are ignored.
        let ptb = matches!((v4, ty, code), (true, 3, 4) | (false, 2, 0));
        if !(ptb
            || v4 && matches!((ty, code), (3, 0..=15) | (11, 0..=1))
            || !v4 && matches!((ty, code), (1, 0..=7) | (3, 0..=1)))
        {
            return None;
        }
        let quote = &body[8..];
        let inner = Ip::parse(quote, true)?;
        if inner.src != ip.dst
            || !unicast(inner.dst)
            || inner.fragment.is_some_and(|f| f.offset != 0)
        {
            return None;
        }
        let mtu = if ptb {
            let raw = if v4 {
                usize::from(u16be(&body[6..8]))
            } else {
                u32::from_be_bytes(body[4..8].try_into().ok()?) as usize
            };
            // RFC 8201 section 4: a sub-minimum advertised IPv6 MTU is invalid.
            if !v4 && raw < 1280 {
                return None;
            }
            let value = if v4 && raw == 0 {
                [
                    65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68,
                ]
                .into_iter()
                .find(|&n| n < inner.length)?
            } else {
                raw.max(if v4 { 68 } else { 1280 })
            };
            if value >= inner.length {
                return None;
            }
            Some(value)
        } else {
            None
        };
        if inner.protocol == 17 {
            if let Some(mtu) = mtu {
                paths.lock().unwrap().learn(inner, quote, mtu, now);
            }
            return None;
        }
        if inner.protocol != 6 || inner.fragment.is_some() {
            return None;
        }
        let (src, dst) = inner.ports(quote)?;
        let (mapped_src, mapped_dst) = system?.translated_quote(src, dst)?;
        if !self.permit(now) {
            return None;
        }
        // Ignore bytes past the quoted datagram. This implementation does not
        // relay multipart ICMP extensions through the synthetic translation.
        let mut out = body[..body
            .len()
            .min(8 + inner.length)
            .min(if v4 { 556 } else { 1240 })]
            .to_vec();
        if out.len() < 8 + inner.header + 8 {
            return None;
        }
        let q = &mut out[8..];
        let h = inner.header;
        if q.len() >= h + 18 {
            // Incremental transport checksum update (RFC 1624): the rest of the
            // original TCP segment need not appear in the ICMP quotation.
            let mut sum = u32::from(!u16be(&q[h + 16..h + 18]));
            for (old, new) in [(src, mapped_src), (dst, mapped_dst)] {
                match (old.ip(), new.ip()) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                        sum = replace_words(sum, &a.octets(), &b.octets())
                    }
                    (IpAddr::V6(a), IpAddr::V6(b)) => {
                        sum = replace_words(sum, &a.octets(), &b.octets())
                    }
                    _ => return None,
                }
                sum = replace_words(sum, &old.port().to_be_bytes(), &new.port().to_be_bytes());
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            q[h + 16..h + 18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        }
        match (mapped_src.ip(), mapped_dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                q[12..16].copy_from_slice(&s.octets());
                q[16..20].copy_from_slice(&d.octets());
                update_v4_checksum(q);
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                q[8..24].copy_from_slice(&s.octets());
                q[24..40].copy_from_slice(&d.octets());
            }
            _ => return None,
        }
        q[h..h + 2].copy_from_slice(&mapped_src.port().to_be_bytes());
        q[h + 2..h + 4].copy_from_slice(&mapped_dst.port().to_be_bytes());
        if let Some(value) = mtu {
            out[4..8].copy_from_slice(&(value as u32).to_be_bytes());
        }
        Some(icmp_packet(mapped_dst.ip(), mapped_src.ip(), out))
    }
}

fn replace_words(mut sum: u32, before: &[u8], after: &[u8]) -> u32 {
    for (a, b) in before.chunks_exact(2).zip(after.chunks_exact(2)) {
        sum += u32::from(!u16be(a)) + u32::from(u16be(b));
    }
    sum
}

fn icmp_packet(src: IpAddr, dst: IpAddr, mut body: Vec<u8>) -> Vec<u8> {
    body[2..4].fill(0);
    let (proto, sum) = if src.is_ipv4() {
        (1, checksum(&body))
    } else {
        (58, transport_sum(src, dst, 58, &body))
    };
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    base_packet(src, dst, proto, &body)
}
