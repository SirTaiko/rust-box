use crate::{
    config::Outbound,
    dns::DnsDial,
    engine::{Snapshot, Stream},
    vless,
    wire::{Target, invalid},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Clone)]
pub(crate) struct Context {
    pub snapshot: Arc<Snapshot>,
    pub choices: Arc<HashMap<String, String>>,
    pub mode: &'static str,
    pub epoch: u64,
}
impl Context {
    pub async fn lookup(&self, name: &str, server: Option<&str>) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = name.parse() {
            return Ok(vec![ip]);
        }
        if let Some(resolver) = &self.snapshot.resolver {
            return resolver
                .lookup(name, server, self.mode, self.epoch, self)
                .await;
        }
        if server.is_some() {
            return Err(invalid("unknown DNS server"));
        }
        Ok(tokio::net::lookup_host((name, 0))
            .await?
            .map(|s| s.ip())
            .collect())
    }

    pub async fn dns_reply(&self, query: &[u8], udp: bool) -> io::Result<Vec<u8>> {
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        let resolver = self
            .snapshot
            .resolver
            .as_ref()
            .ok_or_else(|| invalid("missing DNS resolver"))?;
        let result = if udp {
            resolver.exchange_udp(query, self.mode, self).await
        } else {
            resolver.exchange(query, self.mode, self).await
        };
        match result {
            Ok(v) => Ok(v),
            Err(_) => {
                let req =
                    Message::from_vec(query).map_err(|_| invalid("malformed DNS question"))?;
                let mut r = Message::new();
                r.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_desired(req.recursion_desired())
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::ServFail);
                if let Some(q) = req.queries().first() {
                    r.add_query(q.clone());
                }
                r.to_vec().map_err(|_| invalid("cannot encode DNS failure"))
            }
        }
    }
    pub async fn serve_dns_tcp(&self, mut s: tokio::io::DuplexStream) -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let n = s.read_u16().await?;
            let mut q = vec![0; usize::from(n)];
            s.read_exact(&mut q).await?;
            let reply = self.dns_reply(&q, false).await?;
            s.write_u16(reply.len() as u16).await?;
            s.write_all(&reply).await?;
        }
    }
    fn egress(&self, detour: Option<&str>, network: &str) -> io::Result<Option<&Outbound>> {
        let Some(mut tag) = detour else {
            return Ok(None);
        };
        let cfg = &self.snapshot.cfg;
        loop {
            let out = &cfg.outbounds[*cfg
                .indices
                .get(tag)
                .ok_or_else(|| invalid("unknown DNS detour"))?];
            match out.kind.as_str() {
                "direct" => return Ok(None),
                "urltest" => {
                    let member = self.snapshot.groups[tag].choice(&self.snapshot, out, network)?;
                    tag = &cfg.outbounds[cfg.indices[&member]].tag;
                }
                "selector" => {
                    tag = self.choices.get(tag).unwrap_or_else(|| {
                        if out.default.is_empty() {
                            &out.outbounds[0]
                        } else {
                            &out.default
                        }
                    })
                }
                "block" => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "DNS detour blocked",
                    ));
                }
                _ if out.network.is_empty() || out.network == network => return Ok(Some(out)),
                _ => return Err(invalid("unsupported DNS network for detour")),
            }
        }
    }
}

pub(crate) async fn dial_proxy(
    snapshot: &Snapshot,
    out: &Outbound,
    target: &Target,
) -> io::Result<Stream> {
    match out.kind.as_str() {
        "socks" => {
            let s = TcpStream::connect((out.server.as_str(), out.server_port)).await?;
            Ok(Box::new(
                crate::wire::socks_client(s, target, &out.username, &out.password).await?,
            ))
        }
        "vless" => out.dial_vless(target, vless::Command::Tcp).await,
        "hysteria2" => Ok(Box::new(
            snapshot
                .hy(out)
                .await?
                .open_tcp(&target.authority())
                .await?,
        )),
        _ => Err(invalid("unsupported TCP outbound")),
    }
}
impl DnsDial for Context {
    async fn tcp(&self, destination: SocketAddr, detour: Option<&str>) -> io::Result<Stream> {
        match self.egress(detour, "tcp")? {
            None => Ok(Box::new(TcpStream::connect(destination).await?)),
            Some(out) => {
                dial_proxy(
                    &self.snapshot,
                    out,
                    &Target::new(&destination.ip().to_string(), destination.port())?,
                )
                .await
            }
        }
    }
    async fn udp(
        &self,
        destination: SocketAddr,
        detour: Option<&str>,
        request: &[u8],
    ) -> io::Result<Vec<u8>> {
        let dst = Target::new(&destination.ip().to_string(), destination.port())?;
        let Some(out) = self.egress(detour, "udp")? else {
            let socket = UdpSocket::bind(if destination.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await?;
            socket.connect(destination).await?;
            socket.send(request).await?;
            let mut buf = vec![0; 65535];
            let n = socket.recv(&mut buf).await?;
            buf.truncate(n);
            return Ok(buf);
        };
        match out.kind.as_str() {
            "vless" => {
                let mut stream = out.dial_vless(&dst, vless::Command::Udp).await?;
                if out.tls.reality.is_some() {
                    vless::reality::write_xudp(&mut stream, &dst.host, dst.port, request, true)
                        .await?;
                    let (source, reply) = vless::reality::read_xudp_from(&mut stream).await?;
                    if let Some((host, port)) = source
                        && (host.parse::<IpAddr>().ok() != Some(destination.ip())
                            || port != destination.port())
                    {
                        return Err(invalid("unexpected DNS responder"));
                    }
                    Ok(reply)
                } else {
                    vless::write_packet(&mut stream, request).await?;
                    vless::read_packet(&mut stream).await
                }
            }
            "hysteria2" => {
                let mut udp = self.snapshot.hy(out).await?.open_udp()?;
                udp.send(&dst.authority(), request)?;
                let (source, reply) = udp.recv().await?;
                if source.parse::<SocketAddr>().ok() != Some(destination) {
                    return Err(invalid("unexpected DNS responder"));
                }
                Ok(reply)
            }
            _ => Err(invalid("unsupported UDP DNS detour")),
        }
    }
}
