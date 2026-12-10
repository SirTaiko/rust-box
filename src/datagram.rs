use crate::{
    engine::{DEADLINE, Flow, Shared, UDP_IDLE},
    vless,
    wire::{Target, invalid},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};

pub(crate) type Packet = (Target, Vec<u8>);

/// One bounded worker per destination. Every new mapping is routed independently.
pub(crate) async fn dispatch(
    shared: &Arc<Shared>,
    inbound: &str,
    mut packets: mpsc::Receiver<Packet>,
    responses: mpsc::Sender<Packet>,
) {
    let mut flows: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            _=workers.join_next(),if !workers.is_empty()=>{flows.retain(|_,s|!s.is_closed());}
            packet=packets.recv()=>{
                let Some((dst,data))=packet else {break};
                if let Some(active)=flows.get(&dst).filter(|s|!s.is_closed()){let _=active.try_send(data);continue;}
                flows.retain(|_,s|!s.is_closed());
                if flows.len()>=32 {continue;}
                let Ok(flow)=shared.flow(inbound,&dst,"udp",None).await else {continue};
                let (send,recv)=mpsc::channel(4);let _=send.try_send(data);flows.insert(dst.clone(),send);
                let responses=responses.clone();
                workers.spawn(async move{tokio::select!{_=flow.cancel.cancelled()=>{},_=forward(&flow,&dst,recv,responses)=>{}}});
            }
        }
    }
}

pub(crate) async fn forward(
    flow: &Flow,
    dst: &Target,
    mut recv: mpsc::Receiver<Vec<u8>>,
    send: mpsc::Sender<Packet>,
) -> io::Result<()> {
    let Some(out) = flow.out() else {
        while let Some(q) = timeout(UDP_IDLE, recv.recv()).await? {
            if let Ok(reply) = flow.context.dns_reply(&q, true).await {
                let _ = send.try_send((dst.clone(), reply));
            }
        }
        return Ok(());
    };
    let concrete;
    let dst = if let Some(ip) = flow.addresses.first() {
        concrete = Target::new(&ip.to_string(), flow.target.port)?;
        &concrete
    } else {
        &flow.target
    };
    match out.kind.as_str() {
        "direct" => {
            let socket = timeout(DEADLINE, async {
                let ip = flow
                    .context
                    .lookup(&dst.host, None)
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(|| invalid("no destination address"))?;
                let peer = std::net::SocketAddr::new(ip, dst.port);
                let local = if peer.is_ipv4() {
                    IpAddr::from(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::from(Ipv6Addr::UNSPECIFIED)
                };
                let s = UdpSocket::bind((local, 0)).await?;
                s.connect(peer).await?;
                Ok::<_, io::Error>(s)
            })
            .await??;
            let source = socket.peer_addr()?;
            let source = Target::new(&source.ip().to_string(), source.port())?;
            let mut buf = vec![0; 65535];
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv()=>{let Some(d)=dat else{break};socket.send(&d).await?;flow.shared.totals.sent(d.len());flow.bytes.sent(d.len());}
                    n=socket.recv(&mut buf)=>{let n=n?;flow.shared.totals.received(n);flow.bytes.received(n);let _=send.try_send((source.clone(),buf[..n].to_vec()));}
                }
            }
        }
        "hysteria2" => {
            let mut session = timeout(DEADLINE, flow.snapshot.hy(out))
                .await??
                .open_udp()?;
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv()=>{let Some(d)=dat else{break};session.send(&dst.authority(),&d)?;flow.shared.totals.sent(d.len());flow.bytes.sent(d.len());}
                    packet=session.recv()=>{let (src,d)=packet?;flow.shared.totals.received(d.len());flow.bytes.received(d.len());let _=send.try_send((Target::parse(&src)?,d));}
                }
            }
        }
        "vless" => {
            let stream = timeout(DEADLINE, out.dial_vless(dst, vless::Command::Udp)).await??;
            let xudp = out.tls.reality.is_some();
            let (mut r, mut w) = tokio::io::split(stream);
            let upload = async {
                let mut first = true;
                while let Some(d) = timeout(UDP_IDLE, recv.recv()).await? {
                    if xudp {
                        vless::reality::write_xudp(&mut w, &dst.host, dst.port, &d, first).await?;
                        first = false;
                    } else {
                        vless::write_packet(&mut w, &d).await?;
                    }
                    flow.shared.totals.sent(d.len());
                    flow.bytes.sent(d.len());
                }
                Ok(())
            };
            let download = async {
                loop {
                    let (source, bytes) = if xudp {
                        vless::reality::read_xudp_from(&mut r).await?
                    } else {
                        (None, vless::read_packet(&mut r).await?)
                    };
                    let source = match source {
                        Some((host, port)) => Target::new(&host, port)?,
                        None => dst.clone(),
                    };
                    flow.shared.totals.received(bytes.len());
                    flow.bytes.received(bytes.len());
                    let _ = send.try_send((source, bytes));
                }
            };
            tokio::select! {r=upload=>return r,r=download=>return r}
        }
        _ => return Err(invalid("unsupported UDP outbound")),
    }
    Ok(())
}
