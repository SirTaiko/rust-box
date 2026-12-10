use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use netstack_smoltcp::{Runner, Stack, StackBuilder, TcpListener, UdpSocket};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};
use tokio::{sync::mpsc, task::JoinSet, time::timeout};
use tun_rs::AsyncDevice;

use crate::{
    config::Inbound,
    datagram::{Packet, forward},
    engine::{Shared, UDP_IDLE},
    wire::{Target, invalid},
};

pub(crate) struct Prepared {
    device: AsyncDevice,
    stack: Stack,
    runner: Runner,
    tcp: TcpListener,
    udp: UdpSocket,
    mtu: usize,
}

#[cfg(target_os = "linux")]
fn create_device(name: &str) -> io::Result<AsyncDevice> {
    use std::{
        fs::OpenOptions,
        os::fd::{AsRawFd, IntoRawFd},
    };
    // TUN_EXCL makes opening an existing persistent or actively owned interface impossible.
    let fd = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // ifreq contains only plain C fields; zero also terminates ifr_name.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= req.ifr_name.len() {
        return Err(invalid("interface name too long"));
    }
    for (out, &b) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
        *out = b as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as _;
    // The ioctl receives a valid writable ifreq and /dev/net/tun fd.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // TUNSETIFF selected L3, NO_PI and no vnet headers; transfer sole fd ownership.
    unsafe { AsyncDevice::from_fd(fd.into_raw_fd()) }
}
#[cfg(target_os = "windows")]
fn create_device(name: &str) -> io::Result<AsyncDevice> {
    // Automatic naming selects a new Wintun adapter, avoiding re-use of an existing device.
    if !name.is_empty() {
        return Err(invalid("Windows TUN requires automatic adapter naming"));
    }
    tun_rs::DeviceBuilder::new().build_async()
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn create_device(_: &str) -> io::Result<AsyncDevice> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN unsupported on this platform",
    ))
}

impl Prepared {
    pub fn open(cfg: &Inbound) -> io::Result<Self> {
        let mtu = usize::from(cfg.mtu);
        let (stack, runner, udp, tcp) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .tcp_recv_buffer_size(65536)
            .tcp_send_buffer_size(65536)
            .mtu(mtu)
            .build()?;
        let device = create_device(&cfg.interface_name)?;
        device.set_mtu(cfg.mtu)?;
        for prefix in &cfg.address {
            match prefix {
                IpNet::V4(v) => device.set_network_address(v.addr(), v.prefix_len(), None)?,
                IpNet::V6(v) => device.add_address_v6(v.addr(), v.prefix_len())?,
            }
        }
        device.enabled(true)?;
        Ok(Self {
            device,
            stack,
            runner: runner.unwrap(),
            tcp: tcp.unwrap(),
            udp: udp.unwrap(),
            mtu,
        })
    }
    pub fn name(&self) -> io::Result<String> {
        self.device.name()
    }
    pub async fn run(self, owner: &Arc<Shared>, tag: &str) -> io::Result<()> {
        let (mut packets, mut out) = self.stack.split();
        let mut tcp = self.tcp;
        let mut buf = vec![0; self.mtu + 1];
        let upload = async {
            loop {
                let n = self.device.recv(&mut buf).await?;
                if n > 0 && n <= self.mtu {
                    match packets.send(buf[..n].to_vec()).await {
                        // netstack-smoltcp reports a malformed IP frame as InvalidInput.
                        Err(e) if e.kind() == io::ErrorKind::InvalidInput => continue,
                        result => result?,
                    }
                }
            }
        };
        let download = async {
            while let Some(packet) = out.next().await {
                self.device.send(&packet?).await?;
            }
            Ok(())
        };
        let connections = async {
            while let Some((stream, _source, dest)) = tcp.next().await {
                let Ok(target) = Target::new(&dest.ip().to_string(), dest.port()) else {
                    continue;
                };
                let Ok(slot) = owner.slots.clone().try_acquire_owned() else {
                    continue;
                };
                let ctx = owner.clone();
                let tag = tag.to_owned();
                owner.tasks.spawn(async move {
                    let _slot = slot;
                    if let Ok(flow) = ctx.flow(&tag, &target, "tcp", None).await
                        && let Ok(remote) = flow.open_tcp().await
                    {
                        let _ = flow.relay(stream, remote).await;
                    }
                });
            }
            Ok(())
        };
        tokio::select! {r=upload=>r,r=download=>r,r=self.runner=>r,r=connections=>r,r=udp_flows(self.udp,owner,tag)=>r}
    }
}
async fn udp_flows(udp: UdpSocket, owner: &Arc<Shared>, tag: &str) -> io::Result<()> {
    let (mut rx, mut tx) = udp.split();
    let mut flows: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut jobs = JoinSet::new();
    let (back, mut reply) = mpsc::channel(32);
    loop {
        tokio::select! {
            _=jobs.join_next(),if !jobs.is_empty()=>{flows.retain(|_,s|!s.is_closed());}
            Some(response)=reply.recv()=>tx.send(response).await?,
            packet=rx.next()=>{
                let Some((data,source,dest))=packet else{return Ok(())};
                let key=(source,dest);
                if let Some(s)=flows.get(&key).filter(|s|!s.is_closed()){let _=s.try_send(data);continue;}
                flows.retain(|_,s|!s.is_closed());
                if flows.len()>=256{continue;}
                let Ok(dst)=Target::new(&dest.ip().to_string(),dest.port()) else{continue};
                let (s,r)=mpsc::channel(4);let _=s.try_send(data);flows.insert(key,s);
                let back=back.clone();
                let ctx=owner.clone();let tag=tag.to_owned();
                jobs.spawn(async move{
                    let Ok(flow)=ctx.flow(&tag,&dst,"udp",None).await else {return};
                    let (s,mut replies)=mpsc::channel::<Packet>(4);
                    let respond=async{
                        while let Ok(Some((_,data)))=timeout(UDP_IDLE,replies.recv()).await{let _=back.try_send((data,dest,source));}
                    };
                    tokio::select!{_=flow.cancel.cancelled()=>{},_=forward(&flow,&dst,r,s)=>{},_=respond=>{}}
                });
            }
        }
    }
}
