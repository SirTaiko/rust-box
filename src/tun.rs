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
    _routes: Option<crate::platform::Routes>,
    device: AsyncDevice,
    stack: Stack,
    runner: Option<Runner>,
    tcp: Option<TcpListener>,
    system: Option<crate::system_stack::System>,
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
    // Never pass a user-supplied alias to the tun-rs constructor: it may
    // attach to an existing Wintun adapter. Rename only the handle we created.
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    let dll = dll
        .to_str()
        .ok_or_else(|| invalid("invalid Wintun DLL path"))?;
    let device = tun_rs::DeviceBuilder::new()
        .wintun_file(dll.to_owned())
        .build_async()?;
    if !name.is_empty() {
        crate::platform::rename_interface(&device, name)?;
    }
    Ok(device)
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn create_device(_: &str) -> io::Result<AsyncDevice> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN unsupported on this platform",
    ))
}

/// Adopt an already-open Linux L3 TUN file descriptor. The caller transfers
/// ownership. No interface, address, MTU, DNS or routing configuration is changed.
#[cfg(target_os = "linux")]
pub fn adopt_linux_tun(fd: std::os::fd::OwnedFd) -> io::Result<AsyncDevice> {
    use std::os::fd::{AsRawFd, IntoRawFd};
    // TUNGETIFF requires a writable ifreq. An unrelated fd must fail the ioctl.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = i32::from(unsafe { req.ifr_ifru.ifru_flags }) & 0xffff;
    if flags & (libc::IFF_TUN | libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR)
        != libc::IFF_TUN | libc::IFF_NO_PI
    {
        return Err(invalid("expected a layer-3 TUN with no PI or vnet header"));
    }
    // The ioctl above validated the device and framing; from_fd takes sole ownership.
    unsafe { AsyncDevice::from_fd(fd.into_raw_fd()) }
}
impl Prepared {
    pub async fn open(cfg: &Inbound, supplied: Option<AsyncDevice>) -> io::Result<Self> {
        let mtu = usize::from(cfg.mtu);
        // Windows sends NetBIOS to the subnet broadcast. Forwarding it as unicast
        // can send it straight back through the same virtual interface.
        let broadcast = cfg.address.iter().find_map(|prefix| match prefix {
            IpNet::V4(net) if net.prefix_len() <= 30 => Some(std::net::IpAddr::V4(net.broadcast())),
            _ => None,
        });
        let (stack, runner, udp, tcp) = StackBuilder::default()
            .add_ip_filter_fn(move |source, destination| {
                Some(*source) != broadcast && Some(*destination) != broadcast
            })
            .enable_tcp(cfg.stack != "system")
            .enable_udp(true)
            .tcp_recv_buffer_size(65536)
            .tcp_send_buffer_size(65536)
            .mtu(mtu)
            .build()?;
        let device = if let Some(device) = supplied {
            if device.mtu()? != cfg.mtu
                || (!cfg.interface_name.is_empty() && device.name()? != cfg.interface_name)
            {
                return Err(invalid(
                    "provided TUN name or MTU differs from configuration",
                ));
            }
            #[cfg(windows)]
            if cfg.address.iter().any(|a| a.addr().is_ipv6()) && device.mtu_v6()? != cfg.mtu {
                return Err(invalid("provided IPv6 MTU differs"));
            }
            let addresses = netconfig_rs::Interface::try_from_index(device.if_index()?)
                .and_then(|i| i.addresses())
                .map_err(|_| io::Error::other("cannot inspect preconfigured TUN addresses"))?;
            if cfg.address.iter().any(|a| !addresses.contains(a)) {
                return Err(invalid("provided TUN lacks a configured address or prefix"));
            }
            device
        } else {
            let device = create_device(&cfg.interface_name)?;
            device.set_mtu(cfg.mtu)?;
            #[cfg(windows)]
            if cfg.address.iter().any(|net| net.addr().is_ipv6()) {
                device.set_mtu_v6(cfg.mtu)?;
            }
            for prefix in &cfg.address {
                match prefix {
                    IpNet::V4(v) => device.set_network_address(v.addr(), v.prefix_len(), None)?,
                    IpNet::V6(v) => device.add_address_v6(v.addr(), v.prefix_len())?,
                }
            }
            device.enabled(true)?;
            device
        };
        let system = if cfg.stack == "system" {
            Some(
                crate::system_stack::System::bind(
                    &cfg.address,
                    &device.name()?,
                    device.if_index()?,
                )
                .await?,
            )
        } else {
            None
        };
        let routes = if cfg.auto_route || cfg.dns_mode != "disabled" {
            Some(crate::platform::Routes::install(cfg, &device)?)
        } else {
            None
        };
        Ok(Self {
            _routes: routes,
            device,
            stack,
            runner,
            tcp,
            system,
            udp: udp.unwrap(),
            mtu,
        })
    }
    pub fn index(&self) -> io::Result<u32> {
        self.device.if_index()
    }
    pub fn name(&self) -> io::Result<String> {
        self.device.name()
    }
    pub async fn run(self, owner: &Arc<Shared>, tag: &str) -> io::Result<()> {
        let (mut packets, mut out) = self.stack.split();
        let tcp = self.tcp;
        // Wintun discards a packet and returns InvalidInput if the caller buffer is too
        // small. Read the maximum L3 frame to count oversized input without losing the device.
        let mut buf = vec![
            0;
            if cfg!(windows) && self.system.is_some() {
                65_536
            } else {
                self.mtu + 1
            }
        ];
        let upload = async {
            loop {
                let n = self.device.recv(&mut buf).await?;
                if let Some(system) = &self.system {
                    system.receive(n, self.mtu);
                }
                if n > 0 && n <= self.mtu {
                    if let Some(system) = &self.system {
                        match system.translate(&mut buf[..n]) {
                            crate::system_stack::Action::Inject => {
                                self.device.send(&buf[..n]).await?;
                                system.sent();
                                continue;
                            }
                            crate::system_stack::Action::Drop => continue,
                            crate::system_stack::Action::Udp => {}
                        }
                    }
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
            if let Some(system) = &self.system {
                return system.run(owner, tag).await;
            }
            let mut tcp = tcp.ok_or_else(|| invalid("missing TCP stack"))?;
            while let Some((stream, source, dest)) = tcp.next().await {
                spawn_tcp(owner, tag, stream, source, dest, None);
            }
            Ok(())
        };
        let runner = async {
            match self.runner {
                Some(runner) => runner.await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {r=upload=>r,r=download=>r,r=runner=>r,r=crate::platform::redirect(self._routes.as_ref(),owner,tag)=>r,r=connections=>r,r=udp_flows(self.udp,owner,tag)=>r}
    }
}

pub(crate) fn spawn_tcp(
    owner: &Arc<Shared>,
    tag: &str,
    stream: impl crate::engine::IoStream + 'static,
    source: SocketAddr,
    dest: SocketAddr,
    lease: Option<crate::system_stack::Lease>,
) {
    let Ok(target) = Target::new(&dest.ip().to_string(), dest.port()) else {
        return;
    };
    let Ok(slot) = owner.slots.clone().try_acquire_owned() else {
        return;
    };
    let ctx = owner.clone();
    let tag = tag.to_owned();
    owner.tasks.spawn(async move {
        let _slot = slot;
        let _lease = lease;
        let mut payload = crate::sniff::TcpSource::new(async { Ok(stream) });
        if let Ok(flow) = ctx
            .flow_with(
                &tag,
                &target,
                "tcp",
                None,
                Some(crate::process::Peer::tcp(source, dest)),
                &mut payload,
            )
            .await
            && let Ok(remote) = flow.open_tcp().await
            && let Ok(stream) = payload.replay().await
        {
            let _ = flow.relay(stream, remote).await;
        }
    });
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
                    let mut packets=crate::sniff::UdpPackets::new(r);
                    let peer=crate::process::Peer{source,destination:dest,network:"udp"};
                    let Ok(flow)=ctx.flow_with(&tag,&dst,"udp",None,Some(peer),&mut packets).await else {return};
                    let (s,mut replies)=mpsc::channel::<Packet>(4);
                    let respond=async{
                        while let Ok(Some((_,data)))=timeout(UDP_IDLE,replies.recv()).await{let _=back.try_send((data,dest,source));}
                    };
                    tokio::select!{_=flow.cancel.cancelled()=>{},_=forward(&flow,&dst,packets,s)=>{},_=respond=>{}}
                });
            }
        }
    }
}
