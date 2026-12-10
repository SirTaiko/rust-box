//! Exercise the embedding API and a live Windows TUN stream across two revisions.
#![cfg(windows)]
use mvpn_core::{Apply, Config, Engine, Mode};
use netconfig_rs::sys::InterfaceExt;
use serde_json::json;
use std::{
    io,
    net::Ipv4Addr,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "uses administrator, Wintun and SING_BOX_BIN on an isolated Windows machine"]
async fn keep_tun_stream_through_reload_and_mode_switch() {
    timeout(Duration::from_secs(60),async{
        let addr=Ipv4Addr::LOCALHOST;
        let reference=std::env::var_os("SING_BOX_BIN").expect("set SING_BOX_BIN");
        let echo=TcpListener::bind((addr,0)).await.unwrap();
        let port=echo.local_addr().unwrap().port();
        tokio::spawn(async move{loop{
            let(mut client,_)=echo.accept().await.unwrap();tokio::spawn(async move{
                let(mut r,mut w)=client.split();let _=tokio::io::copy(&mut r,&mut w).await;
            });
        }});
        let reserved=TcpListener::bind((addr,0)).await.unwrap();let vp=reserved.local_addr().unwrap().port();drop(reserved);
        let id="11111111-2222-4333-8444-555555555555";
        let server=json!({"log":{"disabled":true},"inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":vp,"users":[{"uuid":id}]}],
            "outbounds":[{"type":"direct","tag":"out"}],"route":{"rules":[{"ip_cidr":"198.51.100.40","action":"route","outbound":"out","override_address":"127.0.0.1"},{"action":"reject"}]}});
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("peer.json");std::fs::write(&path,server.to_string()).unwrap();
        let mut peer=Peer(Command::new(reference).args(["run","-c"]).arg(path).stdout(Stdio::null()).spawn().unwrap());
        loop{assert!(peer.0.try_wait().unwrap().is_none());if TcpStream::connect((addr,vp)).await.is_ok(){break;}sleep(Duration::from_millis(25)).await;}
        let name=format!("rbox{:x}",getrandom::u32().unwrap());
        let mut config=json!({"inbounds":[{"type":"tun","tag":"test","interface_name":name,"address":"192.0.2.1/30","stack":"system","mtu":1400,"auto_route":true,"route_address":"198.51.100.40/32","dns_mode":"disabled"}],
            "outbounds":[{"type":"vless","tag":"transport","server":"127.0.0.1","server_port":vp,"uuid":id,"network":"tcp"}]});
        let parse=|c:&serde_json::Value|Config::parse(&c.to_string()).unwrap();
        let core=Engine::start(parse(&config)).await.unwrap();
        let interface=||netconfig_rs::Interface::try_from_alias(&name).and_then(|i|i.index());
        let index=interface().unwrap();
        let mut tcp=TcpStream::connect(("198.51.100.40",port)).await.unwrap();
        async fn exchange(tcp:&mut TcpStream,payload:&[u8])->io::Result<()>{
            tcp.write_all(payload).await?;let mut reply=vec![0;payload.len()];tcp.read_exact(&mut reply).await?;assert_eq!(reply,payload);Ok(())
        }
        exchange(&mut tcp,b"revision one").await.unwrap();
        config["route"]=json!({"rules":[{"clash_mode":"Direct","action":"reject"}]});
        assert_eq!(core.apply_revision(parse(&config),Some(1)).await.unwrap(),Apply::Applied(2));
        core.set_mode(Mode::Direct);assert_eq!(index,interface().unwrap());
        exchange(&mut tcp,b"revision two").await.unwrap();
        // The kernel may finish the handshake before the route rejects the new stream.
        let mut new=TcpStream::connect(("198.51.100.40",port)).await.unwrap();let _=new.write_all(b"deny").await;
        assert!(new.read_u8().await.is_err());core.set_mode(Mode::Rule);
        let mut again=TcpStream::connect(("198.51.100.40",port)).await.unwrap();exchange(&mut again,b"Rule restored").await.unwrap();
        config["inbounds"][0]["mtu"]=1450.into();
        assert_eq!(core.apply(parse(&config)).await.unwrap(),Apply::RestartRequired);
        assert_eq!(core.status().revision,2);assert_eq!(index,interface().unwrap());exchange(&mut tcp,b"still revision two").await.unwrap();
        core.shutdown().await;
        while interface().is_ok(){sleep(Duration::from_millis(50)).await;}
    }).await.unwrap()
}
