//! Verify the path from an application's DNS query to its subsequent TCP flow.
use hickory_proto::{
    op::{Message, MessageType, Query},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use mvpn_core::{Config, Engine};
use serde_json::json;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

async fn socks(proxy: SocketAddr, address: Ipv4Addr, port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0; 2];
    stream.read_exact(&mut method).await?;
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    request.extend(address.octets());
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(io::Error::other("connection refused by proxy"));
    }
    Ok(stream)
}
struct DbFile(PathBuf);
impl Drop for DbFile {
    fn drop(&mut self) {
        let mut marker = self.0.as_os_str().to_owned();
        marker.push(".owner");
        let _ = std::fs::remove_file(marker);
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn fakeip_reverse_and_named_resolve_feed_the_cidr_route() {
    timeout(Duration::from_secs(8),async{
        let origin=TcpListener::bind("127.0.0.1:0").await.unwrap();let port=origin.local_addr().unwrap().port();
        let echo=tokio::spawn(async move{
            for _ in 0..2 {let (mut s,_)=origin.accept().await.unwrap();let mut b=[0;7];s.read_exact(&mut b).await.unwrap();assert_eq!(&b,b"payload");s.write_all(b"echo").await.unwrap();}
        });
        let dns=UdpSocket::bind("127.0.0.1:0").await.unwrap();let dns_port=dns.local_addr().unwrap().port();
        let nameserver=tokio::spawn(async move {
            for _ in 0..2 {
                let mut packet=[0;512];let(n,client)=dns.recv_from(&mut packet).await.unwrap();let mut reply=Message::from_vec(&packet[..n]).unwrap();let q=reply.query().unwrap().clone();
                assert_eq!(q.name(),&Name::from_ascii("allowed.example.invalid.").unwrap());assert_eq!(q.query_type(),RecordType::A);
                reply.set_message_type(MessageType::Response).add_answer(Record::from_rdata(q.name().clone(),0,RData::A(A(Ipv4Addr::LOCALHOST))));
                dns.send_to(&reply.to_vec().unwrap(),client).await.unwrap();
            }
        });
        let cache=std::env::temp_dir().join(format!("mvpn-test-route-{:016x}.db",getrandom::u64().unwrap()));
        let mut path=cache.as_os_str().to_owned();path.push(".mvpn-fakeip.sqlite3");let _cleanup=DbFile(path.into());
        let conf=json!({"inbounds":[{"type":"socks","tag":"app","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[{"type":"direct","tag":"allowed"},{"type":"block","tag":"denied"}],
            "experimental":{"cache_file":{"enabled":true,"store_fakeip":true,"path":cache}},
            "dns":{"strategy":"prefer_ipv6","servers":[{"type":"udp","tag":"unused","server":"192.0.2.100","detour":"denied"},{"type":"udp","tag":"internal","server":"127.0.0.1","server_port":dns_port},{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/29"}],"rules":[{"query_type":"A","server":"fake"}]},
            "route":{"final":"denied","rules":[{"port":53,"action":"hijack-dns"},{"action":"resolve","domain":"allowed.example.invalid","server":"internal","strategy":"ipv4_only"},{"ip_cidr":"127.0.0.1/32","outbound":"allowed"}]}});
        let mut fake=None;
        for _ in 0..2{
            let engine=Engine::start(Config::parse(&conf.to_string()).unwrap()).await.unwrap();let proxy=engine.listeners()[0].1;
            if fake.is_none(){
                let mut tcp=socks(proxy,"192.0.2.53".parse().unwrap(),53).await.unwrap();
                let mut msg=Message::new();msg.set_id(73).add_query(Query::query(Name::from_ascii("allowed.example.invalid.").unwrap(),RecordType::A));let wire=msg.to_vec().unwrap();
                tcp.write_u16(wire.len() as u16).await.unwrap();tcp.write_all(&wire).await.unwrap();let n=tcp.read_u16().await.unwrap();let mut reply=vec![0;usize::from(n)];tcp.read_exact(&mut reply).await.unwrap();
                let parsed=Message::from_vec(&reply).unwrap();assert_eq!(parsed.id(),73);let RData::A(ip)=parsed.answers()[0].data() else{panic!("expected FakeIP")};assert_eq!(ip.0,Ipv4Addr::new(198,18,0,2));fake=Some(ip.0);
            }
            // An unissued address from the pool cannot take a direct route.
            assert!(socks(proxy,Ipv4Addr::new(198,18,0,6),port).await.is_err());
            let mut connection=socks(proxy,fake.unwrap(),port).await.unwrap();connection.write_all(b"payload").await.unwrap();let mut data=[0;4];connection.read_exact(&mut data).await.unwrap();assert_eq!(&data,b"echo");drop(connection);
            engine.shutdown().await;
        }
        echo.await.unwrap();nameserver.await.unwrap();assert!(!cache.exists());
    }).await.unwrap();
}
