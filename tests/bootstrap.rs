use hickory_proto::{
    op::{Message, MessageType},
    rr::{RData, Record, rdata::A},
};
use mvpn_core::{Config, Engine, Mode};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};

#[tokio::test]
async fn named_peer_and_dns_use_the_selected_bootstrap_and_refresh_expired_answers() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let transport = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rp = bootstrap.local_addr().unwrap().port();
    let tp = transport.local_addr().unwrap().port();
    let last = Arc::new(AtomicU8::new(1));
    for (sock, base) in [(bootstrap, true), (transport, false)] {
        let last = last.clone();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
                let mut m = Message::from_vec(&buf[..n]).unwrap();
                let q = m.query().unwrap().name().clone();
                let ip = if base {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(192, 0, 2, last.load(Ordering::Acquire))
                };
                m.set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(q, 1, RData::A(A(ip))));
                sock.send_to(&m.to_vec().unwrap(), peer).await.unwrap();
            }
        });
    }
    let peer =
        Engine::start(Config::parse(r#"{"inbounds":[{"type":"socks","tag":"in"}]}"#).unwrap())
            .await
            .unwrap();
    let cfg = json!({"dns":{"servers":[{"type":"udp","tag":"boot","server":"127.0.0.1","server_port":rp},
        {"type":"udp","tag":"data","server":"resolver.example.invalid","server_port":tp,"domain_resolver":"boot"}],
        "final":"data","direct_mode_server":"boot","strategy":"ipv4_only","optimistic":{"enabled":true,"timeout":"30s"}},
        "outbounds":[{"type":"socks","tag":"named","server":"peer.example.invalid","server_port":peer.listeners()[0].1.port(),"network":"tcp",
            "domain_resolver":{"server":"boot","strategy":"ipv4_only"}}]});
    let engine = Engine::start(Config::parse(&cfg.to_string()).unwrap())
        .await
        .unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        tokio::io::copy(&mut r, &mut w).await.unwrap();
    });
    engine
        .probe("named", "127.0.0.1", port, b"named", b"named")
        .await
        .unwrap();
    let lookup = || engine.lookup("cache.example.invalid", Some("data"));
    assert_eq!(lookup().await.unwrap(), vec![IpAddr::from([192, 0, 2, 1])]);
    tokio::time::sleep(Duration::from_millis(1150)).await;
    last.store(2, Ordering::Release);
    assert_eq!(lookup().await.unwrap(), vec![IpAddr::from([192, 0, 2, 1])]);
    timeout(Duration::from_secs(3), async {
        while lookup().await.unwrap() != vec![IpAddr::from([192, 0, 2, 2])] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    engine.set_mode(Mode::Direct);
    assert_eq!(
        lookup().await.unwrap(),
        vec![IpAddr::from(Ipv4Addr::LOCALHOST)]
    );
    engine.shutdown().await;
    peer.shutdown().await;
}
#[test]
fn dns_transport_and_outbound_cycles_are_rejected_before_io() {
    let config = json!({"dns":{"servers":[{"type":"udp","tag":"resolver","server":"127.0.0.1","detour":"pool"}]},
        "outbounds":[{"type":"selector","tag":"pool","outbounds":["direct","recursive"]},{"type":"direct","tag":"direct"},
        {"type":"socks","tag":"recursive","network":"tcp","server":"loop.test","server_port":1080,"domain_resolver":"resolver"}]});
    let error = Config::parse(&config.to_string())
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("cycle") && error.contains("$/"));
    let bad = json!({"dns":{"servers":[{"type":"udp","server":"127.0.0.1"}],"disable_cache":true,"optimistic":{"enabled":true}}});
    assert!(Config::parse(&bad.to_string()).is_err());
}
