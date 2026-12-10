use crate::{Stream, UdpSession, deadline, invalid, transport, udp::Router, valid_password, wire};
use bytes::Bytes;
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use tokio::{io::AsyncReadExt, net::lookup_host, task::JoinHandle};

#[derive(Clone)]
pub struct ClientConfig {
    server: String,
    port: u16,
    server_name: String,
    password: http::HeaderValue,
    receive_bytes_per_second: u64,
    transmit_bytes_per_second: u64,
    bbr_profile: crate::BbrProfile,
    config: quinn::ClientConfig,
}

impl ClientConfig {
    pub fn new(
        server: String,
        port: u16,
        server_name: String,
        password: String,
        ca_pem: Option<String>,
    ) -> io::Result<Self> {
        if server.is_empty() || port == 0 {
            return Err(invalid("invalid Hysteria2 server"));
        }
        let server_name = if server_name.is_empty() {
            server.clone()
        } else {
            server_name
        };
        ServerName::try_from(server_name.as_str())
            .map_err(|_| invalid("invalid TLS server name"))?;
        if !valid_password(&password) {
            return Err(invalid("invalid Hysteria2 password"));
        }
        let mut password = http::HeaderValue::from_str(&password)
            .map_err(|_| invalid("invalid Hysteria2 password"))?;
        password.set_sensitive(true);
        let mut roots = RootCertStore::empty();
        if let Some(pem) = ca_pem {
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots
                    .add(cert.map_err(|_| invalid("invalid CA PEM"))?)
                    .map_err(|_| invalid("invalid CA certificate"))?;
            }
            if roots.is_empty() {
                return Err(invalid("no CA certificate in PEM"));
            }
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(crate::crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).map_err(io::Error::other)?,
        ));
        Ok(Self {
            server,
            port,
            server_name,
            password,
            receive_bytes_per_second: 0,
            transmit_bytes_per_second: 0,
            bbr_profile: Default::default(),
            config,
        })
    }

    /// Select the adaptive sender used when the Hysteria bandwidth negotiation chooses BBR.
    pub fn with_bbr_profile(mut self, name: &str) -> io::Result<Self> {
        self.bbr_profile = crate::BbrProfile::parse(name)?;
        Ok(self)
    }

    /// Announce the requested download rate to the server. Zero requests adaptive congestion control.
    pub fn with_down_mbps(mut self, down_mbps: u64) -> io::Result<Self> {
        self.receive_bytes_per_second = crate::congestion::bytes_per_second(down_mbps)?;
        Ok(self)
    }

    /// Maximum fixed-rate upload in negotiated Brutal mode. Zero selects adaptive transmission.
    pub fn with_up_mbps(mut self, up_mbps: u64) -> io::Result<Self> {
        self.transmit_bytes_per_second = crate::congestion::bytes_per_second(up_mbps)?;
        Ok(self)
    }

    pub async fn connect(&self) -> io::Result<Client> {
        deadline(async {
            let peers = lookup_host((self.server.as_str(), self.port)).await?;
            let mut last = invalid("no Hysteria2 server address");
            for peer in peers {
                match self.connect_addr(peer).await {
                    Ok(client) => return Ok(client),
                    Err(err) if err.kind() == io::ErrorKind::PermissionDenied => return Err(err),
                    Err(err) => last = err,
                }
            }
            Err(last)
        })
        .await
    }

    async fn connect_addr(&self, peer: SocketAddr) -> io::Result<Client> {
        let local = match peer {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let endpoint = Endpoint::client((local, 0).into())?;
        self.connect_endpoint(peer, endpoint).await
    }

    /// Use a socket already bound by an embedding application's network policy.
    pub async fn connect_on(
        &self,
        peer: SocketAddr,
        socket: std::net::UdpSocket,
    ) -> io::Result<Client> {
        let endpoint = Endpoint::new(
            Default::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        deadline(self.connect_endpoint(peer, endpoint)).await
    }

    async fn connect_endpoint(&self, peer: SocketAddr, endpoint: Endpoint) -> io::Result<Client> {
        let rate_switch = Arc::new(crate::congestion::Rate::new(self.bbr_profile));
        let mut quic_config = self.config.clone();
        quic_config.transport_config(transport(rate_switch.clone()));
        let conn = endpoint
            .connect_with(quic_config, peer, &self.server_name)
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (mut driver, mut sender) = h3::client::builder()
            .max_field_section_size(16_384)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(io::Error::other)?;
        let req = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", self.password.clone())
            .header("hysteria-cc-rx", self.receive_bytes_per_second)
            .body(())
            .map_err(|_| invalid("invalid auth request"))?;
        let mut request = sender.send_request(req).await.map_err(io::Error::other)?;
        request.finish().await.map_err(io::Error::other)?;
        let resp = request.recv_response().await.map_err(io::Error::other)?;
        if resp.status().as_u16() != 233 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Hysteria2 authentication rejected",
            ));
        }
        let udp = match resp.headers().get("hysteria-udp").map(|v| v.as_bytes()) {
            Some(b"true") => true,
            Some(b"false") => false,
            _ => return Err(invalid("invalid Hysteria2 UDP negotiation")),
        };
        let rate = resp
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| invalid("missing Hysteria2 rate"))?;
        if rate == "auto" {
            rate_switch.set(0);
        } else {
            let remote = rate
                .parse::<u64>()
                .map_err(|_| invalid("invalid Hysteria2 rate"))?;
            let local = self.transmit_bytes_per_second;
            rate_switch.set(if remote == 0 {
                local
            } else {
                local.min(remote)
            });
        }
        let router = Router::new(conn.clone());
        let datagrams = udp.then(|| tokio::spawn(router.clone().run(None)));
        let h3 = tokio::spawn(async move {
            let _sender = sender;
            driver.wait_idle().await;
        });
        Ok(Client {
            lifetime: Arc::new(Lifetime {
                conn,
                _endpoint: endpoint,
                h3,
                datagrams,
            }),
            router,
            congestion: rate_switch.control(),
            udp,
        })
    }
}

pub(crate) struct Lifetime {
    conn: Connection,
    _endpoint: Endpoint,
    h3: JoinHandle<()>,
    datagrams: Option<JoinHandle<()>>,
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.conn.close(0x100u32.into(), b"");
        self.h3.abort();
        if let Some(task) = &self.datagrams {
            task.abort();
        }
    }
}

#[derive(Clone)]
pub struct Client {
    lifetime: Arc<Lifetime>,
    router: Arc<Router>,
    udp: bool,
    congestion: crate::CongestionControl,
}

impl Client {
    /// Authenticated connection's negotiated upload controller.
    pub fn congestion_control(&self) -> crate::CongestionControl {
        self.congestion
    }

    pub fn is_closed(&self) -> bool {
        self.lifetime.conn.close_reason().is_some()
    }

    pub async fn open_tcp(&self, destination: &str) -> io::Result<Stream> {
        wire::address(destination)?;
        deadline(async {
            let (mut send, mut recv) = self
                .lifetime
                .conn
                .open_bi()
                .await
                .map_err(io::Error::other)?;
            let mut header = Vec::new();
            wire::put_number(0x401, &mut header);
            wire::put_number(destination.len(), &mut header);
            header.extend_from_slice(destination.as_bytes());
            header.push(0);
            send.write_all(&header).await.map_err(io::Error::other)?;
            let status = recv.read_u8().await?;
            wire::field(&mut recv, 2048).await?;
            wire::field(&mut recv, 4096).await?;
            if status != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "Hysteria2 destination rejected",
                ));
            }
            Ok(Stream {
                send,
                recv,
                _client: Some(self.lifetime.clone()),
            })
        })
        .await
    }

    pub fn open_udp(&self) -> io::Result<UdpSession> {
        if !self.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria2 peer disabled UDP",
            ));
        }
        self.router.open(self.lifetime.clone())
    }
}
