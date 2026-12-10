use std::{io, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use hickory_proto::op::Message;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request,
    header::{ACCEPT, CONTENT_TYPE, HOST},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, RootCertStore,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};
use tokio_util::task::AbortOnDropHandle;

use super::{DnsDial, DnsTls, Server};
use crate::{engine::Stream, wire::invalid};

// Keep DNS on the standard rustls ring provider; the REALITY backend has its own verifier.
#[allow(deprecated)]
pub(super) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
impl DnsTls {
    pub(super) fn client(&self, https: bool) -> io::Result<TlsConnector> {
        let mut roots = RootCertStore::empty();
        if self.certificate.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        } else {
            let pem = self.certificate.join("\n");
            for der in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots
                    .add(der.map_err(|_| invalid("invalid DNS CA"))?)
                    .map_err(|_| invalid("invalid DNS CA"))?;
            }
            if roots.is_empty() {
                return Err(invalid("no certificates in DNS trust store"));
            }
        }
        let mut client = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid("TLS protocols unavailable"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        if https {
            client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        Ok(TlsConnector::from(Arc::new(client)))
    }
}
impl Server {
    pub(super) async fn exchange(
        &self,
        dial: &impl DnsDial,
        packet: &[u8],
        tcp_fallback: bool,
    ) -> io::Result<Message> {
        if self.kind == "local" {
            return local_addresses(packet).await;
        }
        let dest = SocketAddr::new(self.server, self.server_port);
        let detour = (!self.detour.is_empty()).then_some(self.detour.as_str());
        let bytes = if self.kind == "udp" && !tcp_fallback {
            dial.udp(dest, detour, packet).await?
        } else {
            let stream = dial.tcp(dest, detour).await?;
            match self.kind.as_str() {
                "udp" | "tcp" => framed(stream, packet).await?,
                "tls" | "https" => {
                    let https = self.kind == "https";
                    let name = ServerName::try_from(self.tls.server_name.clone())
                        .map_err(|_| invalid("invalid DNS TLS server name"))?;
                    let stream = self.tls.client(https)?.connect(name, stream).await?;
                    if https {
                        let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                        self.https(Box::new(stream), packet, http2).await?
                    } else {
                        framed(Box::new(stream), packet).await?
                    }
                }
                _ => return Err(invalid("unsupported DNS transport")),
            }
        };
        if bytes.len() > u16::MAX as usize {
            return Err(invalid("oversize DNS response"));
        }
        Message::from_vec(&bytes).map_err(|_| invalid("malformed DNS response"))
    }
    async fn https(&self, stream: Stream, packet: &[u8], http2: bool) -> io::Result<Vec<u8>> {
        let name = &self.tls.server_name;
        let mut authority = if name.contains(':') {
            format!("[{name}]")
        } else {
            name.clone()
        };
        if self.server_port != 443 {
            authority.push_str(&format!(":{}", self.server_port));
        }
        let uri = if http2 {
            format!("https://{authority}{}", self.path)
        } else {
            self.path.clone()
        };
        let req = Request::post(uri)
            .header(HOST, authority)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::copy_from_slice(packet)))
            .map_err(|_| invalid("invalid DoH request"))?;
        let io = TokioIo::new(stream);
        let (_driver, resp) = if http2 {
            let (mut client, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(conn));
            (
                driver,
                client.send_request(req).await.map_err(io::Error::other)?,
            )
        } else {
            let (mut client, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(conn));
            (
                driver,
                client.send_request(req).await.map_err(io::Error::other)?,
            )
        };
        if !resp.status().is_success()
            || !resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message"))
        {
            return Err(invalid("invalid DoH response status or media type"));
        }
        let data = Limited::new(resp.into_body(), u16::MAX as usize)
            .collect()
            .await
            .map_err(|_| invalid("invalid or oversize DoH response"))?;
        Ok(data.to_bytes().to_vec())
    }
}
async fn framed(mut stream: Stream, packet: &[u8]) -> io::Result<Vec<u8>> {
    stream
        .write_u16(u16::try_from(packet.len()).map_err(|_| invalid("oversize DNS query"))?)
        .await?;
    stream.write_all(packet).await?;
    stream.flush().await?;
    let mut reply = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn local_addresses(packet: &[u8]) -> io::Result<Message> {
    use hickory_proto::{
        op::MessageType,
        rr::{
            RData, Record, RecordType,
            rdata::{A, AAAA},
        },
    };
    use std::net::IpAddr;
    let reply = Message::from_vec(packet).map_err(|_| invalid("invalid local DNS request"))?;
    let q = reply
        .query()
        .cloned()
        .ok_or_else(|| invalid("missing local DNS question"))?;
    if !matches!(q.query_type(), RecordType::A | RecordType::AAAA) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "system DNS supports address lookups only",
        ));
    }
    let hostname = q.name().to_ascii();
    if !crate::wire::valid_host(hostname.trim_end_matches('.')) {
        return Err(invalid("invalid local DNS name"));
    }
    let mut addresses = Vec::new();
    for address in tokio::net::lookup_host((hostname.as_str(), 0)).await? {
        let ip = address.ip();
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
        if addresses.len() >= 256 {
            break;
        }
    }
    let mut response = Message::new();
    response
        .set_id(reply.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(reply.recursion_desired())
        .set_recursion_available(true)
        .add_query(q.clone());
    for ip in addresses {
        let data = match (q.query_type(), ip) {
            (RecordType::A, IpAddr::V4(v)) => RData::A(A(v)),
            (RecordType::AAAA, IpAddr::V6(v)) => RData::AAAA(AAAA(v)),
            _ => continue,
        };
        response.add_answer(Record::from_rdata(q.name().clone(), 0, data));
    }
    Ok(response)
}
