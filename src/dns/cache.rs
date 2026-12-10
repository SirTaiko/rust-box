//! DNS transactions are cached by complete query (without ID), transport and network context.
use super::{DnsDial, Resolver, check_envelope};
use crate::wire::invalid;
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, Record},
};
use std::{
    collections::HashMap,
    io,
    time::{Duration, Instant},
};

#[derive(Clone, Eq, PartialEq, Hash)]
pub(crate) struct RequestKey {
    query: Vec<u8>,
    server: usize,
    epoch: u64,
}
pub(super) struct Cached {
    reply: Message,
    expires: Instant,
    refreshing: bool,
    sequence: u64,
    bytes: usize,
}
#[derive(Default)]
pub(super) struct WireCache {
    entries: HashMap<RequestKey, Cached>,
    bytes: usize,
    sequence: u64,
}

fn ttl(reply: &Message) -> u32 {
    if reply.truncated()
        || !matches!(
            reply.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        return 0;
    }
    let min = reply
        .answers()
        .iter()
        .chain(reply.name_servers())
        .chain(reply.additionals())
        .map(Record::ttl)
        .min()
        .unwrap_or(0);
    if reply.answers().is_empty() {
        reply
            .name_servers()
            .iter()
            .find_map(|r| match r.data() {
                RData::SOA(soa) => Some(min.min(soa.minimum())),
                _ => None,
            })
            .unwrap_or(0)
    } else {
        min
    }
}
pub(super) fn retime(reply: &mut Message, ttl: u32) {
    let update = |records: &mut Vec<Record>| {
        for rr in records {
            rr.set_ttl(ttl);
        }
    };
    update(reply.answers_mut());
    update(reply.name_servers_mut());
    update(reply.additionals_mut());
}
impl Resolver {
    pub(super) async fn cached_query(
        &self,
        request: &Message,
        server: usize,
        epoch: u64,
        dial: &impl DnsDial,
    ) -> io::Result<Message> {
        let mut query = request.clone();
        query.set_id(0);
        let key = RequestKey {
            query: query
                .to_vec()
                .map_err(|_| invalid("invalid DNS question"))?,
            server,
            epoch,
        };
        let now = Instant::now();
        if !self.config.disable_cache {
            let mut cache = self.cache.lock().unwrap();
            let busy = cache.entries.values().filter(|e| e.refreshing).count();
            if let Some(entry) = cache.entries.get_mut(&key) {
                let fresh = entry.expires > now;
                let stale = now.saturating_duration_since(entry.expires) < self.config.stale_window;
                if fresh || stale {
                    if !fresh && !entry.refreshing && busy < 64 {
                        entry.refreshing = dial.refresh(key.clone());
                    }
                    let mut reply = entry.reply.clone();
                    reply.set_id(request.id());
                    retime(
                        &mut reply,
                        if fresh {
                            entry.expires.saturating_duration_since(now).as_secs() as u32
                        } else {
                            1
                        },
                    );
                    return Ok(reply);
                }
            }
        }
        let mut reply = self.fetch_wire(&key, dial).await?;
        reply.set_id(request.id());
        Ok(reply)
    }

    pub(crate) async fn refresh_wire(&self, key: RequestKey, dial: &impl DnsDial) {
        let _ = self.fetch_wire(&key, dial).await;
        if let Some(entry) = self.cache.lock().unwrap().entries.get_mut(&key) {
            entry.refreshing = false;
        }
    }
    async fn fetch_wire(&self, key: &RequestKey, dial: &impl DnsDial) -> io::Result<Message> {
        let sequence = {
            let mut c = self.cache.lock().unwrap();
            c.sequence += 1;
            c.sequence
        };
        let mut request =
            Message::from_vec(&key.query).map_err(|_| invalid("invalid cached DNS question"))?;
        let id = getrandom::u32().map_err(|_| io::Error::other("DNS query ID unavailable"))? as u16;
        request.set_id(id);
        let q = request
            .query()
            .ok_or_else(|| invalid("missing DNS question"))?;
        let packet = request
            .to_vec()
            .map_err(|_| invalid("invalid DNS question"))?;
        let server = &self.config.servers[key.server];
        #[cfg(windows)]
        let physical_transports = Some(&self.physical_transports);
        #[cfg(not(windows))]
        let physical_transports = None;
        let reply = tokio::time::timeout(Duration::from_secs(8), async {
            let mut r = server
                .exchange(dial, &packet, false, physical_transports)
                .await?;
            check_envelope(&r, id, q)?;
            if r.truncated() && server.kind == "udp" {
                r = server
                    .exchange(dial, &packet, true, physical_transports)
                    .await?;
                check_envelope(&r, id, q)?;
            }
            Ok::<_, io::Error>(r)
        })
        .await??;
        if self.config.disable_cache || server.kind == "local" || !reply.signature().is_empty() {
            return Ok(reply);
        }
        let lifetime = ttl(&reply);
        let now = Instant::now();
        let size = key.query.len()
            + reply
                .to_vec()
                .map_err(|_| invalid("cannot serialize DNS reply"))?
                .len();
        let mut c = self.cache.lock().unwrap();
        if c.entries.get(key).is_some_and(|e| e.sequence > sequence) {
            return Ok(reply);
        }
        if let Some(previous) = c.entries.remove(key) {
            c.bytes -= previous.bytes;
        }
        if lifetime > 0 {
            while c.entries.len() >= 1024 || c.bytes + size > 8 * 1024 * 1024 {
                let Some(old) = c
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.expires)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                let old = c.entries.remove(&old).unwrap();
                c.bytes -= old.bytes;
            }
            c.bytes += size;
            c.entries.insert(
                key.clone(),
                Cached {
                    reply: reply.clone(),
                    expires: now + Duration::from_secs(lifetime.into()),
                    refreshing: false,
                    bytes: size,
                    sequence,
                },
            );
        }
        Ok(reply)
    }
}

#[cfg(test)]
impl Resolver {
    /// A complete synthetic answer in each transport context makes a router's
    /// choice observable without querying infrastructure named in a profile.
    pub(crate) fn fixture_answers(
        &self,
        name: &str,
        epoch: u64,
        geo: bool,
    ) -> HashMap<String, std::net::IpAddr> {
        use hickory_proto::{
            op::{MessageType, Query},
            rr::{
                Name, RecordType,
                rdata::{A, AAAA},
            },
        };
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let mut labels = HashMap::new();
        let mut cache = self.cache.lock().unwrap();
        for (server, spec) in self.config.servers.iter().enumerate() {
            let ip4 = if geo {
                Ipv4Addr::new(192, 0, 2, 1)
            } else {
                Ipv4Addr::new(203, 0, 113, server as u8 + 1)
            };
            let ip6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, server as u16 + 1);
            labels.insert(spec.tag.clone(), IpAddr::V4(ip4));
            for (ty, answer) in [
                (RecordType::A, RData::A(A(ip4))),
                (RecordType::AAAA, RData::AAAA(AAAA(ip6))),
            ] {
                let mut n = Name::from_ascii(name).unwrap();
                n.set_fqdn(true);
                let mut query = Message::new();
                query
                    .set_recursion_desired(true)
                    .add_query(Query::query(n.clone(), ty));
                let key = RequestKey {
                    query: query.to_vec().unwrap(),
                    epoch,
                    server,
                };
                query
                    .set_message_type(MessageType::Response)
                    .add_answer(Record::from_rdata(n, 300, answer));
                let bytes = key.query.len() + query.to_vec().unwrap().len();
                let previous = cache.entries.insert(
                    key,
                    Cached {
                        reply: query,
                        expires: Instant::now() + Duration::from_secs(300),
                        sequence: 0,
                        bytes,
                        refreshing: false,
                    },
                );
                cache.bytes = cache.bytes + bytes - previous.map_or(0, |p| p.bytes);
            }
        }
        labels
    }
}
