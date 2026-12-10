use crate::{
    config::Outbound,
    platform::{Egress, NetworkPath},
    resolve::Context,
    wire::invalid,
};
use futures_util::future::{BoxFuture, FutureExt, Shared};
use mvpn_hysteria2::{Client, ClientConfig};
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio_util::sync::CancellationToken;

type Candidate = (SocketAddr, NetworkPath);
type Dial = Shared<BoxFuture<'static, Result<Arc<Entry>, Arc<io::Error>>>>;
struct Entry {
    route: Candidate,
    client: Client,
}
struct Flight {
    // Canonicalized only for comparison; dialing retains resolver preference.
    key: Vec<Candidate>,
    dial: Dial,
}
#[derive(Default)]
struct State {
    generation: u64,
    current: Option<Arc<Entry>>,
    opening: Weak<Flight>,
}

/// One authenticated session for new flows. Old streams own their transport.
/// Only callers own an outstanding handshake; cancelling the last waiter
/// releases its sockets without leaving an unpolled future inside the pool.
pub(super) struct Pool {
    config: ClientConfig,
    requests: AtomicU64,
    stop: CancellationToken,
    state: Mutex<State>,
}

impl Pool {
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            requests: AtomicU64::new(1),
            stop: CancellationToken::new(),
            state: Mutex::default(),
        }
    }

    pub fn clear(&self) {
        self.stop.cancel();
        let mut state = self.state.lock().unwrap();
        state.current = None;
        state.opening = Weak::new();
    }

    pub async fn acquire(&self, ctx: &Context, out: &Outbound) -> io::Result<Client> {
        let generation = self.requests.fetch_add(1, Ordering::Relaxed);
        let ips = ctx.endpoint_ips(out).await?;
        let egress = ctx.snapshot.egress;
        let peers = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, out.server_port))
            .collect();
        let routes = egress.udp_paths(peers).await?;
        let mut key = routes.clone();
        key.sort_unstable();
        key.dedup();

        let flight = {
            let mut state = self.state.lock().unwrap();
            if self.stop.is_cancelled() {
                return Err(invalid("Hysteria2 pool stopped"));
            }
            if let Some(entry) = &state.current
                && !entry.client.is_closed()
                && key.binary_search(&entry.route).is_ok()
            {
                let client = entry.client.clone();
                state.generation = state.generation.max(generation);
                return Ok(client);
            }
            let flight = state
                .opening
                .upgrade()
                .filter(|f| f.key == key)
                .unwrap_or_else(|| self.start(key, egress, routes));
            if generation >= state.generation {
                state.generation = generation;
                state.current = None;
                state.opening = Arc::downgrade(&flight);
            }
            flight
        };
        let entry = flight
            .dial
            .clone()
            .await
            .map_err(|e| io::Error::new(e.kind(), e))?;
        let mut state = self.state.lock().unwrap();
        if self.stop.is_cancelled() {
            return Err(invalid("Hysteria2 pool stopped"));
        }
        // A superseded handshake completes for its own waiting callers only.
        if state.opening.ptr_eq(&Arc::downgrade(&flight)) {
            state.current = Some(entry.clone());
        }
        Ok(entry.client.clone())
    }

    fn start(&self, key: Vec<Candidate>, egress: Egress, routes: Vec<Candidate>) -> Arc<Flight> {
        let config = self.config.clone();
        let stop = self.stop.clone();
        let dial = async move {
            let connect =
                config.connect_candidates(routes, |peer, path| egress.udp_on_path(peer, *path));
            let (client, peer, path) = tokio::select! {
                _=stop.cancelled()=>return Err(Arc::new(invalid("Hysteria2 pool stopped"))),
                result=connect=>result.map_err(Arc::new)?,
            };
            Ok(Arc::new(Entry {
                route: (peer, path),
                client,
            }))
        }
        .boxed()
        .shared();
        Arc::new(Flight { key, dial })
    }
}
