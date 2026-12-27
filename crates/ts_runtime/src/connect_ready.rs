//! Orders the first TCP connection after the netmap state which it depends on.
//!
//! Callers learn this node's address before the netstack has installed it and before the dataplane
//! has any peer route. A socket opened too early is reset, or its first SYN is dropped and only
//! sent again after a second.

use std::{net::IpAddr, time::Duration};

use tokio::{
    sync::watch,
    time::{Instant, timeout, timeout_at},
};

/// The longest wait for the address, and for the first routes after an address was first installed.
///
/// Both normally take a few tens of milliseconds, mostly to collect the DERP transports.
const LIMIT: Duration = Duration::from_millis(500);

/// What has been applied so far. Written by the netstack and dataplane actors.
#[derive(Default)]
pub struct State {
    ips: Vec<IpAddr>,
    /// When the netstack first got an address. Later address changes do not restart the wait for
    /// routes, so a tailnet without reachable peers does not delay every connection.
    first_ips_at: Option<Instant>,
    /// Whether the dataplane has ever had a peer route. This is never reset.
    pub routed: bool,
}

impl State {
    /// Record the addresses which the netstack has installed.
    pub fn set_ips(&mut self, ips: [IpAddr; 2]) {
        self.ips = ips.into();
        self.first_ips_at.get_or_insert_with(Instant::now);
    }
}

/// Tells when a TCP connection can send its first SYN.
#[derive(Clone)]
pub struct ConnectReady(watch::Receiver<State>);

impl ConnectReady {
    pub(crate) fn new(state: &watch::Sender<State>) -> Self {
        Self(state.subscribe())
    }

    /// Wait until the netstack has the address `local` and the dataplane has had a peer route.
    ///
    /// Returns immediately once both are the case. The wait is bounded and also ends when the
    /// runtime is gone. The caller should then connect regardless, which reports the actual error.
    pub async fn wait(&self, local: IpAddr) {
        let mut state = self.0.clone();
        let first_ips_at = timeout(LIMIT, state.wait_for(|s| s.ips.contains(&local)))
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|s| s.first_ips_at);
        if let Some(at) = first_ips_at {
            drop(timeout_at(at + LIMIT, state.wait_for(|s| s.routed)).await);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{pin::pin, sync::Arc};

    use futures_util::FutureExt;
    use kameo::actor::Spawn;
    use tokio::sync::Mutex;
    use ts_control::StateUpdate;
    use ts_transport::{DynEndpoint, PeerId};

    use super::*;
    use crate::{
        dataplane::{DataplaneActor, NewOverlayTransport, NewUnderlayTransport},
        env::Env,
        netstack_actor::{GetChannel, NetstackActor},
        peer_tracker::tests::node,
        route_updater::{PeerRouteUpdate, PeerRoutesInner},
    };

    #[tokio::test(start_paused = true)]
    async fn waits_until_the_actors_applied_address_and_routes() {
        let env = Env::new(ts_keys::NodeState::generate());
        let dataplane = DataplaneActor::spawn(env.clone());
        let (id, up, down) = dataplane.ask(NewOverlayTransport).await.unwrap();
        let (underlay, _rx, _tx) = dataplane.ask(NewUnderlayTransport).await.unwrap();
        let config = netstack::netcore::Config::default();
        let down = Arc::new(Mutex::new(down));
        let netstack = NetstackActor::spawn((env.clone(), config, id, up, down));
        let (_channel, ready) = netstack.ask(GetChannel).await.unwrap();

        let key = env.keys.node_keys.public;
        let own = node(1, "self", key);
        let ipv4 = own.tailnet_address.ipv4.addr().into();
        let ipv6 = own.tailnet_address.ipv6.addr().into();
        let mut waits = pin!(async { tokio::join!(ready.wait(ipv4), ready.wait(ipv6)) });
        assert!(waits.as_mut().now_or_never().is_none());

        let update = StateUpdate {
            derp: None,
            node: Some(own),
            peer_update: None,
            ping: None,
            packetfilter: None,
            pop_browser_url: None,
            dial_plan: None,
        };
        netstack.ask(Arc::new(update)).await.unwrap();
        assert!(waits.as_mut().now_or_never().is_none());

        // The first update is empty, as the DERP transports are not known yet.
        dataplane.ask(PeerRouteUpdate::default()).await.unwrap();
        assert!(waits.as_mut().now_or_never().is_none());

        let mut routes = PeerRoutesInner::default();
        let route = (underlay, DynEndpoint::derp(key));
        routes.underlay_routes.insert(PeerId(1), route);
        let inner = Arc::new(routes);
        dataplane.ask(PeerRouteUpdate { inner }).await.unwrap();
        assert!(waits.as_mut().now_or_never().is_some());

        // Losing all routes later does not delay connections again.
        dataplane.ask(PeerRouteUpdate::default()).await.unwrap();
        assert!(ready.wait(ipv4).now_or_never().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn wait_is_bounded() {
        let ips = [
            IpAddr::from([100, 64, 0, 1]),
            IpAddr::from([0xfd7a_u16, 0, 0, 0, 0, 0, 0, 1]),
        ];
        let state = watch::Sender::new(State::default());
        let ready = ConnectReady::new(&state);

        // Without an address, and then without routes.
        for _ in 0..2 {
            let start = Instant::now();
            ready.wait(ips[0]).await;
            assert!((LIMIT..LIMIT * 2).contains(&start.elapsed()));
            state.send_modify(|s| s.set_ips(ips));
        }
        // Only connections right after the first netmap wait for routes.
        let start = Instant::now();
        ready.wait(ips[1]).await;
        assert!(start.elapsed() < LIMIT / 10);

        // The runtime stops during a wait.
        let mut wait = pin!(ready.wait(IpAddr::from([100, 64, 0, 9])));
        assert!(wait.as_mut().now_or_never().is_none());
        drop(state);
        assert!(wait.as_mut().now_or_never().is_some());
    }
}
