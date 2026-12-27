//! The bus and its subscribers must never wait for each other forever.
//!
//! Everything here runs in memory with the real actors. Packets enter through the queue a DERP or
//! UDP transport would use. `DirectActor` is left out because it binds sockets; [`Outbox`] takes
//! its place as the receiver of [`SendDisco`].
//!
//! The clock is paused and only advances when no task can run. A timeout which expires while
//! nothing sleeps on purpose therefore means that every task was stuck.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use kameo::{
    actor::Spawn,
    mailbox,
    message::{Context, Message},
};
use ts_control::PeerUpdate;
use ts_dataplane::async_tokio::{ActivePeers, FromUnderlay, Tx};
use ts_disco_protocol::{CallMeMaybe, Packet, Ping, Pong};
use ts_keys::NodeState;
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};

use crate::{
    Env,
    dataplane::{DataplaneActor, NewOverlayTransport, NewUnderlayTransport},
    disco::{self, Disco, SendDisco},
    multiderp::Multiderp,
    path_discoverer::{BestPaths, DialPending, PathDiscoverer},
    peer_tracker::{
        PeerTracker,
        tests::{apply, node},
    },
    retained_bus::GetRetained,
    route_updater::{PeerRouteUpdate, RouteUpdater},
};

/// The peer's only UDP address known from control.
const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 41641);
/// Address of all endpoints listed in the peer's `CallMeMaybe`s.
const OFFERED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
/// The peer's tailnet address, see `peer_tracker::tests::node`.
const PEER_TAILNET: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));

/// Records what `DirectActor` would write to its socket, optionally as slowly as a busy one.
#[derive(kameo::Actor)]
struct Outbox {
    sent: Arc<Mutex<Vec<SendDisco>>>,
    delay: Duration,
}

impl Message<SendDisco> for Outbox {
    type Reply = ();

    async fn handle(&mut self, msg: SendDisco, _: &mut Context<Self, Self::Reply>) {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.sent.lock().unwrap().push(msg);
    }
}

/// Let all tasks run until every one of them is waiting.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

/// The part of the runtime that takes part in path discovery, with one active peer.
struct Net {
    env: Env,
    peer: PeerId,
    remote: NodeState,
    derp: (UnderlayTransportId, Tx<FromUnderlay>),
    udp: (UnderlayTransportId, Tx<FromUnderlay>),
    sent: Arc<Mutex<Vec<SendDisco>>>,
}

impl Net {
    async fn start(send_delay: Duration) -> Self {
        let env = Env::new(NodeState::generate());
        let remote = NodeState::generate();

        let dataplane = DataplaneActor::spawn(env.clone());
        let (overlay, ..) = dataplane.ask(NewOverlayTransport).await.unwrap();
        let (derp_id, _, derp_tx) = dataplane.ask(NewUnderlayTransport).await.unwrap();
        let (udp_id, _, udp_tx) = dataplane.ask(NewUnderlayTransport).await.unwrap();

        // The bus keeps its subscribers alive, so there is no need to hold on to these actors.
        Disco::spawn_with_mailbox(env.clone(), mailbox::bounded(disco::MAILBOX_CAPACITY));
        // No DERP map is ever stored, so this does not connect to a relay.
        Multiderp::spawn(env.clone());
        RouteUpdater::spawn((env.clone(), overlay));
        PathDiscoverer::spawn(env.clone());
        let tracker = PeerTracker::spawn(env.clone());

        let sent = Arc::new(Mutex::new(Vec::new()));
        let outbox = Outbox::spawn(Outbox {
            sent: sent.clone(),
            delay: send_delay,
        });
        env.subscribe::<SendDisco>(&outbox).await.unwrap();
        // The dataplane first publishes an empty set of active peers.
        settle().await;

        let mut peer = node(1, "peer", remote.node_keys.public);
        peer.disco_key = Some(remote.disco_keys.public);
        peer.underlay_addresses = vec![PEER];
        let state = apply(&env, &tracker, PeerUpdate::Full(vec![peer])).await;
        let peer = *state.upserts.iter().next().unwrap();
        let active: ActivePeers = Arc::new([peer].into());
        env.publish(active).await.unwrap();
        settle().await;

        Self {
            env,
            peer,
            remote,
            derp: (derp_id, derp_tx),
            udp: (udp_id, udp_tx),
            sent,
        }
    }

    /// Take all recorded packets and answer the pings to [`PEER`] as the peer would.
    async fn answer_pings(&self) -> usize {
        let sent = std::mem::take(&mut *self.sent.lock().unwrap());
        let mut answered = 0;
        for msg in sent {
            if msg.ep.as_udp() != Some(PEER) {
                continue;
            }
            let mut buf = PacketMut::from(msg.buf.to_vec());
            let packet = Packet::from_encrypted_bytes_mut(buf.as_mut()).unwrap();
            let packet = packet
                .decrypt_in_place(&self.remote.disco_keys.private)
                .unwrap();
            let tx_id = packet.as_msg::<Ping>().unwrap().tx_id;

            let pong = Disco::mk_pkt::<Pong>(
                Pong::size(),
                &self.remote.disco_keys,
                &self.env.keys.disco_keys.public,
                |pong| {
                    pong.tx_id = tx_id;
                    pong.src = PEER.into();
                },
            )
            .unwrap();
            let pong = vec![PacketMut::from(pong.to_vec())];
            let (id, tx) = &self.udp;
            tx.send((*id, DynEndpoint::udp(PEER), pong)).unwrap();
            answered += 1;
        }
        settle().await;
        answered
    }

    /// Receive `count` `CallMeMaybe`s from DERP which were all waiting to be read.
    async fn receive_call_me_maybes(&self, count: usize, endpoints: usize) {
        let packet = Disco::mk_pkt::<CallMeMaybe>(
            CallMeMaybe::size_for_endpoint_count(endpoints),
            &self.remote.disco_keys,
            &self.env.keys.disco_keys.public,
            |cmm| {
                for (port, ep) in (1000..).zip(cmm.endpoints.iter_mut()) {
                    *ep = SocketAddr::new(OFFERED.into(), port).into();
                }
            },
        )
        .unwrap();
        let (id, tx) = &self.derp;
        for _ in 0..count {
            let from = DynEndpoint::derp(self.remote.node_keys.public);
            let packets = vec![PacketMut::from(packet.to_vec())];
            tx.send((*id, from, packets)).unwrap();
        }
        // Without this, a later query would enter the bus ahead of the burst.
        settle().await;
    }

    /// Number of recorded pings to endpoints from a `CallMeMaybe`.
    fn replies(&self) -> usize {
        let sent = self.sent.lock().unwrap();
        sent.iter()
            .filter(|msg| msg.ep.as_udp().is_some_and(|ep| ep.ip() == OFFERED))
            .count()
    }

    /// Whether the bus gets around to a new query in time.
    async fn bus_answers(&self, within: Duration) -> bool {
        let query = self.env.bus.ask(GetRetained::<BestPaths>::default());
        matches!(tokio::time::timeout(within, query.send()).await, Ok(Ok(_)))
    }

    /// Whether the last published routes send this peer's traffic to [`PEER`] over UDP.
    async fn on_direct_path(&self) -> bool {
        let query = GetRetained::<PeerRouteUpdate>::default();
        let routes = self.env.bus.ask(query).await.unwrap();
        routes.is_some_and(|routes| {
            routes.inner.underlay_routes.get(&self.peer)
                == Some(&(self.udp.0, DynEndpoint::udp(PEER)))
        })
    }
}

#[tokio::test(start_paused = true)]
async fn disco_bursts_complete_and_paths_stay_current() {
    const ENDPOINTS: usize = 8;
    let net = Net::start(Duration::ZERO).await;

    // Bursts of 107 and more used to block the bus and `Disco` for good.
    for count in [32, 107, 200] {
        assert!(net.answer_pings().await > 0, "no probe before {count}");
        assert!(net.on_direct_path().await, "no path before {count}");

        net.receive_call_me_maybes(count, ENDPOINTS).await;
        assert_eq!(net.replies(), count * ENDPOINTS);
        assert!(net.bus_answers(Duration::from_secs(1)).await, "{count}");
        // The next periodic probe.
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    // The peer stops answering. A working bus withdraws the direct path.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!net.on_direct_path().await);
}

#[tokio::test(start_paused = true)]
async fn a_slow_sender_holds_back_packets_but_not_updates() {
    const COUNT: usize = 200;
    const ENDPOINTS: usize = 8;
    let net = Net::start(Duration::from_millis(10)).await;
    net.receive_call_me_maybes(COUNT, ENDPOINTS).await;

    // Sending everything takes 16 seconds. Most of the burst has to wait outside the bus, so a new
    // message does not end up behind all of it.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(net.bus_answers(Duration::from_secs(8)).await);
    assert!(net.replies() < COUNT * ENDPOINTS);

    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(net.replies(), COUNT * ENDPOINTS, "packets were lost");
}

#[tokio::test(start_paused = true)]
async fn large_call_me_maybes_do_not_delay_updates() {
    const COUNT: usize = 8;
    let net = Net::start(Duration::from_millis(10)).await;
    // This many endpoints still fit into one DERP frame. Pinging them all would take 30 seconds
    // per message.
    net.receive_call_me_maybes(COUNT, 3000).await;

    assert!(net.bus_answers(Duration::from_secs(3)).await);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        net.replies(),
        COUNT * disco::MAX_CALL_ME_MAYBE_ENDPOINTS,
        "every message gets its share of pings"
    );
}

#[tokio::test(start_paused = true)]
async fn pending_dials_do_not_delay_updates() {
    let net = Net::start(Duration::ZERO).await;
    assert!(net.answer_pings().await > 0);
    assert!(net.on_direct_path().await);

    // Fill the mailbox of `PathDiscoverer` with dials, while the bus has more updates for it than
    // the mailbox can hold. Waiting for the bus in each dial would add up.
    for _ in 0..64 {
        net.env
            .tell::<PathDiscoverer, _>(None, DialPending(PEER_TAILNET))
            .await
            .unwrap();
    }
    let active: ActivePeers = Arc::new([net.peer].into());
    for _ in 0..200 {
        net.env.publish(active.clone()).await.unwrap();
    }
    assert!(net.bus_answers(Duration::from_millis(50)).await);

    // The dials still get their early probe, and share it.
    settle().await;
    assert_eq!(net.answer_pings().await, 1);
    assert!(net.on_direct_path().await);
}
