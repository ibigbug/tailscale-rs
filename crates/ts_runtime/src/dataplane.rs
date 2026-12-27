use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
};

use futures_util::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message, StreamMessage},
};
use ts_dataplane::async_tokio::{
    ActivePeers, DiscoBatch, FromOverlay, FromUnderlay, Rx, StunBatch, ToOverlay, ToUnderlay, Tx,
};
use ts_disco_protocol::{Packet, Plaintext};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, UnderlayTransportId};
use ts_util::fmt::{AsHexExt, HexCase};

use crate::{
    Error, Task,
    env::Env,
    packetfilter::PacketFilterState,
    peer_tracker::PeerState,
    route_updater::{PeerRouteUpdate, SelfRouteUpdate},
    src_filter::SourceFilterState,
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("dataplane");

pub struct DataplaneActor {
    dataplane: Arc<ts_dataplane::async_tokio::DataPlane>,
    env: Env,
}

#[kameo::messages]
impl DataplaneActor {
    #[message]
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>) {
        self.dataplane.new_overlay_transport().await
    }

    #[message]
    pub async fn new_underlay_transport(
        &self,
    ) -> (UnderlayTransportId, Rx<ToUnderlay>, Tx<FromUnderlay>) {
        self.dataplane.new_underlay_transport().await
    }

    /// Send a message directly to an underlay transport, bypassing the routing layer.
    #[message]
    pub async fn send_underlay(
        &self,
        underlay_id: UnderlayTransportId,
        endpoint: DynEndpoint,
        bufs: Vec<PacketMut>,
    ) -> bool {
        self.dataplane
            .send_underlay(underlay_id, endpoint, bufs)
            .await
    }
}

pub type DiscoPacket = yoke::Yoke<&'static Packet<Plaintext>, ts_packet::Packet>;

#[derive(Clone)]
pub struct IncomingDiscoMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub packet: DiscoPacket,
}

impl Debug for IncomingDiscoMsg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.packet.get().fmt(f)
    }
}

impl AsRef<Packet<Plaintext>> for IncomingDiscoMsg {
    fn as_ref(&self) -> &Packet<Plaintext> {
        self.packet.get()
    }
}

struct DiscoInternal(DiscoBatch);

#[derive(Debug, Clone)]
#[expect(dead_code)]
pub struct IncomingStunMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub pkt: ts_packet::Packet,
}

struct StunInternal(StunBatch);

impl kameo::Actor for DataplaneActor {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (dataplane, disco, stun, active_peers) =
            ts_dataplane::async_tokio::DataPlane::new(env.keys.node_keys.clone());

        let dataplane = Arc::new(dataplane);

        slf.attach_stream(
            tokio_stream::wrappers::UnboundedReceiverStream::new(disco).map(DiscoInternal),
            (),
            (),
        );

        slf.attach_stream(
            tokio_stream::wrappers::UnboundedReceiverStream::new(stun).map(StunInternal),
            (),
            (),
        );

        slf.attach_stream(
            tokio_stream::wrappers::WatchStream::new(active_peers),
            (),
            (),
        );

        env.subscribe::<PeerRouteUpdate>(&slf).await?;
        env.subscribe::<SelfRouteUpdate>(&slf).await?;
        env.subscribe::<PacketFilterState>(&slf).await?;
        env.subscribe::<SourceFilterState>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;

        let task_dataplane = dataplane.clone();

        Task::spawn_link(&slf, async move {
            task_dataplane.run().await;
        })
        .await;

        tracing::trace!("dataplane running");
        env.register(None, &slf).await?;

        Ok(Self { dataplane, env })
    }
}

impl Message<StreamMessage<DiscoInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<DiscoInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (transport_id, ep, bufs) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for mut buf in bufs {
            let pkt = tracing::debug_span!(
                "disco_ingest",
                ?transport_id,
                ?ep,
                sender_disco = tracing::field::Empty
            )
            .in_scope::<_, Option<IncomingDiscoMsg>>(|| {
                let pkt = match Packet::from_encrypted_bytes_mut(buf.as_mut()) {
                    Ok(pkt) => pkt,
                    Err(e) => {
                        tracing::error!(error = %e, "parsing disco message:\n{}",
                            buf.iter().hexdump_string(HexCase::Lower)
                        );
                        return None;
                    }
                };

                tracing::Span::current()
                    .record("sender_disco", tracing::field::display(pkt.sender_pubkey()));

                if let Err(e) = pkt.decrypt_in_place(&self.env.keys.disco_keys.private) {
                    tracing::error!(error = %e, "decrypting disco message");
                    return None;
                };

                let pkt = yoke::Yoke::<&'static Packet<Plaintext>, _>::try_attach_to_cart(
                    buf.freeze(),
                    // SAFETY: we just parsed this from the same buffer, so type/version are set correctly.
                    |buf| unsafe { Packet::from_bytes_unchecked(buf) },
                )
                .ok()?;

                let pkt = IncomingDiscoMsg {
                    transport: transport_id,
                    sender: ep.clone(),
                    packet: pkt,
                };

                tracing::trace!(?pkt, "decrypted disco message");

                Some(pkt)
            });

            if let Some(pkt) = pkt
                && self.env.publish_noretain(pkt).await.is_err()
            {
                return;
            }
        }
    }
}

impl Message<StreamMessage<StunInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<StunInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (transport_id, ep, pkts) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for pkt in pkts {
            if self
                .env
                .publish_noretain(IncomingStunMsg {
                    transport: transport_id,
                    pkt: pkt.freeze(),
                    sender: ep.clone(),
                })
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

impl Message<StreamMessage<ActivePeers, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<ActivePeers, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let peers = match msg {
            StreamMessage::Next(pkt) => pkt,
            StreamMessage::Finished(_) => {
                // TODO(npry): apply to all stream msg handlers
                tracing::warn!("active peers stream died, killing dataplane");
                ctx.stop();
                return;
            }
            StreamMessage::Started(_) => {
                return;
            }
        };

        tracing::debug!(active_peers = ?peers, "new active_peers");

        if self.env.publish(peers).await.is_err() {
            ctx.stop();
        }
    }
}

impl Message<PeerRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!("applying peer route update");

        let dp = &mut *self.dataplane.inner().await;
        dp.or_out.swap(msg.inner.overlay_out_routes.clone());

        dp.ur_out.table = msg.inner.underlay_routes.clone();

        // Updates are empty until the first DERP transports are known.
        if !msg.inner.underlay_routes.is_empty() {
            self.env
                .connect_ready
                .send_if_modified(|ready| !std::mem::replace(&mut ready.routed, true));
        }
    }
}

impl Message<SelfRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SelfRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.or_in.swap(msg.overlay_in_routes.as_ref().clone());
        }

        tracing::trace!("applied self route update");
    }
}

impl Message<PacketFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PacketFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.packet_filter = msg.0;
        }

        tracing::trace!("applied new packet filter");
    }
}

impl Message<SourceFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SourceFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.src_filter_in = msg.0;
        }

        tracing::trace!("applied new source filter");
    }
}

impl Message<Arc<PeerState>> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let mut dp = self.dataplane.inner().await;
            let wg = &mut dp.wireguard;
            let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;

            // Re-enrollment can assign a new ID to the same node in
            // a single map update. Release its old entry first.
            for delete in &msg.deletions {
                wg.remove_peer(ts_tunnel::PeerId(delete.0));
            }

            // Sessions, timers and handshake state are bound to the old node key, so rebuild the
            // peer when it changes. Release every old key first, as another peer may now own it.
            for upsert in &msg.upserts {
                let id = ts_tunnel::PeerId(upsert.0);
                if let Some(old) = wg.peer_key(id)
                    && peers.with(upsert, |node| node.node_key != old) == Some(true)
                {
                    wg.remove_peer(id);
                }
            }

            for &upsert in &msg.upserts {
                peers.with(&upsert, |node| {
                    wg.upsert_peer(ts_tunnel::PeerConfig::new(
                        ts_tunnel::PeerId(upsert.0),
                        node.node_key,
                        [0u8; 32],
                    ));
                });
            }
        }

        tracing::trace!("applied new peer state");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use ts_control::{NodeUpdate, PeerUpdate};
    use ts_dataplane::async_tokio::DataPlane;
    use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId};

    use super::*;
    use crate::peer_tracker::{
        PeerTracker,
        tests::{apply, delta, node},
    };

    /// Returns the dataplane once all earlier messages have been handled.
    struct GetDataPlane;

    impl Message<GetDataPlane> for DataplaneActor {
        type Reply = Arc<DataPlane>;

        async fn handle(
            &mut self,
            _: GetDataPlane,
            _: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.dataplane.clone()
        }
    }

    /// Send a packet to the peer which owns `remote`'s key, and report whether it was received.
    fn deliver(local: &mut Endpoint, remote: &mut Endpoint, key: &NodeKeyPair) -> bool {
        let now = Instant::now();
        let id = local.peer_id(key.public).expect("peer has no tunnel");
        let sent = local.send(now, [(id, vec![PacketMut::from(vec![1u8; 16])])]);
        let mut packets: Vec<_> = sent.to_peers.into_values().flatten().collect();

        // Allow one round trip for a handshake.
        for _ in 0..2 {
            let received = remote.recv(now, packets);
            if received.to_local.values().any(|p| !p.is_empty()) {
                return true;
            }
            let replies = received.to_peers.into_values().flatten();
            packets = local
                .recv(now, replies)
                .to_peers
                .into_values()
                .flatten()
                .collect();
        }
        false
    }

    #[tokio::test]
    async fn changed_node_key_replaces_the_tunnel() {
        let env = Env::new(ts_keys::NodeState::generate());
        let tracker = PeerTracker::spawn(env.clone());
        let actor = DataplaneActor::spawn(env.clone());
        let plane = actor.ask(GetDataPlane).await.unwrap();

        let remote = || {
            let key = NodeKeyPair::random();
            let mut endpoint = Endpoint::new(key.clone());
            endpoint.upsert_peer(PeerConfig::new(
                PeerId(1),
                env.keys.node_keys.public,
                [0; 32],
            ));
            (key, endpoint)
        };
        let (key1, mut remote1) = remote();
        let (key2, mut remote2) = remote();
        let (key3, mut remote3) = remote();

        let full = PeerUpdate::Full(vec![node(1, "a", key1.public)]);
        apply(&env, &tracker, full).await;
        actor.ask(GetDataPlane).await.unwrap();
        let id = {
            let wg = &mut plane.inner().await.wireguard;
            assert!(deliver(wg, &mut remote1, &key1));
            wg.peer_id(key1.public)
        };

        // The same peer gets a new key while its old session is still active.
        let patch = NodeUpdate {
            id: 1,
            node_key: Some(key2.public),
            ..Default::default()
        };
        apply(&env, &tracker, delta(vec![], vec![], vec![patch])).await;
        actor.ask(GetDataPlane).await.unwrap();
        {
            let wg = &mut plane.inner().await.wireguard;
            assert_eq!(wg.peer_id(key1.public), None);
            assert_eq!(wg.peer_id(key2.public), id);
            assert!(deliver(wg, &mut remote2, &key2));
        }

        // Another peer takes over a key which its owner gives up in the same delta.
        let b = node(2, "b", key1.public);
        apply(&env, &tracker, delta(vec![], vec![b], vec![])).await;
        let upserts = vec![node(1, "a", key3.public), node(2, "b", key2.public)];
        apply(&env, &tracker, delta(vec![], upserts, vec![])).await;
        actor.ask(GetDataPlane).await.unwrap();
        let wg = &mut plane.inner().await.wireguard;
        assert_eq!(wg.peer_id(key3.public), id);
        assert_ne!(wg.peer_id(key2.public), id);
        assert!(deliver(wg, &mut remote2, &key2));
        assert!(deliver(wg, &mut remote3, &key3));
    }
}
