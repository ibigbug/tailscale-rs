use std::{collections::HashMap, sync::Arc, time::Duration};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::time::timeout;
use ts_bart::RoutingTable;
use ts_dataplane::overlay_router::{
    inbound::RouteAction as InboundRouteAction, outbound::RouteAction as OutboundRouteAction,
};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};

use crate::{
    Error,
    env::Env,
    multiderp::DerpTransportMap,
    path_discoverer::{BestPathMap, BestPaths},
    peer_tracker::PeerState,
    retained_bus::GetRetained,
};

pub struct RouteUpdater {
    default_overlay_transport: OverlayTransportId,
    /// Map of all available DERP regions to the ID of the underlay transport that handles that
    /// region.
    derp_transport_map: DerpTransportMap,
    best_paths: Arc<BestPathMap>,
    env: Env,
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("route updater");

/// The longest wait for the bus in [`RouteUpdater::restore`].
const RESTORE_TIMEOUT: Duration = Duration::from_secs(1);

impl RouteUpdater {
    /// Continue with the current state after a supervised restart.
    ///
    /// The new instance has the same actor ID, so the bus does not send it the retained messages
    /// again. The dataplane may still use a path which was withdrawn in the meantime, so the routes
    /// are published once even if there are no direct paths.
    async fn restore(&mut self) {
        let bus = &self.env.bus;
        let retained = async {
            let derp = bus.ask(GetRetained::<DerpTransportMap>::default()).await;
            let paths = bus.ask(GetRetained::<BestPaths>::default()).await;
            (derp.ok().flatten(), paths.ok().flatten())
        };
        // The bus may be waiting for room in this mailbox, which is not read before startup ends.
        let Ok((derp, paths)) = timeout(RESTORE_TIMEOUT, retained).await else {
            tracing::warn!("the bus did not answer, starting without the previous routes");
            return;
        };
        if derp.is_none() && paths.is_none() {
            // This is the first start.
            return;
        }

        self.derp_transport_map = derp.unwrap_or_default();
        self.best_paths = paths.unwrap_or_default().0;
        self.publish_peer_routes().await;
    }

    fn build_peer_routes(&self) -> PeerRoutesInner {
        let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;

        tracing::trace!(
            n_peers = peers.len(),
            "reconstructing routes for peer update"
        );

        let mut routes = PeerRoutesInner::default();

        for (id, peer) in peers {
            let span = tracing::trace_span!(
                "peer_route_update",
                peer_key = %peer.node_key,
                region = ?peer.derp_region,
                underlay_transport = tracing::field::Empty,
                ep = tracing::field::Empty,
                peer_id = ?id,
            )
            .entered();

            let (transport_id, ep) = if let Some((transport_id, ep)) = self.best_paths.get(id) {
                (*transport_id, ep.clone())
            } else if let Some(region) = peer.derp_region
                && let Some(transport_id) = self.derp_transport_map.0.get(&region)
            {
                (*transport_id, DynEndpoint::derp(peer.node_key))
            } else {
                // If we would log this error because we don't have a derp map or the peer just
                // doesn't have a home region set in control, skip doing so because it'll be spammy.
                if !self.derp_transport_map.0.is_empty() && peer.derp_region.is_some() {
                    tracing::error!("no region stored in multiderp, no underlay route");
                }

                continue;
            };

            routes
                .underlay_routes
                .insert(*id, (transport_id, ep.clone()));

            span.record("underlay_transport", tracing::field::debug(&transport_id));
            span.record("ep", tracing::field::debug(&ep));

            tracing::trace!(?ep, ?transport_id, "selected route for peer");

            for route in &peer.accepted_routes {
                routes
                    .overlay_out_routes
                    .insert(*route, OutboundRouteAction::Wireguard(*id));
            }
        }

        routes
    }

    async fn publish_peer_routes(&mut self) {
        let new_routes = self.build_peer_routes();

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(new_routes),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
        }
    }
}

impl kameo::Actor for RouteUpdater {
    type Args = (Env, OverlayTransportId);
    type Error = Error;

    async fn on_start(
        (env, default_transport): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.subscribe::<DerpTransportMap>(&slf).await?;
        env.subscribe::<BestPaths>(&slf).await?;

        env.register(None, &slf).await?;

        let mut updater = Self {
            default_overlay_transport: default_transport,
            derp_transport_map: Default::default(),
            best_paths: Default::default(),
            env,
        };
        updater.restore().await;

        Ok(updater)
    }
}

#[derive(Clone)]
pub struct SelfRouteUpdate {
    pub overlay_in_routes: Arc<ts_bart::Table<InboundRouteAction>>,
}

#[derive(Clone, Default)]
pub struct PeerRouteUpdate {
    pub inner: Arc<PeerRoutesInner>,
}

#[derive(Default)]
pub struct PeerRoutesInner {
    pub underlay_routes: HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>,
    pub overlay_out_routes: ts_bart::Table<OutboundRouteAction>,
}

impl Message<Arc<PeerState>> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, _msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        let new_routes = self.build_peer_routes();

        if let Err(e) = self
            .env
            .publish(PeerRouteUpdate {
                inner: Arc::new(new_routes),
            })
            .await
        {
            tracing::error!(error = %e, "publishing peer route update");
        }
    }
}

impl Message<DerpTransportMap> for RouteUpdater {
    type Reply = ();

    async fn handle(&mut self, msg: DerpTransportMap, _ctx: &mut Context<Self, Self::Reply>) {
        if self.derp_transport_map.0 == msg.0 {
            return;
        }

        tracing::debug!("derp transport map changed, building new routes");

        self.derp_transport_map = msg;
        self.publish_peer_routes().await;
    }
}

impl Message<Arc<ts_control::StateUpdate>> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(node) = msg.node.as_ref() else {
            return;
        };

        let mut out = ts_bart::Table::default();

        tracing::debug!(accepted_routes = ?node.accepted_routes, "populating accepted routes");

        for &accepted_route in &node.accepted_routes {
            out.insert(
                accepted_route,
                InboundRouteAction::ToOverlay(self.default_overlay_transport),
            );
        }

        if let Err(e) = self
            .env
            .publish(SelfRouteUpdate {
                overlay_in_routes: Arc::new(out),
            })
            .await
        {
            tracing::error!(error = %e, "publishing self route update");
        }
    }
}

impl Message<BestPaths> for RouteUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        BestPaths(new_bps): BestPaths,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        if self.best_paths == new_bps {
            tracing::trace!("no change to best paths, skip");
            return;
        }

        self.best_paths = new_bps;

        self.publish_peer_routes().await;
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use kameo::actor::Spawn;
    use ts_control::PeerUpdate;
    use ts_derp::RegionId;
    use ts_keys::{NodePublicKey, NodeState};

    use super::*;
    use crate::peer_tracker::{
        PeerTracker,
        tests::{apply, node},
    };

    /// The last published routes, once all actors are idle.
    async fn routes(env: &Env) -> Arc<PeerRoutesInner> {
        tokio::time::sleep(Duration::from_millis(1)).await;
        let query = GetRetained::<PeerRouteUpdate>::default();
        env.bus.ask(query).await.unwrap().unwrap().inner
    }

    #[tokio::test(start_paused = true)]
    async fn a_restart_keeps_the_routes_and_accepts_a_withdrawal() {
        let env = Env::new(NodeState::generate());
        let tracker = PeerTracker::spawn(env.clone());
        // The supervisor is only needed for the restart, so any running actor will do.
        RouteUpdater::supervise(&tracker, (env.clone(), OverlayTransportId(0)))
            .spawn()
            .await;

        let (derp, udp) = (UnderlayTransportId(1), UnderlayTransportId(2));
        let region = RegionId(NonZeroU32::MIN);
        let regions = DerpTransportMap(Arc::new([(region, derp)].into()));
        env.publish(regions).await.unwrap();
        let mut peer = node(1, "peer", NodePublicKey::random());
        peer.derp_region = Some(region);
        let state = apply(&env, &tracker, PeerUpdate::Full(vec![peer])).await;
        let peer = *state.upserts.iter().next().unwrap();
        let via = |routes: &PeerRoutesInner| routes.underlay_routes.get(&peer).map(|(id, _)| *id);
        assert_eq!(via(routes(&env).await.as_ref()), Some(derp));

        let ep = DynEndpoint::udp(([192, 0, 2, 1], 41641).into());
        let direct = BestPaths(Arc::new([(peer, (udp, ep))].into()));
        // The path is withdrawn after the restart, or while no instance is running.
        for during_restart in [false, true] {
            env.publish(direct.clone()).await.unwrap();
            let before = routes(&env).await;
            assert_eq!(via(&before), Some(udp));
            env.publish(direct.clone()).await.unwrap();
            assert!(Arc::ptr_eq(&before, &routes(&env).await), "no change");

            env.lookup::<RouteUpdater>(None).await.unwrap().kill();
            if !during_restart {
                let restored = routes(&env).await;
                assert!(!Arc::ptr_eq(&before, &restored), "not restarted");
                assert_eq!(via(&restored), Some(udp));
            }
            env.publish(BestPaths::default()).await.unwrap();
            assert_eq!(via(routes(&env).await.as_ref()), Some(derp));
        }
    }
}
