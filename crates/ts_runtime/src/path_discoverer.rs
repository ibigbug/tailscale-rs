//! Peer path discovery agent.
//!
//! [`PathDiscoverer`] is the top-level supervisor responsible for creating [`PeerPd`] actors in
//! response to [`ActivePeers`] updates (one [`PeerPd`] per peer we are trying to perform path
//! discovery for). As a reminder, [`ActivePeers`] is the set of peers (tracked and published by the
//! dataplane) that have recent _outgoing_ traffic (this node is trying to send packets to the
//! peer). Peers not part of the [`ActivePeers`] set have no retained path information.
//!
//! [`PeerPd`]'s job is to generate disco traffic to attempt to reach the peer through an avenue
//! other than DERP. Currently, this means probing for UDP connectivity by measuring RTT of a disco
//! ping/pong. A `CallMeMaybe` message is sent to the peer before pings go out to attempt to get it
//! to open a reverse path. Once a path is found, it's published to the bus and interested actors
//! may consume it -- most importantly, the route updater will update the underlay route table to
//! use the discovered path, meaning that dataplane traffic will begin using it. If more than one
//! path is found, the path with the lowest RTT latency is selected and published as the best path
//! for this peer.
//!
//! [`PeerPd`]s attempt to perform path discovery immediately on startup and on a repeating time
//! interval thereafter. Currently, the timeout period for ping responses _is_ this interval
//! (`PROBE_PERIOD`). After each interval, the in-flight state is wiped and a new set of
//! `CallMeMaybe` and `Ping` messages go out; hence, if pongs take more time than the interval to
//! come back, the [`PeerPd`] will never record them.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message},
    supervision::RestartPolicy,
};
use kameo_actors::scheduler::SetInterval;
use smol_str::SmolStr;
use tokio::time::MissedTickBehavior;
use tokio_util::task::AbortOnDropHandle;
use ts_dataplane::async_tokio::ActivePeers;
use ts_disco_protocol::{CallMeMaybe, Ping, Pong};
use ts_keys::DiscoPublicKey;
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_util::fmt::IterFmt;

use crate::{
    Error,
    dataplane::IncomingDiscoMsg,
    direct::NewEndpoints,
    disco::{Disco, SendDisco},
    env::Env,
    peer_tracker::PeerState,
    route_updater::PeerRouteUpdate,
};

/// Top-level actor responsible for coordinating path discovery for peers.
///
/// Spawns per-peer child actors to handle discovery, then aggregates and debounces results.
pub struct PathDiscoverer {
    active_peers: ActivePeers,
    best_paths: BestPathMap,
    /// The latest routes, to find the next hop of a pending dial.
    routes: PeerRouteUpdate,
    env: Env,
}

pub type BestPathMap = HashMap<PeerId, (UnderlayTransportId, DynEndpoint)>;

#[derive(Clone, Default)]
pub struct BestPaths(pub Arc<BestPathMap>);

#[derive(Clone)]
struct PeerBestPath {
    peer: PeerId,
    ep: Option<(UnderlayTransportId, DynEndpoint)>,
}

impl kameo::Actor for PathDiscoverer {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<ActivePeers>(&slf).await?;
        env.subscribe::<PeerBestPath>(&slf).await?;
        env.subscribe::<PeerRouteUpdate>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            env,
            best_paths: Default::default(),
            routes: Default::default(),
            active_peers: Default::default(),
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.best_paths.clear();
        self.publish_best_paths().await;

        Ok(())
    }
}

impl PathDiscoverer {
    async fn publish_best_paths(&self) {
        if let Err(error) = self
            .env
            .publish(BestPaths(Arc::new(self.best_paths.clone())))
            .await
        {
            tracing::debug!(%error, "publishing best paths during shutdown");
        }
    }
}

impl Message<ActivePeers> for PathDiscoverer {
    type Reply = ();

    async fn handle(&mut self, msg: ActivePeers, ctx: &mut Context<Self, Self::Reply>) {
        for &to_create in msg.difference(&self.active_peers) {
            tracing::trace!(peer_id = ?to_create, "spawning actor for active peer");

            let aref = PeerPd::supervise(ctx.actor_ref(), (self.env.clone(), to_create))
                .restart_policy(RestartPolicy::Transient)
                .spawn()
                .await;

            if let Err(error) = aref.wait_for_startup_result().await {
                tracing::warn!(?error, "peer discovery failed to start");
            }
        }

        let previous = self.best_paths.len();
        self.best_paths.retain(|id, _| msg.contains(id));
        if self.best_paths.len() != previous {
            self.publish_best_paths().await;
        }

        self.active_peers = msg;
    }
}

impl Message<PeerBestPath> for PathDiscoverer {
    type Reply = ();

    async fn handle(
        &mut self,
        PeerBestPath { peer, ep }: PeerBestPath,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // A final probe result can arrive after the peer went inactive.
        if !self.active_peers.contains(&peer) {
            return;
        }

        let direct = ep.is_some();
        let changed = match ep {
            Some(ep) => {
                let ret = self.best_paths.insert(peer, ep.clone());
                ret != Some(ep)
            }
            None => self.best_paths.remove(&peer).is_some(),
        };

        if !changed {
            return;
        }

        tracing::debug!(direct, "peer path changed");
        self.publish_best_paths().await;
    }
}

impl Message<PeerRouteUpdate> for PathDiscoverer {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _: &mut Context<Self, Self::Reply>) {
        self.routes = msg;
    }
}

/// A pending TCP dial may need an earlier path check for its next hop.
pub struct DialPending(pub IpAddr);

impl Message<DialPending> for PathDiscoverer {
    type Reply = ();

    async fn handle(&mut self, msg: DialPending, _: &mut Context<Self, Self::Reply>) {
        use ts_bart::RoutingTable;
        use ts_dataplane::overlay_router::outbound::RouteAction;

        // Use the actual route including subnet routers. Never wake idle
        // peers or probe peers already using a relay.
        // Do not ask the bus for the routes: it may be waiting for room in this mailbox.
        let routes = &self.routes.inner.overlay_out_routes;
        if let Some(RouteAction::Wireguard(id)) = routes.lookup(msg.0)
            && self.best_paths.contains_key(id)
        {
            let _ = self
                .env
                .tell::<PeerPd, _>(Some(PeerPd::actor_name(*id)), ScheduleProbe::Dial)
                .await;
        }
    }
}

type TxId = [u8; 12];

const PROBE_PERIOD: Duration = Duration::from_millis(5_000);

/// Duration after which peers' "seen endpoints" are cleaned up if they haven't sent traffic.
const SEEN_ENDPOINTS_TIMEOUT: Duration = Duration::from_millis(30_000);

enum ProbeState {
    /// This probe is in-flight with the given transaction id. It was sent at `sent`.
    InFlight {
        transaction: TxId,
        sent: Instant,
        // Only the selected path gets an early deadline. Receiving the pong
        // replaces this state and cancels the timer without another wakeup.
        deadline: Option<AbortOnDropHandle<()>>,
    },
    /// This probe succeeded, measuring the indicated `latency`.
    Success {
        /// The round-trip latency measured by this probe.
        latency: Duration,
        /// The transport used to perform this probe.
        transport: UnderlayTransportId,
    },
}

/// Single-peer path discovery agent.
struct PeerPd {
    peer_id: PeerId,
    disco_key: Option<DiscoPublicKey>,

    /// Indicates whether we've had enough information to send probes yet.
    ///
    /// If not, we try to immediately send a probe whenever we get new information that might make
    /// this possible.
    ///
    /// This is used as a heuristic improvement to reduce the delay to first probe in the common
    /// case. When [`PeerPd`] spawns, there is _usually_ enough info in the system (in retained bus
    /// messages) to immediately start sending probes for the peer. But since bus messages are sent
    /// asynchronously and with no guaranteed order, we will need to wait briefly (milliseconds at
    /// most in a normal system) for all of them to be delivered/until we have enough local info to
    /// actually send the probes. The message handlers for [`PeerState`] and [`NewEndpoints`] thus
    /// _try_ to call [`PeerPd::start_probes`] only if this field is `false`; that function
    /// evaluates whether it has enough info to actually send the probes, and if so, sets this field
    /// to `true` (preventing anything other than the scheduled probe intervals from triggering
    /// probes).
    started_probing: bool,
    // While falling back to a relay, publish the first confirmed path
    // immediately. The next full round can still select a faster one.
    using_direct: bool,
    last_dial_probe: Option<tokio::time::Instant>,

    /// Records for current-generation probes (in-flight, or newly succeeded).
    current_probes: HashMap<DynEndpoint, ProbeState>,
    /// Lookup from transaction id to the endpoint to which it corresponds.
    ///
    /// It is expected that we may get incoming pong traffic from endpoints not in this map, e.g.
    /// from timed out probes.
    tx_lookup: HashMap<TxId, DynEndpoint>,
    this_node_endpoints: Arc<[ts_control::Endpoint]>,

    /// Peer's endpoints learned from control which can be used for disco coordination, i.e. which
    /// can be used to send `CallMeMaybe` messages.
    ///
    /// This field is part of a pair with `endpoints_ctrl` -- the two fields are partitioned out of
    /// the peer's endpoints (reported from control) on the basis of their answer to
    /// [`Endpoint::is_disco_coordinator`][ts_transport::Endpoint::is_disco_coordinator]. This field
    /// has those which respond `true`.
    coord_endpoints_ctrl: HashSet<DynEndpoint>,

    /// Endpoints for this peer derived from the most recent netmap.
    /// Excludes endpoints in [`PeerPd::disco_endpoints_ctrl`].
    endpoints_ctrl: HashSet<DynEndpoint>,

    /// Endpoints for this peer derived from the most recent
    /// [`CallMeMaybe`][ts_disco_protocol::CallMeMaybe] disco message.
    endpoints_cmm: HashSet<DynEndpoint>,

    /// Endpoints for which we've seen disco traffic arrive from this peer, mapped to the instant at
    /// which we most recently saw that traffic.
    ///
    /// We always try to reach out back to the peer over these endpoints, even if they're not
    /// sent by control or in a `CallMeMaybe`.
    seen_peer_endpoints: HashMap<DynEndpoint, Instant>,

    env: Env,
}

impl PeerPd {
    fn new(env: Env, peer_id: PeerId) -> Self {
        Self {
            env,
            peer_id,
            started_probing: false,
            using_direct: false,
            last_dial_probe: None,
            this_node_endpoints: Default::default(),
            disco_key: Default::default(),
            tx_lookup: Default::default(),
            current_probes: Default::default(),
            endpoints_cmm: Default::default(),
            coord_endpoints_ctrl: Default::default(),
            endpoints_ctrl: Default::default(),
            seen_peer_endpoints: Default::default(),
        }
    }

    pub fn actor_name(peer_id: PeerId) -> SmolStr {
        smol_str::format_smolstr!("peerpd_{}", peer_id.0)
    }

    fn best_path(&self) -> Option<(UnderlayTransportId, DynEndpoint)> {
        self.current_probes
            .iter()
            .filter_map(|(ep, state)| match state {
                ProbeState::Success { latency, transport } => Some((latency, transport, ep)),
                _ => None,
            })
            .min_by_key(|(latency, ..)| *latency)
            .map(|(_, transport, ep)| (*transport, ep.clone()))
    }

    async fn publish_path(&mut self, ep: Option<(UnderlayTransportId, DynEndpoint)>) {
        self.using_direct = ep.is_some();
        // The parent owns the last route, including across a PeerPd restart.
        if let Err(error) = self
            .env
            .publish_noretain(PeerBestPath {
                peer: self.peer_id,
                ep,
            })
            .await
        {
            tracing::warn!(%error, "publishing peer path");
        }
    }

    async fn start_probes(&mut self) -> Option<DynEndpoint> {
        // On platforms without a route monitor (including iOS) the only
        // advertised endpoint may come from STUN. Losing that observation
        // says nothing about packets exchanged with a known peer.
        let disco_key = self
            .disco_key
            .filter(|_| !self.coord_endpoints_ctrl.is_empty());
        self.started_probing = disco_key.is_some();
        let best = disco_key.and_then(|_| self.best_path());
        self.tx_lookup.clear();
        self.current_probes.clear();
        self.publish_path(best.clone()).await;
        let disco_key = disco_key?;

        // Send `CallMeMaybe`s on all disco coordinator endpoints. Reminder: coord_endpoints_ctrl is
        // already filtered at reception-time by Endpoint::is_disco_coordinator.
        for ep in self
            .coord_endpoints_ctrl
            .iter()
            .filter(|_| !self.this_node_endpoints.is_empty())
        {
            let Some(cmm_pkt) = Disco::mk_pkt::<CallMeMaybe>(
                CallMeMaybe::size_for_endpoint_count(self.this_node_endpoints.len()),
                &self.env.keys.disco_keys,
                &disco_key,
                |cmm| {
                    for (tgt, ep) in cmm
                        .endpoints
                        .iter_mut()
                        .zip(self.this_node_endpoints.iter())
                    {
                        *tgt = ep.endpoint.into();
                    }
                },
            ) else {
                continue;
            };

            if self
                .env
                .publish_noretain(SendDisco {
                    ep: ep.clone(),
                    buf: cmm_pkt,
                })
                .await
                .is_err()
            {
                break;
            }

            tracing::trace!(?ep, sent_eps = ?self.this_node_endpoints, "sent callmemaybe");
        }

        // Send pings for all non-disco-coordinator endpoints.
        let mut eps = self.seen_peer_endpoints.keys().collect::<HashSet<_>>();
        eps.extend(&self.endpoints_cmm);
        eps.extend(&self.endpoints_ctrl);

        for ep in eps {
            if ep.is_disco_coordinator() {
                continue;
            }

            let transaction = rand::random();
            Self::send_disco_ping(&self.env, ep.clone(), disco_key, transaction).await;
            self.current_probes.insert(
                ep.clone(),
                ProbeState::InFlight {
                    sent: Instant::now(),
                    transaction,
                    deadline: None,
                },
            );
            self.tx_lookup.insert(transaction, ep.clone());
        }
        best.map(|(_, ep)| ep)
    }

    #[tracing::instrument(skip_all, fields(?ep, %disco_key, tx_id = tracing::field::Empty))]
    async fn send_disco_ping(env: &Env, ep: DynEndpoint, disco_key: DiscoPublicKey, tx_id: TxId) {
        // TODO(npry): this currently makes the implicit, awkward, and not-generally-correct
        //   assumption that at most one underlay transport id can carry traffic of a given endpoint
        //   type. this isn't a problem currently because derp (the transport that can currently
        //   have multiple transport ids) doesn't exchange ping/pong traffic, and udp only has one
        //   transport id at the moment, so there's no race (currently, the first latency
        //   report for a given endpoint will win). that's fine conceptually -- we want the fastest
        //   endpoint -- but we should be able to measure all paths concurrently/unambiguously.
        //   intend to refactor so that transaction id allocation occurs in the transport --
        //   probably it reports back to us that it's issued a ping (with timestamp + txid), so we
        //   can correlate it to a possible returned pong

        tracing::Span::current()
            .record("tx_id", tracing::field::debug(IterFmt::contiguous(&tx_id)));

        let Some(ping_buf) = Disco::mk_pkt::<Ping>(
            Ping::size_with_padding(0),
            &env.keys.disco_keys,
            &disco_key,
            |msg| {
                msg.node_key = env.keys.node_keys.public;
                msg.tx_id = tx_id;
            },
        ) else {
            return;
        };

        if let Err(error) = env.publish_noretain(SendDisco { ep, buf: ping_buf }).await {
            tracing::debug!(%error, "could not send discovery ping");
        }
        tracing::trace!(tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&tx_id)), "sent disco ping");
    }

    fn gc_seen_endpoints(&mut self) {
        let now = Instant::now();

        self.seen_peer_endpoints.retain(|_k, &mut v| {
            let age = now - v;

            age <= SEEN_ENDPOINTS_TIMEOUT
        });
    }
}

/// Start a discovery round.
#[derive(Clone, Copy)]
enum ScheduleProbe {
    Periodic,
    Dial,
}

impl kameo::Actor for PeerPd {
    type Args = (Env, PeerId);
    type Error = Error;

    async fn on_start(
        (env, peer_id): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<ActivePeers>(&slf).await?;
        env.subscribe::<IncomingDiscoMsg>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<NewEndpoints>(&slf).await?;

        env.scheduler
            .ask(
                SetInterval::new(slf.downgrade(), PROBE_PERIOD, ScheduleProbe::Periodic)
                    .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .send()
            .await?;

        env.register(Some(Self::actor_name(peer_id)), &slf).await?;

        Ok(Self::new(env, peer_id))
    }
}

impl Message<ScheduleProbe> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, probe: ScheduleProbe, ctx: &mut Context<Self, Self::Reply>) {
        // Coalesce parallel dials and avoid resetting either probe's
        // deadline when the periodic round falls inside a dial check.
        if self
            .last_dial_probe
            .is_some_and(|sent| sent.elapsed() < Duration::from_millis(1600))
        {
            return;
        }
        if matches!(probe, ScheduleProbe::Dial) {
            if !self.using_direct || self.best_path().is_none() {
                return;
            }
            self.last_dial_probe = Some(tokio::time::Instant::now());
        }
        self.gc_seen_endpoints();
        let Some(ep) = self.start_probes().await else {
            return;
        };
        let Some(ProbeState::InFlight {
            transaction,
            deadline,
            ..
        }) = self.current_probes.get_mut(&ep)
        else {
            self.publish_path(None).await;
            return;
        };
        let Some(key) = self.disco_key else { return };
        let env = self.env.clone();
        let check = CheckPath(*transaction);
        let owner = ctx.actor_ref().downgrade();
        *deadline = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            // Do not wait another full probe round after losing a working
            // path. That misses TCP's 7 s retransmit and can stall until 15 s.
            // Give a single lost ping a second chance. Either reply
            // completes the same transaction and cancels the timer.
            tokio::time::sleep(Duration::from_millis(750)).await;
            Self::send_disco_ping(&env, ep, key, check.0).await;
            tokio::time::sleep(Duration::from_millis(750)).await;
            if let Some(owner) = owner.upgrade() {
                let _ = owner.tell(check).await;
            }
        })));
    }
}

struct CheckPath(TxId);

impl Message<CheckPath> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, check: CheckPath, _: &mut Context<Self, Self::Reply>) {
        // A pong or a new round can be queued ahead of this message.
        // Keep accepting late replies until the next round replaces
        // these transactions.
        if self.tx_lookup.contains_key(&check.0) {
            self.publish_path(self.best_path()).await;
        }
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("single-peer path discovery");

impl Message<Arc<PeerState>> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, _: &mut Context<Self, Self::Reply>) {
        // if this peer was deleted from the netmap, let removal from ActivePeers handle killing
        // this actor, otherwise control flow to PathDiscoverer may get confused. we can wipe out
        // our endpoints and stop doing anything because that doesn't interfere.

        if state.deletions.contains(&self.peer_id) {
            for ep in self
                .endpoints_ctrl
                .drain()
                .chain(self.coord_endpoints_ctrl.drain())
            {
                if self.endpoints_cmm.contains(&ep) || self.seen_peer_endpoints.contains_key(&ep) {
                    continue;
                }

                if let Some(ent) = self.current_probes.remove(&ep)
                    && let ProbeState::InFlight { transaction, .. } = ent
                {
                    self.tx_lookup.remove(&transaction);
                }
            }

            tracing::debug!(peer_id = ?self.peer_id, "peer deletion: state wiped, waiting for disappearance from activepeers");

            return;
        }

        let Some((disco_key, (coord_endpoints, endpoints))) =
            self.env
                .kv_store()
                .Peers
                .with(KV_OWNER, &self.peer_id, |node| {
                    let endpoints = node
                        .underlay_addresses
                        .iter()
                        .copied()
                        .map(DynEndpoint::udp)
                        .chain(core::iter::once(DynEndpoint::derp(node.node_key)))
                        .partition(|x| x.is_disco_coordinator());
                    (node.disco_key, endpoints)
                })
        else {
            return;
        };

        self.disco_key = disco_key;
        self.coord_endpoints_ctrl = coord_endpoints;
        self.endpoints_ctrl = endpoints;

        tracing::trace!(peer_id = ?self.peer_id, endpoints_ctrl = ?self.endpoints_ctrl, disco_endpoints_ctrl = ?self.coord_endpoints_ctrl, "endpoint state updated");

        if !self.started_probing || self.disco_key.is_none() || self.coord_endpoints_ctrl.is_empty()
        {
            self.start_probes().await;
        }
    }
}

impl Message<NewEndpoints> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, msg: NewEndpoints, _ctx: &mut Context<Self, Self::Reply>) {
        self.this_node_endpoints = msg.0;

        if !self.started_probing {
            self.start_probes().await;
        }
    }
}

impl Message<ActivePeers> for PeerPd {
    type Reply = ();

    async fn handle(&mut self, msg: ActivePeers, ctx: &mut Context<Self, Self::Reply>) {
        if !msg.contains(&self.peer_id) {
            tracing::debug!(peer_id = %self.peer_id, "peer went inactive, stopping path discovery");
            ctx.stop();
        }
    }
}

impl Message<IncomingDiscoMsg> for PeerPd {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(sender = ?msg.sender, transport_id = ?msg.transport))]
    async fn handle(&mut self, msg: IncomingDiscoMsg, _ctx: &mut Context<Self, Self::Reply>) {
        let pkt = msg.packet.get();

        if Some(pkt.sender_pubkey()) != self.disco_key.as_ref() {
            return;
        }

        self.seen_peer_endpoints.insert(msg.sender, Instant::now());

        let Some(pong) = pkt.as_msg::<Pong>() else {
            return;
        };

        tracing::trace!("got pong");

        self.confirm_path(pong.tx_id, msg.transport).await;
    }
}

impl PeerPd {
    async fn confirm_path(&mut self, transaction: TxId, transport: UnderlayTransportId) {
        let Some(ep) = self.tx_lookup.remove(&transaction) else {
            tracing::trace!(tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&transaction)), "no pong known with this tx id");
            return;
        };

        let Some(entry) = self.current_probes.get_mut(&ep) else {
            // this endpoint must have been removed while the check was in-flight, drop it
            tracing::trace!(peer_id = ?self.peer_id, ?ep, "drop probe with missing state entry");
            return;
        };

        let ProbeState::InFlight { sent, .. } = &entry else {
            tracing::warn!("got ping response but it wasn't in-flight in endpoint entry");
            return;
        };

        let elapsed = Instant::now() - *sent;
        tracing::trace!(rtt = ?elapsed, endpoint = ?ep, peer_id = %self.peer_id, "measured latency");

        *entry = ProbeState::Success {
            latency: elapsed,
            transport,
        };
        if !self.using_direct {
            self.publish_path(Some((transport, ep))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retained_bus::GetRetained;

    fn endpoint(port: u16) -> DynEndpoint {
        DynEndpoint::udp(([192, 0, 2, 1], port).into())
    }

    #[tokio::test(start_paused = true)]
    async fn missing_replies_withdraw_the_path_and_probing_can_recover()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let discoverer = PathDiscoverer::spawn(env.clone());
        let active: ActivePeers = Arc::new([PeerId(1)].into());
        discoverer.ask(active).await?;
        let path = async || {
            // Let the bus deliver the completed round and publish its result.
            tokio::time::sleep(Duration::from_millis(1)).await;
            let paths = env.bus.ask(GetRetained::<BestPaths>::default()).await?;
            Ok::<_, Box<dyn std::error::Error>>(paths.and_then(|p| p.0.get(&PeerId(1)).cloned()))
        };
        let mut peer = PeerPd::new(env.clone(), PeerId(1));
        let remote = ts_keys::NodeState::generate();
        peer.disco_key = Some(remote.disco_keys.public);
        peer.coord_endpoints_ctrl
            .insert(DynEndpoint::derp(remote.node_keys.public));
        peer.this_node_endpoints = Arc::new([ts_control::Endpoint {
            endpoint: ([192, 0, 2, 2], 1234).into(),
            ty: ts_control::EndpointType::Stun,
        }]);
        let good = |ms| ProbeState::Success {
            latency: Duration::from_millis(ms),
            transport: UnderlayTransportId(1),
        };

        peer.current_probes.insert(endpoint(1), good(10));
        peer.current_probes.insert(endpoint(2), good(20));
        peer.start_probes().await;
        assert_eq!(path().await?, Some((UnderlayTransportId(1), endpoint(1))));
        peer.current_probes.insert(endpoint(2), good(20));
        peer.start_probes().await;
        assert_eq!(path().await?, Some((UnderlayTransportId(1), endpoint(2))));
        peer.start_probes().await;
        assert!(path().await?.is_none());
        peer.current_probes.insert(endpoint(1), good(10));
        peer.start_probes().await;
        assert!(path().await?.is_some());

        peer.this_node_endpoints = Arc::default();
        peer.endpoints_ctrl.insert(endpoint(1));
        peer.current_probes.insert(endpoint(1), good(10));
        peer.start_probes().await;
        assert!(path().await?.is_some());
        assert!(peer.started_probing);
        assert!(matches!(
            peer.current_probes.get(&endpoint(1)),
            Some(ProbeState::InFlight { .. })
        ));
        peer.disco_key = None;
        peer.start_probes().await;
        assert!(path().await?.is_none());
        assert!(!peer.started_probing);
        discoverer.stop_gracefully().await?;
        Ok(())
    }

    // Supply a previous round on the real peer actor, then let it send the
    // next probe. No network transport is present to answer it.
    struct SeedPath;

    impl Message<SeedPath> for PeerPd {
        type Reply = ();
        async fn handle(&mut self, _: SeedPath, _: &mut Context<Self, Self::Reply>) {
            let remote = ts_keys::NodeState::generate();
            self.disco_key = Some(remote.disco_keys.public);
            self.coord_endpoints_ctrl
                .insert(DynEndpoint::derp(remote.node_keys.public));
            self.this_node_endpoints = Arc::new([ts_control::Endpoint {
                endpoint: ([192, 0, 2, 2], 1234).into(),
                ty: ts_control::EndpointType::Stun,
            }]);
            self.endpoints_ctrl.insert(endpoint(1));
            self.current_probes.insert(
                endpoint(1),
                ProbeState::Success {
                    latency: Duration::from_millis(5),
                    transport: UnderlayTransportId(1),
                },
            );
            self.publish_path(self.best_path()).await;
        }
    }

    // Simulate the valid pong for the current transaction.
    struct ConfirmPath;
    impl Message<ConfirmPath> for PeerPd {
        type Reply = ();
        async fn handle(&mut self, _: ConfirmPath, _: &mut Context<Self, Self::Reply>) {
            if let Some(&transaction) = self.tx_lookup.keys().next() {
                self.confirm_path(transaction, UnderlayTransportId(1)).await;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_path_is_withdrawn_before_the_next_round()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let discoverer = PathDiscoverer::spawn(env.clone());
        let active: ActivePeers = Arc::new([PeerId(1)].into());
        discoverer.ask(active).await?;
        let peer = env
            .lookup::<PeerPd>(Some(PeerPd::actor_name(PeerId(1))))
            .await?;
        peer.ask(SeedPath).await?;
        peer.ask(ScheduleProbe::Periodic).await?;
        let paths = async || env.bus.ask(GetRetained::<BestPaths>::default()).await;
        tokio::time::sleep(Duration::from_millis(850)).await;
        assert!(paths().await?.is_some_and(|p| p.0.len() == 1));
        peer.ask(ConfirmPath).await?;
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(paths().await?.is_some_and(|p| p.0.len() == 1));

        peer.ask(ScheduleProbe::Periodic).await?;
        tokio::time::sleep(Duration::from_millis(1600)).await;
        assert!(paths().await?.is_some_and(|p| p.0.is_empty()));
        peer.ask(ConfirmPath).await?;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(paths().await?.is_some_and(|p| p.0.len() == 1));
        discoverer.stop_gracefully().await?;
        Ok(())
    }

    // One active peer with a direct path, which is the next hop for 192.0.2.0/24.
    async fn routed_peer(
        env: &Env,
    ) -> Result<(ActorRef<PathDiscoverer>, ActorRef<PeerPd>), Box<dyn std::error::Error>> {
        use ts_bart::RoutingTable;
        use ts_dataplane::overlay_router::outbound::RouteAction;

        use crate::route_updater::PeerRoutesInner;

        let discoverer = PathDiscoverer::spawn(env.clone());
        let active: ActivePeers = Arc::new([PeerId(1)].into());
        discoverer.ask(active).await?;
        let peer = env
            .lookup::<PeerPd>(Some(PeerPd::actor_name(PeerId(1))))
            .await?;
        let mut routes = PeerRoutesInner::default();
        routes
            .overlay_out_routes
            .insert("192.0.2.0/24".parse()?, RouteAction::Wireguard(PeerId(1)));
        env.publish(PeerRouteUpdate {
            inner: Arc::new(routes),
        })
        .await?;
        peer.ask(SeedPath).await?;
        Ok((discoverer, peer))
    }

    #[tokio::test(start_paused = true)]
    async fn pending_dials_check_only_the_matching_route_and_share_a_deadline()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let (discoverer, peer) = routed_peer(&env).await?;
        let paths = async || env.bus.ask(GetRetained::<BestPaths>::default()).await;
        discoverer.ask(DialPending("203.0.113.1".parse()?)).await?;
        tokio::time::sleep(Duration::from_millis(1700)).await;
        assert!(paths().await?.is_some_and(|p| p.0.len() == 1));

        discoverer.ask(DialPending("192.0.2.7".parse()?)).await?;
        tokio::time::sleep(Duration::from_millis(800)).await;
        discoverer.ask(DialPending("192.0.2.9".parse()?)).await?;
        peer.ask(ScheduleProbe::Periodic).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(paths().await?.is_some_and(|p| p.0.len() == 1));
        tokio::time::sleep(Duration::from_millis(750)).await;
        assert!(paths().await?.is_some_and(|p| p.0.is_empty()));
        discoverer.stop_gracefully().await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn registry_survives_a_pending_dial_to_a_stopped_peer()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let (discoverer, peer) = routed_peer(&env).await?;
        // Let the bus deliver the seeded path to the discoverer.
        tokio::time::sleep(Duration::from_millis(1)).await;

        // A normal exit is not restarted, and the parent keeps the route.
        peer.stop_gracefully().await?;
        peer.wait_for_shutdown().await;
        let paths = env.bus.ask(GetRetained::<BestPaths>::default()).await?;
        assert!(paths.is_some_and(|p| p.0.contains_key(&PeerId(1))));

        // The registry handles the lookup after the probe the dial forwarded.
        discoverer.ask(DialPending("192.0.2.7".parse()?)).await?;
        assert!(env.lookup::<PathDiscoverer>(None).await.is_ok());
        discoverer.stop_gracefully().await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn inactive_peers_lose_all_paths_and_ignore_late_results()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let discoverer = PathDiscoverer::spawn(env.clone());
        let active: ActivePeers = Arc::new([PeerId(1), PeerId(2)].into());
        discoverer.ask(active.clone()).await?;
        let result = |peer| PeerBestPath {
            peer,
            ep: Some((UnderlayTransportId(1), endpoint(1))),
        };
        for peer in active.iter().copied() {
            discoverer.ask(result(peer)).await?;
        }
        let paths = async || env.bus.ask(GetRetained::<BestPaths>::default()).await;
        assert!(paths().await?.is_some_and(|p| p.0.len() == 2));
        discoverer.ask(ActivePeers::default()).await?;
        discoverer.ask(result(PeerId(1))).await?;
        assert!(paths().await?.is_some_and(|p| p.0.is_empty()));
        discoverer.stop_gracefully().await?;
        Ok(())
    }
}
