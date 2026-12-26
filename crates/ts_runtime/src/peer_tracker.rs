//! Peer delta update tracking.

use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_bart::RoutingTable;
use ts_control::Node;
use ts_transport::PeerId;

use crate::{
    Error,
    env::{Env, Waiters},
    kv,
};

/// Actor that tracks peer delta updates and emits new states.
pub struct PeerTracker {
    seen_state_update: bool,
    pending_requests: Pending,
    env: Env,
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("peer tracker");

impl PeerTracker {
    fn peer_by_name_opt(&self, name: &str) -> Option<Node> {
        let name = name.trim_end_matches('.');
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);
        let indexes = txn.Peers.indexes();

        indexes
            .fqdn
            .get(name)
            .or_else(|| indexes.hostname.get(name))
            .map(|(_, node)| node)
    }

    fn peer_by_tailnet_ip_opt(&self, ip: IpAddr) -> Option<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let id = *txn.Peers.indexes().tailnet_ip.inner().0.lookup(ip)?;
        txn.Peers.get(&id)
    }

    /// Get the nodes with the closest matching route.
    fn get_route(&self, route: ipnet::IpNet) -> Vec<Node> {
        let txn = self.env.kv_store().begin_ro_transaction(KV_OWNER);

        let Some(ids) = txn.Peers.indexes().route.inner().0.lookup_prefix(route) else {
            return Vec::new();
        };

        ids.iter().filter_map(|id| txn.Peers.get(id)).collect()
    }
}

impl kameo::Actor for PeerTracker {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self {
            pending_requests: Default::default(),
            seen_state_update: false,
            env,
        })
    }
}

#[derive(Default)]
struct Pending {
    names: Waiters<Option<Node>, String>,
    routes: Waiters<Vec<Node>, IpAddr>,
    ips: Waiters<Option<Node>, IpAddr>,
}

// For messages with arguments, a struct is generated with the args as fields. They aren't
// documented, and we can't apply attributes directly to the fields. Hence, wrap in a module where
// docs are turned off everywhere.
#[allow(missing_docs)]
mod msg_impl {
    use std::net::IpAddr;

    use kameo::prelude::DelegatedReply;

    use super::*;

    #[kameo::messages]
    impl PeerTracker {
        /// Lookup a peer by name.
        ///
        /// Waits until we've received at least one peer update from control.
        #[message(ctx)]
        pub async fn peer_by_name(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            name: String,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = name, "no peer state seen yet, queueing request");

                self.pending_requests.names.add(name, Some(sender));

                return deleg;
            }

            sender.send(self.peer_by_name_opt(&name));

            deleg
        }

        /// Lookup all peers that accept packets addressed to the given IP.
        ///
        /// This includes the peer's tailnet address and any subnet routes it provides. Only
        /// the peers with the most specific subnet route match that covers `ip` will be
        /// returned.
        ///
        /// E.g., suppose:
        ///
        /// - We're querying for `10.1.2.3`
        /// - `PeerA` and `PeerB` have accepted routes for `10.1.2.0/24`
        /// - `PeerC` has an accepted route for `10.1.0.0/16`
        ///
        /// Only `PeerA` and `PeerB` will be returned, since they have the most specific
        /// prefix match.
        #[message(ctx)]
        pub fn peer_by_accepted_route(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Vec<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Vec<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.pending_requests.routes.add(ip, Some(sender));

                return deleg;
            }

            sender.send(self.get_route(ip.into()));

            deleg
        }

        /// Lookup the peer that has the given tailnet IP address.
        #[message(ctx)]
        pub fn peer_by_tailnet_ip(
            &mut self,
            ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
            ip: IpAddr,
        ) -> DelegatedReply<Option<Node>> {
            let (deleg, sender) = ctx.reply_sender();
            let Some(sender) = sender else { return deleg };

            if !self.seen_state_update {
                tracing::debug!(query = %ip, "no peer state seen yet, queueing request");

                self.pending_requests.ips.add(ip, Some(sender));

                return deleg;
            }

            sender.send(self.peer_by_tailnet_ip_opt(ip));

            deleg
        }
    }
}

pub use msg_impl::*;

#[derive(Debug, Clone, Default)]
pub(crate) struct PeerState {
    pub deletions: HashSet<PeerId>,
    pub upserts: HashSet<PeerId>,
}

impl Message<Arc<ts_control::StateUpdate>> for PeerTracker {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(peer_update) = &msg.peer_update else {
            return;
        };

        let mut upserts = HashSet::default();
        let mut deletions = HashSet::default();

        {
            let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);

            match peer_update {
                ts_control::PeerUpdate::Full(new_nodes) => {
                    tracing::trace!("full peer update");

                    let new_ids = new_nodes
                        .iter()
                        .map(|x| &x.stable_id)
                        .collect::<HashSet<_>>();

                    txn.Peers.retain(|id, peer| {
                        let retain = new_ids.contains(&peer.stable_id);

                        if !retain {
                            deletions.insert(*id);
                        }

                        retain
                    });

                    for node in new_nodes {
                        let peer_id = upsert_peer(&mut txn, node, &mut deletions);
                        upserts.insert(peer_id);
                    }
                }

                ts_control::PeerUpdate::Delta {
                    patch,
                    remove,
                    upsert,
                } => {
                    tracing::trace!("delta peer update");

                    for peer in remove {
                        let Some(id) = txn.Peers.indexes().control_id().delete(peer) else {
                            tracing::error!(control_node_id = peer, "removed peer was unknown");
                            continue;
                        };
                        deletions.insert(id);
                    }

                    for peer in upsert {
                        let id = upsert_peer(&mut txn, peer, &mut deletions);

                        upserts.insert(id);
                    }

                    for update in patch {
                        let peer = txn.Peers.ro_indexes().control_id.get(&update.id);
                        let Some((_, mut node)) = peer else {
                            tracing::warn!(?update, "no peer for update");
                            continue;
                        };
                        node.apply_update(update);
                        // Unlike a full node, a later patch cannot restore a displaced peer. Refuse
                        // the whole patch rather than lose a peer which may still be valid.
                        if node_key_owner(&txn, &node).is_some() {
                            tracing::warn!(
                                control_node_id = update.id,
                                "ignoring patch that claims another peer's node key"
                            );
                            continue;
                        }
                        upserts.insert(upsert_peer(&mut txn, &node, &mut deletions));
                    }
                }
            }

            let peer_count = txn.Peers.len();

            match txn.commit() {
                Ok(_) => {
                    tracing::debug!(
                        n_upsert = upserts.len(),
                        n_delete = deletions.len(),
                        peer_count,
                        "new peer state"
                    );
                }
                Err(e @ ts_kv_store::Error::NonUniqueIndexKey(_)) => {
                    tracing::error!(error = %e, "discarding peer update");
                    return;
                }
                Err(ts_kv_store::Error::TransactionFailed) => {
                    panic!("Committing transaction failed");
                }
            }
        }

        self.service_pending_requests();

        if let Err(e) = self
            .env
            .publish(Arc::new(PeerState { upserts, deletions }))
            .await
        {
            tracing::error!(error = %e, "publishing peer state update");
        }
    }
}

/// Get the other peer that holds `peer`'s node key, if there is one.
fn node_key_owner(txn: &kv::Transaction, peer: &Node) -> Option<PeerId> {
    txn.Peers
        .ro_indexes()
        .node_key
        .with(&peer.node_key, |id, old| {
            (old.stable_id != peer.stable_id).then_some(*id)
        })
        .flatten()
}

fn upsert_peer(txn: &mut kv::Transaction, peer: &Node, deletions: &mut HashSet<PeerId>) -> PeerId {
    static NEXT_PEER_ID: AtomicU32 = AtomicU32::new(0);

    // A node can re-register under a new stable ID before control removes the old one. The node
    // key identifies a single tunnel, so it belongs to whichever full node claimed it last. If
    // peers exchange keys, the displaced one is added again by its own upsert.
    if let Some(id) = node_key_owner(txn, peer) {
        txn.Peers.delete(&id);
        deletions.insert(id);
    }

    txn.Peers
        .indexes()
        .stable_id()
        .upsert(&peer.stable_id, peer, || {
            PeerId(NEXT_PEER_ID.fetch_add(1, Ordering::Relaxed))
        })
}

impl PeerTracker {
    fn service_pending_requests(&mut self) {
        if self.seen_state_update {
            return;
        }

        self.seen_state_update = true;

        let mut pending = core::mem::take(&mut self.pending_requests);
        pending.names.respond(|name| self.peer_by_name_opt(&name));
        pending.ips.respond(|ip| self.peer_by_tailnet_ip_opt(ip));
        pending.routes.respond(|ip| self.get_route(ip.into()));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use kameo::actor::Spawn;
    use ts_control::{NodeUpdate, PeerUpdate, StableNodeId, StateUpdate, TailnetAddress};
    use ts_keys::{DiscoPublicKey, NodePublicKey};

    use super::*;
    use crate::retained_bus::GetRetained;

    /// A peer whose stable ID and addresses are derived from its control ID.
    pub(crate) fn node(id: u8, name: &str, node_key: NodePublicKey) -> Node {
        let ipv4 = std::net::Ipv4Addr::new(100, 64, 0, id);
        let ipv6 = std::net::Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, id.into());
        Node {
            id: id.into(),
            stable_id: StableNodeId(format!("stable-{id}")),
            hostname: name.into(),
            capability_version: Default::default(),
            status: Default::default(),
            tailnet: Some("example.ts.net".into()),
            node_capabilities: Default::default(),
            tags: vec![],
            tailnet_address: TailnetAddress {
                ipv4: ipv4.into(),
                ipv6: ipv6.into(),
            },
            node_key,
            node_key_expiry: None,
            machine_key: None,
            disco_key: None,
            tailnet_lock_key_signature: None,
            accepted_routes: vec![IpAddr::from(ipv4).into(), IpAddr::from(ipv6).into()],
            underlay_addresses: vec![],
            derp_region: None,
        }
    }

    pub(crate) fn delta(remove: Vec<i64>, upsert: Vec<Node>, patch: Vec<NodeUpdate>) -> PeerUpdate {
        PeerUpdate::Delta {
            patch,
            upsert,
            remove,
        }
    }

    /// Deliver an update as the control runner does, and return the change that was published.
    pub(crate) async fn apply(
        env: &Env,
        tracker: &ActorRef<PeerTracker>,
        update: PeerUpdate,
    ) -> Arc<PeerState> {
        let update = Arc::new(StateUpdate {
            derp: None,
            node: None,
            peer_update: Some(update),
            ping: None,
            packetfilter: None,
            pop_browser_url: None,
            dial_plan: None,
        });
        tracker.ask(update).await.expect("peer tracker stopped");
        env.bus
            .ask(GetRetained::<Arc<PeerState>>::default())
            .await
            .unwrap()
            .unwrap()
    }

    async fn by_name(tracker: &ActorRef<PeerTracker>, name: &str) -> Option<Node> {
        let name = format!("{name}.example.ts.net");
        tracker.ask(PeerByName { name }).await.unwrap()
    }

    async fn by_ip(tracker: &ActorRef<PeerTracker>, node: &Node) -> Option<Node> {
        let ip = node.tailnet_address.ipv4.addr().into();
        tracker.ask(PeerByTailnetIp { ip }).await.unwrap()
    }

    #[tokio::test]
    async fn patched_disco_key_can_be_reused_by_another_stable_id() {
        let env = Env::new(ts_keys::NodeState::generate());
        let tracker = PeerTracker::spawn(env.clone());
        let [old, shared, new] = [(); 3].map(|()| DiscoPublicKey::random());

        let mut a = node(1, "a", NodePublicKey::random());
        a.disco_key = Some(old);
        apply(&env, &tracker, PeerUpdate::Full(vec![a.clone()])).await;
        let patch = NodeUpdate {
            id: a.id,
            disco_key: Some(shared),
            ..Default::default()
        };
        apply(&env, &tracker, delta(vec![], vec![], vec![patch])).await;
        let patched = by_name(&tracker, "a").await.unwrap();
        assert_eq!(patched.disco_key, Some(shared));

        let mut b = node(2, "b", NodePublicKey::random());
        b.disco_key = Some(shared);
        apply(&env, &tracker, delta(vec![], vec![b.clone()], vec![])).await;
        // 0.7.1 panicked here: the old key's index entry now belonged to the other peer.
        a.disco_key = Some(new);
        apply(&env, &tracker, delta(vec![], vec![a.clone()], vec![])).await;
        assert_eq!(by_ip(&tracker, &a).await, Some(a.clone()));
        assert_eq!(by_ip(&tracker, &b).await, Some(b.clone()));

        apply(&env, &tracker, delta(vec![a.id], vec![], vec![])).await;
        assert_eq!(by_ip(&tracker, &a).await, None);
        assert_eq!(by_ip(&tracker, &b).await, Some(b));
    }

    #[tokio::test]
    async fn node_key_moves_to_the_latest_stable_id_before_removal() {
        let env = Env::new(ts_keys::NodeState::generate());
        let tracker = PeerTracker::spawn(env.clone());
        let a = node(1, "a", NodePublicKey::random());
        let old = apply(&env, &tracker, PeerUpdate::Full(vec![a.clone()])).await;

        let b = node(2, "a", a.node_key);
        let moved = apply(&env, &tracker, delta(vec![], vec![b.clone()], vec![])).await;
        assert_eq!(moved.deletions, old.upserts);
        assert_eq!(by_ip(&tracker, &a).await, None);

        // The late removal of the old registration must not affect the new one.
        apply(&env, &tracker, delta(vec![a.id], vec![], vec![])).await;
        assert_eq!(by_name(&tracker, "a").await, Some(b.clone()));

        // A patch cannot take the key, and both peers stay as they were.
        let c = node(3, "c", NodePublicKey::random());
        let patch = NodeUpdate {
            id: c.id,
            node_key: Some(b.node_key),
            ..Default::default()
        };
        apply(&env, &tracker, delta(vec![], vec![c.clone()], vec![patch])).await;
        assert_eq!(by_ip(&tracker, &b).await, Some(b));
        assert_eq!(by_ip(&tracker, &c).await, Some(c));
    }

    #[tokio::test]
    async fn removal_and_reregistration_can_share_a_delta() {
        let env = Env::new(ts_keys::NodeState::generate());
        let tracker = PeerTracker::spawn(env.clone());
        let mut old = node(1, "a", NodePublicKey::random());
        old.disco_key = Some(DiscoPublicKey::random());
        let mut previous = apply(&env, &tracker, PeerUpdate::Full(vec![old.clone()])).await;

        // The first round changes the stable ID, the second one keeps it.
        for _ in 0..2 {
            let mut new = old.clone();
            new.id += 1;
            new.stable_id = StableNodeId("stable-new".into());
            let update = delta(vec![old.id], vec![new.clone()], vec![]);
            let state = apply(&env, &tracker, update).await;
            assert_eq!(state.deletions, previous.upserts);
            assert!(state.upserts.is_disjoint(&state.deletions));
            assert_eq!(by_name(&tracker, "a").await, Some(new.clone()));
            assert_eq!(by_ip(&tracker, &new).await, Some(new.clone()));
            (old, previous) = (new, state);
        }
    }

    #[tokio::test]
    async fn peers_can_exchange_names_or_keys_in_one_delta() {
        let env = Env::new(ts_keys::NodeState::generate());
        let tracker = PeerTracker::spawn(env.clone());
        let mut a = node(1, "a", NodePublicKey::random());
        let mut b = node(2, "b", NodePublicKey::random());
        apply(&env, &tracker, PeerUpdate::Full(vec![a.clone(), b.clone()])).await;

        std::mem::swap(&mut a.hostname, &mut b.hostname);
        let update = delta(vec![], vec![a.clone(), b.clone()], vec![]);
        apply(&env, &tracker, update).await;
        assert_eq!(by_name(&tracker, "b").await, Some(a.clone()));
        assert_eq!(by_name(&tracker, "a").await, Some(b.clone()));

        std::mem::swap(&mut a.node_key, &mut b.node_key);
        let update = delta(vec![], vec![a.clone(), b.clone()], vec![]);
        apply(&env, &tracker, update).await;
        assert_eq!(by_name(&tracker, "b").await, Some(a));
        assert_eq!(by_name(&tracker, "a").await, Some(b));
    }

    struct PendingCount;
    impl Message<PendingCount> for PeerTracker {
        type Reply = usize;
        async fn handle(&mut self, _: PendingCount, _: &mut Context<Self, Self::Reply>) -> usize {
            self.pending_requests.names.len()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_name_lookups_do_not_build_up_while_offline()
    -> Result<(), Box<dyn std::error::Error>> {
        let actor = PeerTracker::spawn(Env::new(ts_keys::NodeState::generate()));
        for _ in 0..32 {
            let query = PeerByName {
                name: "test-peer".into(),
            };
            assert!(
                tokio::time::timeout(Duration::from_millis(50), actor.ask(query).send())
                    .await
                    .is_err()
            );
        }
        assert_eq!(actor.ask(PendingCount).await?, 1);
        actor.stop_gracefully().await?;
        Ok(())
    }
}
