use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message, StreamMessage},
};
use tokio::{sync::oneshot, time::MissedTickBehavior};
use ts_derp::IpUsage;
use ts_netcheck::stun::TransactionId;
use zerocopy::IntoBytes;

use crate::{dataplane::IncomingStunMsg, direct::DirectActor, env::Env, kv};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("stunner");

/// Actor that sends STUN requests to DERP servers to get this node's public IPv4.
pub struct Stunner {
    env: Env,
    servers: Vec<SocketAddr>,
    missed: bool,
}

impl Stunner {
    #[tracing::instrument(skip_all, fields(n_server = self.servers.len()), level = "trace")]
    async fn try_stun(&mut self) {
        // Try at most three servers per 20 s tick. Rotate after misses so
        // one unreachable region cannot hide working ones further down.
        for _ in 0..self.servers.len().min(3) {
            let server = self.servers[0];
            if let Some(addr) = self.stun_once(server).await {
                self.report(Some(addr)).await;
                return;
            }
            self.servers.rotate_left(1);
        }
        self.report(None).await;
    }

    async fn report(&mut self, addr: Option<SocketAddr>) {
        // A single lost round need not invalidate a working NAT mapping.
        // On the second miss clear the retained address for all subscribers.
        let was_missing = std::mem::replace(&mut self.missed, addr.is_none());
        if addr.is_none() && !was_missing {
            return;
        }
        if let Err(error) = self.env.publish(StunAddress(addr)).await {
            tracing::debug!(%error, "publishing public address");
        }
    }

    async fn stun_once(&self, ep: SocketAddr) -> Option<SocketAddr> {
        let (tx, rx) = oneshot::channel();
        let env = self.env.clone();

        // The retained bus holds a strong recipient, so dropping our
        // ActorRef alone cannot release a request that never gets a reply.
        let probe = StunRoundtripper::spawn((ep, tx, env));
        let outcome = tokio::time::timeout(Duration::from_secs(3), rx).await;
        if outcome.is_err() {
            probe.kill();
        }
        let unsubscribe = crate::retained_bus::Unregister::<IncomingStunMsg>::new(probe.id());
        let _ = self.env.bus.tell(unsubscribe).await;
        let (ep, _) = outcome.ok()?.ok()?;
        Some(ep)
    }
}

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct StunAddress(pub Option<SocketAddr>);

#[derive(Copy, Clone)]
struct Tick;

impl kameo::Actor for Stunner {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);

        env.scheduler
            .tell(
                kameo_actors::scheduler::SetInterval::new(
                    slf.downgrade(),
                    Duration::from_secs(20),
                    Tick,
                )
                .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .await?;

        env.register(None, &slf).await?;

        Ok(Self {
            env,
            servers: vec![],
            missed: false,
        })
    }
}

impl Message<Tick> for Stunner {
    type Reply = ();

    async fn handle(&mut self, _: Tick, _ctx: &mut Context<Self, Self::Reply>) {
        self.try_stun().await;
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for Stunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        match msg {
            StreamMessage::Next(notifications) if !kv::has_derp_map(&notifications) => return,
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
                return;
            }
            _ => {}
        }

        let was_empty = self.servers.is_empty();
        self.servers.clear();

        let mut use_dns = Vec::new();
        self.env
            .kv_store()
            .DerpMap
            .with_values(KV_OWNER, |regions| {
                // Have to use a loop and `push` rather than `filter_map` and `collect` due to lifetimes.
                for server in regions.flat_map(|region| region.servers.iter()) {
                    let Some(stun_port) = server.stun_port else {
                        continue;
                    };
                    match server.ipv4 {
                        IpUsage::FixedAddr(a) => {
                            let addr = (a, stun_port).into();
                            tracing::trace!(%addr, "identified stun server (fixed address)");
                            self.servers.push(addr);
                        }
                        IpUsage::UseDns => use_dns.push((server.hostname.to_string(), stun_port)),
                        _ => {}
                    }
                }
            });

        // Loop over these servers separately since we can't hold a kv store iterator over an await point.
        // Leave room for the binding attempts before the next tick.
        if tokio::time::timeout(Duration::from_secs(5), async {
            for host in use_dns {
                if let Ok(mut addresses) = tokio::net::lookup_host(host).await
                    && let Some(addr) = addresses.next()
                {
                    self.servers.push(addr);
                }
            }
        })
        .await
        .is_err()
        {
            tracing::debug!("timed out resolving STUN servers");
        }

        tracing::debug!(n_server = self.servers.len(), "updated stun servers");

        if was_empty && !self.servers.is_empty() {
            tracing::trace!("stun server set became populated, trying stun now");
            self.try_stun().await;
        }
    }
}

/// Glorified task that just runs a STUN binding request to a specified server endpoint,
/// then reports the result on a response channel.
///
/// Needed (as opposed to spawning a tokio task or [`Task`][crate::Task]) because we need
/// to listen on the bus for the response to our binding request.
struct StunRoundtripper {
    txn: TransactionId,
    resp: Option<oneshot::Sender<(SocketAddr, Instant)>>,
}

impl kameo::Actor for StunRoundtripper {
    type Args = (SocketAddr, oneshot::Sender<(SocketAddr, Instant)>, Env);
    type Error = crate::Error;

    async fn on_start((ep, tx, env): Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<IncomingStunMsg>(&slf).await?;

        let (tid, buf) = ts_netcheck::stun::new_txn();

        env.ask::<DirectActor, _>(None, crate::direct::SendStun { buf, ep }, true)
            .await?;

        Ok(Self {
            txn: tid,
            resp: Some(tx),
        })
    }
}

impl Message<IncomingStunMsg> for StunRoundtripper {
    type Reply = ();

    async fn handle(&mut self, msg: IncomingStunMsg, ctx: &mut Context<Self, Self::Reply>) {
        let Some((txid, addr)) = ts_netcheck::stun::try_decode(msg.pkt.as_bytes()) else {
            return;
        };

        if txid != self.txn {
            return;
        }

        if let Some(tx) = self.resp.take() {
            let _ = tx.send((addr, Instant::now()));
        }
        ctx.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retained_bus::GetRetained;

    #[tokio::test(start_paused = true)]
    async fn one_miss_is_tolerated_but_stale_addresses_expire()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let mut stunner = Stunner {
            env: env.clone(),
            servers: vec![],
            missed: false,
        };
        let observed = async || env.bus.ask(GetRetained::<StunAddress>::default()).await;
        let addr = Some(SocketAddr::from(([192, 0, 2, 5], 4242)));
        stunner.report(addr).await;
        stunner.try_stun().await;
        assert_eq!(observed().await?, Some(StunAddress(addr)));
        stunner.try_stun().await;
        assert_eq!(observed().await?, Some(StunAddress(None)));
        stunner.report(addr).await;
        assert_eq!(observed().await?, Some(StunAddress(addr)));
        Ok(())
    }
}
