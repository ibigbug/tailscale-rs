use std::{collections::VecDeque, sync::Arc, time::Duration};

use futures::FutureExt;
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use smol_str::SmolStr;
use tokio::{
    sync::{Mutex, Notify, watch},
    time::{Instant, sleep, timeout},
};
use ts_control::DerpRegion;
use ts_dataplane::async_tokio::{FromUnderlay, Rx, ToUnderlay, Tx};
use ts_derp::RegionId;
use ts_keys::NodeKeyPair;
use ts_transport::{BatchRecvIter, UnderlayTransport, UnderlayTransportId};

use crate::{
    Task,
    dataplane::{DataplaneActor, NewUnderlayTransport},
    derp_latency,
    direct::NewEndpoints,
    env::Env,
    kv,
    multiderp::{Multiderp, SetRegionTransportId},
    task::ErasedTask,
};

#[derive(Clone)]
pub struct Args {
    pub region_id: RegionId,
    pub region: DerpRegion,
    pub env: Env,
}

/// Single-region derp client.
pub struct Uniderp {
    /// Current state to spawn a runner task.
    ///
    /// Retained here because we may need to kill and restart the runner if we get updated region
    /// info.
    runner_state: Runner,

    /// The transport id this region is responsible for.
    transport_id: UnderlayTransportId,

    /// The task runner handling the transport for this region.
    task: ActorRef<ErasedTask>,

    home_derp_tx: watch::Sender<bool>,
    endpoints: Arc<[ts_control::Endpoint]>,

    env: Env,
}

impl Uniderp {
    pub fn name(region_id: RegionId) -> SmolStr {
        smol_str::format_smolstr!("derp_region:{region_id}")
    }
}

#[kameo::messages]
impl Uniderp {
    #[message]
    pub fn transport_id(&self) -> Option<UnderlayTransportId> {
        Some(self.transport_id)
    }
}

async fn start_runner(mut runner: Runner) {
    let region = runner.region.clone();
    let keys = runner.keys.clone();
    let to_dataplane = runner.to_dataplane.clone();
    tokio::select! {
        _ = to_dataplane.closed() => (),
        _ = runner.run(|| ts_derp::DefaultClient::connect(&region.servers, &keys)) => (),
    }
}

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("uniderp");

impl kameo::Actor for Uniderp {
    type Args = Args;
    type Error = crate::Error;

    async fn on_start(args: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        args.env.subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        let (home_derp_tx, home_derp_rx) = watch::channel(false);

        let (transport_id, from_dataplane, to_dataplane) = args
            .env
            .ask::<DataplaneActor, _>(Option::<SmolStr>::None, NewUnderlayTransport, true)
            .await?;

        args.env
            .ask::<Multiderp, _>(
                None,
                SetRegionTransportId(args.region_id, Some(transport_id)),
                true,
            )
            .await?;

        let runner = Runner {
            region_id: args.region_id,
            region: args.region,
            transport_id,
            home_derp_rx,
            network_changed: Arc::default(),
            to_dataplane,
            keys: args.env.keys.node_keys.clone(),
            from_dataplane: Arc::new(Mutex::new(from_dataplane)),
        };

        let task = Task::spawn_link(&slf, start_runner(runner.clone()).boxed()).await;

        args.env.subscribe::<NewEndpoints>(&slf).await?;
        args.env.subscribe_store::<kv::DerpMap>(&slf, KV_OWNER);

        args.env
            .register(Some(Self::name(args.region_id)), &slf)
            .await?;

        Ok(Self {
            runner_state: runner,
            transport_id,
            home_derp_tx,
            endpoints: Arc::default(),
            task,
            env: args.env,
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        _: ActorStopReason,
    ) -> Result<(), Self::Error> {
        let _ = self.task.stop_gracefully().await;
        self.env
            .tell::<Multiderp, _>(
                None,
                SetRegionTransportId(self.runner_state.region_id, None),
            )
            .await?;

        Ok(())
    }
}

impl Message<NewEndpoints> for Uniderp {
    type Reply = ();

    async fn handle(&mut self, msg: NewEndpoints, _: &mut Context<Self, Self::Reply>) {
        if self.endpoints != msg.0 {
            self.endpoints = msg.0;
            if !self.endpoints.is_empty() {
                // Interrupt a pending backoff only. A working relay need
                // not reconnect just because another interface appeared.
                self.runner_state.network_changed.notify_waiters();
            }
        }
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for Uniderp {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_latency(&notifications) {
                    let preferred = derp_latency::preferred_region(self.env.kv_store(), KV_OWNER);
                    self.home_derp_tx.send_if_modified(|x| {
                        let new_val = preferred == Some(self.runner_state.region_id);
                        let changed = new_val != *x;
                        *x = new_val;

                        changed
                    });
                }

                if kv::has_derp_map(&notifications) {
                    let Some(region) = self
                        .env
                        .kv_store()
                        .DerpMap
                        .get(KV_OWNER, &self.runner_state.region_id)
                    else {
                        tracing::debug!(
                            region_id = ?self.runner_state.region_id,
                            "derp region disappeared from map, stopping"
                        );
                        ctx.stop();
                        return;
                    };

                    if self.runner_state.region != region {
                        tracing::debug!(id = %self.runner_state.region_id, "region changed, restarting task");
                        self.runner_state.region = region;

                        self.task.unlink(ctx.actor_ref()).await;
                        let _ = self.task.stop_gracefully().await;
                        self.task
                            .wait_for_shutdown_with_result(|e| {
                                if let Err(e) = e {
                                    tracing::error!(error = ?e, "shutting down derp task on region update");
                                }
                            })
                            .await;

                        self.task = Task::spawn_link(
                            ctx.actor_ref(),
                            start_runner(self.runner_state.clone()).boxed(),
                        )
                        .await;
                    }
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, restarting");
                ctx.stop();
            }
            _ => {}
        }
    }
}

#[derive(Clone)]
struct Runner {
    region_id: RegionId,
    region: DerpRegion,
    transport_id: UnderlayTransportId,
    home_derp_rx: watch::Receiver<bool>,
    network_changed: Arc<Notify>,
    to_dataplane: Tx<FromUnderlay>,
    from_dataplane: Arc<Mutex<Rx<ToUnderlay>>>,
    keys: NodeKeyPair,
}

impl Runner {
    const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(10);
    /// Peer data arriving this long after connecting clears the old backoff.
    const STABLE_AFTER: Duration = Duration::from_secs(5);

    #[tracing::instrument(skip_all, fields(region_id = %self.region_id))]
    async fn run<T, F>(&mut self, connect: impl Fn() -> F)
    where
        T: UnderlayTransport<Error = ts_derp::Error>,
        F: Future<Output = Result<T, ts_derp::Error>> + Send,
    {
        let queue = self.from_dataplane.clone();
        let mut packets = queue.lock().await;
        let mut delay = Duration::ZERO;

        loop {
            let mut pending = None;
            if !delay.is_zero() {
                // This is an unbounded datagram queue. During an outage, keep
                // only the latest batch instead of replaying a stale backlog.
                let retry = sleep(delay);
                tokio::pin!(retry);
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut retry => break,
                        _ = self.network_changed.notified() => {
                            delay = Duration::from_secs(1);
                            break;
                        }
                        next = packets.recv() => {
                            let Some(batch) = next else { return };
                            pending = Some(batch);
                        }
                    }
                }
            }
            while pending.is_none() && !*self.home_derp_rx.borrow_and_update() {
                tokio::select! {
                    changed = self.home_derp_rx.changed() => if changed.is_err() {return},
                    next = packets.recv() => {
                        let Some(batch) = next else {return};
                        pending = Some(batch);
                    }
                }
            }
            if packets.is_closed() || self.home_derp_rx.has_changed().is_err() {
                return;
            }

            let start = Instant::now();
            let result = async {
                let dial = timeout(Duration::from_secs(20), connect());
                tokio::pin!(dial);
                let mut recent = VecDeque::from_iter(pending);
                let transport = loop {
                    tokio::select! {
                        biased;
                        ready = &mut dial => break ready.map_err(|_| {
                            std::io::Error::new(std::io::ErrorKind::TimedOut, "DERP connect stalled")
                        })??,
                        next = packets.recv() => {
                            let Some(batch) = next else { return Ok(()) };
                            // The producer is unbounded even while a dial
                            // hangs. Bound replay and preserve FIFO order.
                            if recent.len() == 32 {
                                recent.pop_front();
                            }
                            recent.push_back(batch);
                        }
                    }
                };
                if !recent.is_empty() {
                    transport.send(recent).await?;
                }
                if !delay.is_zero() {
                    tracing::info!("DERP reconnected");
                }
                self.run_transport(transport, &mut packets, &mut delay)
                    .await
            }
            .await;

            match result {
                Ok(()) => delay = Duration::ZERO,
                Err(error) => {
                    if start.elapsed() >= Duration::from_secs(30) {
                        // The transport had been healthy. Allow one quick
                        // reconnect with jitter, then back off as usual.
                        delay = Duration::from_millis(rand::random_range(100..=300));
                        tracing::warn!(%error, "DERP interrupted, reconnecting");
                    } else if delay.is_zero() {
                        delay = Duration::from_secs(1);
                        tracing::warn!(%error, "DERP unavailable, will retry");
                    } else {
                        delay = (delay * 2).clamp(Duration::from_secs(1), Duration::from_secs(30));
                        tracing::debug!(%error, ?delay, "retrying DERP");
                    }
                }
            }
        }
    }

    #[tracing::instrument(skip_all, fields(transport_id = ?self.transport_id), level = "trace")]
    async fn run_transport(
        &mut self,
        transport: impl UnderlayTransport<Error = ts_derp::Error>,
        from_dataplane: &mut Rx<ToUnderlay>,
        delay: &mut Duration,
    ) -> Result<(), ts_derp::Error> {
        let connected = Instant::now();
        let mut last_activity = connected;

        loop {
            let span = tracing::trace_span!("derp_loop");

            let inactivity_timeout =
                (!*self.home_derp_rx.borrow()).then(|| last_activity + Self::INACTIVITY_TIMEOUT);

            tokio::select! {
                from_derp = transport.recv() => {
                    last_activity = Instant::now();

                    for ret in from_derp.batch_iter() {
                        let (ep, pkts) = ret?;
                        // The relay really works, so the next outage starts a
                        // new backoff. A handshake, or data just after it, is
                        // not enough: a flapping relay must keep backing off.
                        if last_activity - connected >= Self::STABLE_AFTER {
                            *delay = Duration::ZERO;
                        }
                        let pkts = pkts.into_iter().collect::<Vec<_>>();

                        tracing::trace!(parent: &span, ?ep, len = pkts.len(), "packets from derp server");

                        let Ok(()) = self.to_dataplane.send((self.transport_id, ep, pkts)) else {
                            tracing::error!(parent: &span, "underlay receive channel closed");
                            return Ok(());
                        };
                    }
                },

                from_net = from_dataplane.recv() => {
                    last_activity = Instant::now();

                    let Some((ep, pkts)) = from_net else {
                        tracing::warn!(parent: &span, "transport queue closed");
                        return Ok(());
                    };

                    tracing::trace!(parent: &span, ?ep, packets = pkts.len(), "packets to derp server");

                    transport.send([(ep, pkts)]).await?;
                },

                _ = option_timeout(inactivity_timeout) => {
                    if !*self.home_derp_rx.borrow_and_update() {
                        tracing::trace!(parent: &span, "timed out and not home derp, closing derp conn");
                        return Ok(());
                    }
                },

                changed = self.home_derp_rx.changed() => {
                    if changed.is_err() {return Ok(())}
                },
            }
        }
    }
}

async fn option_timeout(duration: Option<Instant>) {
    match duration {
        Some(dur) => tokio::time::sleep_until(dur).await,
        None => core::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use tokio::sync::mpsc::unbounded_channel;
    use ts_packet::PacketMut;
    use ts_transport::{BatchSendIter, DynEndpoint};

    use super::*;

    /// Delivers one peer batch at the given time, then fails.
    struct FakeRelay(Instant);

    impl UnderlayTransport for FakeRelay {
        type Error = ts_derp::Error;

        async fn send(&self, _: impl BatchSendIter) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn recv(&self) -> impl BatchRecvIter<Error = Self::Error> {
            [if Instant::now() < self.0 {
                tokio::time::sleep_until(self.0).await;
                let peer = ts_keys::NodePublicKey::from_bytes([0; 32]);
                Ok((DynEndpoint::derp(peer), [PacketMut::new(1)]))
            } else {
                Err(ts_derp::Error::Http)
            }]
        }
    }

    fn test_runner(
        home_derp_rx: watch::Receiver<bool>,
        to_dataplane: Tx<FromUnderlay>,
        from_dataplane: Rx<ToUnderlay>,
    ) -> Runner {
        Runner {
            region_id: RegionId(NonZeroU32::MIN),
            region: DerpRegion {
                info: ts_derp::RegionInfo {
                    name: "test".into(),
                    code: "test".into(),
                    no_measure_no_home: false,
                },
                servers: Vec::new(),
            },
            transport_id: UnderlayTransportId(1),
            home_derp_rx,
            network_changed: Arc::default(),
            to_dataplane,
            from_dataplane: Arc::new(Mutex::new(from_dataplane)),
            keys: NodeKeyPair::random(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_stable_connection_clears_the_backoff() -> Result<(), Box<dyn std::error::Error>>
    {
        let (_home, home_derp_rx) = watch::channel(true);
        let (to_dataplane, _replies) = unbounded_channel();
        let (outbound, from_dataplane) = unbounded_channel();
        let (attempts, mut times) = unbounded_channel();
        let mut runner = test_runner(home_derp_rx, to_dataplane, from_dataplane);
        let start = Instant::now();
        let task = tokio::spawn(async move {
            runner
                .run(|| {
                    let now = Instant::now();
                    let _ = attempts.send(now);
                    // Connections made at these times last this many seconds.
                    let uptime = match (now - start).as_secs() {
                        15 => 16,
                        62 => 0,
                        92 => 1,
                        _ => return std::future::ready(Err(ts_derp::Error::Http)),
                    };
                    std::future::ready(Ok(FakeRelay(now + Duration::from_secs(uptime))))
                })
                .await
        });
        // The link is up from 15 to 31, then retries restart at 1 second. The
        // connections at 62 and 92 are too short to clear the backoff.
        for secs in [0, 1, 3, 7, 15, 32, 34, 38, 46, 62, 92, 123] {
            assert_eq!(times.recv().await, Some(start + Duration::from_secs(secs)));
        }
        drop(outbound);
        timeout(Duration::from_millis(10), task).await??;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn retry_is_bounded_and_stops_with_the_dataplane()
    -> Result<(), Box<dyn std::error::Error>> {
        let (home, home_derp_rx) = watch::channel(false);
        let (to_dataplane, _replies) = unbounded_channel();
        let (outbound, from_dataplane) = unbounded_channel();
        let (attempts, mut times) = unbounded_channel();
        let mut runner = test_runner(home_derp_rx, to_dataplane, from_dataplane);
        let endpoint = DynEndpoint::derp(runner.keys.public);
        let queue = runner.from_dataplane.clone();
        let changed = runner.network_changed.clone();
        let task = tokio::spawn(async move {
            runner
                .run(|| {
                    let _ = attempts.send(Instant::now());
                    std::future::ready(Err::<ts_derp::DefaultClient, _>(ts_derp::Error::Http))
                })
                .await
        });
        sleep(Duration::from_secs(60)).await;
        assert!(times.is_empty());
        home.send(true)?;
        let start = Instant::now();
        for secs in [0, 1, 3, 7, 15, 31, 61, 91] {
            assert_eq!(times.recv().await, Some(start + Duration::from_secs(secs)));
        }
        for _ in 0..1024 {
            outbound.send((endpoint.clone(), Vec::new()))?;
        }
        sleep(Duration::from_secs(1)).await;
        assert!(times.is_empty());
        let restored = Instant::now();
        changed.notify_waiters();
        assert_eq!(times.recv().await, Some(restored));
        drop(outbound);
        timeout(Duration::from_millis(10), task).await??;
        assert!(queue.lock().await.is_empty());
        Ok(())
    }
}
