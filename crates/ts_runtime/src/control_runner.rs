use core::net::{Ipv4Addr, Ipv6Addr};
use std::{sync::Arc, time::Duration};

use futures::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    message::{Context, StreamMessage},
    prelude::{Message, ReplySender},
    reply::DelegatedReply,
    supervision::RestartPolicy,
};
use tokio::{
    sync::watch,
    time::{Instant, sleep, timeout},
};
use ts_control::{
    ControlDialer, DialPlan, Endpoint, Error as ControlError, Node, Operation, RegistrationError,
    StateUpdate,
    client::{HttpConn, handle_ping, map_stream, send_map_request},
};

use crate::{
    Task,
    derp_latency::{self, DerpLatencyMeasurer},
    direct,
    env::Env,
    kv,
};

/// Actor responsible for maintaining the connection to control.
///
/// This actor is responsible for proxying the map response stream onto the message bus.
pub struct ControlRunner {
    env: Env,
    auth: Option<AuthResponse>,
    pending_auth_requests: Vec<ReplySender<AuthResponse>>,
    endpoints: watch::Sender<Arc<[Endpoint]>>,

    self_node: Option<Node>,
    pending_node_requests: Vec<PendingNodeRequest>,
}

/// The response to [`AuthUrl`]: what the state of control server auth is.
#[derive(Debug, Clone, PartialEq, Eq, kameo::Reply)]
pub enum AuthResponse {
    /// The device is authorized.
    Authorized,
    /// The device is not authorized and an interactive auth URL is provided.
    InteractiveAuthRequired(url::Url),
    /// The device is not authorized because the key was rejected.
    ///
    /// Interactive auth is impossible (control server doesn't supply a URL in this case).
    KeyRejected,
}

/// Control runner args.
#[derive(Clone)]
pub struct Params {
    /// Control config.
    pub(crate) config: ts_control::Config,

    /// Auth key (if needed).
    pub(crate) auth_key: Option<String>,

    /// The [`Env`] for this actor.
    pub(crate) env: Env,
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("control");

#[doc(hidden)]
#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),
}

/// One worker owns dialing, registration, map reads and updates. In particular,
/// an update failure cannot leave an old stream attached to a new session.
#[derive(Clone)]
struct ControlSession {
    params: Params,
    endpoints: watch::Receiver<Arc<[Endpoint]>>,
    owner: WeakActorRef<ControlRunner>,
}

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        // Register the actor even when the network is offline. Runtime waits
        // for this registration during startup.
        let (endpoints, rx) = watch::channel(Arc::default());
        let session = ControlSession {
            params: params.clone(),
            endpoints: rx,
            owner: slf.downgrade(),
        };
        Task::supervise_with(&slf, move || session.clone().run())
            .restart_policy(RestartPolicy::Transient)
            .spawn()
            .await;

        params.env.subscribe::<direct::NewEndpoints>(&slf).await?;
        params
            .env
            .subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        DerpLatencyMeasurer::supervise(&slf, params.env.clone())
            .spawn()
            .await;

        params.env.register(None, &slf).await?;

        Ok(Self {
            auth: None,
            pending_auth_requests: Vec::new(),
            env: params.env,
            endpoints,
            self_node: None,
            pending_node_requests: Default::default(),
        })
    }
}

#[kameo::messages]
impl ControlRunner {
    /// Fetch the IPv4 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv4(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
    ) -> DelegatedReply<Option<Ipv4Addr>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv4.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv4(replier));
        }

        deleg
    }

    /// Fetch the IPv6 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv6(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
    ) -> DelegatedReply<Option<Ipv6Addr>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.tailnet_address.ipv6.addr()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv6(replier));
        }

        deleg
    }

    /// Fetch the self node for this tailscale device.
    #[message(ctx)]
    pub fn self_node(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
    ) -> DelegatedReply<Option<Node>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.clone()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::SelfNode(replier));
        }

        deleg
    }

    /// Wait for a report of whether interactive auth is needed, and if so, what the URL is.
    #[message(ctx)]
    pub fn auth_url(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<AuthResponse>>,
    ) -> DelegatedReply<AuthResponse> {
        if let Some(auth) = &self.auth {
            return ctx.reply(auth.clone());
        }
        let (deleg, replier) = ctx.reply_sender();
        self.pending_auth_requests.extend(replier);
        deleg
    }
}

impl ControlSession {
    async fn run(mut self) {
        let mut delay = Duration::from_secs(1);
        loop {
            let mut established = None;
            let Err(error) = self.connect(&mut established).await else {
                return;
            };
            if self.owner.upgrade().is_none() {
                return;
            }
            if established.is_some_and(|time| time.elapsed() >= Duration::from_secs(60)) {
                delay = Duration::from_secs(1);
            }
            if delay == Duration::from_secs(1) {
                tracing::warn!(%error, "control unavailable, will retry");
            } else {
                tracing::debug!(%error, ?delay, "retrying control");
            }
            sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(30));
        }
    }

    async fn connect(
        &mut self,
        established: &mut Option<Instant>,
    ) -> Result<(), ControlRunnerError> {
        let conn = self
            .params
            .env
            .ask::<DialerActor, _>(
                None,
                DialNext {
                    url: self.params.config.server_url.clone(),
                },
                true,
            )
            .await?;
        let mut followup = None;
        loop {
            let interactive = followup.is_some();
            let register = ts_control::register(
                &self.params.config,
                &self.params.config.server_url,
                self.params.auth_key.as_deref(),
                followup,
                &self.params.env.keys,
                &conn,
            );
            // A browser authorization is a long poll. The connection's
            // keepalive detects a broken path while waiting for the user.
            let result = if interactive {
                register.await
            } else {
                timeout(REQUEST_TIMEOUT, register)
                    .await
                    .map_err(|_| ControlError::NetworkError(Operation::Registration))?
            };
            let Some(owner) = self.owner.upgrade() else {
                return Ok(());
            };
            let auth = match result {
                Ok(()) => AuthResponse::Authorized,
                Err(RegistrationError::MachineNotAuthorized(Some(url))) => {
                    AuthResponse::InteractiveAuthRequired(url)
                }
                Err(RegistrationError::MachineNotAuthorized(None)) => AuthResponse::KeyRejected,
                Err(e) => return Err(ControlError::from(e).into()),
            };
            if owner.tell(auth.clone()).await.is_err() {
                return Ok(());
            }
            match auth {
                AuthResponse::Authorized => {
                    self.params.auth_key = None;
                    break;
                }
                AuthResponse::KeyRejected => return Ok(()),
                AuthResponse::InteractiveAuthRequired(url) => followup = Some(url),
            }
        }
        let updates = map_stream(self.map_request(true, &conn).await?);
        tokio::pin!(updates);
        *established = Some(Instant::now());
        tracing::info!("control map stream established");
        loop {
            tokio::select! {
                next = updates.next() => {
                    let update = next.ok_or(ControlError::NetworkError(Operation::MapRequest))?;
                    if update.ping.is_some() {
                        let ping = handle_ping(&update, &self.params.config.server_url, &conn);
                        if let Err(error) = timeout(REQUEST_TIMEOUT, ping).await
                            .map_err(|_| ControlError::NetworkError(Operation::MapRequest))? {
                            tracing::debug!(%error, "control ping failed");
                        }
                    }
                    let Some(owner) = self.owner.upgrade() else { return Ok(()) };
                    if owner.tell(Arc::new(update)).await.is_err() {
                        return Ok(());
                    }
                }
                changed = self.endpoints.changed() => {
                    if changed.is_err() { return Ok(()) }
                    self.map_request(false, &conn).await?;
                }
            }
        }
    }

    async fn map_request(
        &mut self,
        stream: bool,
        conn: &HttpConn,
    ) -> Result<impl tokio::io::AsyncRead + Unpin + use<>, ControlError> {
        let mut mrb = ts_control::MapRequestBuilder::new(&self.params.env.keys);

        mrb = if stream {
            mrb.as_stream()
        } else {
            mrb.as_request()
        };

        mrb = mrb.endpoints(self.endpoints.borrow_and_update().to_vec());

        if let Some(hostname) = self.params.config.hostname.as_deref() {
            mrb = mrb.hostname(hostname);
        }

        let store = self.params.env.kv_store();
        if let Some(id) = derp_latency::preferred_region(store, KV_OWNER) {
            mrb = mrb.preferred_derp(id);
        }

        if !store.DerpLatency.is_empty() {
            mrb = store.DerpLatency.with_iter(KV_OWNER, |latencies| {
                mrb.derp_latencies(
                    latencies.map(|(id, latency)| (ts_netcheck::latency_map_key(*id), *latency)),
                )
            });
        }

        let client_name = self.params.config.format_client_name();

        let mut request = mrb.build();
        let host_info = request.host_info.get_or_insert_default();
        host_info.app = &client_name;
        host_info.ipn_version = ts_control::PKG_VERSION;

        let url = self
            .params
            .config
            .server_url
            .join("machine/map")
            .map_err(|_| ControlError::InvalidUrl(self.params.config.server_url.clone()))?;
        timeout(REQUEST_TIMEOUT, send_map_request(request, &url, conn))
            .await
            .map_err(|_| ControlError::NetworkError(Operation::MapRequest))?
            .map_err(ControlError::from)
    }
}

impl Message<AuthResponse> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, auth: AuthResponse, _: &mut Context<Self, Self::Reply>) {
        for req in self.pending_auth_requests.drain(..) {
            req.send(auth.clone());
        }
        if !matches!(auth, AuthResponse::Authorized) {
            self.self_node = None;
        }
        self.auth = Some(auth);
    }
}

enum PendingNodeRequest {
    Ipv4(ReplySender<Option<Ipv4Addr>>),
    Ipv6(ReplySender<Option<Ipv6Addr>>),
    SelfNode(ReplySender<Option<Node>>),
}

impl Message<Arc<StateUpdate>> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<StateUpdate>, _: &mut Context<Self, Self::Reply>) {
        if let Some(dial_plan) = &msg.dial_plan
            && let Err(error) = self
                .env
                .ask::<DialerActor, _>(
                    None,
                    UpdateDialPlan {
                        dial_plan: dial_plan.clone(),
                    },
                    true,
                )
                .await
        {
            tracing::warn!(%error, "could not update control dial plan");
        }

        if let Some(node) = msg.node.as_ref() {
            self.self_node = Some(node.clone());
        }

        if let Some(derp_map) = &msg.derp {
            let mut txn = self.env.kv_store().begin_transaction(KV_OWNER);
            txn.DerpMap.clear();
            for (id, region) in derp_map {
                txn.DerpMap.insert(*id, region.clone());
            }
            if let Err(error) = txn.commit() {
                tracing::warn!(?error, "updating DERP map");
            }
        }

        if let Err(e) = self.env.publish(msg).await {
            tracing::error!(error = %e, "publishing netmap update");
        }

        if let Some(node) = &self.self_node {
            for req in self.pending_node_requests.drain(..) {
                match req {
                    PendingNodeRequest::Ipv4(sender) => {
                        sender.send(Some(node.tailnet_address.ipv4.addr()));
                    }
                    PendingNodeRequest::Ipv6(sender) => {
                        sender.send(Some(node.tailnet_address.ipv6.addr()));
                    }
                    PendingNodeRequest::SelfNode(sender) => {
                        sender.send(Some(node.clone()));
                    }
                }
            }
        }
    }
}

impl Message<direct::NewEndpoints> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: direct::NewEndpoints, _ctx: &mut Context<Self, Self::Reply>) {
        self.endpoints.send_if_modified(|endpoints| {
            if *endpoints == msg.0 {
                return false;
            }
            *endpoints = msg.0;
            true
        });
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_latency(&notifications) {
                    // The session reads the current latencies from the store.
                    self.endpoints.send_modify(|_| {});
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, resubscribing");
                self.env
                    .subscribe_store::<kv::DerpLatency>(ctx.actor_ref(), KV_OWNER);
            }
            _ => {}
        }
    }
}

/// Control server dialer.
pub struct DialerActor {
    dialer: ControlDialer,
    env: Env,
}

impl kameo::Actor for DialerActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.register(None, &slf).await?;

        Ok(Self {
            dialer: Default::default(),
            env,
        })
    }
}

#[kameo::messages]
impl DialerActor {
    #[message]
    async fn dial_next(&mut self, url: url::Url) -> Result<HttpConn, ts_control::Error> {
        timeout(
            Duration::from_secs(20),
            self.dialer
                .full_connect_next(&url, &self.env.keys.machine_keys),
        )
        .await
        .map_err(|_| ControlError::NetworkError(Operation::ConnectToControlServer))?
    }

    #[message]
    fn update_dial_plan(&mut self, dial_plan: DialPlan) -> bool {
        self.dialer.update_dial_plan(&dial_plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn control_registers_and_accepts_updates_while_dial_is_pending()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        // No DialerActor is registered. The worker must wait without blocking
        // startup, processing endpoint changes or tearing down the runtime.
        let actor = ControlRunner::spawn(Params {
            config: ts_control::Config::default(),
            auth_key: None,
            env: env.clone(),
        });
        let limit = Duration::from_secs(1);
        timeout(limit, env.wait::<ControlRunner>(None)).await??;
        timeout(
            limit,
            actor.ask(direct::NewEndpoints(Arc::default())).send(),
        )
        .await??;
        actor.stop_gracefully().await?;
        timeout(limit, actor.wait_for_shutdown()).await?;
        Ok(())
    }
}
