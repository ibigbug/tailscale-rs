use core::{
    any::{Any, TypeId, type_name},
    marker::PhantomData,
};
use std::collections::HashMap;

use kameo::{
    Reply,
    actor::{ActorRef, Spawn, WeakActorRef},
    error::{BoxSendError, Infallible, SendError},
    mailbox::Signal,
    message::{Context, Message},
    reply::{BoxReplySender, DelegatedReply, ReplyError, ReplySender},
};
use smol_str::SmolStr;
use tokio::sync::mpsc::error::TrySendError;

/// Name for a canonical actor instance.
const CANONICAL: SmolStr = SmolStr::new_static("__canonical__");

/// Complete identifier for an actor registration: the actor type and the user-provided name string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Id {
    actor_ty: TypeId,
    name: SmolStr,
}

impl Id {
    fn new<A>(name: Option<SmolStr>) -> Self
    where
        A: Any,
    {
        match name {
            Some(name) => Self::named::<A>(name),
            None => Self::canonical::<A>(),
        }
    }

    const fn canonical<A>() -> Self
    where
        A: Any,
    {
        Self {
            actor_ty: TypeId::of::<A>(),
            name: CANONICAL,
        }
    }

    const fn named<A>(name: SmolStr) -> Self
    where
        A: Any,
    {
        Self {
            actor_ty: TypeId::of::<A>(),
            name,
        }
    }
}

/// [`WeakActorRef`] with erased actor type.
pub type ErasedWeakRef = Box<dyn Any + Send>;

/// An actor registry which itself runs as an actor and provides naming service for the tuple
/// `(actor_type, name)`.
///
/// # Names
///
/// When you communicate with this registry, you always explicitly name the type of actor you're
/// talking about as well as the user-provided string name. This is an affordance for type-safety;
/// kameo doesn't support fully type-erased actor references or message handlers. As a consequence,
/// names are permitted to overlap between actors of different types, as there can't be a collision
/// between them.
///
/// The conventional structure of names in this registry includes the idea of a "canonical" actor
/// which is unique. For actors expected to run as singletons or to have a single special instance,
/// the `new` function on any of the message types addresses this canonical instance. The canonical
/// name isn't privileged in any other way (e.g. the registry doesn't prevent you from spawning
/// named actors if there's a canonical one), it's just a conventional, easily-addressed name for a
/// special actor if you have one.
///
/// # Liveness
///
/// This registry does not keep actors alive; all refs are held weakly.
///
/// # Comparison to [`kameo::registry`]
///
/// We're not using the singleton [`kameo::registry::ACTOR_REGISTRY`] because it's at global scope,
/// but we need naming services to be scoped to each instance of a tailscale runtime. Rather than
/// dealing with namespace prefixes, we just run a per-runtime registry.
///
/// We don't use [`kameo::registry::ActorRegistry`] for the per-runtime registry because it doesn't
/// have any built-in synchronization, is hard to customize, and requires manual downcasting on the
/// part of the user, despite the fact that the contained actor refs are only usable if you know
/// what kind of messages they can handle (i.e. you essentially must know the actor type a priori).
#[derive(Default)]
pub struct Registry {
    actors: HashMap<Id, ErasedWeakRef>,
    pending_lookups: HashMap<Id, Vec<BoxReplySender>>,
}

impl kameo::Actor for Registry {
    type Args = ();
    type Error = Infallible;

    async fn on_start(_args: Self::Args, _actor_ref: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self::default())
    }
}

/// Request to register an actor with a given name.
///
/// The registry replies with the [`WeakActorRef`] of an actor that was already registered in this
/// name if there was one.
pub struct Register<A>
where
    A: kameo::Actor,
{
    id: Id,
    aref: WeakActorRef<A>,
}

impl<A> Register<A>
where
    A: kameo::Actor + Any,
{
    /// Construct a register request for the actor of type `A` with the specified `name`, if given,
    /// or the canonical actor if not.
    pub fn new(name: Option<SmolStr>, aref: &ActorRef<A>) -> Self {
        Self {
            id: Id::new::<A>(name),
            aref: aref.downgrade(),
        }
    }
}

impl<A> Message<Register<A>> for Registry
where
    A: kameo::Actor + Any,
{
    type Reply = Option<ErasedWeakRef>;

    async fn handle(
        &mut self,
        msg: Register<A>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Option<ErasedWeakRef> {
        if let Some(pending) = self.pending_lookups.remove(&msg.id) {
            for sender in pending {
                drop(sender.send(Ok(Box::new(Some(msg.aref.clone())))));
            }
        }

        self.actors.insert(msg.id, Box::new(msg.aref))
    }
}

/// Request to unregister an actor for a given name.
///
/// The registry replies with the [`WeakActorRef`] of the unregistered actor if there was one.
pub struct Unregister<A>(Id, PhantomData<A>);

impl<A> Unregister<A>
where
    A: Any,
{
    /// Unregister an actor of type `A` if it exists in the registry. If `name` is `None`, the
    /// canonical actor is unregistered.
    pub fn new(name: Option<SmolStr>) -> Self {
        Self(Id::new::<A>(name), PhantomData)
    }
}

impl<A> Message<Unregister<A>> for Registry
where
    A: kameo::Actor,
{
    type Reply = Option<WeakActorRef<A>>;

    async fn handle(
        &mut self,
        msg: Unregister<A>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Option<WeakActorRef<A>> {
        let previous = self.actors.remove(&msg.0)?;
        *previous.downcast().unwrap()
    }
}

pub struct Lookup<A> {
    id: Id,
    wait: bool,
    _phantom: PhantomData<A>,
}

impl<A> Lookup<A>
where
    A: Any,
{
    /// Look up the actor with the given `name`, or the canonical actor if `name` is `None`.
    pub fn new(name: Option<SmolStr>) -> Self {
        Self {
            id: Id::new::<A>(name),
            wait: false,
            _phantom: PhantomData,
        }
    }

    /// Wait until a running actor is registered with the given name.
    pub const fn wait(mut self, wait: bool) -> Self {
        self.wait = wait;
        self
    }
}

impl<A> Message<Lookup<A>> for Registry
where
    A: kameo::Actor,
{
    type Reply = DelegatedReply<Option<WeakActorRef<A>>>;

    async fn handle(
        &mut self,
        msg: Lookup<A>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (deleg, sender) = ctx.reply_sender();

        if let Some(sender) = sender {
            let aref = self
                .actors
                .get(&msg.id)
                .map(|x| x.downcast_ref::<WeakActorRef<A>>().unwrap())
                // A stopped actor stays registered. Wait for its replacement instead.
                .filter(|x| !msg.wait || x.upgrade().is_some_and(|aref| aref.is_alive()))
                .cloned();

            match (&aref, msg.wait) {
                (Some(_), _) | (_, false) => {
                    sender.send(aref);
                }
                (None, true) => {
                    self.pending_lookups
                        .entry(msg.id)
                        .or_default()
                        .push(sender.boxed());
                }
            }
        };

        deleg
    }
}

/// Request to ensure a given actor exists in the registry.
///
/// If the actor doesn't exist, it'll be created with the args produced by the contained function.
/// The reply type is whether an actor was created and the ref to the actor.
pub struct Ensure<A, F, Fut> {
    id: Id,
    create: F,
    _phantom: PhantomData<(A, Fut)>,
}

impl<A, F, Fut> Ensure<A, F, Fut> {
    /// Construct an [`Ensure`] message.
    pub fn new(name: Option<SmolStr>, mk_args: F) -> Self
    where
        A: Any,
    {
        Self {
            id: Id::new::<A>(name),
            create: mk_args,
            _phantom: PhantomData,
        }
    }
}

impl<A, F, Fut> Message<Ensure<A, F, Fut>> for Registry
where
    A: kameo::Actor,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = A::Args> + Send + 'static,
{
    type Reply = (bool, ActorRef<A>);

    async fn handle(
        &mut self,
        msg: Ensure<A, F, Fut>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> (bool, ActorRef<A>) {
        if let Some(aref) = self.actors.get(&msg.id) {
            return (false, aref.downcast_ref().cloned().unwrap());
        }

        let args = (msg.create)().await;
        let aref = A::spawn(args);

        self.actors.insert(msg.id, Box::new(aref.downgrade()));

        (true, aref)
    }
}

/// Request to forward a message of type `M` to an actor of type `A` under a particular registered
/// name.
pub struct Forward<A, M> {
    id: Id,
    message: M,
    _phantom: PhantomData<A>,
}

impl<A, M> Forward<A, M>
where
    A: Any,
{
    /// Construct a new [`Forward`] for the message `M`.
    pub fn new(name: Option<SmolStr>, m: M) -> Self {
        Self {
            id: Id::new::<A>(name),
            message: m,
            _phantom: PhantomData,
        }
    }
}

/// Marker for a forward whose caller, if any, is answered by the target or was already sent the
/// delivery error. It only tells the caller how to downcast that answer.
pub struct RegistryForward<M, R>(PhantomData<(M, R)>);

impl<M, R> Reply for RegistryForward<M, R>
where
    M: Send + 'static,
    R: Reply,
{
    type Ok = R::Ok;
    type Error = SendError<M, R::Error>;
    type Value = Result<Self::Ok, Self::Error>;

    fn to_result(self) -> Result<Self::Ok, Self::Error> {
        unreachable!("the reply sender was already taken")
    }

    /// Returning an error here would stop the registry.
    fn into_any_err(self) -> Option<Box<dyn ReplyError>> {
        None
    }

    fn into_value(self) -> Self::Value {
        self.to_result()
    }

    /// The error is either from the target's handler (`R::Error`), or the delivery error sent by
    /// the registry. We'll try both.
    fn downcast_err<N: 'static>(err: BoxSendError) -> SendError<N, Self::Error> {
        err.try_downcast::<N, R::Error>()
            .map(|err| err.map_err(SendError::HandlerError))
            .unwrap_or_else(|err| err.downcast())
    }
}

impl<A, M> Message<Forward<A, M>> for Registry
where
    A: Message<M>,
    M: Send + 'static,
{
    type Reply = RegistryForward<M, A::Reply>;

    #[tracing::instrument(skip_all, fields(msgty = type_name::<M>(), actor = type_name::<A>()))]
    async fn handle(
        &mut self,
        msg: Forward<A, M>,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (_, reply) = ctx.reply_sender();
        let mut reply = reply.map(ReplySender::boxed);
        let target = self
            .actors
            .get(&msg.id)
            .and_then(|aref| aref.downcast_ref::<WeakActorRef<A>>().unwrap().upgrade());

        // The caller downcasts to exactly this type, see `RegistryForward::downcast_err`.
        let error: SendError<M, <A::Reply as Reply>::Error> = match target {
            None => SendError::ActorNotRunning(msg.message),
            Some(target) => {
                // Kameo 0.21.1's `try_forward` panics if the mailbox rejects an `ask`: it expects
                // to get back `(M, ReplySender)`, but only `M` was sent. Send the signal directly
                // and recover the reply sender from it.
                let signal = Signal::Message {
                    message: Box::new(msg.message),
                    actor_ref: target.clone(),
                    reply: reply.take(),
                    sent_within_actor: target.is_current(),
                    message_name: <A as Message<M>>::name(),
                    caller_span: tracing::Span::current(),
                };
                let Err(mut rejected) = target.mailbox_sender().try_send(signal) else {
                    return RegistryForward(PhantomData);
                };
                let (TrySendError::Full(signal) | TrySendError::Closed(signal)) = &mut rejected;
                if let Signal::Message { reply: sender, .. } = signal {
                    reply = sender.take();
                }
                SendError::from(rejected)
            }
        };

        match reply {
            Some(reply) => drop(reply.send(Err(BoxSendError::HandlerError(Box::new(error))))),
            None => tracing::debug!(?error, "could not forward tell, message dropped"),
        }

        RegistryForward(PhantomData)
    }
}

#[cfg(test)]
mod tests {
    use std::{pin::pin, task::Poll};

    use futures::poll;
    use kameo::mailbox;

    use super::*;
    use crate::{
        Env, Error, ErrorKind,
        retained_bus::{GetRetained, Publish, RetainedBus},
    };

    #[tokio::test]
    async fn forwards_are_delivered_and_survive_unavailable_targets()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let get = GetRetained::<u32>::default();
        // Only a running registry can answer with the nested error.
        let ask_error = async || {
            let forward = Forward::<RetainedBus, _>::new(None, get);
            let reply = env.registry.ask(forward).await;
            reply.err().and_then(SendError::err)
        };

        // Nothing is registered yet.
        env.tell::<RetainedBus, _>(None, get).await?;
        let error = ask_error().await;
        assert!(matches!(error, Some(SendError::ActorNotRunning(_))));

        env.register(None, &env.bus).await?;
        env.tell::<RetainedBus, _>(None, Publish::retained(7_u32))
            .await?;
        let retained = env.ask::<RetainedBus, _>(None, get, false).await?;
        assert_eq!(retained, Some(7));

        // This actor never runs, so the first tell fills its mailbox for good.
        let target = RetainedBus::prepare_with_mailbox(mailbox::bounded(1));
        let _strong = target.actor_ref().clone();
        env.register(None, target.actor_ref()).await?;
        env.tell::<RetainedBus, _>(None, get).await?;
        env.tell::<RetainedBus, _>(None, get).await?;
        let error = ask_error().await;
        assert!(matches!(error, Some(SendError::MailboxFull(_))));

        // Dropping the actor closes its mailbox while a reference remains.
        drop(target);
        env.tell::<RetainedBus, _>(None, get).await?;
        let error = ask_error().await;
        assert!(matches!(error, Some(SendError::ActorNotRunning(_))));
        Ok(())
    }

    #[tokio::test]
    async fn asks_lost_after_delivery_return_an_error() -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        let target = RetainedBus::prepare();
        env.register(None, target.actor_ref()).await?;
        // Even a waiting ask must not be repeated once it was delivered.
        let get = GetRetained::<u32>::default();
        let mut ask = pin!(env.ask::<RetainedBus, _>(None, get, true));
        assert!(poll!(ask.as_mut()).is_pending());

        // The registry works in order, so the ask is in the target's mailbox
        // once this lookup returns. Dropping the target then discards it.
        env.lookup::<RetainedBus>(None).await?;
        assert!(poll!(ask.as_mut()).is_pending());
        drop(target);
        assert!(matches!(
            poll!(ask.as_mut()),
            Poll::Ready(Err(Error {
                kind: ErrorKind::ActorGone,
                ..
            }))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn waiting_lookups_skip_stopped_actors_until_a_new_registration()
    -> Result<(), Box<dyn std::error::Error>> {
        let env = Env::new(ts_keys::NodeState::generate());
        // With a strong reference left, the registered weak reference still
        // upgrades but its mailbox is closed. Without one it is dead.
        for keep_ref in [true, false] {
            let stopped = RetainedBus::prepare();
            env.register(None, stopped.actor_ref()).await?;
            let _strong = keep_ref.then(|| stopped.actor_ref().clone());
            drop(stopped);

            let request = Lookup::<RetainedBus>::new(None).wait(true);
            let mut waiting = env.registry.ask(request).into_future();
            assert!(poll!(&mut waiting).is_pending());
            // The registry has handled the waiting lookup once this returns.
            // Without waiting, a lookup still reports the stale entry.
            assert!(env.lookup_opt::<RetainedBus>(None).await?.is_some());
            assert!(poll!(&mut waiting).is_pending(), "keep_ref: {keep_ref}");

            env.register(None, &env.bus).await?;
            let Poll::Ready(found) = poll!(&mut waiting) else {
                panic!("the new registration did not wake the lookup");
            };
            assert_eq!(found?.map(|aref| aref.id()), Some(env.bus.id()));
        }
        Ok(())
    }
}
