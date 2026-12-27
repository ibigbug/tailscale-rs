use bytes::{Bytes, BytesMut};
use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_disco_protocol::{MessageType, Ping, Pong};
use ts_keys::{DiscoKeyPair, DiscoPublicKey};
use ts_transport::DynEndpoint;
use ts_util::fmt::IterFmt;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::{dataplane::IncomingDiscoMsg, env::Env};

/// How many endpoints of one `CallMeMaybe` are pinged. The protocol sets no limit, and a DERP frame
/// has room for about 3600.
///
/// This many pings fit into the default mailbox of the actor which sends them. Peers normally have
/// far fewer endpoints.
pub const MAX_CALL_ME_MAYBE_ENDPOINTS: usize = 64;

/// Mailbox size for [`Disco`]. One message can turn into many pings on the unbounded bus, so further
/// messages must wait before the bus rather than pile up here. This cannot block the bus for long,
/// as [`Disco`] never waits for it.
pub const MAILBOX_CAPACITY: usize = 1;

pub struct Disco {
    env: Env,
}

impl kameo::Actor for Disco {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<IncomingDiscoMsg>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self { env })
    }
}

#[derive(Clone)]
pub struct SendDisco {
    pub buf: Bytes,
    pub ep: DynEndpoint,
}

impl Message<IncomingDiscoMsg> for Disco {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(ty = ?msg.packet.get().ty(), sender = ?msg.sender))]
    async fn handle(&mut self, msg: IncomingDiscoMsg, _ctx: &mut Context<Self, Self::Reply>) {
        let pkt = msg.packet.get();

        match pkt.ty() {
            Some(MessageType::CallMeMaybe) => {
                if !msg.sender.is_disco_coordinator() {
                    tracing::warn!("call me maybe received but from non-derp endpoint");
                    return;
                };

                let Some(cmm) = pkt.as_msg::<ts_disco_protocol::CallMeMaybe>() else {
                    return;
                };

                let count = cmm.endpoints.len();
                if count > MAX_CALL_ME_MAYBE_ENDPOINTS {
                    tracing::debug!(count, "call me maybe has too many endpoints");
                }

                for ep in cmm.endpoints.iter().take(MAX_CALL_ME_MAYBE_ENDPOINTS) {
                    let addr = ep.socket_addr();
                    let ep = DynEndpoint::udp(ep.socket_addr());

                    let tx_id = rand::random();

                    let Some(buf) = Self::mk_pkt::<Ping>(
                        Ping::size_with_padding(0),
                        &self.env.keys.disco_keys,
                        pkt.sender_pubkey(),
                        |ping| {
                            ping.node_key = self.env.keys.node_keys.public;
                            ping.tx_id = tx_id;
                        },
                    ) else {
                        continue;
                    };

                    tracing::debug!(
                        %addr,
                        ?ep,
                        tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&tx_id)),
                        "sent callmemaybe response ping"
                    );

                    if self
                        .env
                        .publish_noretain(SendDisco {
                            buf: buf.clone(),
                            ep,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            Some(MessageType::Ping) => {
                let Some(ping) = pkt.as_msg::<Ping>() else {
                    return;
                };
                tracing::debug!(?ping, "got ping");

                let Some(sender) = msg.sender.as_udp() else {
                    tracing::warn!(?ping, "ping is from non-udp peer, bail");
                    return;
                };

                let Some(buf) = Self::mk_pkt::<Pong>(
                    Pong::size(),
                    &self.env.keys.disco_keys,
                    pkt.sender_pubkey(),
                    |pong| {
                        pong.tx_id = ping.tx_id;
                        pong.src = sender.into();
                    },
                ) else {
                    return;
                };

                if self
                    .env
                    .publish_noretain(SendDisco {
                        buf,
                        ep: msg.sender,
                    })
                    .await
                    .is_err()
                {
                    tracing::debug!("discovery bus stopped")
                }
            }
            Some(MessageType::Pong) => {
                // ignore, handled by path discovery
            }
            Some(_ty) => {
                tracing::trace!("unhandled disco type");
            }
            None => {
                tracing::warn!("unknown disco type");
            }
        }
    }
}

impl Disco {
    pub fn mk_pkt<Msg>(
        payload_size: usize,
        disco_keys: &DiscoKeyPair,
        rcpt_key: &DiscoPublicKey,
        f: impl FnOnce(&mut Msg),
    ) -> Option<Bytes>
    where
        Msg: ?Sized
            + ts_disco_protocol::Message
            + Immutable
            + TryFromBytes
            + IntoBytes
            + KnownLayout,
    {
        let msg_size = ts_disco_protocol::Packet::size_for_message(payload_size);
        let mut buf = BytesMut::zeroed(msg_size);

        let resp = ts_disco_protocol::Packet::init_from_bytes::<Msg>(&mut buf, f).ok()?;

        resp.encrypt_in_place(&disco_keys.private, rcpt_key, rand::random())
            .ok()?;

        Some(buf.freeze())
    }
}
