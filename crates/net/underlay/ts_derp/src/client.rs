use core::{fmt, time::Duration};
use std::io;

use crypto_box::aead::{Aead, AeadCore, AeadMutInPlace, OsRng};
use futures::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf},
    sync::Mutex,
    time::{Instant, sleep_until, timeout, timeout_at},
};
use tokio_util::codec::{FramedRead, FramedWrite};
use ts_http_util::Client as _;
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_packet::PacketMut;
use ts_transport::{BatchRecvIter, BatchSendIter, DynEndpoint, UnderlayTransport};
use url::Url;

use crate::{
    Error, ServerConnInfo, frame,
    frame::{ClientInfo, FrameType, PeerGone, Ping, RawFrame, ServerInfo, ServerKey},
};

type DefaultIo = ts_http_util::Upgraded;

/// Type alias for the default derp client over upgraded HTTP on a tokio executor.
pub type DefaultClient = Client<DefaultIo>;

const READ_TIMEOUT: Duration = Duration::from_secs(2 * frame::KEEP_ALIVE as u64);
// Check an active, silent relay before a TCP flow backs off to its
// 7s and 15s retransmissions. Idle relays still send no probes.
const PROBE_AFTER: Duration = Duration::from_secs(2);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
// A passive receiver sends nothing that would trigger the probe above. Check
// the relay once when peer data stops, early enough that this plus PROBE_TIMEOUT
// and a reconnect still beats the peer's 7s retransmission.
const DATA_PROBE_AFTER: Duration = Duration::from_secs(3);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);

struct Reader<Io> {
    frames: FramedRead<ReadHalf<Io>, frame::Codec>,
    // Outbound activity can cancel recv_one. Only a complete inbound frame
    // (including a keepalive or ping) proves this connection is alive.
    last_frame: Instant,
    probe: Option<Instant>,
    // Peer data arrived and recv_one has not yet sent its one follow-up ping.
    // Only RecvPacket sets this, so control frames cannot keep probes going.
    data_unchecked: bool,
}

/// Single-region DERP client.
pub struct Client<Io> {
    read_conn: Mutex<Reader<Io>>,
    write_conn: Mutex<FramedWrite<WriteHalf<Io>, frame::Codec>>,
}

/// Establish and upgrade a http connection to the derp region.
#[tracing::instrument(skip_all, err)]
pub async fn connect<'c>(
    region: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<Option<DefaultIo>, Error> {
    let Some((conn, _, addr)) = crate::dial::dial_region_tls(region)
        .await
        .map_err(io::Error::other)?
    else {
        return Ok(None);
    };

    let url = Url::parse(&format!("https://{addr}/derp"))?;

    let client = ts_http_util::http1::connect(conn).await?;

    let resp = client
        .send(ts_http_util::make_upgrade_req(&url, "DERP", None)?)
        .await?;

    let upgraded = ts_http_util::do_upgrade(resp)
        .await
        .map_err(tokio::io::Error::other)
        .map_err(Error::from)?;

    Ok(Some(upgraded))
}

impl<Io> Client<Io>
where
    Io: AsyncRead + AsyncWrite,
{
    /// Perform a derp handshake over the given transport and return a [`Client`].
    #[tracing::instrument(skip_all)]
    pub async fn handshake(conn: Io, node_keypair: &NodeKeyPair) -> Result<Self, Error> {
        let (read_conn, write_conn) = tokio::io::split(conn);

        let mut fw = FramedWrite::new(write_conn, frame::Codec);
        let mut fr = FramedRead::new(read_conn, frame::Codec);

        let frame = fr.next().await.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream ended before server key",
            )
        })??;
        let (sk, _rest) = frame
            .get()
            .as_type::<ServerKey>()
            .ok_or_else(|| std::io::Error::other("initial message was not serverkey"))?;

        sk.validate()?;

        tracing::trace!(
            server_public_key = %sk.key,
            "derp server public key"
        );

        let (client_info, encrypted) = make_clientinfo(node_keypair, &sk.key)?;
        tracing::trace!(?client_info);

        fw.send((
            RawFrame::from_body(&client_info, encrypted.len())?,
            encrypted.as_ref(),
        ))
        .await?;

        tracing::trace!("sent client info");

        let frame = fr.next().await.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "stream ended before server info",
            )
        })??;
        let (si, payload) = frame
            .get()
            .as_type::<ServerInfo>()
            .ok_or_else(|| std::io::Error::other("frame was not serverinfo"))?;

        tracing::trace!(server_info = ?si, "got server info");

        let info = decrypt_server_info(node_keypair, sk, si, payload)?;
        tracing::trace!(server_info = ?info);

        Ok(Self {
            read_conn: Mutex::new(Reader {
                frames: fr,
                last_frame: Instant::now(),
                probe: None,
                data_unchecked: false,
            }),
            write_conn: Mutex::new(fw),
        })
    }

    /// Send a message to a nodekey on the derp server.
    pub async fn send_one(&self, node_key: NodePublicKey, msg: &[u8]) -> Result<(), Error> {
        // Only probe on demand. An idle home relay uses the normal keepalive
        // deadline, while a busy one need not wait for two missed keepalives.
        let quiet_since = self
            .read_conn
            .try_lock()
            .ok()
            .filter(|r| r.probe.is_none() && r.last_frame.elapsed() >= PROBE_AFTER)
            .map(|r| r.last_frame);
        if let Some(last_frame) = quiet_since {
            self.send_frame(&Ping { payload: [0; 8] }).await?;
            // Start the timeout only once the ping is out, since a slow write can
            // outlast it. A frame read meanwhile already proved the relay alive,
            // and may have been the pong, so then there is nothing to wait for.
            if let Ok(mut r) = self.read_conn.try_lock()
                && r.probe.is_none()
                && r.last_frame == last_frame
            {
                r.probe = Some(Instant::now());
            }
        }
        self.send_frame_with_extra(&frame::SendPacket { dest: node_key }, msg)
            .await
    }

    /// Send a frame to the derp server.
    pub async fn send_frame(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
    ) -> Result<(), Error> {
        self.send_frame_with_extra(frame, &[]).await
    }

    /// Send a frame to the derp server with the specified additional payload.
    pub async fn send_frame_with_extra(
        &self,
        frame: &(impl frame::Body + zerocopy::IntoBytes + zerocopy::Immutable + Send),
        additional_payload: &[u8],
    ) -> Result<(), Error> {
        let raw = RawFrame::from_body(frame, additional_payload.len())?;

        timeout(WRITE_TIMEOUT, async {
            self.write_conn
                .lock()
                .await
                .send((raw, additional_payload))
                .await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP write stalled"))??;

        Ok(())
    }

    /// Waits for a single data packet from a peer to arrive via this DERP server and returns it.
    /// DERP control messages (KeepAlive, Ping, etc) are handled inline and are not returned.
    pub async fn recv_one(&self) -> Result<(NodePublicKey, PacketMut), Error> {
        // DERP exchanges control messages (KeepAlives, Pings, etc) in-band with data messages
        // (SendPacket, RecvPacket, etc). The caller only cares about the payloads of data
        // messages, so we recv_one_raw() in a loop to handle any control messages while waiting
        // for data messages.

        loop {
            let frame = {
                let mut r = self.read_conn.lock().await;
                let deadline = match r.probe {
                    Some(start) => start + PROBE_TIMEOUT,
                    None => r.last_frame + READ_TIMEOUT,
                };
                let check_data = r.data_unchecked && r.probe.is_none();
                let probe_at = r.last_frame + DATA_PROBE_AFTER;
                let next = tokio::select! {
                    biased;
                    next = timeout_at(deadline, r.frames.next()) => next,
                    // Keep reading while the ping is written, so a slow write
                    // cannot hold up inbound data. The state changes only once
                    // the ping is out: if this is cancelled first, the next
                    // recv_one or send_one probes instead.
                    sent = async {
                        sleep_until(probe_at).await;
                        self.send_frame(&Ping { payload: [0; 8] }).await
                    }, if check_data => {
                        sent?;
                        r.probe = Some(Instant::now());
                        r.data_unchecked = false;
                        continue;
                    }
                };
                let frame = next
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP read stalled"))?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "derp stream ended")
                    })??;
                r.last_frame = Instant::now();
                r.probe = None;
                r.data_unchecked |= frame.get().header.typ == FrameType::RecvPacket;
                frame
            };
            let frame = frame.get();

            match frame.header.typ {
                // TODO (dylan): handle other control message types
                // TODO (dylan): handle other data message types (ForwardPacket, etc)
                #[allow(deprecated)]
                FrameType::KeepAlive => {
                    tracing::trace!("received KeepAlive frame");
                }
                FrameType::Pong => {
                    tracing::trace!("DERP liveness confirmed");
                }
                FrameType::Ping => {
                    let Some((&ping, _)) = frame.as_type::<Ping>() else {
                        tracing::warn!("ping frame was not ping");
                        continue;
                    };

                    tracing::trace!(payload = ?ping.payload, "ping");

                    let pong: frame::Pong = ping.into();
                    self.send_frame(&pong).await?;

                    tracing::trace!(payload = ?pong.payload, "pong");
                }
                FrameType::PeerGone => {
                    let (gone, _rest) = frame.as_type::<PeerGone>().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid DERP frame")
                    })?;

                    tracing::debug!(
                        peer = %gone.key,
                        reason = %gone.reason()?,
                        "peer gone from derp server"
                    );
                }
                FrameType::RecvPacket => {
                    let (recv, payload) =
                        frame.as_type::<frame::RecvPacket>().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid DERP frame")
                        })?;

                    return Ok((recv.src, payload.into()));
                }
                t => {
                    return Err(Error::UnexpectedRecvFrameType(t));
                }
            }
        }
    }
}

impl Client<DefaultIo> {
    /// Connect to and handshake with the derp server with the given URL over HTTP.
    pub async fn connect<'c>(
        region: impl IntoIterator<Item = &'c ServerConnInfo>,
        node_keypair: &NodeKeyPair,
    ) -> Result<Self, Error> {
        // A server that accepts TCP but never completes the upgrade must not
        // consume the entire region's connection budget on every retry.
        let mut error =
            io::Error::new(io::ErrorKind::NotConnected, "no DERP server available").into();
        for server in region {
            let attempt = async {
                let Some(conn) = connect([server]).await? else {
                    return Ok(None);
                };
                Client::handshake(conn, node_keypair).await.map(Some)
            };
            match timeout(Duration::from_secs(5), attempt).await {
                Ok(Ok(Some(client))) => return Ok(client),
                Ok(Ok(None)) => continue,
                Ok(Err(e)) => error = e,
                Err(_) => {
                    error = io::Error::new(io::ErrorKind::TimedOut, "DERP dial stalled").into()
                }
            }
        }
        Err(error)
    }
}

impl<Io> fmt::Debug for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl<Io> fmt::Display for Client<Io> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Client").finish()
    }
}

fn make_clientinfo(
    node_keypair: &NodeKeyPair,
    server_key: &ts_keys::DerpServerPublicKey,
) -> Result<(ClientInfo, Vec<u8>), Error> {
    let cbox = crypto_box::SalsaBox::new(
        &server_key.to_crypto_box(),
        &node_keypair.private.to_crypto_box(),
    );
    let nonce = crypto_box::SalsaBox::generate_nonce(&mut OsRng);

    let json = serde_json::to_vec(&frame::ClientInfoPayload {
        can_ack_pings: false,
        is_prober: false,
        mesh_key: "none".to_string(),
        version: 2,
    })?;
    let encrypted = cbox
        .encrypt(&nonce, &json[..])
        .map_err(|_| frame::Error::EncryptionFailed)?;

    Ok((
        ClientInfo {
            key: node_keypair.public,
            nonce: nonce.into(),
        },
        encrypted,
    ))
}

fn decrypt_server_info(
    node_keypair: &NodeKeyPair,
    sk: &ServerKey,
    server_info: &ServerInfo,
    payload: &[u8],
) -> Result<frame::ServerInfoPayload, Error> {
    let mut payload = PacketMut::from(payload);

    let mut cbox = crypto_box::SalsaBox::new(
        &sk.key.to_crypto_box(),
        &node_keypair.private.to_crypto_box(),
    );
    cbox.decrypt_in_place(&server_info.nonce.into(), &[], &mut payload)
        .map_err(|e| frame::Error::DecryptionFailed(format!("err: {e}")))?;

    let sip = serde_json::from_slice::<frame::ServerInfoPayload>(payload.as_ref())?;
    if sip.version() != frame::PROTOCOL_VERSION {
        return Err(Error::UnsupportedProtocolVersion(
            sip.version(),
            frame::PROTOCOL_VERSION,
        ));
    }

    Ok(sip)
}

impl<Io> UnderlayTransport for Client<Io>
where
    Io: AsyncRead + AsyncWrite + Send,
{
    type Error = Error;

    async fn send(&self, packet_batch: impl BatchSendIter) -> Result<(), Self::Error> {
        for (ep, pkt) in packet_batch.batch_iter() {
            let Some(key) = ep.as_derp() else {
                tracing::warn!(?ep, "derp transport got wrong endpoint info type");
                continue;
            };

            for pkt in pkt {
                self.send_one(key, pkt.as_ref()).await?;
            }
        }

        Ok(())
    }

    async fn recv(&self) -> impl BatchRecvIter<Error = Self::Error> {
        [self
            .recv_one()
            .await
            .map(|(k, pkt)| (DynEndpoint::derp(k), [pkt]))]
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    fn test_client(io: DuplexStream) -> Client<DuplexStream> {
        let (reader, writer) = tokio::io::split(io);
        Client {
            read_conn: Mutex::new(Reader {
                frames: FramedRead::new(reader, frame::Codec),
                last_frame: Instant::now(),
                probe: None,
                data_unchecked: false,
            }),
            write_conn: Mutex::new(FramedWrite::new(writer, frame::Codec)),
        }
    }

    async fn send_data(server: &Client<DuplexStream>) -> Result<(), Error> {
        let src = NodeKeyPair::random().public;
        server
            .send_frame_with_extra(&frame::RecvPacket { src }, b"data")
            .await
    }

    /// Close `client` and list every frame it sent that `server` has not read.
    async fn sent_frames(
        client: Client<DuplexStream>,
        server: &Client<DuplexStream>,
    ) -> Result<Vec<FrameType>, Error> {
        drop(client);
        let mut reader = server.read_conn.lock().await;
        let mut types = Vec::new();
        while let Some(frame) = reader.frames.next().await {
            types.push(frame?.get().header.typ);
        }
        Ok(types)
    }

    #[tokio::test(start_paused = true)]
    async fn a_passive_receiver_detects_a_dead_relay_despite_cancelled_reads() -> Result<(), Error>
    {
        let (io, remote) = duplex(4096);
        let client = test_client(io);
        let server = test_client(remote);
        send_data(&server).await?;
        client.recv_one().await?;

        let start = Instant::now();
        let result = loop {
            // Cancel reads both before and after the ping goes out.
            if let Ok(result) = timeout(Duration::from_millis(700), client.recv_one()).await {
                break result;
            }
        };
        assert!(matches!(result,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), DATA_PROBE_AFTER + PROBE_TIMEOUT);
        // Leave room for the longest quick-reconnect delay, even if the peer
        // sent its SYN immediately after the last delivered packet.
        assert!(start.elapsed() + Duration::from_millis(300) < Duration::from_secs(7));
        assert_eq!(sent_frames(client, &server).await?, [FrameType::Ping]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_concurrent_send_neither_blocks_nor_postpones_the_data_probe() -> Result<(), Error> {
        let (io, remote) = duplex(4096);
        let client = test_client(io);
        let server = test_client(remote);
        send_data(&server).await?;
        client.recv_one().await?;

        let start = Instant::now();
        let (received, sent) = tokio::join!(client.recv_one(), async {
            tokio::time::sleep(DATA_PROBE_AFTER / 2).await;
            client.send_one(NodeKeyPair::random().public, b"data").await
        });
        sent?;
        assert!(matches!(received,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), DATA_PROBE_AFTER + PROBE_TIMEOUT);
        assert_eq!(
            sent_frames(client, &server).await?,
            [FrameType::SendPacket, FrameType::Ping]
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    #[allow(deprecated)]
    async fn an_answered_data_probe_returns_to_the_idle_deadline() -> Result<(), Error> {
        let (io, remote) = duplex(4096);
        let client = test_client(io);
        let server = test_client(remote);
        send_data(&server).await?;
        client.recv_one().await?;

        let answer_after = DATA_PROBE_AFTER + PROBE_TIMEOUT / 2;
        assert!(timeout(answer_after, client.recv_one()).await.is_err());
        server.send_frame(&frame::Pong { payload: [0; 8] }).await?;
        assert!(timeout(READ_TIMEOUT / 2, client.recv_one()).await.is_err());

        server.send_frame(&frame::KeepAlive).await?;
        let start = Instant::now();
        assert!(matches!(client.recv_one().await,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), READ_TIMEOUT);
        assert_eq!(sent_frames(client, &server).await?, [FrameType::Ping]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    #[allow(deprecated)]
    async fn a_connection_without_data_sends_no_probes() -> Result<(), Error> {
        let (io, remote) = duplex(4096);
        let client = test_client(io);
        let server = test_client(remote);
        for _ in 0..3 {
            server.send_frame(&frame::KeepAlive).await?;
            server.send_frame(&frame::Pong { payload: [0; 8] }).await?;
            assert!(timeout(READ_TIMEOUT / 2, client.recv_one()).await.is_err());
        }
        assert!(sent_frames(client, &server).await?.is_empty());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_data_probe_keeps_reading_and_expires() -> Result<(), Error> {
        // Too small for a ping, which stalls because the server never reads.
        let (io, remote) = duplex(8);
        let client = test_client(io);
        let server = test_client(remote);
        let (sent, received) = tokio::join!(send_data(&server), client.recv_one());
        sent?;
        received?;

        let start = Instant::now();
        let data_at = DATA_PROBE_AFTER + PROBE_TIMEOUT / 2;
        let (sent, received) = tokio::join!(
            async {
                tokio::time::sleep(data_at).await;
                send_data(&server).await
            },
            client.recv_one()
        );
        sent?;
        received?;
        assert_eq!(start.elapsed(), data_at);

        let start = Instant::now();
        assert!(matches!(client.recv_one().await,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), DATA_PROBE_AFTER + WRITE_TIMEOUT);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_reads_and_partial_frames_do_not_extend_liveness() -> Result<(), Error> {
        let (io, mut remote) = duplex(256);
        let client = test_client(io);
        let start = Instant::now();
        // One byte of the frame header, then only outgoing traffic.
        remote.write_all(&[0x06]).await?;
        for _ in 0..3 {
            assert!(timeout(READ_TIMEOUT / 4, client.recv_one()).await.is_err());
        }
        assert!(matches!(client.recv_one().await,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), READ_TIMEOUT);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    #[allow(deprecated)]
    async fn keepalive_resets_deadline_without_delivering_a_packet() -> Result<(), Error> {
        let (io, remote) = duplex(256);
        let client = test_client(io);
        let server = test_client(remote);
        let start = Instant::now();
        for _ in 0..4 {
            server.send_frame(&frame::KeepAlive).await?;
            assert!(timeout(READ_TIMEOUT / 2, client.recv_one()).await.is_err());
        }
        let src = NodeKeyPair::random().public;
        server
            .send_frame_with_extra(&frame::RecvPacket { src }, b"hello")
            .await?;
        let (_, payload) = client.recv_one().await?;
        assert_eq!(payload.as_ref(), b"hello");
        assert!(start.elapsed() >= READ_TIMEOUT * 2);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn outbound_traffic_probes_a_quiet_relay_without_refreshing_the_deadline()
    -> Result<(), Error> {
        let (io, remote) = duplex(4096);
        let client = test_client(io);
        let server = test_client(remote);
        let key = NodeKeyPair::random().public;

        tokio::time::sleep(PROBE_AFTER).await;
        client.send_one(key, b"one").await?;
        server.send_frame(&frame::Pong { payload: [0; 8] }).await?;
        assert!(timeout(PROBE_TIMEOUT * 2, client.recv_one()).await.is_err());

        let start = Instant::now();
        client.send_one(key, b"two").await?;
        tokio::time::sleep(PROBE_TIMEOUT / 2).await;
        client.send_one(key, b"three").await?;
        assert!(matches!(client.recv_one().await,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(start.elapsed(), PROBE_TIMEOUT);
        Ok(())
    }

    /// Read the ping and data packet of one `send_one`, letting its writes finish.
    async fn read_ping_and_data(server: &Client<DuplexStream>) -> Result<(), Error> {
        let mut reader = server.read_conn.lock().await;
        for expected in [FrameType::Ping, FrameType::SendPacket] {
            let frame = reader.frames.next().await.transpose()?;
            assert_eq!(frame.map(|f| f.get().header.typ), Some(expected));
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_ping_write_does_not_use_up_the_probe_timeout() -> Result<(), Error> {
        // Too small for a ping, so the write lasts until the server reads.
        let (io, remote) = duplex(8);
        let client = test_client(io);
        let server = test_client(remote);
        tokio::time::sleep(PROBE_AFTER).await;

        let start = Instant::now();
        let write_time = PROBE_TIMEOUT + Duration::from_secs(1);
        let round_trip = Duration::from_millis(100);
        tokio::try_join!(
            async {
                // Like the runtime's select loop, read only after sending.
                client
                    .send_one(NodeKeyPair::random().public, b"data")
                    .await?;
                assert_eq!(start.elapsed(), write_time);
                client.recv_one().await
            },
            async {
                tokio::time::sleep(write_time).await;
                read_ping_and_data(&server).await?;
                tokio::time::sleep(round_trip).await;
                server.send_frame(&frame::Pong { payload: [0; 8] }).await?;
                send_data(&server).await
            }
        )?;
        assert_eq!(start.elapsed(), write_time + round_trip);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_read_during_a_slow_ping_write_leaves_no_probe() -> Result<(), Error> {
        let (io, remote) = duplex(8);
        let client = test_client(io);
        let server = test_client(remote);
        tokio::time::sleep(PROBE_AFTER).await;

        tokio::try_join!(
            client.send_one(NodeKeyPair::random().public, b"data"),
            async {
                tokio::time::sleep(PROBE_TIMEOUT / 2).await;
                tokio::try_join!(send_data(&server), client.recv_one())?;
                read_ping_and_data(&server).await
            }
        )?;
        assert!(client.read_conn.lock().await.probe.is_none());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_request_detects_a_dead_relay_before_the_seven_second_retry() -> Result<(), Error>
    {
        let (io, _remote) = duplex(4096);
        let client = test_client(io);
        let key = NodeKeyPair::random().public;
        let start = Instant::now();
        for seconds in [0, 1, 3] {
            tokio::time::sleep_until(start + Duration::from_secs(seconds)).await;
            client.send_one(key, b"request").await?;
        }
        assert!(matches!(client.recv_one().await,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut));
        assert!(start.elapsed() < Duration::from_secs(7));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_write_expires() {
        let (io, _remote) = duplex(1);
        let client = test_client(io);
        let start = Instant::now();
        assert!(
            matches!(client.send_one(NodeKeyPair::random().public, &[0; 128]).await,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), WRITE_TIMEOUT);
    }

    #[tokio::test]
    async fn empty_region_is_a_connection_error() {
        assert!(
            matches!(DefaultClient::connect(&[], &NodeKeyPair::random()).await,
            Err(Error::IoFailure(e)) if e.kind() == io::ErrorKind::NotConnected)
        );
    }
}
