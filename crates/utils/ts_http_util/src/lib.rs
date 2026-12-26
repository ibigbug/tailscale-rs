#![doc = include_str!("../README.md")]

use std::{io, net::SocketAddr, time::Duration};

use bytes::Bytes;
use http::header::{CONNECTION, UPGRADE};
pub use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header::HOST,
};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use tokio::net::TcpStream;

mod client;
mod error;
pub mod http1;
pub mod http2;

pub use client::{Client, ClientExt};
pub use error::Error;
pub use http1::Http1;
pub use http2::Http2;
pub use hyper::upgrade::on as upgrade;
pub use sealed::ResponseExt;

/// The body of an HTTP [`Request`] or [`Response`] that's always empty; i.e., the body will always
/// be zero bytes in length.
pub type EmptyBody = Empty<Bytes>;

/// The body of an HTTP [`Request`] or [`Response`] that may contain one or more bytes; i.e., a body
/// may be present.
pub type BytesBody = Full<Bytes>;

/// A connection that has been upgraded from HTTP/1.1 to a different protocol, such as HTTP/2 or
/// DERP, via HTTP/1.1's upgrade mechanism.protocol upgrade
pub type Upgraded = hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>;

/// Upgrade a [`Response`] from HTTP/1.1 to the requested protocol.
pub async fn do_upgrade(resp: Response<Incoming>) -> hyper::Result<Upgraded> {
    let upgraded = hyper::upgrade::on(resp).await?;
    Ok(hyper_util::rt::TokioIo::new(upgraded))
}

mod sealed {
    use futures::TryStreamExt;
    use http_body_util::BodyExt;
    use tokio::io::AsyncRead;
    use tokio_util::io::StreamReader;

    use crate::Error;

    /// Helper methods for [`http::Response`].
    pub trait ResponseExt {
        /// Collect the response body into a [`bytes::Bytes`].
        fn collect_bytes(self) -> impl Future<Output = Result<bytes::Bytes, Error>> + Send;
        /// Convert the response body into an [`AsyncRead`].
        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static;
    }

    impl<B> ResponseExt for http::Response<B>
    where
        B: hyper::body::Body + Send + Unpin + 'static,
        B::Data: Send + 'static,
        B::Error: core::error::Error + Send + Sync + 'static,
    {
        async fn collect_bytes(self) -> Result<bytes::Bytes, Error> {
            let buf = self
                .into_body()
                .collect()
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "collecting response body");
                    Error::Io
                })?
                .to_bytes();

            Ok(buf)
        }

        fn into_read(self) -> impl AsyncRead + Send + Unpin + 'static {
            StreamReader::new(
                self.into_body()
                    .into_data_stream()
                    .map_err(tokio::io::Error::other),
            )
        }
    }
}

/// Create a [`Request`] to upgrade from HTTP/1.1 to the given `protocol`, which can be sent to the
/// server via an [`Http1`] client to start the [HTTP/1.1 protocol upgrade] process.
///
/// Some protocols, such as TS2021, require additional headers in the initial request to
/// successfully upgrade; these can be provided via `extra_headers`.
///
/// [HTTP/1.1 protocol upgrade]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Protocol_upgrade_mechanism
pub fn make_upgrade_req(
    u: &url::Url,
    protocol: &str,
    extra_headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>,
) -> Result<Request<EmptyBody>, Error> {
    // Use POST for the upgrade request. Some server implementations accept both
    // GET and POST, but others (e.g. Go's testcontrol) only accept POST. POST
    // is what Go's controlhttp client sends, so use it for widest compatibility.
    let mut req = Request::post(u.as_str())
        .header(HOST, u.host_str().ok_or(Error::InvalidInput)?)
        .header(UPGRADE, protocol)
        .header(CONNECTION, "Upgrade")
        .body(EmptyBody::new())
        .map_err(|e| {
            tracing::error!(error = %e, "creating upgrade request");
            Error::InvalidInput
        })?;

    req.headers_mut().extend(extra_headers);

    Ok(req)
}

/// Produce a `Host` header for the given URL.
///
/// Returns `None` if `u.host_str()` is `None` or includes non-ascii-printable characters.
pub fn host_header(u: &url::Url) -> Option<(HeaderName, HeaderValue)> {
    Some((HOST, HeaderValue::from_str(u.host_str()?).ok()?))
}

/// Connect without allowing a single unreachable DNS answer to exhaust
/// the entire control or relay connection budget.
pub async fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let addresses = tokio::net::lookup_host((host, port)).await?.collect();
    try_addresses(addresses, TcpStream::connect).await
}

async fn try_addresses<T>(
    mut addresses: Vec<SocketAddr>,
    dial: impl AsyncFn(SocketAddr) -> io::Result<T>,
) -> io::Result<T> {
    use futures::{StreamExt, stream::FuturesUnordered};
    use tokio::time::timeout;
    let Some(first) = addresses.first() else {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    };
    // Keep the system's first choice but give the other family the next
    // chance before trying more addresses from the first family.
    if let Some(index) = addresses
        .iter()
        .position(|addr| addr.is_ipv4() != first.is_ipv4())
    {
        addresses[1..=index].rotate_right(1);
    }

    let mut pending = FuturesUnordered::new();
    let mut last_error = io::Error::from(io::ErrorKind::AddrNotAvailable);
    let mut addresses = addresses.into_iter().peekable();
    loop {
        if let Some(addr) = addresses.next() {
            pending.push(timeout(Duration::from_secs(5), dial(addr)));
        }
        let next = if addresses.peek().is_some() {
            match timeout(Duration::from_millis(250), pending.next()).await {
                Ok(result) => result,
                Err(_) => continue,
            }
        } else {
            pending.next().await
        };
        match next {
            Some(Ok(Ok(stream))) => return Ok(stream),
            Some(Ok(Err(error))) => last_error = error,
            Some(Err(_)) => last_error = io::ErrorKind::TimedOut.into(),
            None => return Err(last_error),
        }
    }
}

async fn dial_tcp(url: &url::Url) -> Result<TcpStream, Error> {
    let conn = connect_tcp(
        url.host_str().ok_or(Error::InvalidInput)?,
        url.port_or_known_default()
            .ok_or(Error::InvalidInput)
            .inspect_err(|_err| tracing::error!("unknown url port"))?,
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, %url, "dialing tcp");
        Error::Io
    })?;

    Ok(conn)
}

async fn dial_tls(
    url: &url::Url,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> Result<ts_tls_util::TlsStream<TcpStream>, Error> {
    let server_name = ts_tls_util::server_name(url)
        .ok_or_else(|| {
            tracing::error!(%url, "parsing server name");
            Error::InvalidInput
        })?
        .to_owned();

    let conn = dial_tcp(url).await?;

    ts_tls_util::connect_alpn(server_name, conn, alpn)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "dialing tls connection");

            Error::Io
        })
}

#[cfg(test)]
mod dial_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_silent_first_family_cannot_starve_the_other() -> io::Result<()> {
        let start = tokio::time::Instant::now();
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 443));
        let v4 = SocketAddr::from(([127, 0, 0, 1], 443));
        for (slow, live) in [(v6, v4), (v4, v6)] {
            let winner = try_addresses(vec![slow, slow, live], async move |addr| {
                if addr == slow {
                    std::future::pending::<()>().await
                }
                Ok(addr)
            })
            .await?;
            assert_eq!(winner, live);
        }
        assert_eq!(start.elapsed(), Duration::from_millis(500));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_failure_starts_the_next_attempt_without_delay() -> io::Result<()> {
        let start = tokio::time::Instant::now();
        let first = SocketAddr::from(([127, 0, 0, 1], 443));
        let next = SocketAddr::from(([127, 0, 0, 2], 443));
        assert_eq!(
            try_addresses(vec![first, next], async move |addr| {
                if addr == first {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                Ok(addr)
            })
            .await?,
            next
        );
        assert!(start.elapsed().is_zero());
        Ok(())
    }

    #[tokio::test]
    async fn ipv6_url_dials_tcp_and_keeps_host_header_brackets() -> io::Result<()> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let url = url::Url::parse(&format!("http://{addr}/")).unwrap();

        let conn = dial_tcp(&url).await.unwrap();
        assert_eq!(conn.peer_addr()?, addr);

        assert_eq!(host_header(&url).unwrap().1, "[::1]");
        let req = make_upgrade_req(&url, "test", None).unwrap();
        assert_eq!(req.headers()[HOST], "[::1]");
        Ok(())
    }
}
