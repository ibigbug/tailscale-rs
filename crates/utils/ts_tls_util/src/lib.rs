#![doc = include_str!("../README.md")]

use std::sync::{Arc, LazyLock};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore},
};
pub use tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName};
use url::Url;

#[cfg(feature = "insecure")]
mod insecure;

#[cfg(feature = "insecure")]
pub use insecure::connect_insecure;

static ROOT_CERT_STORE: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    })
});

/// Establishes a TLS stream with a server over an existing connection.
///
/// See module-level documentation for information on root certificates.
pub async fn connect<Io>(server_name: ServerName<'_>, io: Io) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn::<Io>(server_name, io, []).await
}

/// Establishes a TLS stream with a server over an existing connection, with an optional set of
/// ALPN protocols to negotiate.
///
/// See module-level documentation for information on root certificates.
pub async fn connect_alpn<Io>(
    server_name: ServerName<'_>,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    // TODO(npry): custom tls cert verifier to support commonname overrides and self-signed certs
    let mut rustls_config = ClientConfig::builder()
        .with_root_certificates(ROOT_CERT_STORE.clone())
        .with_no_client_auth();

    rustls_config
        .alpn_protocols
        .extend(alpn.into_iter().map(|x| x.to_owned()));

    let connector = TlsConnector::from(Arc::new(rustls_config));

    let stream = connector.connect(server_name.to_owned(), io).await?;

    Ok(stream)
}

/// If possible, converts the host portion of the given [`Url`] to a [`ServerName`] for establishing
/// TLS streams.
pub fn server_name(url: &Url) -> Option<ServerName<'_>> {
    let host = url.host_str()?;
    // URLs bracket IPv6 literals, but `ServerName` only parses the bare address.
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    ServerName::try_from(host).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_name_accepts_bracketed_ipv6_url() {
        let url = Url::parse("https://[fd00::2]:38591/").unwrap();
        assert_eq!(url.host_str(), Some("[fd00::2]"));
        assert!(ServerName::try_from("[fd00::2]").is_err());

        let name = server_name(&url).expect("IPv6 URL host is a valid server name");
        assert!(matches!(name, ServerName::IpAddress(_)));
        assert_eq!(name, ServerName::try_from("fd00::2").unwrap());
    }

    #[test]
    fn server_name_preserves_ipv4_and_domain() {
        let url = Url::parse("https://127.0.0.1:38591/").unwrap();
        let name = server_name(&url).unwrap();
        assert!(matches!(name, ServerName::IpAddress(_)));
        assert_eq!(name, ServerName::try_from("127.0.0.1").unwrap());

        let url = Url::parse("https://control.example.com:38591/").unwrap();
        let name = server_name(&url).unwrap();
        assert!(matches!(name, ServerName::DnsName(_)));
        assert_eq!(name, ServerName::try_from("control.example.com").unwrap());
    }
}
