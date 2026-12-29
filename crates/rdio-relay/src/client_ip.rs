//! Works out which address a request came from.

use std::{
    convert::Infallible,
    future::{ready, Future},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{request::Parts, HeaderMap},
};

const FORWARDED_FOR: &str = "x-forwarded-for";

/// Where to read the client's address from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientIpSource {
    /// Clients connect directly, so the socket address is theirs. `X-Forwarded-For` is ignored
    /// because any client could forge it.
    #[default]
    Socket,
    /// Every request arrives through one trusted proxy, which appends the client's address to
    /// `X-Forwarded-For`. Only that last entry is trustworthy.
    TrustedProxy,
}

/// The address of the client making the request.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ClientIp(pub(crate) IpAddr);

impl<S: Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let forwarded = match parts.extensions.get::<ClientIpSource>() {
            Some(ClientIpSource::TrustedProxy) => last_forwarded_ip(&parts.headers),
            Some(ClientIpSource::Socket) | None => None,
        };
        let ip = forwarded.or_else(|| {
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip())
        });
        // Clients with no known address share one identity, so they are limited together.
        ready(Ok(Self(ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))))
    }
}

fn last_forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get_all(FORWARDED_FOR)
        .iter()
        .next_back()?
        .to_str()
        .ok()?
        .rsplit(',')
        .next()?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::http::Request;

    use super::*;

    const SOCKET: &str = "10.0.0.1:4000";

    async fn resolve(source: ClientIpSource, forwarded: &[&str]) -> String {
        let mut request = Request::builder()
            .extension(source)
            .extension(ConnectInfo(SOCKET.parse::<SocketAddr>().unwrap()));
        for value in forwarded {
            request = request.header(FORWARDED_FOR, *value);
        }
        let (mut parts, ()) = request.body(()).unwrap().into_parts();
        let ClientIp(ip) = ClientIp::from_request_parts(&mut parts, &()).await.unwrap();
        ip.to_string()
    }

    #[tokio::test]
    async fn direct_connections_ignore_the_forwarded_header() {
        assert_eq!(
            resolve(ClientIpSource::Socket, &["192.0.2.9"]).await,
            "10.0.0.1"
        );
    }

    #[tokio::test]
    async fn proxied_connections_use_only_the_last_entry() {
        let source = ClientIpSource::TrustedProxy;
        assert_eq!(
            resolve(source, &["203.0.113.5, 192.0.2.9"]).await,
            "192.0.2.9"
        );
        assert_eq!(
            resolve(source, &["203.0.113.5", "192.0.2.9"]).await,
            "192.0.2.9"
        );
    }

    #[tokio::test]
    async fn unusable_forwarded_header_falls_back_to_the_socket() {
        let source = ClientIpSource::TrustedProxy;
        assert_eq!(resolve(source, &[]).await, "10.0.0.1");
        assert_eq!(resolve(source, &["192.0.2.9, nonsense"]).await, "10.0.0.1");
    }
}
