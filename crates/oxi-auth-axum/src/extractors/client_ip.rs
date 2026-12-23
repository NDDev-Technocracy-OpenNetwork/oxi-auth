//! Peer address and trusted client IP.

use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Once;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;

use super::UNKNOWN_PEER_BUCKET;
use crate::state::TrustedProxyNet;

/// Said once: the whole server is started this way, not a single request.
static ADDRESS_MISSING: Once = Once::new();

/// Panic-free optional peer socket address extractor.
///
/// Manual `Debug` redacts the socket address so client IPs never enter technical logs.
#[derive(Clone, Copy)]
pub struct OptionalPeerAddr(pub Option<SocketAddr>);

impl fmt::Debug for OptionalPeerAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OptionalPeerAddr")
            .field(&self.0.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl<S> FromRequestParts<S> for OptionalPeerAddr
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::of(parts))
    }
}

impl OptionalPeerAddr {
    pub(crate) fn of(parts: &Parts) -> Self {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| *addr);
        if addr.is_none() {
            ADDRESS_MISSING.call_once(|| {
                tracing::warn!(
                    name: "client_address_missing",
                    target: "oxi_auth.lifecycle",
                    error_category = "config",
                    "requests come without the address of the client, so everybody shares one \
                     count of attempts; serve with into_make_service_with_connect_info"
                );
            });
        }
        Self(addr)
    }
}

/// Network of the client for counting requests, never written to technical logs: the address itself
/// for IPv4 and its /64 for IPv6, because one subscriber owns all addresses of a /64.
///
/// When a trusted proxy omits or corrupts forwarding headers, falls back to the proxy's own peer
/// address for rate-limit bucket isolation so distinct internal proxies do not collapse into one
/// global bucket. Trusted-place checks NEVER use this function; they call
/// `resolve_client_address`, which stays strictly fail-closed (`None`).
pub fn resolve_client_ip(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[TrustedProxyNet],
) -> String {
    let address = resolve_client_address(peer, headers, trusted_proxies)
        .or_else(|| peer.map(|addr| addr.ip().to_canonical()));
    match address {
        None => UNKNOWN_PEER_BUCKET.to_owned(),
        Some(IpAddr::V4(address)) => address.to_string(),
        Some(IpAddr::V6(address)) => {
            let network = u128::from(address) & (u128::MAX << 64);
            format!("{}/64", Ipv6Addr::from(network))
        }
    }
}

/// Exact client IP for trusted-place checks. Fail-closed: a proxy header counts only when it comes
/// from a trusted proxy, and an unparseable or all-proxy chain resolves to `None`.
pub(crate) fn resolve_client_address(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[TrustedProxyNet],
) -> Option<IpAddr> {
    let peer_ip = peer?.ip().to_canonical();
    if !is_trusted_proxy(&peer_ip, trusted_proxies) {
        return Some(peer_ip);
    }

    let mut hops: Vec<&str> = Vec::new();
    for val in headers.get_all("x-forwarded-for") {
        // Non-UTF-8 proxy header breaks the chain (fail closed).
        let Ok(raw) = val.to_str() else {
            return None;
        };
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                hops.push(trimmed);
            }
        }
    }

    if !hops.is_empty() {
        for hop in hops.into_iter().rev() {
            let Ok(parsed) = hop.parse::<IpAddr>() else {
                return None;
            };
            let canonical = parsed.to_canonical();
            if !is_trusted_proxy(&canonical, trusted_proxies) {
                return Some(canonical);
            }
        }
        return None;
    }

    // Ignore X-Real-IP even from a trusted proxy without X-Forwarded-For, and stay fail-closed
    // (`None`) for TrustedPlaces (rate-limiting in `resolve_client_ip` falls back to peer IP).
    None
}

fn is_trusted_proxy(ip: &IpAddr, trusted_proxies: &[TrustedProxyNet]) -> bool {
    trusted_proxies.iter().any(|net| net.contains(ip))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn x_real_ip_is_ignored_even_from_trusted_proxy_without_xff() {
        let trusted: Vec<TrustedProxyNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let trusted_peer = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 443));
        let untrusted_peer = Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            5555,
        ));

        // Without X-Forwarded-For, X-Real-IP MUST be ignored even from a trusted proxy.
        let mut only_real_ip = HeaderMap::new();
        only_real_ip.insert("x-real-ip", HeaderValue::from_static("198.51.100.77"));
        assert_eq!(
            resolve_client_address(trusted_peer, &only_real_ip, &trusted),
            None
        );
        assert_eq!(
            resolve_client_ip(trusted_peer, &only_real_ip, &trusted),
            "10.0.0.5"
        );
        assert_eq!(
            resolve_client_ip(untrusted_peer, &only_real_ip, &trusted),
            "203.0.113.9"
        );

        // X-Forwarded-For from a trusted proxy still resolves the rightmost untrusted hop and
        // ignores any spoofed X-Real-IP alongside it.
        let mut xff_and_real_ip = HeaderMap::new();
        xff_and_real_ip.insert(
            "x-forwarded-for",
            HeaderValue::from_static("192.0.2.41, 198.51.100.88, 10.0.0.2"),
        );
        xff_and_real_ip.insert("x-real-ip", HeaderValue::from_static("198.51.100.42"));
        assert_eq!(
            resolve_client_ip(trusted_peer, &xff_and_real_ip, &trusted),
            "198.51.100.88"
        );
    }

    fn proxy(cidr: &str) -> TrustedProxyNet {
        cidr.parse().expect("valid proxy CIDR")
    }

    fn sock(ip: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(ip.parse().expect("valid ip"), 44321))
    }

    #[test]
    fn direct_client_ignores_forwarded_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        let proxies = [proxy("10.0.0.0/8")];
        let got = resolve_client_address(sock("198.51.100.4"), &headers, &proxies);
        assert_eq!(got, Some("198.51.100.4".parse().expect("ip")));
    }

    #[test]
    fn trusted_proxy_picks_rightmost_untrusted_hop_and_keeps_exact_ipv6() {
        let proxies = [proxy("10.0.0.0/8")];
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.1, 198.51.100.7, 10.0.0.2"),
        );
        assert_eq!(
            resolve_client_address(sock("10.0.0.1"), &headers, &proxies),
            Some("198.51.100.7".parse().expect("ip"))
        );

        let mut v6 = HeaderMap::new();
        v6.insert(
            "x-forwarded-for",
            HeaderValue::from_static("2001:db8:1:2:3:4:5:6, 10.0.0.2"),
        );
        assert_eq!(
            resolve_client_address(sock("10.0.0.1"), &v6, &proxies),
            Some("2001:db8:1:2:3:4:5:6".parse().expect("ipv6"))
        );
        assert_eq!(
            resolve_client_ip(sock("10.0.0.1"), &v6, &proxies),
            "2001:db8:1:2::/64"
        );
    }

    #[test]
    fn malformed_or_all_proxy_xff_fails_closed_for_trusted_places_and_isolates_proxy_buckets() {
        let proxies = [proxy("10.0.0.0/8"), proxy("fd00:1::/64")];
        for xff in [
            "not-an-ip, 10.0.0.2",
            "198.51.100.7, garbage, 10.0.0.2",
            "10.0.0.3, 10.0.0.2",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", HeaderValue::from_str(xff).expect("hdr"));
            assert_eq!(
                resolve_client_address(sock("10.0.0.1"), &headers, &proxies),
                None,
                "xff={xff}"
            );
            assert_eq!(
                resolve_client_ip(sock("10.0.0.1"), &headers, &proxies),
                "10.0.0.1",
                "xff={xff}"
            );
        }

        // Trusted proxy with neither XFF nor X-Real-IP fails closed for TrustedPlaces,
        // while keeping distinct rate-limit buckets per proxy peer instead of one global bucket.
        let empty = HeaderMap::new();
        assert_eq!(
            resolve_client_address(sock("10.0.0.1"), &empty, &proxies),
            None
        );
        assert_eq!(
            resolve_client_ip(sock("10.0.0.1"), &empty, &proxies),
            "10.0.0.1"
        );
        assert_eq!(
            resolve_client_ip(sock("10.0.0.2"), &empty, &proxies),
            "10.0.0.2"
        );
        assert_eq!(
            resolve_client_address(sock("fd00:1::9"), &empty, &proxies),
            None
        );
        assert_eq!(
            resolve_client_ip(sock("fd00:1::9"), &empty, &proxies),
            "fd00:1::/64"
        );

        // Only a missing peer socket falls back to UNKNOWN_PEER_BUCKET.
        assert_eq!(resolve_client_address(None, &empty, &proxies), None);
        assert_eq!(
            resolve_client_ip(None, &empty, &proxies),
            UNKNOWN_PEER_BUCKET
        );

        // X-Real-IP naming a trusted proxy fails closed for TrustedPlaces too.
        let mut real_proxy = HeaderMap::new();
        real_proxy.insert("x-real-ip", HeaderValue::from_static("10.0.0.9"));
        assert_eq!(
            resolve_client_address(sock("10.0.0.1"), &real_proxy, &proxies),
            None
        );
        assert_eq!(
            resolve_client_ip(sock("10.0.0.1"), &real_proxy, &proxies),
            "10.0.0.1"
        );
    }
}
