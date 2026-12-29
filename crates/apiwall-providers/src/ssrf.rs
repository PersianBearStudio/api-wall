//! Network policy for provider traffic.
//!
//! A user-supplied base URL turns a credential into an exfiltration primitive and turns API
//! Wall into an SSRF client against the local machine and the LAN. This module is the single
//! place that decides whether a URL and a resolved address are acceptable.

use crate::NetworkPolicy;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("only HTTPS is permitted for provider endpoints")]
    InsecureScheme,
    #[error("the URL contains embedded credentials")]
    UserInfo,
    #[error("IP literals are not permitted; use a hostname")]
    IpLiteral,
    #[error("the URL has a query or fragment, which is not valid in a base URL")]
    QueryOrFragment,
    #[error("the host is a reserved name")]
    ReservedHost,
    #[error("the host uses internationalised encoding, which is not permitted")]
    Punycode,
    #[error("the port {0} is not permitted")]
    Port(u16),
    #[error("the URL is malformed or too long")]
    Malformed,
    #[error("the resolved address {0} is in a blocked range")]
    BlockedAddress(IpAddr),
    #[error("the host did not resolve to any address")]
    NoAddresses,
}

/// Reserved names that must never be reachable, even with a private-network opt-in, because
/// they are cloud metadata endpoints rather than user infrastructure.
const METADATA_HOSTS: [&str; 6] = [
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "metadata",
    "169.254.169.254.nip.io",
    "metadata.azure.com",
];

/// Validate a base URL before any request is built.
pub fn validate_url(raw: &str, policy: NetworkPolicy) -> Result<Url, SsrfError> {
    if raw.len() > 2048 {
        return Err(SsrfError::Malformed);
    }
    let url = Url::parse(raw).map_err(|_| SsrfError::Malformed)?;

    match url.scheme() {
        "https" => {}
        "http" if policy.allow_insecure_http => {}
        _ => return Err(SsrfError::InsecureScheme),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SsrfError::UserInfo);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(SsrfError::QueryOrFragment);
    }

    let host = url.host().ok_or(SsrfError::Malformed)?;
    match host {
        Host::Ipv4(_) | Host::Ipv6(_) => return Err(SsrfError::IpLiteral),
        Host::Domain(name) => validate_hostname(name, policy)?,
    }

    let port = url.port_or_known_default().ok_or(SsrfError::Malformed)?;
    let port_allowed = match url.scheme() {
        "https" => port == 443 || policy.allow_private_network,
        _ => port == 80 || policy.allow_private_network,
    };
    if !port_allowed {
        return Err(SsrfError::Port(port));
    }
    Ok(url)
}

pub fn validate_hostname(name: &str, policy: NetworkPolicy) -> Result<(), SsrfError> {
    if name.is_empty() || name.len() > 253 {
        return Err(SsrfError::Malformed);
    }
    // A trailing dot is a classic allowlist bypass: "localhost." resolves to loopback.
    if name.ends_with('.') {
        return Err(SsrfError::Malformed);
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("xn--") || lower.split('.').any(|label| label.starts_with("xn--")) {
        return Err(SsrfError::Punycode);
    }
    if METADATA_HOSTS.contains(&lower.as_str()) {
        return Err(SsrfError::ReservedHost);
    }
    if !policy.allow_private_network {
        let reserved = lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal")
            || lower.ends_with(".home.arpa");
        if reserved {
            return Err(SsrfError::ReservedHost);
        }
    }
    // Labels must be valid: alphanumeric, hyphen, underscore (some internal DNS uses it).
    for label in lower.split('.') {
        if label.is_empty() {
            return Err(SsrfError::Malformed);
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(SsrfError::Malformed);
        }
    }
    Ok(())
}

/// Link-local addresses (which include the cloud metadata range 169.254.0.0/16) are never
/// reachable, even when a custom profile opts into the private network.
pub fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_link_local();
            }
            (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Is this address in a range the application must not reach without an explicit opt-in?
pub fn is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_blocked(v4),
        IpAddr::V6(v6) => {
            // IPv4-mapped addresses must be unmapped and re-classified, or `::ffff:127.0.0.1`
            // walks straight through a naive filter.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4_blocked(v4);
            }
            v6_blocked(v6)
        }
    }
}

fn v4_blocked(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let v = u32::from_be_bytes(o);
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (v & 0xff00_0000) == 0x0000_0000 // 0.0.0.0/8
        || (v & 0xffc0_0000) == 0x6440_0000 // 100.64.0.0/10 CGNAT
        || (v & 0xffff_ff00) == 0xc000_0000 // 192.0.0.0/24
        || (v & 0xffff_ff00) == 0xc000_0200 // 192.0.2.0/24 TEST-NET-1
        || (v & 0xfffe_0000) == 0xc612_0000 // 198.18.0.0/15 benchmarking
        || (v & 0xffff_ff00) == 0xc633_6400 // 198.51.100.0/24 TEST-NET-2
        || (v & 0xffff_ff00) == 0xcb00_7100 // 203.0.113.0/24 TEST-NET-3
        || (v & 0xf000_0000) == 0xf000_0000 // 240.0.0.0/4 reserved
}

fn v6_blocked(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
        || s[0] == 0x2002 // 6to4: embeds an IPv4 address
        || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 64:ff9b::/96
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 discard
}

/// Extract an embedded IPv4 address from a 6to4 or NAT64 IPv6 address, for log-free diagnosis
/// in tests. Returns `None` for ordinary IPv6.
pub fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        ));
    }
    if s[0] == 0x0064 && s[1] == 0xff9b {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    ip.to_ipv4_mapped()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strict() -> NetworkPolicy {
        NetworkPolicy::default()
    }

    #[test]
    fn https_domains_are_accepted() {
        for url in [
            "https://api.openai.com",
            "https://api.github.com",
            "https://api.deepseek.com/v1",
        ] {
            assert!(
                validate_url(url, strict()).is_ok(),
                "{url} should be allowed"
            );
        }
    }

    #[test]
    fn hostile_urls_are_rejected() {
        let hostile = [
            "http://api.openai.com",
            "file:///etc/passwd",
            "gopher://example.com",
            "https://user:pass@api.openai.com",
            "https://api.openai.com@evil.example",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://169.254.169.254",
            "https://2130706433",
            "https://0x7f000001",
            "https://[::1]",
            "https://[::ffff:127.0.0.1]",
            "https://localhost",
            "https://localhost.",
            "https://foo.localhost",
            "https://metadata.google.internal",
            "https://api.openai.com?key=v",
            "https://api.openai.com#frag",
            "https://api.openai.com:5432",
            "https://xn--80ak6aa92e.com",
        ];
        for url in hostile {
            assert!(
                validate_url(url, strict()).is_err(),
                "{url} should have been rejected"
            );
        }
    }

    #[test]
    fn private_network_opt_in_allows_lan_hosts_but_not_metadata() {
        let policy = NetworkPolicy {
            allow_private_network: true,
            allow_insecure_http: true,
        };
        // The opt-in relaxes the *hostname* rules and the port rule; IP literals remain banned
        // unconditionally, because a literal can never be a legitimate API base URL and is the
        // cheapest possible SSRF payload.
        assert!(
            validate_url("http://127.0.0.1:8080", policy).is_err(),
            "IP literals stay banned even with the opt-in"
        );
        assert!(validate_url("http://gateway.home.arpa:8080", policy).is_ok());
        assert!(validate_url("http://llm-box.local:11434", policy).is_ok());
        assert!(
            validate_url("http://metadata.google.internal", policy).is_err(),
            "cloud metadata endpoints are never reachable"
        );
    }

    #[test]
    fn loopback_and_private_addresses_are_blocked() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.5",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            let addr: IpAddr = ip.parse().unwrap();
            assert!(is_blocked(addr), "{ip} should be blocked");
        }
    }

    #[test]
    fn public_addresses_are_allowed() {
        for ip in ["1.1.1.1", "104.18.32.7", "2606:4700:4700::1111"] {
            let addr: IpAddr = ip.parse().unwrap();
            assert!(!is_blocked(addr), "{ip} should be allowed");
        }
    }

    #[test]
    fn link_local_is_blocked_even_under_the_private_opt_in() {
        for ip in [
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "::ffff:169.254.169.254",
        ] {
            let addr: IpAddr = ip.parse().unwrap();
            assert!(is_link_local(addr), "{ip} must be treated as link-local");
        }
        for ip in ["127.0.0.1", "10.0.0.1", "192.168.1.5"] {
            let addr: IpAddr = ip.parse().unwrap();
            assert!(!is_link_local(addr), "{ip} is private but not link-local");
        }
    }

    #[test]
    fn embedded_ipv4_is_recovered() {
        let six_to_four: Ipv6Addr = "2002:7f00:0001::".parse().unwrap();
        assert_eq!(embedded_v4(six_to_four), Some(Ipv4Addr::new(127, 0, 0, 1)));
        let nat64: Ipv6Addr = "64:ff9b::a00:1".parse().unwrap();
        assert_eq!(embedded_v4(nat64), Some(Ipv4Addr::new(10, 0, 0, 1)));
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(embedded_v4(mapped), Some(Ipv4Addr::new(127, 0, 0, 1)));
    }
}
