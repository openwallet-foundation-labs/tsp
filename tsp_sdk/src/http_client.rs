#[cfg(feature = "resolve")]
use once_cell::sync::OnceCell;

#[cfg(feature = "resolve")]
#[derive(Debug)]
pub(crate) struct ReqwestClientError {
    pub(crate) context: &'static str,
    pub(crate) source: reqwest::Error,
}

#[cfg(feature = "resolve")]
pub(crate) fn reqwest_client() -> Result<&'static reqwest::Client, ReqwestClientError> {
    static CLIENT: OnceCell<reqwest::Client> = OnceCell::new();

    CLIENT.get_or_try_init(|| {
        let client = reqwest::Client::builder();

        #[cfg(feature = "use_local_certificate")]
        let client = {
            #[cfg(feature = "async")]
            tracing::warn!("Using local root CA! (should only be used for local testing)");

            let cert =
                reqwest::Certificate::from_pem(include_bytes!("../../examples/test/root-ca.pem"))
                    .map_err(|e| ReqwestClientError {
                    context: "Local root CA",
                    source: e,
                })?;

            client.add_root_certificate(cert)
        };

        client.build().map_err(|e| ReqwestClientError {
            context: "Client build error",
            source: e,
        })
    })
}

/// Which hosts the SDK fetches a DID's files, or a watcher's copies, from.
///
/// The default reaches the public Internet and `localhost` only. A deployment whose
/// did:webvh hosts live on a private network chooses `AllowPrivate` and takes on what the
/// default guards against: a DID or a watcher URL naming an address inside that network
/// is then fetched. Nothing else changes: redirects are still not followed, proxies not
/// consulted, bodies still capped, the log still verified.
#[cfg_attr(
    feature = "serialize",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostPolicy {
    /// Public names resolving to public addresses, and `localhost` for development.
    #[default]
    PublicOnly,
    /// Also private and local names and addresses, over https or over http.
    AllowPrivate,
}

/// Fetching from a host a DID names, which is nobody the SDK trusts: the client follows no
/// redirect (a 302 to a cloud metadata address or to localhost is the oldest way to turn a
/// resolver into a proxy), consults no system proxy (a proxy resolves the name outside these
/// checks), gives up after thirty seconds, and on native targets, under the default policy,
/// refuses a name any of whose addresses is not public, connecting only to the addresses it
/// checked. The browser offers none of those controls; there the page's fetch policy governs.
#[cfg(feature = "resolve")]
pub(crate) fn guarded_client(
    policy: HostPolicy,
) -> Result<&'static reqwest::Client, ReqwestClientError> {
    static PUBLIC: OnceCell<reqwest::Client> = OnceCell::new();
    static PRIVATE: OnceCell<reqwest::Client> = OnceCell::new();
    let cell = match policy {
        HostPolicy::PublicOnly => &PUBLIC,
        HostPolicy::AllowPrivate => &PRIVATE,
    };

    cell.get_or_try_init(|| {
        let client = reqwest::Client::builder();

        #[cfg(not(target_arch = "wasm32"))]
        let client = client
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(std::time::Duration::from_secs(30))
            .connect_timeout(std::time::Duration::from_secs(10))
            .dns_resolver(std::sync::Arc::new(guard::GuardedResolver {
                allow_private: policy == HostPolicy::AllowPrivate,
            }));

        #[cfg(feature = "use_local_certificate")]
        let client = {
            let cert =
                reqwest::Certificate::from_pem(include_bytes!("../../examples/test/root-ca.pem"))
                    .map_err(|e| ReqwestClientError {
                    context: "Local root CA",
                    source: e,
                })?;
            client.add_root_certificate(cert)
        };

        client.build().map_err(|e| ReqwestClientError {
            context: "Client build error",
            source: e,
        })
    })
}

/// The most a `did.jsonl`, a `did-witness.json` or a watcher's copy may be: the method's
/// suggested cap. A response must say its length, and say one under this.
#[cfg(feature = "resolve")]
pub const MAX_FETCHED_BODY: u64 = 5 * 1024 * 1024;

/// Whether `host`, a name a DID or a watcher URL gives, is one the SDK fetches from under
/// `policy`. By default: a public name, or `localhost` and names under it for development;
/// refused are single-label names, `*.local`, `*.internal`, `home.arpa`, and anything that
/// is an IP literal. `AllowPrivate` accepts them all.
#[cfg(feature = "resolve")]
pub(crate) fn fetchable_host(host: &str, policy: HostPolicy) -> Result<(), String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if guard::is_local_name(&host) || policy == HostPolicy::AllowPrivate {
        return Ok(());
    }
    if host.parse::<std::net::IpAddr>().is_ok()
        || host.starts_with('[')
        || host
            .split('.')
            .all(|l| l.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(format!("{host} is an IP literal, not a name"));
    }
    if !host.contains('.') {
        return Err(format!("{host} is a single-label name"));
    }
    for suffix in [".local", ".internal", ".home.arpa"] {
        if host.ends_with(suffix) {
            return Err(format!("{host} is a non-public name"));
        }
    }
    if host == "home.arpa" {
        return Err(format!("{host} is a non-public name"));
    }
    Ok(())
}

#[cfg(feature = "resolve")]
pub(crate) mod guard {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// `localhost` and names under it: development, resolved to loopback and nothing else.
    pub fn is_local_name(host: &str) -> bool {
        host == "localhost" || host.ends_with(".localhost")
    }

    /// An address on the public Internet: not loopback, unspecified, private, carrier-grade
    /// NAT, link-local (cloud metadata lives there), unique-local, site-local, multicast,
    /// reserved, benchmarking or documentation space, and for IPv6 inside 2000::/3 and not
    /// an IPv4-mapped, IPv4-compatible, NAT64 or 6to4 address embedding any of those.
    pub fn is_public(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => is_public_v4(v4),
            IpAddr::V6(v6) => is_public_v6(v6),
        }
    }

    fn is_public_v4(ip: Ipv4Addr) -> bool {
        let [a, b, c, _] = ip.octets();
        !(ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_documentation()
            || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT 100.64/10
            || a == 0
            || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
            || (a == 198 && (18..20).contains(&b)) // benchmarking 198.18/15
            || a >= 240) // reserved and broadcast
    }

    fn is_public_v6(ip: Ipv6Addr) -> bool {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return is_public_v4(v4);
        }
        let seg = ip.segments();
        // IPv4-compatible (::a.b.c.d), NAT64 (64:ff9b::/96) and 6to4 (2002::/16) embed an
        // IPv4 address; judge that address
        let compatible = seg[..6] == [0, 0, 0, 0, 0, 0] && seg[6..] != [0, 0] && seg[6..] != [0, 1];
        let nat64 = seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
        let embedded = if compatible || nat64 {
            Some(Ipv4Addr::from(((seg[6] as u32) << 16) | seg[7] as u32))
        } else if seg[0] == 0x2002 {
            Some(Ipv4Addr::from(((seg[1] as u32) << 16) | seg[2] as u32))
        } else {
            None
        };
        if let Some(v4) = embedded {
            return is_public_v4(v4);
        }
        !(ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || (seg[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
            || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
            || (seg[0] & 0xffc0) == 0xfec0 // site-local fec0::/10
            || (seg[0] == 0x2001 && seg[1] == 0xdb8) // documentation
            || (seg[0] == 0x2001 && seg[1] == 0x2 && seg[2] == 0) // benchmarking
            || (seg[0] & 0xe000) != 0x2000) // outside 2000::/3
    }

    /// A resolver that refuses a name any of whose addresses is not public, so the client
    /// connects only to addresses that were checked; `localhost` resolves to loopback alone.
    /// With `allow_private` every address is accepted and the resolver only looks up.
    #[cfg(not(target_arch = "wasm32"))]
    pub struct GuardedResolver {
        pub allow_private: bool,
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl reqwest::dns::Resolve for GuardedResolver {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let allow_private = self.allow_private;
            Box::pin(async move {
                let host = name.as_str().trim_end_matches('.').to_ascii_lowercase();
                let addrs: Vec<std::net::SocketAddr> = lookup(&host).await?;
                let local = is_local_name(&host);
                let ok = addrs.iter().all(|a| {
                    if allow_private {
                        true
                    } else if local {
                        a.ip().is_loopback()
                    } else {
                        is_public(a.ip())
                    }
                });
                if addrs.is_empty() {
                    return Err(format!("{host} resolves to no address").into());
                }
                if !ok {
                    return Err(format!(
                        "{host} resolves to an address the SDK does not fetch from"
                    )
                    .into());
                }
                Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
            })
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn lookup(
        host: &str,
    ) -> Result<Vec<std::net::SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
        use std::net::ToSocketAddrs;
        let host = host.to_string();
        let resolve = move || (host.as_str(), 0u16).to_socket_addrs().map(|a| a.collect());
        #[cfg(feature = "async")]
        {
            Ok(tokio::task::spawn_blocking(resolve).await??)
        }
        #[cfg(not(feature = "async"))]
        {
            Ok(resolve()?)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::http_client::HostPolicy;

        #[test]
        fn public_and_non_public_addresses() {
            for s in [
                "127.0.0.1",
                "10.1.2.3",
                "172.16.0.1",
                "192.168.1.1",
                "169.254.169.254",
                "100.64.0.1",
                "0.0.0.0",
                "224.0.0.1",
                "198.18.0.1",
                "::1",
                "fe80::1",
                "fd00::1",
                "::ffff:10.0.0.1",
                "64:ff9b::a00:1",
                "2002:0a00:0001::",
                "2001:db8::1",
                "::",
            ] {
                assert!(!is_public(s.parse().unwrap()), "{s}");
            }
            for s in [
                "8.8.8.8",
                "1.1.1.1",
                "2606:4700::1111",
                "2001:4860:4860::8888",
            ] {
                assert!(is_public(s.parse().unwrap()), "{s}");
            }
        }

        #[test]
        fn names_the_sdk_fetches_from() {
            for ok in [
                "example.com",
                "did.teaspoon.world",
                "localhost",
                "a.localhost",
                "xn--bcher-kva.example",
            ] {
                assert!(
                    crate::http_client::fetchable_host(ok, HostPolicy::PublicOnly).is_ok(),
                    "{ok}"
                );
            }
            for bad in [
                "intranet",
                "printer.local",
                "db.internal",
                "home.arpa",
                "nas.home.arpa",
                "127.0.0.1",
                "169.254.169.254",
                "[::1]",
                "10.0.0.1",
            ] {
                assert!(
                    crate::http_client::fetchable_host(bad, HostPolicy::PublicOnly).is_err(),
                    "{bad}"
                );
                assert!(
                    crate::http_client::fetchable_host(bad, HostPolicy::AllowPrivate).is_ok(),
                    "{bad}"
                );
            }
        }
    }
}
