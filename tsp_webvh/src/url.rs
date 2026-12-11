//! A `did:webvh` and the URLs it is served at (spec §Method-Specific Identifier, §The DID
//! to HTTPS Transformation), with the checks the method requires of the identifier: the
//! domain an FQDN of valid labels and never an IP literal, percent-encoding valid and decoded
//! exactly once, a path segment never empty, `.`, `..` or containing a separator.

use crate::Error;
use url::Url;

/// Where a DID's files are served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedUrls {
    pub log: Url,
    pub witness: Url,
}

/// A parsed `did:webvh`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebvhDid {
    pub scid: String,
    /// The host as A-labels, lower case.
    pub host: String,
    pub port: Option<u16>,
    /// The path segments, each percent-encoded per RFC 3986 with upper-case hex.
    pub path: Vec<String>,
}

const SCHEME: &str = "did:webvh:";

fn invalid(what: impl Into<String>) -> Error {
    Error::InvalidDid(what.into())
}

/// Parse a `did:webvh`, or a DID URL whose DID is one: what follows `/`, `?` or `#` is set
/// aside before the identifier is read.
pub fn parse(did: &str) -> Result<WebvhDid, Error> {
    let id = did
        .strip_prefix(SCHEME)
        .ok_or_else(|| invalid(format!("{did} is not a did:webvh")))?;
    let id = &id[..id.find(['/', '?', '#']).unwrap_or(id.len())];
    let mut segments = id.split(':');
    let scid = segments
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("no SCID"))?;
    if !scid.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(invalid(format!("the SCID {scid} is not base58")));
    }
    let domain = segments
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("no domain"))?;
    let (host, port) = parse_domain(domain)?;
    let path = segments
        .map(parse_path_segment)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(WebvhDid {
        scid: scid.to_string(),
        host,
        port,
        path,
    })
}

/// The domain segment: ASCII only (a U-label belongs percent-encoded or as an A-label),
/// decoded once, at most one `%3A` port separator, a port of 1 to 65535, an FQDN of valid
/// labels after IDNA, never an IP literal.
fn parse_domain(segment: &str) -> Result<(String, Option<u16>), Error> {
    if !segment.is_ascii() {
        return Err(invalid(format!("the domain {segment} is not ASCII")));
    }
    let decoded = decode_once(segment)?;
    let mut parts = decoded.split(':');
    let host = parts.next().unwrap_or_default();
    let port = parts.next();
    if parts.next().is_some() {
        return Err(invalid("more than one port separator"));
    }
    let port = port
        .map(|p| {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p >= 1)
                .ok_or_else(|| invalid(format!("the port {p} is not 1 to 65535")))
        })
        .transpose()?;
    if host.is_empty() || host.contains(['/', '\\', '@', '[', ']']) {
        return Err(invalid(format!("the host {host} is not a domain name")));
    }
    // IDNA and the IP-literal check through the URL parser, over the decoded host alone
    let parsed = Url::parse(&format!("https://{host}/"))
        .map_err(|e| invalid(format!("the host {host}: {e}")))?;
    let host = match parsed.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(_) => return Err(invalid(format!("the host {host} is an IP literal"))),
        None => return Err(invalid(format!("the host {host} is not a domain name"))),
    };
    if host.len() > 253 {
        return Err(invalid("the domain is longer than 253 octets"));
    }
    for label in host.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err(invalid(format!(
                "the label {label} is not a valid DNS label"
            )));
        }
    }
    if host
        .split('.')
        .all(|l| l.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(invalid(format!("the host {host} is an IP literal")));
    }
    Ok((host, port))
}

/// A path segment: decoded once, then never empty, `.`, `..`, containing `/`, `\` or NUL,
/// or beginning or ending with whitespace; re-encoded with upper-case hex.
fn parse_path_segment(segment: &str) -> Result<String, Error> {
    let decoded = decode_once(segment)?;
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains(['/', '\\', '\0'])
        || decoded.starts_with(char::is_whitespace)
        || decoded.ends_with(char::is_whitespace)
    {
        return Err(invalid(format!(
            "the path segment {segment} is not allowed"
        )));
    }
    Ok(encode_segment(&decoded))
}

/// Percent-decode exactly once; every `%` must begin a valid pair and the result must be
/// UTF-8.
fn decode_once(s: &str) -> Result<String, Error> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| invalid(format!("invalid percent-encoding in {s}")))?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| invalid(format!("{s} does not decode to UTF-8")))
}

/// RFC 3986 percent-encoding of a path segment: unreserved characters as they are, every
/// other byte as `%XX` with upper-case hex.
fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl WebvhDid {
    /// `localhost` and names under it resolve over plain HTTP, for development; everything
    /// else over HTTPS, as the method requires.
    fn scheme(&self) -> &'static str {
        if self.host == "localhost" || self.host.ends_with(".localhost") {
            "http"
        } else {
            "https"
        }
    }

    /// The base the DID's files hang off: `https://host[:port]/path/` or
    /// `https://host[:port]/.well-known/`.
    fn base(&self) -> Result<Url, Error> {
        let mut s = format!("{}://{}", self.scheme(), self.host);
        if let Some(port) = self.port {
            s.push_str(&format!(":{port}"));
        }
        s.push('/');
        if self.path.is_empty() {
            s.push_str(".well-known/");
        } else {
            s.push_str(&self.path.join("/"));
            s.push('/');
        }
        Url::parse(&s).map_err(|e| invalid(format!("the DID yields no URL: {e}")))
    }

    /// The `did.jsonl` and `did-witness.json` URLs.
    pub fn served_urls(&self) -> Result<ServedUrls, Error> {
        let base = self.base()?;
        Ok(ServedUrls {
            log: base.join("did.jsonl").map_err(|e| invalid(e.to_string()))?,
            witness: base
                .join("did-witness.json")
                .map_err(|e| invalid(e.to_string()))?,
        })
    }

    /// The path segments percent-decoded: what the segments spell, for routing.
    pub fn decoded_path(&self) -> Vec<String> {
        self.path
            .iter()
            .map(|p| decode_once(p).unwrap_or_else(|_| p.clone()))
            .collect()
    }

    /// The DID as text, with the port as `%3A` and the SCID as given.
    pub fn to_did(&self) -> String {
        let mut s = format!("{SCHEME}{}:{}", self.scid, self.host);
        if let Some(port) = self.port {
            s.push_str(&format!("%3A{port}"));
        }
        for p in &self.path {
            s.push(':');
            s.push_str(p);
        }
        s
    }
}

/// The `did.jsonl` and `did-witness.json` URLs of a DID.
pub fn served_urls(did: &str) -> Result<ServedUrls, Error> {
    parse(did)?.served_urls()
}

/// The SCID of a DID.
pub fn scid(did: &str) -> Result<String, Error> {
    Ok(parse(did)?.scid)
}

/// The DID, with the `{SCID}` placeholder, that a first entry for `path` starts from:
/// `http://host[:port]/a/b` becomes `did:webvh:{SCID}:host[%3Aport]:a:b`.
pub fn placeholder_did(path: &Url) -> Result<String, Error> {
    let host = path
        .host_str()
        .ok_or_else(|| invalid(format!("{path} has no host")))?;
    let segments: Vec<String> = path
        .path_segments()
        .map(|s| {
            s.filter(|p| !p.is_empty())
                .map(parse_path_segment)
                .collect()
        })
        .unwrap_or_else(|| Ok(Vec::new()))?;
    Ok(WebvhDid {
        scid: "{SCID}".into(),
        host: host.to_ascii_lowercase(),
        port: path.port(),
        path: segments,
    }
    .to_did())
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ";

    fn log_url(did: &str) -> Result<String, Error> {
        served_urls(did).map(|u| u.log.to_string())
    }

    #[test]
    fn the_transformation_follows_the_method() {
        assert_eq!(
            log_url(&format!("did:webvh:{S}:example.com")).unwrap(),
            "https://example.com/.well-known/did.jsonl"
        );
        assert_eq!(
            log_url(&format!("did:webvh:{S}:example.com%3A3000:dids:issuer")).unwrap(),
            "https://example.com:3000/dids/issuer/did.jsonl"
        );
        assert_eq!(
            log_url(&format!(
                "did:webvh:{S}:xn--jp-cd2fp15c.xn--fsq.jp:%e7%94%a8%e6%88%b7"
            ))
            .unwrap(),
            "https://xn--jp-cd2fp15c.xn--fsq.jp/%E7%94%A8%E6%88%B7/did.jsonl"
        );
        assert_eq!(
            log_url(&format!("did:webvh:{S}:example.com:%41b%2Dc%5Fd%2Ee")).unwrap(),
            "https://example.com/Ab-c_d.e/did.jsonl"
        );
        assert_eq!(
            log_url(&format!("did:webvh:{S}:example.com:a%7eb")).unwrap(),
            "https://example.com/a~b/did.jsonl"
        );
        assert_eq!(
            log_url(&format!("did:webvh:{S}:3m.example.com")).unwrap(),
            "https://3m.example.com/.well-known/did.jsonl"
        );
        // a percent-encoded U-label becomes an A-label
        assert_eq!(
            log_url(&format!("did:webvh:{S}:b%C3%BCcher.example.com")).unwrap(),
            "https://xn--bcher-kva.example.com/.well-known/did.jsonl"
        );
        assert_eq!(
            served_urls(&format!("did:webvh:{S}:localhost%3A3000:a"))
                .unwrap()
                .witness
                .to_string(),
            "http://localhost:3000/a/did-witness.json"
        );
        // a DID URL's path, query and fragment are set aside
        assert_eq!(
            scid(&format!("did:webvh:{S}:example.com/whois?x=1#k")).unwrap(),
            S
        );
    }

    #[test]
    fn what_the_method_refuses() {
        for bad in [
            format!("did:webvh:{S}:{}.example.com", "a".repeat(64)),
            format!("did:webvh:{S}:127.0.0.1#x"),
            format!("did:webvh:{S}:127.0.0.1%3a8080"),
            format!("did:webvh:{S}:example.com:..:..:admin"),
            format!("did:webvh:{S}:127%2E0%2E0%2E1"),
            format!("did:webvh:{S}:169%2e254%2e169%2e254"),
            format!("did:webvh:{S}:example.com:%2E%2E:admin"),
            format!("did:webvh:{S}:example.com:a%2Fb"),
            format!("did:webvh:{S}:jp納豆.例.jp"),
            format!("did:webvh:{S}:bücher.example.com"),
            format!("did:webvh:{S}:example.com%3A0"),
            format!("did:webvh:{S}:example.com%3A1%3A2"),
            format!("did:webvh:{S}:example.com:%ZZ"),
            format!("did:webvh:{S}:-bad.example.com"),
            format!("did:webvh:{S}"),
            "did:web:example.com".to_string(),
        ] {
            assert!(matches!(parse(&bad), Err(Error::InvalidDid(_))), "{bad}");
        }
    }

    #[test]
    fn a_placeholder_did_mirrors_the_path() {
        let url = Url::parse("http://localhost:3000/endpoint/alice").unwrap();
        assert_eq!(
            placeholder_did(&url).unwrap(),
            "did:webvh:{SCID}:localhost%3A3000:endpoint:alice"
        );
        let url = Url::parse("http://Example.com/").unwrap();
        assert_eq!(
            placeholder_did(&url).unwrap(),
            "did:webvh:{SCID}:example.com"
        );
    }
}
