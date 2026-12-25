// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Application proxy: fetch web pages for chosen neighbours.
//!
//! It is never open: only listed users, only listed hosts, only public
//! addresses, and within limits. Redirects are handed back, not followed, so
//! each hop is checked again.

use crate::NodeId;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The service name a gateway answers to.
pub const GATEWAY_SERVICE: &str = "eyabt.gateway";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(8);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HEADERS: usize = 32 * 1024;

/// Who may use the gateway, for what, and how much.
#[derive(Debug, Clone)]
pub struct GatewayPolicy {
    pub users: HashSet<NodeId>,
    /// Exact host names, or `*.example.com` for subdomains.
    pub hosts: Vec<String>,
    /// Requests each user may make per minute.
    pub per_minute: u32,
    /// Largest response body, in bytes.
    pub max_response: usize,
    /// Stop serving after this many bytes in total.
    pub total_bytes: u64,
    /// Stop serving after this long; `None` until turned off.
    pub lifetime: Option<Duration>,
    /// Also reach private and loopback addresses on any port. For tests; it
    /// lets users into the gateway's own network.
    pub allow_private: bool,
}

impl GatewayPolicy {
    /// Nobody and nowhere until you add them.
    pub fn new() -> Self {
        Self {
            users: HashSet::new(),
            hosts: Vec::new(),
            per_minute: 30,
            max_response: 2 * 1024 * 1024,
            total_bytes: 100 * 1024 * 1024,
            lifetime: None,
            allow_private: false,
        }
    }
}

impl Default for GatewayPolicy {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct Gateway {
    pub(crate) policy: GatewayPolicy,
    started: Instant,
    recent: HashMap<NodeId, Vec<Instant>>,
    pub(crate) used: u64,
}

impl Gateway {
    pub(crate) fn new(policy: GatewayPolicy) -> Self {
        Self {
            policy,
            started: Instant::now(),
            recent: HashMap::new(),
            used: 0,
        }
    }

    /// Check a request before doing anything on the network.
    pub(crate) fn admit(&mut self, user: NodeId, url: &str) -> Result<Target, &'static str> {
        if !self.policy.users.contains(&user) {
            return Err("you are not allowed to use this gateway");
        }
        if self
            .policy
            .lifetime
            .is_some_and(|l| self.started.elapsed() >= l)
        {
            return Err("the gateway's time is over");
        }
        if self.used >= self.policy.total_bytes {
            return Err("the gateway's data limit is used up");
        }
        let times = self.recent.entry(user).or_default();
        times.retain(|t| t.elapsed() < Duration::from_secs(60));
        if times.len() >= self.policy.per_minute as usize {
            return Err("too many requests, wait a minute");
        }
        times.push(Instant::now());
        let target = Target::parse(url).ok_or("not a plain http or https URL")?;
        if !host_allowed(&self.policy.hosts, &target.host) {
            return Err("this host is not on the gateway's list");
        }
        if !self.policy.allow_private && target.port != if target.tls { 443 } else { 80 } {
            return Err("only ports 80 and 443");
        }
        Ok(target)
    }
}

fn host_allowed(list: &[String], host: &str) -> bool {
    list.iter().any(|rule| {
        let rule = rule.to_ascii_lowercase();
        match rule.strip_prefix("*.") {
            Some(domain) => host
                .strip_suffix(domain)
                .is_some_and(|sub| sub.len() > 1 && sub.ends_with('.')),
            None => host == rule,
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    tls: bool,
    pub(crate) host: String,
    port: u16,
    path: String,
}

impl Target {
    fn parse(url: &str) -> Option<Self> {
        // No spaces or control characters: they would split the request.
        if url.len() > 2048 || !url.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            return None;
        }
        let (tls, rest) = match url.split_once("://")? {
            ("http", rest) => (false, rest),
            ("https", rest) => (true, rest),
            _ => return None,
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (authority, if tls { 443 } else { 80 }),
        };
        // Also rules out "user@host" and IPv6 literals.
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
        let path = tail.split('#').next().unwrap_or("");
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        Some(Self {
            tls,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19)))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Global unicast only, without the ranges that tunnel to IPv4 addresses.
    (s[0] & 0xe000) == 0x2000
        && s[0] != 0x2002
        && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8))
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

/// A web response: HTTP status, content type and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    pub(crate) status: u16,
    pub(crate) kind: String,
    pub(crate) body: Vec<u8>,
}

fn invalid(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// GET `target`. Blocks, for at most about 20 seconds.
pub(crate) fn fetch(target: &Target, max: usize, allow_private: bool) -> io::Result<Page> {
    let start = Instant::now();
    // Resolve once, check, and connect to the checked address, so a second
    // lookup cannot swap in a private one.
    let addr: SocketAddr = (target.host.as_str(), target.port)
        .to_socket_addrs()?
        .find(|a| allow_private || public(a.ip()))
        .ok_or_else(|| invalid("the host has no public address"))?;
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: eyabt-gateway\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
        target.path, target.host
    );
    let raw = if target.tls {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // The same provider the QUIC tunnel uses; web servers choose the suite.
        #[allow(deprecated)]
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|_| invalid("bad host name"))?;
        let session =
            rustls::ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
        let mut tls = rustls::StreamOwned::new(session, stream);
        tls.write_all(request.as_bytes())?;
        read_limited(&mut tls, max + MAX_HEADERS, start)?
    } else {
        let mut plain = stream;
        plain.write_all(request.as_bytes())?;
        read_limited(&mut plain, max + MAX_HEADERS, start)?
    };
    parse_response(&raw, max)
}

fn read_limited(from: &mut impl Read, max: usize, start: Instant) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        if start.elapsed() >= TOTAL_TIMEOUT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match from.read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            // Some servers close TLS without saying goodbye; the length check
            // in `parse_response` catches a cut-off body.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(out),
            Err(e) => return Err(e),
        }
        if out.len() > max {
            return Err(invalid("the response is too large"));
        }
    }
}

fn parse_response(raw: &[u8], max: usize) -> io::Result<Page> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| invalid("not an HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let body = &raw[end + 4..];
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .filter(|l| l.starts_with("HTTP/"))
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..600).contains(s))
        .ok_or_else(|| invalid("not an HTTP response"))?;
    let mut kind = String::new();
    let mut length = None;
    let mut location = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-type") {
            kind = value.chars().take(100).collect();
        } else if name.eq_ignore_ascii_case("content-length") {
            length = value.parse::<usize>().ok();
        } else if name.eq_ignore_ascii_case("location") {
            location = Some(value.to_string());
        }
    }
    if length.is_some_and(|l| body.len() < l) {
        return Err(invalid("the response was cut off"));
    }
    // For a redirect the address is what the user needs.
    let body = match location.filter(|_| (300..400).contains(&status)) {
        Some(to) => to.into_bytes(),
        None => body.to_vec(),
    };
    if body.len() > max {
        return Err(invalid("the response is too large"));
    }
    Ok(Page { status, kind, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.3.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001::1",
        ] {
            assert!(!public(bad.parse().unwrap()), "{bad}");
        }
        for good in ["1.1.1.1", "93.184.216.34", "2606:4700::1111"] {
            assert!(public(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn urls_and_host_rules() {
        for bad in [
            "ftp://a.com/",
            "http://user@a.com/",
            "http://[::1]/",
            "http://a.com/x y",
            "http://a.com/\r\nHost: b",
            "a.com",
            "http:///x",
            "http://a.com:99999/",
        ] {
            assert!(Target::parse(bad).is_none(), "{bad:?}");
        }
        let t = Target::parse("HTTPS://x").map(|t| t.host);
        assert_eq!(t, None);
        let t = Target::parse("https://Example.COM?q=1#f").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str()),
            ("example.com", 443, "/?q=1")
        );
        let list = vec!["*.example.com".to_string(), "rust-lang.org".to_string()];
        assert!(host_allowed(&list, "a.example.com"));
        assert!(host_allowed(&list, "rust-lang.org"));
        assert!(!host_allowed(&list, "example.com"));
        assert!(!host_allowed(&list, "evilexample.com"));
        assert!(!host_allowed(&list, ".example.com"));
        assert!(!host_allowed(&list, "rust-lang.org.evil.com"));
    }

    #[test]
    fn policy_is_closed_by_default_and_counts() {
        let user = NodeId([1; 32]);
        let mut g = Gateway::new(GatewayPolicy::new());
        assert!(g.admit(user, "http://a.com/").is_err());
        let mut p = GatewayPolicy::new();
        p.users.insert(user);
        p.hosts.push("a.com".into());
        p.per_minute = 2;
        let mut g = Gateway::new(p);
        assert!(g.admit(NodeId([2; 32]), "http://a.com/").is_err());
        assert!(g.admit(user, "http://a.com:22/").is_err());
        assert!(g.admit(user, "http://a.com/").is_ok());
        assert!(g.admit(user, "http://a.com/").is_err(), "rate limit");
    }

    #[test]
    fn responses() {
        let ok = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: a/b\r\n\r\nhi", 10).unwrap();
        assert_eq!(
            (ok.status, ok.kind.as_str(), ok.body.as_slice()),
            (200, "a/b", &b"hi"[..])
        );
        let moved = parse_response(b"HTTP/1.0 302 F\r\nLocation: /n\r\n\r\nx", 10).unwrap();
        assert_eq!(moved.body, b"/n");
        assert!(parse_response(b"HTTP/1.0 200 OK\r\nContent-Length: 9\r\n\r\nx", 10).is_err());
        assert!(parse_response(b"HTTP/1.0 200 OK\r\n\r\n0123456789ab", 10).is_err());
        assert!(parse_response(b"junk\r\n\r\n", 10).is_err());
    }
}
