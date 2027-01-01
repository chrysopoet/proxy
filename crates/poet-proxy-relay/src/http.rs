//! HTTP/1.x request head parsing, origin-form rewriting, and relay-generated responses.

use std::io::{self, Read, Write};

/// The most head of a request the relay reads before it refuses the request.
pub(crate) const HEAD_LIMIT: usize = 64 * 1024;

pub(crate) const BAD_REQUEST: &str = "{\"code\":\"bad_request\"}";
pub(crate) const UNREACHABLE: &str = "{\"code\":\"upstream_unreachable\"}";

/// The port of a `Host` header value: the one it names, or 80.
pub(crate) fn port_of(host_header: &str) -> u16 {
    match host_header.trim().rsplit_once(':') {
        Some((_, port)) => port.parse().unwrap_or(80),
        None => 80,
    }
}

/// The authority and port of a `CONNECT` request, or `None` for any other request, or one whose
/// target is not `host:port`.
pub(crate) fn parse_connect(head: &[u8]) -> Option<(String, u16)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut parts = text.split("\r\n").next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if method != "CONNECT" || parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let (host, port) = target.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

/// Reads the head of a request, up to its blank line. Returns the head and whatever followed it, or
/// `None` when the head is too long or the client ended before it.
pub(crate) fn read_head(client: &mut impl Read) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffer.split_off(at + 4);
            return Ok(Some((buffer, rest)));
        }
        if buffer.len() > HEAD_LIMIT {
            return Ok(None);
        }
        let read = match client.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// A request line and `Host`, read from a head.
pub(crate) struct Parsed {
    pub(crate) method: String,
    pub(crate) version: String,
    /// The path, in origin form, without the scheme and authority of an absolute-form target.
    pub(crate) path: String,
    /// The host the request is for: the authority of an absolute-form target, else the `Host` header.
    pub(crate) host: String,
    /// Whether the target is an `https://` URL: a proxy client that leaves TLS to the proxy, as
    /// BusyBox `wget` does.
    pub(crate) https: bool,
}

/// Reads a request in origin form (`GET /p`, with a `Host` header), or in absolute form, which a
/// proxy client sends (`GET http://host/p`). `None` for a request that is not HTTP/1.x, has no host,
/// or has two `Host` headers.
pub(crate) fn parse(head: &[u8]) -> Option<Parsed> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut header_host = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host")
            && header_host.replace(value.trim().to_string()).is_some()
        {
            return None;
        }
    }
    let https = target.starts_with("https://");
    let (path, host) = if let Some(absolute) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let (authority, path) = match absolute.find('/') {
            Some(at) => (&absolute[..at], &absolute[at..]),
            None => (absolute, "/"),
        };
        (path.to_string(), authority.to_string())
    } else if target.starts_with('/') {
        (target.to_string(), header_host?)
    } else {
        return None;
    };
    Some(Parsed {
        method: method.to_string(),
        version: version.to_string(),
        path,
        host,
        https,
    })
}

/// The head with its request line in origin form, as the host expects it.
pub(crate) fn origin_form(head: &[u8], parsed: &Parsed) -> Vec<u8> {
    let rest = head
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(&head[head.len()..], |at| &head[at + 1..]);
    let mut out = format!("{} {} {}\r\n", parsed.method, parsed.path, parsed.version).into_bytes();
    out.extend_from_slice(rest);
    out
}

/// The head as it is sent on: any `Connection` header is replaced by `Connection: close`, so the host
/// ends the connection after its answer, and the relay ends with it.
pub(crate) fn forwardable(head: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 24);
    for line in head.split_inclusive(|byte| *byte == b'\n') {
        if line.len() >= 11 && line[..11].eq_ignore_ascii_case(b"connection:") {
            continue;
        }
        if line == &b"\r\n"[..] {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(line);
    }
    out
}

pub(crate) fn reply(client: &mut impl crate::Client, status: &str, body: &str) -> io::Result<()> {
    reply_on(client, status, body)
}

/// Writes an answer of the relay's own on any stream, plain or inside TLS.
pub(crate) fn reply_on(client: &mut impl Write, status: &str, body: &str) -> io::Result<()> {
    write!(
        client,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_and_absolute_forms_are_read_and_the_head_is_made_origin_form() {
        let head = b"GET /a?b=c HTTP/1.1\r\nhost: x.example\r\n\r\n";
        let parsed = parse(head).unwrap();
        assert_eq!(
            (parsed.path.as_str(), parsed.host.as_str()),
            ("/a?b=c", "x.example")
        );
        assert_eq!(origin_form(head, &parsed), head.to_vec());

        let proxied = b"GET http://x.example:8080/a?b=c HTTP/1.1\r\nUser-Agent: t\r\n\r\n";
        let parsed = parse(proxied).unwrap();
        assert_eq!(
            (parsed.path.as_str(), parsed.host.as_str()),
            ("/a?b=c", "x.example:8080")
        );
        assert_eq!(
            origin_form(proxied, &parsed),
            b"GET /a?b=c HTTP/1.1\r\nUser-Agent: t\r\n\r\n".to_vec()
        );
        assert_eq!(
            parse(b"GET http://x.example HTTP/1.1\r\n\r\n")
                .unwrap()
                .path,
            "/"
        );
        assert!(parse(b"GET / HTTP/2\r\nHost: x\r\n\r\n").is_none());
        assert!(parse(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").is_none());
        assert!(parse(b"GARBAGE\r\n\r\n").is_none());
    }

    #[test]
    fn a_connect_request_names_its_host_and_port() {
        assert_eq!(
            parse_connect(b"CONNECT x.example:443 HTTP/1.1\r\nHost: x.example:443\r\n\r\n"),
            Some(("x.example".to_string(), 443))
        );
        assert_eq!(parse_connect(b"CONNECT x.example HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn the_forwarded_head_closes_the_connection_once() {
        let head =
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nCONNECTION: upgrade\r\n\r\n";
        assert_eq!(
            forwardable(head),
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec()
        );
    }
}
