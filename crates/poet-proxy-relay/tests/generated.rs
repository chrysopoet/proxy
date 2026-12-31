//! Generated request heads: whatever a program sends, the relay answers with an HTTP status line,
//! never with a dropped connection, and connects nowhere. Unix only, as the relay is.
#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use poet_proxy::Rules;
use poet_proxy_relay::Relays;

/// A small deterministic random source (splitmix64).
struct Cases(u64);

impl Cases {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// A request head made of pieces a parser meets, in a random order and number.
    fn head(&mut self) -> Vec<u8> {
        const PIECES: &[&[u8]] = &[
            b"GET ",
            b"CONNECT ",
            b"POST ",
            b"get ",
            b"/",
            b"/path?q=1",
            b"http://",
            b"https://",
            b"example.com",
            b"10.0.0.1",
            b"[::1]",
            b":80",
            b":443",
            b":99999",
            b":",
            b" HTTP/1.1",
            b" HTTP/1.0",
            b" HTTP/2",
            b"\r\n",
            b"\n",
            b"Host: ",
            b"host:",
            b"Host: a.test\r\n",
            b"Authorization: Bearer x\r\n",
            b"Content-Length: 5\r\n",
            b"Transfer-Encoding: chunked\r\n",
            b" ",
            b"\t",
            b"\0",
            b"\xff\xfe",
            b"%00",
            b"@",
            b"\r\n\r\n",
        ];
        let mut head = Vec::new();
        for _ in 0..self.below(14) {
            head.extend_from_slice(PIECES[self.below(PIECES.len())]);
        }
        if self.below(4) != 0 {
            head.extend_from_slice(b"\r\n\r\n");
        }
        head
    }
}

#[test]
fn every_generated_head_gets_a_status_line_and_reaches_no_host() {
    let folder = tempfile::tempdir().unwrap();
    // No host is allowed, so nothing may be connected to.
    let relays = Relays::new(folder.path(), "example-placeholder-")
        .resolve_with(|name: &str| panic!("the relay looked up {name}"));
    let relay = relays.open(&Rules::default()).unwrap();
    let mut cases = Cases(7);
    for _ in 0..500 {
        let head = cases.head();
        let mut stream = UnixStream::connect(relay.address()).unwrap();
        stream.write_all(&head).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 400 ") || answer.starts_with(b"HTTP/1.1 403 "),
            "{:?} got {:?}",
            String::from_utf8_lossy(&head),
            String::from_utf8_lossy(&answer)
        );
    }
    assert!(relay.close().iter().all(|decision| !decision.allowed));
}
