//! Offline fixtures and stand-in servers for relay tests.
#![warn(missing_docs)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Reads an HTTP request head up to `\r\n\r\n` or EOF.
pub fn read_http_head(stream: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// A local stand-in that accepts one HTTP request and replies with `204 No Content`.
pub fn origin() -> (SocketAddr, JoinHandle<String>) {
    origin_responding("HTTP/1.1 204 No Content\r\n\r\n")
}

/// A local stand-in that accepts one HTTP request and replies with `response`.
pub fn origin_responding(response: &'static str) -> (SocketAddr, JoinHandle<String>) {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        stream.write_all(response.as_bytes()).unwrap();
        head
    });
    (addr, worker)
}

/// A multi-request local HTTP stand-in that records received heads and counts connections.
pub struct HttpStandIn {
    /// The loopback address the stand-in listens on.
    pub address: SocketAddr,
    /// Raw request heads received, in arrival order.
    pub received: Arc<Mutex<Vec<String>>>,
    /// Total accepted TCP connections.
    pub connections: Arc<AtomicUsize>,
}

impl HttpStandIn {
    /// Starts an HTTP stand-in whose full HTTP response for each request head is returned by `reply`.
    pub fn spawn(reply: impl Fn(&str) -> String + Send + 'static) -> HttpStandIn {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (seen, count) = (received.clone(), connections.clone());
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let text = read_http_head(&mut stream);
                let response = reply(&text);
                seen.lock().unwrap().push(text);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        HttpStandIn {
            address,
            received,
            connections,
        }
    }

    /// Starts an HTTP stand-in that replies `200 OK` with body `ok`.
    pub fn ok() -> HttpStandIn {
        Self::spawn(|_| {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
        })
    }

    /// Starts an HTTP stand-in that echoes the `Authorization` header as `auth=<value>`.
    pub fn echo_auth() -> HttpStandIn {
        Self::spawn(|text| {
            let auth = text
                .lines()
                .find_map(|line| line.strip_prefix("Authorization: "))
                .unwrap_or("none");
            let body = format!("auth={auth}");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        })
    }
}

/// A local TCP stand-in for tunnels that echoes every received byte back on each connection.
pub fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buffer = [0u8; 1024];
                while let Ok(read) = stream.read(&mut buffer) {
                    if read == 0 || stream.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

/// Sends `raw` to a Unix relay socket, closes the write half, and returns the full response.
#[cfg(unix)]
pub fn ask_unix(socket: &Path, raw: &str) -> String {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}
