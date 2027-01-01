use crate::http::{read_head, HEAD_LIMIT};
use crate::{operation::Id, Relays, CONNECT_TIMEOUT, IO_TIMEOUT};
use base64::prelude::{Engine, BASE64_STANDARD};
use poet_proxy::Secret;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

/// CONNECT state, independent of the later origin response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyState {
    /// About to contact the configured proxy.
    Started,
    /// The proxy confirmed a tunnel.
    Open,
    /// The proxy was unavailable or failed to establish a tunnel.
    Failed,
}

/// No headers, credentials, response text or request paths are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProxyEvent {
    /// Unique within the configured route.
    pub tunnel: u64,
    /// Caller scope and operation, if provided.
    pub operation: Option<Id>,
    /// Tunnel outcome.
    pub state: ProxyState,
}

pub(super) struct Proxy {
    endpoint: SocketAddr,
    credentials: Option<Secret>,
    events: Sender<ProxyEvent>,
    serial: AtomicU64,
}

impl Relays {
    /// Require CONNECT through a trusted proxy. Use only over a protected link.
    pub fn via_proxy(
        mut self,
        endpoint: SocketAddr,
        credentials: Option<Secret>,
    ) -> (Self, Receiver<ProxyEvent>) {
        let (events, rx) = channel();
        self.proxy = Some(Arc::new(Proxy {
            endpoint,
            credentials,
            events,
            serial: AtomicU64::new(1),
        }));
        (self, rx)
    }
}

impl Proxy {
    pub(super) fn connect(&self, addr: SocketAddr, operation: Option<Id>) -> io::Result<TcpStream> {
        let tunnel = self.serial.fetch_add(1, Ordering::Relaxed);
        let emit = |state| {
            let _ = self.events.send(ProxyEvent {
                tunnel,
                operation,
                state,
            });
        };
        emit(ProxyState::Started);
        let result = self.open(addr);
        emit(if result.is_ok() {
            ProxyState::Open
        } else {
            ProxyState::Failed
        });
        result
    }

    fn open(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let mut socket = TcpStream::connect_timeout(&self.endpoint, CONNECT_TIMEOUT)?;
        socket.set_read_timeout(Some(IO_TIMEOUT))?;
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        write!(socket, "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n")?;
        if let Some(secret) = &self.credentials {
            let token = BASE64_STANDARD.encode(secret.value());
            write!(socket, "Proxy-Authorization: Basic {token}\r\n")?;
        }
        socket.write_all(b"\r\n")?;
        let Some((head, rest)) = read_head(&mut socket)? else {
            return Err(io::Error::other("missing CONNECT response"));
        };
        if !rest.is_empty()
            || head.len() > HEAD_LIMIT
            || !(head.starts_with(b"HTTP/1.1 200 ") || head.starts_with(b"HTTP/1.0 200 "))
        {
            return Err(io::Error::other("invalid CONNECT response"));
        }
        Ok(socket)
    }
}
