use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use base64::prelude::{Engine, BASE64_STANDARD};
use poet_proxy::{Decision, Rules};

use crate::serve::accept_until_stopped;
use crate::{Relays, Shared, IO_TIMEOUT};

pub(super) trait Client: Read + Write + Send + Sized + 'static {
    fn configure(&self) -> io::Result<()>;
    fn try_clone(&self) -> io::Result<Self>;
    fn shutdown(&self, how: Shutdown) -> io::Result<()>;
}

macro_rules! client {
    ($socket:ty) => {
        impl Client for $socket {
            fn configure(&self) -> io::Result<()> {
                self.set_nonblocking(false)?;
                self.set_read_timeout(Some(IO_TIMEOUT))?;
                self.set_write_timeout(Some(IO_TIMEOUT))
            }
            fn try_clone(&self) -> io::Result<Self> {
                <$socket>::try_clone(self)
            }
            fn shutdown(&self, how: Shutdown) -> io::Result<()> {
                <$socket>::shutdown(self, how)
            }
        }
    };
}

client!(TcpStream);
#[cfg(unix)]
client!(UnixStream);

/// Authenticated HTTP proxy on IPv4 loopback. Dropping it stops the listener.
pub struct Loopback {
    address: SocketAddr,
    password: String,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

impl Relays {
    /// Bind an authenticated loopback proxy. Port zero requests a free port.
    pub fn loopback(&self, rules: &Rules, port: u16) -> io::Result<Loopback> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
        let address = listener.local_addr()?;
        let mut bytes = [0; 24];
        getrandom::fill(&mut bytes).map_err(|_| io::Error::other("no proxy entropy"))?;
        let password = base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(bytes);
        let token = BASE64_STANDARD.encode(format!("poet-proxy:{password}"));
        let shared = self.shared(rules, Some(format!("Basic {token}")))?;
        let state = shared.clone();
        let worker = thread::spawn(move || {
            accept_until_stopped(move || listener.accept().map(|p| p.0), state)
        });
        Ok(Loopback {
            address,
            password,
            shared,
            worker: Some(worker),
        })
    }
}

impl Loopback {
    /// Receive future decisions in record order until close. Drop to unsubscribe.
    pub fn subscribe(&self) -> Receiver<Decision> {
        self.shared.subscribe()
    }

    /// Snapshot of all decisions so far.
    pub fn decisions(&self) -> Vec<Decision> {
        self.shared.decisions()
    }

    /// Proxy URL for the child's environment. Contains a session credential.
    pub fn proxy_url(&self) -> String {
        format!("http://poet-proxy:{}@{}", self.password, self.address)
    }

    /// PEM certificate for programs using inspected HTTPS.
    pub fn trust_anchor(&self) -> Option<String> {
        self.shared.authority.as_ref().map(|a| a.pem().to_owned())
    }

    /// Stop listening and return all decisions.
    pub fn close(mut self) -> Vec<Decision> {
        self.stop();
        self.shared.decisions()
    }

    fn stop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.shared.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.address);
            let _ = worker.join();
        }
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(super) fn authenticate(head: Vec<u8>, expected: Option<&str>) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(head.len());
    let mut supplied = None;
    for line in head.split_inclusive(|b| *b == b'\n') {
        if let Some(i) = line.iter().position(|b| *b == b':') {
            if line[..i]
                .trim_ascii()
                .eq_ignore_ascii_case(b"proxy-authorization")
            {
                if supplied.replace(line[i + 1..].trim_ascii()).is_some() {
                    return None;
                }
                continue;
            }
        }
        clean.extend_from_slice(line);
    }
    if expected.is_some_and(|token| supplied != Some(token.as_bytes())) {
        return None;
    }
    Some(clean)
}
