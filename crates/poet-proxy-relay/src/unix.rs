//! Private Unix domain socket listener (`Relay`) and `Relays::open`.

use std::fs;
use std::io;
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use poet_proxy::{Decision, Rules};
use tempfile::TempDir;

use crate::serve::accept_until_stopped;
use crate::{Relays, Shared};

/// The longest path a Unix socket can have on macOS (104 bytes, with its terminator). Longer is
/// refused, since the socket could not be bound.
const SOCKET_PATH_LIMIT: usize = 100;

impl Relays {
    /// Opens a relay that enforces `rules`, on a Unix socket in a new folder under this one. Fails
    /// with the system's error when it cannot listen.
    pub fn open(&self, rules: &Rules) -> io::Result<Relay> {
        fs::create_dir_all(&self.folder)?;
        let dir = tempfile::Builder::new()
            .prefix("relay")
            .tempdir_in(&self.folder)?;
        let socket = dir.path().join("relay.sock");
        if socket.as_os_str().len() >= SOCKET_PATH_LIMIT {
            return Err(io::Error::other(format!(
                "the socket path is too long: {}",
                socket.display()
            )));
        }
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let identity = socket_identity(&socket)?;
        let (wake, stop) = UnixStream::pair()?;
        let shared = self.shared(rules, None)?;
        let worker = {
            let shared = shared.clone();
            thread::spawn(move || {
                accept_until_stopped(move || accept_unix(&listener, &stop), shared)
            })
        };
        Ok(Relay {
            _dir: dir,
            socket,
            identity,
            wake,
            shared,
            worker: Some(worker),
        })
    }
}

fn socket_identity(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(io::Error::other("expected a Unix socket"));
    }
    Ok((meta.dev(), meta.ino()))
}

fn accept_unix(listener: &UnixListener, stop: &UnixStream) -> io::Result<UnixStream> {
    use rustix::event::{poll, PollFd, PollFlags};
    let mut fds = [
        PollFd::new(listener, PollFlags::IN),
        PollFd::new(stop, PollFlags::IN),
    ];
    poll(&mut fds, None)?;
    if !fds[1].revents().is_empty() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let (stream, _) = listener.accept()?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// A relay open on a Unix socket. Dropping it closes it, and removes the socket.
pub struct Relay {
    _dir: TempDir,
    socket: PathBuf,
    identity: (u64, u64),
    wake: UnixStream,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

impl Relay {
    /// Whether the listener is still running at its original private socket.
    /// A snapshot for admission, not a guarantee of later delivery.
    pub fn available(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
            && socket_identity(&self.socket).is_ok_and(|id| id == self.identity)
    }

    /// Receive future decisions in record order until close. Drop to unsubscribe.
    pub fn subscribe(&self) -> Receiver<Decision> {
        self.shared.subscribe()
    }

    /// The Unix socket a program's requests come to.
    pub fn address(&self) -> &Path {
        &self.socket
    }

    /// The decisions taken so far, in the order they were taken.
    pub fn decisions(&self) -> Vec<Decision> {
        self.shared.decisions()
    }

    /// Stops listening, waits for the requests in progress, and returns every decision.
    pub fn close(mut self) -> Vec<Decision> {
        self.stop();
        self.shared.decisions()
    }

    /// The certificate, in PEM, of the authority the relay inspects HTTPS with, which the program
    /// must trust; `None` for a relay that inspects nothing.
    pub fn trust_anchor(&self) -> Option<String> {
        self.shared
            .authority
            .as_ref()
            .map(|authority| authority.pem().to_string())
    }

    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            // Wake the listener even if its public pathname vanished or was replaced.
            let _ = self.wake.shutdown(Shutdown::Write);
            let _ = worker.join();
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    #[test]
    fn shutdown_after_missing_or_replaced_socket_never_contacts_the_replacement() {
        let root = tempfile::tempdir().unwrap();
        let rules = Rules::new(vec![], vec![], vec![]).unwrap();
        for replace in [false, true] {
            let relay = Relays::new(root.path(), "placeholder")
                .open(&rules)
                .unwrap();
            assert!(relay.available());
            fs::remove_file(relay.address()).unwrap();
            let other = replace.then(|| UnixListener::bind(relay.address()).unwrap());
            assert!(!relay.available());
            let (done, wait) = channel();
            let worker = thread::spawn(move || done.send(relay.close()).unwrap());
            assert!(wait
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .is_empty());
            worker.join().unwrap();
            if let Some(listener) = other {
                listener.set_nonblocking(true).unwrap();
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }
}
