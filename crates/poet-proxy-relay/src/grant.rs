use super::{Host, Id, Lookup, Outcome, Receipt};
use aws_lc_rs::digest::{Context, Digest, SHA256};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};

/// A proposed operation supplied by a trusted host.
pub struct Request<'a> {
    /// Host-verified executable image of the caller, opened for reading.
    pub client: &'a mut File,
    /// Exact DNS name, without a port.
    pub host: &'a Host,
    /// HTTPS service port.
    pub port: u16,
    /// HTTP method.
    pub method: &'a str,
    /// Exact operation resource.
    pub path: &'a str,
}

/// A one-use grant for an exact executable image and HTTPS metadata operation.
pub struct Grant {
    lookup: Lookup,
    program: PathBuf,
    image: Digest,
    path: String,
}

fn digest(file: &mut File) -> io::Result<Digest> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected executable file"));
    }
    file.rewind()?;
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 16384];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            return Ok(hash.finish());
        }
        hash.update(&buffer[..n]);
    }
}

impl Lookup {
    /// Pin the trusted executable and a literal resource. No query or encoded path.
    pub fn pin(self, program: &Path, path: &str) -> io::Result<Grant> {
        if !super::valid_path(path)
            || path.contains(['?', '%'])
            || path.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err(io::Error::other("invalid operation path"));
        }
        let program = std::path::absolute(program)?;
        let image = digest(&mut File::open(&program)?)?;
        Ok(Grant {
            lookup: self,
            program,
            image,
            path: path.into(),
        })
    }
}

/// Redacted disposition of the optional inspection step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Inspection {
    /// The request failed its original grant. No inspection was run.
    OutsideGrant,
    /// The inspector further narrowed the grant.
    Blocked,
    /// The configured inspector could not decide.
    Unavailable,
    /// The inspector allowed the request to proceed under the original policy.
    Passed,
}

impl Grant {
    /// Inspect only validated metadata. An unavailable inspector denies the request.
    pub fn inspect(
        self,
        id: Id,
        mut request: Request<'_>,
        inspector: impl FnOnce(&Host, &str) -> io::Result<bool>,
    ) -> (Receipt, Inspection) {
        let denied = Receipt {
            id,
            outcome: Outcome::Denied,
        };
        if !self.permits(&mut request) {
            return (denied, Inspection::OutsideGrant);
        }
        match inspector(request.host, request.path) {
            Ok(true) => (self.execute(id, request), Inspection::Passed),
            Ok(false) => (denied, Inspection::Blocked),
            Err(_) => (denied, Inspection::Unavailable),
        }
    }

    fn permits(&self, request: &mut Request<'_>) -> bool {
        request.host == &self.lookup.host
            && self.lookup.shared.rules.allowing(request.host).is_some()
            && self
                .lookup
                .shared
                .rules
                .bound_secret(request.host, &self.lookup.binding)
                .is_some()
            && request.port == 443
            && request.method == "HEAD"
            && request.path == self.path
            && digest(request.client).is_ok_and(|d| d.as_ref() == self.image.as_ref())
            && File::open(&self.program)
                .and_then(|mut file| digest(&mut file))
                .is_ok_and(|d| d.as_ref() == self.image.as_ref())
    }

    /// Check the operation and client before resolving a name or releasing a credential.
    pub fn execute(self, id: Id, mut request: Request<'_>) -> Receipt {
        if !self.permits(&mut request) {
            return Receipt {
                id,
                outcome: Outcome::Denied,
            };
        }
        self.lookup.head(id, request.host, request.path)
    }
}
