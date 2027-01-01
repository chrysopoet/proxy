//! Secrets, bindings, placeholders, and Authorization-header placeholder substitution.

use std::fmt;

use crate::Error;

use super::Host;

/// The placeholder a confined program holds in place of the secret `name`: the caller's `prefix`,
/// then the name. It is the same on every run, and holds nothing of the value.
pub fn placeholder(prefix: &str, name: &str) -> String {
    format!("{prefix}{name}")
}

/// Checks a secret's name: letters, digits and `_`, at least one.
pub(crate) fn check_secret_name(name: &str) -> Result<(), Error> {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Ok(())
    } else {
        Err(Error::BadSecretName(name.to_string()))
    }
}

/// A secret: a name the policy uses, and its real value. Its `Debug` never shows the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    name: String,
    value: Vec<u8>,
}

impl Secret {
    /// Makes a secret. The name is letters, digits and `_`; the value is not empty.
    pub fn new(name: &str, value: impl Into<Vec<u8>>) -> Result<Secret, Error> {
        let value = value.into();
        check_secret_name(name)?;
        if value.is_empty() {
            return Err(Error::SecretEmpty(name.to_string()));
        }
        Ok(Secret {
            name: name.to_string(),
            value,
        })
    }

    /// The name of the secret.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The real value. Only the adapter that writes a request reads it.
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({}, <redacted>)", self.name)
    }
}

/// A secret, and the hosts it may be sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretBinding {
    /// The name of the secret.
    pub name: String,
    /// The hosts it may be sent to. Other hosts never get its value.
    pub hosts: Vec<Host>,
}

/// Replaces placeholders for `secret_indices` inside `Authorization:` header lines of `head`.
pub(super) fn substitute_headers(
    prefix: &str,
    secrets: &[Secret],
    secret_indices: &[usize],
    head: &[u8],
) -> (Vec<u8>, usize) {
    let mut out: Option<Vec<u8>> = None;
    let mut copied_until = 0usize;
    let mut count = 0usize;
    let mut needle = Vec::new();
    let mut offset = 0usize;
    while offset < head.len() {
        let line_end = match head[offset..].iter().position(|&b| b == b'\n') {
            Some(rel) => offset + rel + 1,
            None => head.len(),
        };
        let line = &head[offset..line_end];
        if line.len() >= 14
            && (line[0] | 0x20) == b'a'
            && line[..14].eq_ignore_ascii_case(b"authorization:")
        {
            let mut owned: Option<Vec<u8>> = None;
            for &idx in secret_indices {
                let secret = &secrets[idx];
                needle.clear();
                needle.extend_from_slice(prefix.as_bytes());
                needle.extend_from_slice(secret.name().as_bytes());
                let cur: &[u8] = owned.as_deref().unwrap_or(line);
                if let Some((replaced, n)) = replace_all_if_present(cur, &needle, secret.value()) {
                    owned = Some(replaced);
                    count += n;
                }
            }
            if let Some(replaced_line) = owned {
                let buf = out.get_or_insert_with(|| Vec::with_capacity(head.len()));
                buf.extend_from_slice(&head[copied_until..offset]);
                buf.extend_from_slice(&replaced_line);
                copied_until = line_end;
            }
        }
        offset = line_end;
    }
    match out {
        Some(mut buf) => {
            buf.extend_from_slice(&head[copied_until..]);
            (buf, count)
        }
        None => (head.to_vec(), 0),
    }
}

fn replace_all_if_present(text: &[u8], from: &[u8], to: &[u8]) -> Option<(Vec<u8>, usize)> {
    let first = *from.first()?;
    if text.len() < from.len() {
        return None;
    }
    let first_match = find_subslice(text, from, first)?;
    let mut out = Vec::with_capacity(text.len());
    out.extend_from_slice(&text[..first_match]);
    out.extend_from_slice(to);
    let mut count = 1usize;
    let mut pos = first_match + from.len();
    while let Some(rel) = find_subslice(&text[pos..], from, first) {
        let m = pos + rel;
        out.extend_from_slice(&text[pos..m]);
        out.extend_from_slice(to);
        count += 1;
        pos = m + from.len();
    }
    out.extend_from_slice(&text[pos..]);
    Some((out, count))
}

fn find_subslice(haystack: &[u8], needle: &[u8], first: u8) -> Option<usize> {
    let nlen = needle.len();
    if haystack.len() < nlen {
        return None;
    }
    let limit = haystack.len() - nlen + 1;
    let mut i = 0;
    while i < limit {
        let rel = haystack[i..limit].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if &haystack[pos..pos + nlen] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_have_checked_names_and_values_that_never_print() {
        assert!(Secret::new("TOKEN_2", "v").is_ok());
        assert!(Secret::new("bad-name", "v").is_err());
        assert!(Secret::new("", "v").is_err());
        assert!(Secret::new("TOKEN", "").is_err());
        let secret = Secret::new("TOKEN", "hunter2").unwrap();
        assert_eq!(format!("{secret:?}"), "Secret(TOKEN, <redacted>)");
    }
}
