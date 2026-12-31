use super::{Host, Shared};
use base64::prelude::{Engine, BASE64_STANDARD};

impl Shared {
    pub(super) fn substitute(&self, host: &Host, head: &[u8]) -> (Vec<u8>, usize) {
        let mut output = Vec::with_capacity(head.len());
        let mut count = 0;
        for line in head.split_inclusive(|b| *b == b'\n') {
            if !line
                .get(..14)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"authorization:"))
            {
                output.extend_from_slice(line);
                continue;
            }
            let value = line[14..].trim_ascii();
            if value
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"basic "))
            {
                if let Some(encoded) = self.basic(host, value[6..].trim_ascii()) {
                    output.extend_from_slice(b"Authorization: Basic ");
                    output.extend_from_slice(encoded.as_bytes());
                    output.extend_from_slice(b"\r\n");
                    count += 1;
                } else {
                    output.extend_from_slice(line);
                }
            } else {
                let (replaced, n) = self.rules.substitute(&self.prefix, host, line);
                output.extend_from_slice(&replaced);
                count += n;
            }
        }
        (output, count)
    }

    fn basic(&self, host: &Host, value: &[u8]) -> Option<String> {
        let mut pair = BASE64_STANDARD.decode(value).ok()?;
        let start = pair.iter().position(|b| *b == b':')? + 1;
        let password = std::str::from_utf8(&pair[start..]).ok()?;
        let name = password.strip_prefix(&self.prefix)?;
        let token = self.rules.bound_secret(host, name)?;
        pair.truncate(start);
        pair.extend_from_slice(token.value());
        Some(BASE64_STANDARD.encode(pair))
    }
}
