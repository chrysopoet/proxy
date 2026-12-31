//! Generated host names and entries: none panics, every one accepted reads back as itself, and a name
//! entry matches its own host.

use poet_proxy::{Host, HostRule};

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

    fn text(&mut self) -> String {
        const PIECES: &[&str] = &[
            "a", "Z", "0", "-", ".", "*", "*.", "_", " ", ":", ":80", "é", "xn--", "com",
            "example", "\0", "/",
        ];
        let len = (self.next() % 12) as usize;
        (0..len)
            .map(|_| PIECES[(self.next() % PIECES.len() as u64) as usize])
            .collect()
    }
}

#[test]
fn generated_hosts_and_entries_read_back_as_themselves() {
    let mut cases = Cases(11);
    let (mut hosts, mut rules) = (0, 0);
    for _ in 0..20_000 {
        let text = cases.text();
        if let Ok(host) = Host::new(&text) {
            hosts += 1;
            assert_eq!(host.as_str(), text.to_ascii_lowercase());
            assert_eq!(Host::new(host.as_str()), Ok(host.clone()));
            assert!(HostRule::Name(host.clone()).matches(&host));
            assert!(!HostRule::Suffix(host.clone()).matches(&host));
            assert_eq!(Host::from_header(&format!("{text}:8080")), Some(host));
        }
        if let Ok(rule) = HostRule::new(&text) {
            rules += 1;
            assert_eq!(HostRule::new(&rule.text()), Ok(rule));
        }
    }
    // The pieces make valid names often enough for the properties to be checked.
    assert!(
        hosts > 500 && rules > hosts,
        "{hosts} hosts, {rules} entries"
    );
}
