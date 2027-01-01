//! Public IP address checks for egress destinations.

use std::net::{IpAddr, Ipv4Addr};

/// Whether an address is one a confined program may reach: not loopback, private, link-local,
/// unique local, shared (100.64/10), documentation, benchmark, multicast, unspecified or broadcast.
/// An IPv4-mapped IPv6 address is judged as its IPv4 address.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let [a, b, c, d, e, f, g, h] = v6.segments();
            // An IPv4 address carried inside an IPv6 one is judged as that address: the NAT64 prefix
            // 64:ff9b::/96 carries it in the last 32 bits, and 6to4 (2002::/16) in the next 32.
            if [a, b, c, d, e, f] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return is_public_v4(embedded(g, h));
            }
            if a == 0x2002 {
                return is_public_v4(embedded(b, c));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // IPv4-compatible (::/96), deprecated, and not judged by the rules.
                || [a, b, c, d, e, f] == [0; 6]
                // Local-use NAT64 (64:ff9b:1::/48), Teredo and its prefixes (2001::/23), documentation
                // (2001:db8::/32, 3fff::/20), the discard prefix (100::/64).
                || [a, b, c] == [0x64, 0xff9b, 1]
                || (a == 0x2001 && b < 0x200)
                || (a == 0x2001 && b == 0x0db8)
                || (a == 0x3fff && b < 0x1000)
                || [a, b, c, d] == [0x100, 0, 0, 0]
                // Unique local (fc00::/7), link-local (fe80::/10), site-local (fec0::/10).
                || a & 0xfe00 == 0xfc00
                || a & 0xffc0 == 0xfe80
                || a & 0xffc0 == 0xfec0)
        }
    }
}

/// The IPv4 address written in two IPv6 segments.
fn embedded(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
}

/// Whether an IPv4 address is one a confined program may reach.
fn is_public_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // This network (0/8), shared address space (100.64/10), benchmarking (198.18/15), IETF
        // protocol assignments (192.0.0/24), and reserved (240/4, which holds the broadcast address).
        || a == 0
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 198 && (b & 0xfe) == 18)
        || (a == 192 && b == 0 && c == 0)
        || a >= 240)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_carried_inside_an_ipv6_address_is_judged_as_the_ipv4_address() {
        for public in ["64:ff9b::808:808", "2002:808:808::1"] {
            assert!(is_public(public.parse().unwrap()), "{public} is public");
        }
        for private in [
            "64:ff9b::a00:1",
            "64:ff9b::c0a8:101",
            "2002:c0a8:101::1",
            "2002:7f00:1::1",
            "64:ff9b:1::808:808",
            "2001::1",
            "2001:db8::1",
            "3fff::1",
            "::a00:1",
            "100::1",
            "fec0::1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private} is private");
        }
    }

    #[test]
    fn only_public_addresses_are_reachable() {
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "2606:4700:4700::1111",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public} is public");
        }
        for private in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "192.0.2.1",
            "198.18.0.1",
            "192.0.0.8",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.10",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private} is private");
        }
    }
}
