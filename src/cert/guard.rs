//! Which addresses may be dialled. Checked on the address actually being connected to,
//! so a name that resolves differently the second time (DNS rebinding) gains nothing.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

/// `metadata` refuses link-local and cloud metadata addresses, `private` internal ones too.
pub const ENV: &str = "SSLX_DIAL_GUARD";

/// The value `mcp` hands to its children.
pub fn child_value(block_private: bool) -> &'static str {
    if block_private {
        "private"
    } else {
        "metadata"
    }
}

/// `None` is unrestricted. An unknown value gives the strict policy, so a typo fails closed.
fn block_private(value: Option<&str>) -> Option<bool> {
    match value.map(str::trim) {
        None | Some("") => None,
        Some("metadata") => Some(false),
        Some(_) => Some(true),
    }
}

/// The only way this crate opens a TCP connection.
pub fn connect(address: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let value = std::env::var_os(ENV).map(|v| v.to_string_lossy().into_owned());
    if block_private(value.as_deref()).is_some_and(|strict| blocked(address.ip(), strict)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("blocked address {} ({ENV})", address.ip()),
        ));
    }
    TcpStream::connect_timeout(address, timeout)
}

/// Link-local and cloud metadata always; internal ranges when asked.
pub fn blocked(ip: IpAddr, block_private: bool) -> bool {
    match ip {
        IpAddr::V4(ip) => blocked_v4(ip, block_private),
        IpAddr::V6(ip) => {
            blocked_v6(ip, block_private)
                || embedded_v4(ip).is_some_and(|v4| blocked_v4(v4, block_private))
        }
    }
}

fn blocked_v4(ip: Ipv4Addr, block_private: bool) -> bool {
    // Metadata endpoints outside 169.254/16: Alibaba, Azure, Oracle classic.
    const METADATA: [Ipv4Addr; 3] = [
        Ipv4Addr::new(100, 100, 100, 200),
        Ipv4Addr::new(168, 63, 129, 16),
        Ipv4Addr::new(192, 0, 0, 192),
    ];
    let [a, b, ..] = ip.octets();
    let internal = ip.is_private()
        || ip.is_loopback()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (18..20).contains(&b));
    ip.is_link_local() || METADATA.contains(&ip) || (block_private && internal)
}

fn blocked_v6(ip: Ipv6Addr, block_private: bool) -> bool {
    // AWS instance metadata and pod identity, then Google.
    const METADATA: [Ipv6Addr; 3] = [
        Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
        Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23),
        Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
    ];
    let first = ip.segments()[0];
    let internal = ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || first & 0xfe00 == 0xfc00
        || first & 0xffc0 == 0xfec0;
    // Local-use NAT64 (RFC 8215): where the IPv4 sits depends on the site, so refuse it all
    let local_nat64 = ip.segments()[..3] == [0x64, 0xff9b, 1];
    first & 0xffc0 == 0xfe80 || local_nat64 || METADATA.contains(&ip) || (block_private && internal)
}

/// IPv4 carried in mapped, translated, compatible, NAT64 and 6to4 addresses.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = ip.octets();
    let tail = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, ..]
        | [0, 0, 0, 0, 0xffff, 0, ..]
        | [0x64, 0xff9b, 0, 0, 0, 0, ..] => Some(tail),
        // `::` and `::1` are IPv6 addresses of their own.
        [0, 0, 0, 0, 0, 0, ..] if u32::from(tail) > 1 => Some(tail),
        [0x2002, ..] => Some(Ipv4Addr::new(o[2], o[3], o[4], o[5])),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{block_private, blocked, child_value};

    #[test]
    fn translated_forms_are_blocked() {
        for ip in ["64:ff9b:1::a9fe:a9fe", "::ffff:0:169.254.169.254"] {
            assert!(blocked(ip.parse().unwrap(), false), "{ip}");
        }
        assert!(blocked("::ffff:0:10.0.0.1".parse().unwrap(), true));
        assert!(!blocked("::ffff:0:8.8.8.8".parse().unwrap(), true));
    }

    #[test]
    fn guard_values() {
        assert_eq!(block_private(None), None);
        assert_eq!(block_private(Some("")), None);
        assert_eq!(block_private(Some(child_value(false))), Some(false));
        assert_eq!(block_private(Some(child_value(true))), Some(true));
        assert_eq!(block_private(Some("metadta")), Some(true));
    }
}
