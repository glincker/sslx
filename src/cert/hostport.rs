use std::net::IpAddr;

/// Splits `host:port`, `[v6]:port` or a bare host; the port defaults to 443.
pub fn split(input: &str) -> (String, u16) {
    if let Some(rest) = input.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
            return (host.to_string(), port.unwrap_or(443));
        }
    }
    // More than one colon without brackets is a bare IPv6 address
    match input.split_once(':') {
        Some((host, port)) if !port.contains(':') => match port.parse() {
            Ok(port) => (host.to_string(), port),
            Err(_) => (input.to_string(), 443),
        },
        _ => (input.to_string(), 443),
    }
}

/// Match a SAN against a host name or IP address (RFC 6125 wildcard rules).
pub fn hostname_matches(san: &str, host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return san.parse::<IpAddr>() == Ok(ip);
    }

    let san = san.strip_suffix('.').unwrap_or(san);
    let host = host.strip_suffix('.').unwrap_or(host);
    let Some(suffix) = san.strip_prefix("*.") else {
        return san.eq_ignore_ascii_case(host);
    };

    // At least two labels, so *.com never matches
    let labels = suffix.split('.');
    if labels.clone().count() < 2 || labels.clone().any(str::is_empty) {
        return false;
    }
    host.split_once('.')
        .is_some_and(|(first, rest)| !first.is_empty() && rest.eq_ignore_ascii_case(suffix))
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn hostport_forms() {
        for (input, host, port) in [
            ("example.com", "example.com", 443),
            ("example.com:8443", "example.com", 8443),
            ("127.0.0.1:80", "127.0.0.1", 80),
            ("::1", "::1", 443),
            ("2001:db8::2", "2001:db8::2", 443),
            ("[::1]", "::1", 443),
            ("[::1]:8443", "::1", 8443),
        ] {
            assert_eq!(split(input), (host.to_string(), port), "{input}");
        }
    }
}
