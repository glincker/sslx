//! Staged connection diagnosis: each stage has a status, a stable code and a fix.

use std::net::{SocketAddr, ToSocketAddrs};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::Serialize;

use crate::cert::guard;
use crate::cert::hostport::hostname_matches as name_matches;
use crate::cert::tls::{self, TlsConnectionInfo};
use crate::cert::{CertInfo, KeyType};
use crate::commands::check::printable;
use crate::error::{ErrorCode, ErrorReport};
use crate::output::{box_chars, colors};

const STAGES: [&str; 7] = ["dns", "tcp", "tls", "trust", "hostname", "expiry", "key"];

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Pass,
    Warn,
    Fail,
    Skip,
}

#[derive(Serialize)]
struct Stage {
    stage: &'static str,
    status: Status,
    /// Never rename one: scripts match on it.
    code: &'static str,
    message: String,
    fix: Option<String>,
}

struct Limits {
    timeout_secs: u64,
    warn_days: i64,
    min_rsa_bits: u32,
}

impl Limits {
    fn from_env() -> Self {
        Limits {
            timeout_secs: env_or("SSLX_DOCTOR_TIMEOUT_SECS", 10).max(1),
            warn_days: env_or("SSLX_DOCTOR_WARN_DAYS", 30),
            min_rsa_bits: env_or("SSLX_DOCTOR_MIN_RSA_BITS", 2048),
        }
    }
}

fn env_or<T: FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn pass(stage: &'static str, message: impl Into<String>) -> Stage {
    Stage {
        stage,
        status: Status::Pass,
        code: "ok",
        message: message.into(),
        fix: None,
    }
}

fn problem(
    stage: &'static str,
    status: Status,
    code: &'static str,
    message: impl Into<String>,
    fix: impl Into<String>,
) -> Stage {
    Stage {
        stage,
        status,
        code,
        message: message.into(),
        fix: Some(fix.into()),
    }
}

fn fail(
    stage: &'static str,
    code: ErrorCode,
    message: impl Into<String>,
    fix: impl Into<String>,
) -> Stage {
    problem(stage, Status::Fail, code.as_str(), message, fix)
}

pub fn run(host: &str, port: u16, json: bool, no_color: bool) -> Result<i32> {
    let stages = diagnose(host, port, &Limits::from_env());
    let healthy = stages.iter().all(|s| s.status != Status::Fail);

    if json {
        crate::output::json::print(&serde_json::json!({
            "host": host,
            "port": port,
            "healthy": healthy,
            "stages": stages,
        }))?;
    } else {
        render(host, port, &stages, !no_color && colors::should_color());
    }

    Ok(if healthy { 0 } else { 1 })
}

/// Stops at the first network failure and marks what could not run as skipped.
fn diagnose(host: &str, port: u16, limits: &Limits) -> Vec<Stage> {
    let mut stages = Vec::new();
    connection_stages(host, port, limits, &mut stages);
    for stage in STAGES.iter().skip(stages.len()) {
        stages.push(Stage {
            stage,
            status: Status::Skip,
            code: "skipped",
            message: "Not run because an earlier stage failed".to_string(),
            fix: None,
        });
    }
    stages
}

fn connection_stages(host: &str, port: u16, limits: &Limits, stages: &mut Vec<Stage>) {
    // First address only, the same one the TLS connection uses
    let address = (host, port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut found| found.next());
    let Some(address) = address else {
        stages.push(fail(
            "dns",
            ErrorCode::DnsFailed,
            format!("{host} does not resolve"),
            format!("Check the spelling, then the A/AAAA records: `dig {host}`."),
        ));
        return;
    };
    stages.push(pass("dns", format!("{host} resolves to {}", address.ip())));

    let tcp = tcp_stage(address, limits.timeout_secs);
    let reachable = tcp.status == Status::Pass;
    stages.push(tcp);
    if !reachable {
        return;
    }

    match tls::connect(host, port, None, None, limits.timeout_secs, true) {
        Ok(info) => {
            stages.push(pass(
                "tls",
                format!("{}, {}", info.tls_version, info.cipher_suite),
            ));
            certificate_stages(host, &info, limits, stages);
        }
        Err(e) => {
            let report = ErrorReport::from_chain(&e);
            let fix = if report.code == ErrorCode::Timeout {
                format!("The port accepts TCP but never answers TLS. Check that {port} serves TLS from the first byte.")
            } else {
                format!("Check that port {port} serves TLS 1.2 or 1.3 (not plaintext or STARTTLS).")
            };
            stages.push(fail("tls", report.code, report.message, fix));
        }
    }
}

fn tcp_stage(address: SocketAddr, timeout_secs: u64) -> Stage {
    match guard::connect(&address, Duration::from_secs(timeout_secs)) {
        Ok(_) => pass("tcp", format!("Connected to {address}")),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => fail(
            "tcp",
            ErrorCode::Timeout,
            format!("No answer from {address} in {timeout_secs}s"),
            format!(
                "Allow inbound TCP {} in the firewall or security group.",
                address.port()
            ),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => fail(
            "tcp",
            ErrorCode::ConnectFailed,
            format!("Cannot connect to {address}: {e}"),
            "Check SSLX_DIAL_GUARD, or the local firewall policy.",
        ),
        Err(e) => fail(
            "tcp",
            ErrorCode::ConnectFailed,
            format!("Cannot connect to {address}: {e}"),
            format!("Start the service or open port {}.", address.port()),
        ),
    }
}

fn certificate_stages(
    host: &str,
    info: &TlsConnectionInfo,
    limits: &Limits,
    stages: &mut Vec<Stage>,
) {
    let certs = &info.peer_certs;
    let Some(leaf) = certs.first() else {
        stages.push(fail(
            "trust",
            ErrorCode::InvalidInput,
            "The server sent no readable certificate",
            "Configure the server with a valid certificate chain.",
        ));
        return;
    };
    stages.push(trust_stage(info.trust_error.as_deref(), certs));
    stages.push(hostname_stage(host, leaf));
    stages.push(expiry_stage(certs, limits.warn_days, unix_now()));
    stages.push(key_stage(certs, limits.min_rsa_bits));
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn trust_stage(error: Option<&str>, certs: &[CertInfo]) -> Stage {
    let Some(error) = error else {
        return pass("trust", "Chain leads to a public root");
    };
    let message = format!("Chain is not trusted: {error}");
    let now = unix_now();

    if certs.iter().any(|c| c.not_after.timestamp < now) {
        fail(
            "trust",
            ErrorCode::CertExpired,
            message,
            "Replace the expired certificate in the served chain, see the expiry stage.",
        )
    } else if certs.iter().any(|c| c.not_before.timestamp > now) {
        fail(
            "trust",
            ErrorCode::CertNotYetValid,
            message,
            "Check the clocks, or deploy a certificate that is already valid.",
        )
    } else if certs.len() == 1 && certs[0].subject == certs[0].issuer {
        fail(
            "trust",
            ErrorCode::UntrustedIssuer,
            message,
            "The certificate is self-signed. Get one from a public CA, for example with ACME.",
        )
    } else if error.contains("UnknownIssuer") {
        fail(
            "trust",
            ErrorCode::UntrustedIssuer,
            message,
            "Serve the full chain (leaf, then intermediates). A private CA must be installed on clients.",
        )
    } else {
        fail(
            "trust",
            ErrorCode::CertificateUntrusted,
            message,
            "Run `sslx connect <host> --insecure` and reissue the certificate that breaks the chain.",
        )
    }
}

fn hostname_stage(host: &str, leaf: &CertInfo) -> Stage {
    if leaf.sans.iter().any(|san| name_matches(san, host)) {
        return pass("hostname", format!("{host} is covered by the certificate"));
    }
    let names = if leaf.sans.is_empty() {
        "none".to_string()
    } else {
        leaf.sans.join(", ")
    };
    problem(
        "hostname",
        Status::Fail,
        "hostname_mismatch",
        format!("{host} is not in the certificate SANs ({names})"),
        format!("Reissue the certificate with {host} as a SAN, or connect using a listed name."),
    )
}

/// Judged on the certificate in the chain that runs out first.
fn expiry_stage(certs: &[CertInfo], warn_days: i64, now: i64) -> Stage {
    if let Some(cert) = certs.iter().find(|c| c.not_before.timestamp > now) {
        return fail(
            "expiry",
            ErrorCode::CertNotYetValid,
            format!("{} is valid from {}", cert.subject, cert.not_before),
            "Check the clocks, or deploy a certificate that is already valid.",
        );
    }
    let Some(cert) = certs.iter().min_by_key(|c| c.not_after.timestamp) else {
        return pass("expiry", "No certificates to check");
    };
    let left = cert.not_after.timestamp - now;
    let days = left.div_euclid(86_400);
    let renew = "Renew the certificate, deploy it and reload the server.";

    if left < 0 {
        fail(
            "expiry",
            ErrorCode::CertExpired,
            format!("{} expired on {}", cert.subject, cert.not_after),
            renew,
        )
    } else if days <= warn_days {
        problem(
            "expiry",
            Status::Warn,
            "cert_expiring",
            format!("{} expires in {days} days", cert.subject),
            renew,
        )
    } else {
        pass("expiry", format!("Valid for {days} more days"))
    }
}

fn key_stage(certs: &[CertInfo], min_rsa_bits: u32) -> Stage {
    let weak = certs
        .iter()
        .find(|c| matches!(c.key_type, KeyType::Rsa) && c.key_bits < min_rsa_bits);
    if let Some(cert) = weak {
        return problem(
            "key",
            Status::Fail,
            "weak_key",
            format!(
                "{} uses a {} bit RSA key (minimum {min_rsa_bits})",
                cert.subject, cert.key_bits
            ),
            format!("Generate a key of at least {min_rsa_bits} bits (or ECDSA P-256) and reissue."),
        );
    }
    match certs.first() {
        Some(leaf) if matches!(leaf.key_type, KeyType::Unknown(_)) => problem(
            "key",
            Status::Warn,
            "unknown_key_type",
            format!("Cannot judge the strength of {}", leaf.key_description()),
            "Use an RSA, ECDSA or Ed25519 key.",
        ),
        Some(leaf) => pass("key", leaf.key_description()),
        None => pass("key", "No certificates to check"),
    }
}

fn render(host: &str, port: u16, stages: &[Stage], color: bool) {
    let paint = |code: &'static str| if color { code } else { "" };
    let reset = paint(colors::RESET);

    println!("\n  {}:{port}\n", printable(host));
    for s in stages {
        let (mark, tint) = match s.status {
            Status::Pass => (box_chars::CHECK, paint(colors::BOLD_GREEN)),
            Status::Warn => (box_chars::WARNING, paint(colors::BOLD_YELLOW)),
            Status::Fail => (box_chars::CROSS, paint(colors::BOLD_RED)),
            Status::Skip => ("-", paint(colors::DIM)),
        };
        println!(
            "  {tint}{mark}{reset} {:<10}{}",
            s.stage,
            printable(&s.message)
        );
        if let Some(fix) = &s.fix {
            println!(
                "      {}Fix ({}): {}{reset}",
                paint(colors::DIM),
                s.code,
                printable(fix)
            );
        }
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_matching() {
        assert!(name_matches("*.example.com", "A.example.com."));
        assert!(name_matches("0:0:0:0:0:0:0:1", "::1"));
        assert!(!name_matches("*.example.com", "a.b.example.com"));
        assert!(!name_matches("*.com", "example.com"));
        assert!(!name_matches("10.0.0.1", "127.0.0.1"));
    }
}
