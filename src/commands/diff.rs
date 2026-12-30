//! Field by field comparison of the certificate chains of two hosts or files.

use std::path::Path;

use anyhow::Result;
use serde_json::{json, Value};

use crate::cert::parser::parse_cert_file;
use crate::cert::tls::{connect_with, TlsOptions};
use crate::cert::CertInfo;
use crate::commands::check::printable;
use crate::output::util::parse_host_port;
use crate::output::{box_chars, colors};

const TIMEOUT_ENV: &str = "SSLX_DIFF_TIMEOUT";
const DEFAULT_TIMEOUT_SECS: u64 = 10;
const TIME_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

struct Side {
    kind: &'static str,
    certs: Vec<CertInfo>,
}

/// A missing path is reported as a file error, not looked up as a host name.
fn looks_like_file(input: &str) -> bool {
    let path = Path::new(input);
    path.is_file()
        || input.contains(['/', '\\'])
        || path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "pem" | "crt" | "cer" | "der"))
}

fn load(input: &str) -> Result<Side> {
    if looks_like_file(input) {
        return Ok(Side {
            kind: "file",
            certs: parse_cert_file(input)?,
        });
    }
    let timeout = std::env::var(TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&s: &u64| s > 0)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    let (host, port) = parse_host_port(input);
    // Untrusted chains are compared too, so trust is not enforced here
    let info = connect_with(
        &host,
        port,
        None,
        None,
        timeout,
        true,
        &TlsOptions::default(),
    )?;
    Ok(Side {
        kind: "host",
        certs: info.peer_certs,
    })
}

/// Values that depend on the clock (days remaining) are left out on purpose.
fn fields(cert: &CertInfo) -> [(&'static str, Value); 11] {
    let mut sans = cert.sans.clone();
    sans.sort();
    [
        ("subject", json!(cert.subject)),
        ("issuer", json!(cert.issuer)),
        ("serial", json!(cert.serial_hex)),
        ("not_before", json!(cert.not_before.format(TIME_FORMAT))),
        ("not_after", json!(cert.not_after.format(TIME_FORMAT))),
        ("key_type", json!(cert.key_type.to_string())),
        ("key_bits", json!(cert.key_bits)),
        ("sans", json!(sans)),
        ("public_key_sha256", json!(cert.public_key_sha256)),
        ("sha256_fingerprint", json!(cert.sha256_fingerprint)),
        ("is_ca", json!(cert.is_ca)),
    ]
}

struct Difference {
    index: usize,
    field: &'static str,
    left: Value,
    right: Value,
}

/// Chains are compared by position, the leaf being index 0.
fn compare(left: &[CertInfo], right: &[CertInfo]) -> Vec<Difference> {
    let mut found = Vec::new();
    for index in 0..left.len().max(right.len()) {
        match (left.get(index), right.get(index)) {
            (Some(a), Some(b)) => {
                for ((field, left), (_, right)) in fields(a).into_iter().zip(fields(b)) {
                    if left != right {
                        found.push(Difference {
                            index,
                            field,
                            left,
                            right,
                        });
                    }
                }
            }
            (a, b) => found.push(Difference {
                index,
                field: "certificate",
                left: json!(a.map(|c| &c.subject)),
                right: json!(b.map(|c| &c.subject)),
            }),
        }
    }
    found
}

fn show(value: &Value) -> String {
    let text = match value {
        Value::Null => "(none)".to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", "),
        other => other.to_string(),
    };
    printable(&text)
}

pub fn run(left: &str, right: &str, json: bool, no_color: bool) -> Result<i32> {
    let a = load(left)?;
    let b = load(right)?;
    let differences = compare(&a.certs, &b.certs);
    let identical = differences.is_empty();

    if json {
        let side = |input: &str, side: &Side| {
            json!({
                "input": input,
                "kind": side.kind,
                "certificates": side.certs.len(),
            })
        };
        let list: Vec<Value> = differences
            .iter()
            .map(|d| {
                json!({
                    "index": d.index,
                    "field": d.field,
                    "left": d.left,
                    "right": d.right,
                })
            })
            .collect();
        crate::output::json::print(&json!({
            "left": side(left, &a),
            "right": side(right, &b),
            "identical": identical,
            "differences": list,
        }))?;
    } else {
        let color = !no_color && colors::should_color();
        let paint = |code: &'static str| if color { code } else { "" };
        let reset = paint(colors::RESET);
        println!();
        if identical {
            println!(
                "  {}{}{reset} identical, {} certificate(s)",
                paint(colors::BOLD_GREEN),
                box_chars::CHECK,
                a.certs.len()
            );
        } else {
            println!(
                "  {}{}{reset} {} difference(s)",
                paint(colors::BOLD_RED),
                box_chars::CROSS,
                differences.len()
            );
            println!("    - {}", printable(left));
            println!("    + {}", printable(right));
            let mut current = None;
            for d in &differences {
                if current != Some(d.index) {
                    current = Some(d.index);
                    let role = if d.index == 0 { "leaf" } else { "chain" };
                    println!("\n  {role} [{}]", d.index);
                }
                println!("    {}", d.field);
                println!("      - {}", show(&d.left));
                println!("      + {}", show(&d.right));
            }
        }
        println!();
    }

    Ok(if identical { 0 } else { 1 })
}
