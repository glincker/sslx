//! `doctor` against local servers.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;

fn serve(handle: impl Fn(TcpStream) + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || listener.incoming().flatten().for_each(handle));
    addr
}

/// Self-signed server for `name`, expiring `days` from now.
fn tls_server(name: &str, days: i64) -> String {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(400);
    params.not_after = now + time::Duration::days(days);
    let cert = params.self_signed(&key).unwrap();

    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    let config = Arc::new(config);

    serve(move |mut tcp| {
        let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
        // Read until the client hangs up so it never sees a reset
        let _ = rustls::Stream::new(&mut conn, &mut tcp).read_to_end(&mut Vec::new());
    })
}

fn sslx(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .args(args)
        .env_remove("SSLX_DOCTOR_TIMEOUT_SECS")
        .env_remove("SSLX_DOCTOR_WARN_DAYS")
        .env_remove("SSLX_DOCTOR_MIN_RSA_BITS")
        .output()
        .expect("failed to run sslx")
}

fn doctor(addr: &str, exit: i32) -> Value {
    let output = sslx(&["doctor", addr, "--json"]);
    assert_eq!(output.status.code(), Some(exit), "{:?}", output);
    let report: Value = serde_json::from_slice(&output.stdout).expect("invalid JSON");

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v1/doctor.schema.json");
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&report), "{report}");
    report
}

/// `status:code` of one stage.
fn stage(report: &Value, name: &str) -> String {
    let stages = report["stages"].as_array().unwrap();
    let found = stages.iter().find(|s| s["stage"] == name).unwrap();
    format!(
        "{}:{}",
        found["status"].as_str().unwrap(),
        found["code"].as_str().unwrap()
    )
}

#[test]
fn self_signed_fails_trust_only() {
    let report = doctor(&tls_server("127.0.0.1", 200), 1);
    assert_eq!(report["healthy"], false);
    for name in ["dns", "tcp", "tls", "hostname", "expiry", "key"] {
        assert_eq!(stage(&report, name), "pass:ok", "{name}");
    }
    assert_eq!(stage(&report, "trust"), "fail:untrusted_issuer");
}

#[test]
fn wrong_name_and_near_expiry() {
    let report = doctor(&tls_server("other.example.com", 5), 1);
    assert_eq!(stage(&report, "hostname"), "fail:hostname_mismatch");
    assert_eq!(stage(&report, "expiry"), "warn:cert_expiring");
}

#[test]
fn expired_certificate() {
    let report = doctor(&tls_server("127.0.0.1", -1), 1);
    assert_eq!(stage(&report, "expiry"), "fail:cert_expired");
    assert_eq!(stage(&report, "trust"), "fail:cert_expired");
}

#[test]
fn closed_port_skips_the_rest() {
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let report = doctor(&addr, 1);
    assert_eq!(stage(&report, "tcp"), "fail:connect_failed");
    for name in ["tls", "trust", "hostname", "expiry", "key"] {
        assert_eq!(stage(&report, name), "skip:skipped", "{name}");
    }
}

#[test]
fn plaintext_port_fails_tls() {
    let addr = serve(|mut tcp| {
        let _ = tcp.read(&mut [0; 4096]);
        let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        let _ = tcp.read_to_end(&mut Vec::new());
    });
    let report = doctor(&addr, 1);
    assert_eq!(stage(&report, "tcp"), "pass:ok");
    assert_eq!(stage(&report, "tls"), "fail:tls_handshake_failed");
}

#[test]
fn text_output_shows_fix() {
    let output = sslx(&["--no-color", "doctor", &tls_server("127.0.0.1", 200)]);
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Fix (untrusted_issuer)"), "{text}");
}
