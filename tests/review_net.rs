//! Name checks, client certificate handling, deadlines and warnings, against local servers.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn serve(handle: impl Fn(TcpStream) + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || listener.incoming().flatten().for_each(handle));
    addr
}

/// A server whose certificate only covers `name`, and the PEM of the CA that signed it.
fn server(name: &str) -> (String, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let config = Arc::new(config);
    let addr = serve(move |mut tcp| {
        let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
        let _ = rustls::Stream::new(&mut conn, &mut tcp).read_to_end(&mut Vec::new());
    });
    (addr, ca.pem())
}

fn sslx(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .args(args)
        .output()
        .expect("failed to run sslx")
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("invalid JSON")
}

fn write(dir: &tempfile::TempDir, name: &str, contents: &str) -> String {
    let path = dir.path().join(name);
    std::fs::write(&path, contents).unwrap();
    path.to_str().unwrap().to_string()
}

#[test]
fn scan_fails_a_name_mismatch() {
    let (addr, _) = server("other.example.com");
    let output = sslx(&["scan", &addr, "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let row = &json(&output)["results"][0];
    assert_eq!(row["status"], "untrusted");
}

#[test]
fn expiry_with_ca_checks_the_name() {
    let dir = tempfile::tempdir().unwrap();
    for (name, status) in [("127.0.0.1", "Ok"), ("other.example.com", "Error")] {
        let (addr, ca) = server(name);
        let ca = write(&dir, "ca.pem", &ca);
        let output = sslx(&["expiry", &addr, "--ca", &ca, "--json"]);
        assert_eq!(json(&output)[0]["status"], status, "{name}");
    }
}

#[test]
fn grade_keeps_the_client_cert_from_an_untrusted_server() {
    let dir = tempfile::tempdir().unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["client".to_string()]).unwrap();
    let cert = write(&dir, "client.pem", &client.cert.pem());
    let key = write(&dir, "client.key", &client.signing_key.serialize_pem());
    let (addr, _) = server("127.0.0.1");
    let output = sslx(&["grade", &addr, "--cert", &cert, "--key", &key]);
    assert_eq!(output.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&output.stderr).contains("UnknownIssuer"));
}

#[test]
fn connect_insecure_reports_why() {
    let (addr, _) = server("127.0.0.1");
    let output = sslx(&["connect", &addr, "--insecure", "--json"]);
    let reason = json(&output)["trust_error"].to_string();
    assert!(reason.contains("UnknownIssuer"), "{reason}");
    let text = sslx(&["connect", &addr, "--insecure", "--no-color"]);
    assert!(String::from_utf8_lossy(&text.stdout).contains("not trusted"));
}

#[test]
fn trickled_starttls_hits_one_deadline() {
    // Each byte arrives well inside the timeout, the whole greeting does not
    let addr = serve(|mut tcp| {
        while tcp.write_all(b"2").is_ok() {
            thread::sleep(Duration::from_millis(200));
        }
    });
    let started = Instant::now();
    let output = sslx(&["connect", &addr, "--starttls", "smtp", "--timeout", "1"]);
    assert_ne!(output.status.code(), Some(0));
    assert!(started.elapsed() < Duration::from_secs(10));
}
