//! connect, grade and expiry against local servers.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn serve(handle: impl Fn(TcpStream) + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || listener.incoming().flatten().for_each(handle));
    addr
}

fn self_signed_server() -> String {
    let signed = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(signed.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![signed.cert.der().clone()], PrivateKeyDer::Pkcs8(key))
        .unwrap();
    let config = Arc::new(config);

    serve(move |mut tcp| {
        let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
        // Read until the client hangs up so it never sees a reset
        let _ = rustls::Stream::new(&mut conn, &mut tcp).read_to_end(&mut Vec::new());
    })
}

fn plaintext_server() -> String {
    serve(|mut tcp| {
        let _ = tcp.read(&mut [0; 4096]);
        let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        let _ = tcp.read_to_end(&mut Vec::new());
    })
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

#[test]
fn test_connect_untrusted_cert_fails() {
    let output = sslx(&["connect", &self_signed_server()]);
    assert_eq!(output.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&output.stderr).contains("UnknownIssuer"));
}

#[test]
fn test_connect_insecure_shows_chain() {
    let output = sslx(&["connect", &self_signed_server(), "--insecure", "--json"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        json(&output)["chain"]["certificates"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn test_grade_untrusted_cert_is_f() {
    let output = sslx(&["grade", &self_signed_server(), "--json"]);
    assert_eq!(output.status.code(), Some(1));
    let report = json(&output);
    assert_eq!(report["grade"], "F");
    let status = |category: &str| {
        let findings = report["findings"].as_array().unwrap();
        let finding = findings.iter().find(|f| f["category"] == category).unwrap();
        finding["status"].clone()
    };
    assert_eq!(status("Trust"), "fail");
    assert_eq!(status("Hostname"), "pass");
}

#[test]
fn test_expiry_accepts_untrusted_cert() {
    let output = sslx(&["expiry", &self_signed_server(), "--json"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(json(&output)[0]["status"], "Ok");
}

#[test]
fn test_non_tls_peer_fails() {
    let addr = plaintext_server();
    for args in [
        vec!["connect", &addr],
        vec!["connect", &addr, "--insecure"],
        vec!["grade", &addr],
    ] {
        let output = sslx(&args);
        assert_eq!(output.status.code(), Some(10), "{:?}", args);
        assert!(String::from_utf8_lossy(&output.stderr).contains("TLS handshake failed"));
    }

    let output = sslx(&["expiry", &addr, "--json"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json(&output)[0]["status"], "Error");
}
