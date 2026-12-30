//! connect, grade and expiry against local servers.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::sync::{mpsc, Arc};
use std::thread;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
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

#[test]
fn test_insecure_still_checks_handshake_signature() {
    // Shows one certificate but signs the handshake with a key that is not its own
    let shown = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let other = KeyPair::generate().unwrap().serialize_der();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(other)))
        .unwrap();
    let certified = rustls::sign::CertifiedKey::new(vec![shown.cert.der().clone()], key);
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    let config = Arc::new(config);
    let addr = serve(move |mut tcp| {
        let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
        let _ = rustls::Stream::new(&mut conn, &mut tcp).read_to_end(&mut Vec::new());
    });

    let output = sslx(&["connect", &addr, "--insecure"]);
    assert_eq!(output.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&output.stderr).contains("BadSignature"));
}

/// A CA, a server certificate for 127.0.0.1 and a client certificate, written to one directory.
struct Pki {
    dir: tempfile::TempDir,
    ca: rcgen::Certificate,
    server: (rcgen::Certificate, KeyPair),
}

impl Pki {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(params, ca_key);
        let leaf = |name: &str| {
            let key = KeyPair::generate().unwrap();
            let params = CertificateParams::new(vec![name.to_string()]).unwrap();
            (params.signed_by(&key, &issuer).unwrap(), key)
        };
        let server = leaf("127.0.0.1");
        let (client, client_key) = leaf("client");

        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, data: String| std::fs::write(dir.path().join(name), data).unwrap();
        write("ca.pem", ca.pem());
        write("client.pem", client.pem());
        write("client.key", client_key.serialize_pem());
        Pki { dir, ca, server }
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).to_str().unwrap().to_string()
    }

    /// Serves TLS after `prelude`, and reports how many client certificates arrived.
    fn serve(
        &self,
        client_auth: bool,
        prelude: fn(&mut TcpStream),
    ) -> (String, mpsc::Receiver<usize>) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if client_auth {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.ca.der().clone()).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let key = PrivatePkcs8KeyDer::from(self.server.1.serialize_der());
        let chain = vec![self.server.0.der().clone()];
        let config = Arc::new(
            builder
                .with_single_cert(chain, PrivateKeyDer::Pkcs8(key))
                .unwrap(),
        );

        let (sender, receiver) = mpsc::channel();
        let addr = serve(move |mut tcp| {
            prelude(&mut tcp);
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let _ = rustls::Stream::new(&mut conn, &mut tcp).read_to_end(&mut Vec::new());
            let _ = sender.send(conn.peer_certificates().map_or(0, <[_]>::len));
        });
        (addr, receiver)
    }
}

fn postgres_accepts(tcp: &mut TcpStream) {
    tcp.read_exact(&mut [0; 8]).unwrap();
    tcp.write_all(b"S").unwrap();
}

#[test]
fn test_ca_replaces_public_roots() {
    let pki = Pki::new();
    let (addr, _clients) = pki.serve(false, |_| {});
    let ca = pki.path("ca.pem");

    assert_eq!(sslx(&["connect", &addr]).status.code(), Some(10));
    assert_eq!(
        sslx(&["connect", &addr, "--ca", &ca]).status.code(),
        Some(0)
    );
    // Kept alive so its files are not removed
    let other_pki = Pki::new();
    let other = other_pki.path("ca.pem");
    assert_eq!(
        sslx(&["connect", &addr, "--ca", &other]).status.code(),
        Some(10)
    );

    let report = json(&sslx(&["expiry", &addr, "--ca", &other, "--json"]));
    assert_eq!(report[0]["error_code"], "certificate_untrusted");
}

#[test]
fn test_ca_file_without_certificates_is_rejected() {
    let pki = Pki::new();
    let empty = pki.path("empty.pem");
    std::fs::write(&empty, "").unwrap();
    for ca in [empty, pki.path("client.key")] {
        let output = sslx(&["connect", "127.0.0.1:1", "--ca", &ca, "--json"]);
        assert_eq!(output.status.code(), Some(10));
        assert!(String::from_utf8_lossy(&output.stdout).contains("invalid_input"));
    }
}

#[test]
fn test_connect_sends_client_certificate() {
    let pki = Pki::new();
    let (addr, clients) = pki.serve(true, |_| {});
    let output = sslx(&[
        "connect",
        &addr,
        "--ca",
        &pki.path("ca.pem"),
        "--cert",
        &pki.path("client.pem"),
        "--key",
        &pki.path("client.key"),
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(clients.recv().unwrap(), 1);
}

#[test]
fn test_starttls_postgres() {
    let pki = Pki::new();
    let (addr, _clients) = pki.serve(false, postgres_accepts);
    let ca = pki.path("ca.pem");
    let output = sslx(&["connect", &addr, "--ca", &ca, "--starttls", "postgres"]);
    assert_eq!(output.status.code(), Some(0));

    let refusing = serve(|mut tcp| {
        let _ = tcp.read_exact(&mut [0; 8]);
        let _ = tcp.write_all(b"N");
    });
    let output = sslx(&["connect", &refusing, "--starttls", "postgres"]);
    assert_eq!(output.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&output.stderr).contains("refused TLS"));
}
