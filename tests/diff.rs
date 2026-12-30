//! diff on certificate files and against a local server.

use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use sslx::output::util::der_to_pem;

fn sslx(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run sslx")
}

fn json(output: &Output) -> Value {
    let value: Value = serde_json::from_slice(&output.stdout).expect("invalid JSON");
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v1/diff.schema.json");
    let schema = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&value), "{}", value);
    value
}

fn self_signed(name: &str) -> (CertificateDer<'static>, Vec<u8>) {
    let signed = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    (
        signed.cert.der().clone(),
        signed.signing_key.serialize_der(),
    )
}

fn pem(der: &CertificateDer<'_>) -> String {
    der_to_pem(der.as_ref(), "CERTIFICATE")
}

fn fields(report: &Value) -> Vec<(u64, String)> {
    report["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["index"].as_u64().unwrap(),
                d["field"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn diff_reports_leaf_fields_and_extra_chain_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (a, _) = self_signed("a.test");
    let (b, _) = self_signed("b.test");
    std::fs::write(d.join("a.pem"), pem(&a)).unwrap();
    std::fs::write(d.join("a.der"), a.as_ref()).unwrap();
    std::fs::write(d.join("chain.pem"), pem(&b) + &pem(&a)).unwrap();

    let same = sslx(d, &["diff", "a.pem", "a.der", "--json"]);
    assert_eq!(same.status.code(), Some(0), "{:?}", same);
    assert_eq!(json(&same)["identical"], true);

    let other = sslx(d, &["diff", "a.pem", "chain.pem", "--json"]);
    assert_eq!(other.status.code(), Some(1), "{:?}", other);
    let found = fields(&json(&other));
    assert!(found.contains(&(0, "sans".to_string())), "{:?}", found);
    assert!(found.contains(&(0, "public_key_sha256".to_string())));
    assert!(found.contains(&(1, "certificate".to_string())));
    assert!(!found.contains(&(0, "key_type".to_string())));

    let text = sslx(d, &["diff", "a.pem", "chain.pem", "--no-color"]);
    assert_eq!(text.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&text.stdout).contains("b.test"));
}

#[test]
fn diff_compares_a_live_untrusted_host_with_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (cert, key) = self_signed("localhost");
    std::fs::write(d.join("served.pem"), pem(&cert)).unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut tcp in listener.incoming().flatten() {
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let _ = rustls::Stream::new(&mut conn, &mut tcp).read_to_end(&mut Vec::new());
        }
    });

    let output = sslx(d, &["diff", &addr, "served.pem", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let report = json(&output);
    assert_eq!(report["left"]["kind"], "host");
    assert_eq!(report["right"]["kind"], "file");
}

#[test]
fn diff_reports_a_missing_file_as_a_read_error() {
    let dir = tempfile::tempdir().unwrap();
    let output = sslx(dir.path(), &["diff", "gone.pem", "gone.pem", "--json"]);
    assert_eq!(output.status.code(), Some(10), "{:?}", output);
    let value: Value = serde_json::from_slice(&output.stdout).expect("invalid JSON");
    assert!(value["error"]["message"]
        .as_str()
        .unwrap()
        .contains("gone.pem"));
}
