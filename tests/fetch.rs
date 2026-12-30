//! fetch against a local server, and asn1 on good and hostile input.

use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;

fn sslx(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run sslx")
}

fn json(name: &str, output: &Output) -> Value {
    let value: Value = serde_json::from_slice(&output.stdout).expect("invalid JSON");
    let path = format!(
        "{}/schema/v1/{}.schema.json",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let schema = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&value), "{}: {}", name, value);
    value
}

fn self_signed_server() -> (String, Vec<u8>) {
    let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = signed.cert.der().to_vec();
    let key = PrivatePkcs8KeyDer::from(signed.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![signed.cert.der().clone()], PrivateKeyDer::Pkcs8(key))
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
    (addr, der)
}

#[test]
fn fetch_saves_an_untrusted_chain_and_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (addr, der) = self_signed_server();

    let output = sslx(d, &["fetch", &addr, "--out", "chain.pem", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("not trusted"));
    let report = json("fetch", &output);
    assert_eq!(report["trusted"], false);
    assert_eq!(report["certificates"].as_array().unwrap().len(), 1);

    let saved = std::fs::read_to_string(d.join("chain.pem")).unwrap();
    assert_eq!(report["pem"], saved.as_str());
    let certs = sslx::cert::parser::parse_cert_data(saved.as_bytes()).unwrap();
    assert_eq!(
        certs[0].sha256_fingerprint,
        sslx::cert::parser::sha256_of(&der)
    );

    std::fs::write(d.join("chain.pem"), "keep").unwrap();
    let again = sslx(d, &["fetch", &addr, "--out", "chain.pem"]);
    assert_eq!(again.status.code(), Some(10));
    assert_eq!(
        std::fs::read_to_string(d.join("chain.pem")).unwrap(),
        "keep"
    );

    // Without --out stdout is the PEM alone
    let piped = sslx(d, &["fetch", &addr]);
    assert_eq!(String::from_utf8_lossy(&piped.stdout), saved);
}

#[test]
fn asn1_shows_structure_but_no_key_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let generated = sslx(d, &["generate", "--cn", "asn1.test"]);
    assert!(generated.status.success(), "{:?}", generated);

    let output = sslx(d, &["asn1", "cert.pem", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let report = json("asn1", &output);
    assert_eq!(report["truncated"], false);
    let nodes = report["blocks"][0]["nodes"].as_array().unwrap();
    assert_eq!(nodes[0]["offset"], 0);
    assert_eq!(nodes[0]["name"], "SEQUENCE");
    assert!(nodes.iter().any(|n| n["value"] == "asn1.test"));

    let key = json("asn1", &sslx(d, &["asn1", "key.pem", "--json"]));
    for node in key["blocks"][0]["nodes"].as_array().unwrap() {
        if node["name"] == "OCTET STRING" || node["name"] == "BIT STRING" {
            assert_eq!(node["value"], Value::Null);
        }
    }
}

#[test]
fn asn1_limits_and_rejects_bad_input() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();

    // Sequences nested past the depth limit
    let mut deep: Vec<u8> = vec![0x05, 0x00];
    for _ in 0..50 {
        deep.splice(0..0, [0x30, deep.len() as u8]);
    }
    std::fs::write(d.join("deep.der"), &deep).unwrap();
    let report = json("asn1", &sslx(d, &["asn1", "deep.der", "--json"]));
    assert_eq!(report["truncated"], true);

    let bad: [&[u8]; 6] = [
        b"",
        b"\x30",
        b"\x30\x82\xff\xff",
        b"\x30\x80\x00\x00",
        b"\x30\x89\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\x30\x03\x02\x05\x01",
    ];
    for input in bad {
        std::fs::write(d.join("bad.der"), input).unwrap();
        let output = sslx(d, &["asn1", "bad.der"]);
        assert_eq!(output.status.code(), Some(10), "{:?}", input);
    }

    std::fs::write(d.join("big.der"), vec![0; (1 << 20) + 1]).unwrap();
    assert_eq!(sslx(d, &["asn1", "big.der"]).status.code(), Some(10));
}
