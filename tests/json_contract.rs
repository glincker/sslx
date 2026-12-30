//! Real `--json` output validated against the published schemas in `schema/v1`.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use serde_json::Value;
use sslx::error::ErrorCode;

fn sslx(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run sslx")
}

fn schema(name: &str) -> Value {
    let path = format!(
        "{}/schema/v1/{}.schema.json",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).expect(&path);
    serde_json::from_str(&text).expect(&path)
}

/// Published schemas stay open for additions; tests close them to catch undocumented fields.
fn close(node: &mut Value) {
    match node {
        Value::Object(map) => {
            if map.contains_key("properties") {
                map.insert("additionalProperties".into(), Value::Bool(false));
            }
            map.values_mut().for_each(close);
        }
        Value::Array(items) => items.iter_mut().for_each(close),
        _ => {}
    }
}

fn assert_valid(name: &str, instance: &Value) {
    let mut schema = schema(name);
    close(&mut schema);
    let validator = jsonschema::validator_for(&schema).expect(name);
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{}: {:?}\n{}", name, errors, instance);
}

/// Runs with `--json`, checks the exit code and that stdout alone matches the schema.
fn check(dir: &Path, name: &str, exit: i32, args: &[&str]) -> Value {
    let mut args = args.to_vec();
    args.insert(0, "--json");
    let output = sslx(dir, &args);
    assert_eq!(output.status.code(), Some(exit), "{:?}: {:?}", args, output);
    assert!(output.stderr.is_empty(), "{:?}: {:?}", args, output);
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout is not JSON");
    assert_valid(name, &value);
    value
}

fn fails(dir: &Path, exit: i32, code: ErrorCode, args: &[&str]) -> Value {
    let value = check(dir, "error", exit, args);
    assert_eq!(value["error"]["code"], code.as_str(), "{:?}", args);
    assert!(!value["error"]["message"].as_str().unwrap().is_empty());
    assert!(!value["error"]["hint"].as_str().unwrap().is_empty());
    value
}

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temp dir");
    let out = sslx(dir.path(), &["generate", "--cn", "contract.test"]);
    assert!(out.status.success(), "{:?}", out);
    dir
}

fn self_signed_server() -> String {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key.into())
    .unwrap();
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            while conn.is_handshaking() && conn.complete_io(&mut stream).is_ok() {}
        }
    });
    addr
}

#[test]
fn file_commands_match_their_schemas() {
    let dir = workspace();
    let d = dir.path();

    check(
        d,
        "generate",
        0,
        &["generate", "--out", ".", "--force", "--cn", "a.test"],
    );
    check(d, "csr", 0, &["csr", "--cn", "a.test", "--force"]);
    check(d, "generate", 0, &["generate", "--force"]);
    check(d, "inspect", 0, &["inspect", "cert.pem"]);
    check(
        d,
        "convert",
        0,
        &["convert", "cert.pem", "--to", "der", "--out", "c.der"],
    );
    check(d, "match", 0, &["match", "cert.pem", "key.pem"]);

    let ok = check(d, "verify", 0, &["verify", "cert.pem", "--ca", "cert.pem"]);
    assert_eq!(ok["error_code"], Value::Null);
}

#[test]
fn every_decode_shape_matches_the_schema() {
    let dir = workspace();
    let d = dir.path();
    assert!(sslx(d, &["csr", "--cn", "a.test", "--force"])
        .status
        .success());
    std::fs::write(d.join("pub.pem"), "-----BEGIN PUBLIC KEY-----\n").unwrap();

    for input in ["cert.pem", "csr.pem", "key.pem", "pub.pem"] {
        check(d, "decode", 0, &["decode", input]);
    }
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln";
    check(d, "decode", 0, &["decode", jwt]);
    let unknown = check(d, "decode", 5, &["decode", "nonsense"]);
    assert_eq!(unknown["error_code"], "unknown_format");
}

#[test]
fn verify_failure_keeps_its_shape_and_adds_a_code() {
    let dir = workspace();
    let d = dir.path();
    std::fs::create_dir(d.join("other")).unwrap();
    assert!(sslx(d, &["generate", "--out", "other"]).status.success());

    let args = ["verify", "cert.pem", "--ca", "other/cert.pem"];
    let report = check(d, "verify", 3, &args);
    assert!(report["error"].is_string());
    assert_eq!(report["error_code"], "untrusted_issuer");
    assert!(report["hint"].is_string());
}

#[test]
fn network_commands_match_their_schemas() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let addr = self_signed_server();

    check(d, "connect", 0, &["connect", &addr, "--insecure"]);
    check(d, "grade", 1, &["grade", &addr]);
    check(d, "expiry", 0, &["expiry", &addr]);
    fails(d, 10, ErrorCode::CertificateUntrusted, &["connect", &addr]);

    // Port 1 is not listening
    fails(d, 10, ErrorCode::ConnectFailed, &["connect", "127.0.0.1:1"]);
    let rows = check(d, "expiry", 1, &["expiry", "127.0.0.1:1"]);
    assert_eq!(rows[0]["error_code"], "connect_failed");
    assert!(rows[0]["error"].is_string());
}

#[test]
fn failures_report_stable_codes() {
    use ErrorCode::*;

    let dir = workspace();
    let d = dir.path();
    std::fs::write(d.join("junk.pem"), "junk").unwrap();

    let missing = fails(d, 10, FileNotFound, &["inspect", "missing.pem"]);
    let message = missing["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("can't read missing.pem: "),
        "{}",
        message
    );

    fails(d, 10, InvalidInput, &["inspect", "junk.pem"]);
    fails(d, 10, Unsupported, &["inspect", "cert.pem", "--verbose"]);
    fails(d, 10, KeyExists, &["generate"]);
    fails(d, 10, KeyExists, &["csr", "--cn", "a.test"]);
    fails(d, 10, InvalidArgument, &["generate", "--key-type", "dsa"]);
    fails(d, 10, WriteFailed, &["generate", "--out", "no/such/dir"]);
    fails(
        d,
        10,
        InvalidArgument,
        &["convert", "cert.pem", "--to", "pem"],
    );
    fails(d, 10, Unsupported, &["convert", "cert.pem", "--to", "jks"]);
    fails(d, 10, Pkcs12Failed, &["extract", "junk.pem"]);
    fails(d, 10, FileNotFound, &["verify", "cert.pem", "--ca", "none"]);
    fails(
        d,
        10,
        InvalidInput,
        &["verify", "junk.pem", "--ca", "cert.pem"],
    );
    fails(d, 10, FileNotFound, &["match", "cert.pem", "none"]);
}

#[test]
fn usage_errors_report_a_code_and_keep_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for args in [&["bogus"][..], &["inspect"], &["verify", "a.pem"], &[]] {
        fails(d, 2, ErrorCode::Usage, args);
    }

    // Without --json clap still writes to stderr, and --help is not a failure
    let plain = sslx(d, &["bogus"]);
    assert_eq!(plain.status.code(), Some(2));
    assert!(plain.stdout.is_empty() && !plain.stderr.is_empty());
    let help = sslx(d, &["--json", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
}

#[test]
fn text_errors_are_unchanged_without_json() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("junk.pem"), "junk").unwrap();
    let output = sslx(dir.path(), &["inspect", "junk.pem"]);
    assert_eq!(output.status.code(), Some(10));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("error: Unrecognized certificate format in 'junk.pem'"));
    assert!(stderr.contains("\nHint: For PKCS12 (.p12/.pfx)"));
}

#[test]
fn schemas_and_docs_list_every_code() {
    let expected: Vec<&str> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
    let listed = &schema("error")["properties"]["error"]["properties"]["code"]["enum"];
    assert_eq!(listed, &serde_json::json!(expected));

    let docs = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/schema/README.md"))
        .expect("schema/README.md");
    for code in expected {
        assert!(docs.contains(&format!("| `{}` |", code)), "{}", code);
    }
}
