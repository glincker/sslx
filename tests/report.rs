//! `--format sarif|junit|ndjson` for `check` and `scan`.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

use rcgen::{CertificateParams, DnType, KeyPair};
use serde_json::Value;

fn sslx(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run sslx")
}

/// Self-signed certificate whose CN carries XML metacharacters and an escape byte.
fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mut params = CertificateParams::new(vec!["a.test".to_string()]).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "</failure>&\"\u{1b}");
    let key = KeyPair::generate().unwrap();
    let pem = params.self_signed(&key).unwrap().pem();
    std::fs::write(dir.path().join("a&b.pem"), pem).unwrap();
    std::fs::write(
        dir.path().join("policy.json"),
        r#"{"forbid_self_signed": true}"#,
    )
    .unwrap();
    dir
}

fn check(dir: &Path, format: &str) -> String {
    let out = sslx(
        dir,
        &[
            "check",
            "a&b.pem",
            "--policy",
            "policy.json",
            "--format",
            format,
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{format}");
    String::from_utf8(out.stdout).unwrap()
}

/// A port nothing listens on.
fn closed_target() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

#[test]
fn sarif_lists_each_violation_with_its_rule() {
    let dir = fixture();
    let log: Value = serde_json::from_str(&check(dir.path(), "sarif")).unwrap();
    assert_eq!(log["version"], "2.1.0");
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "self_signed");
    let result = &run["results"][0];
    assert_eq!(result["ruleId"], "self_signed");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "a%26b.pem"
    );
}

#[test]
fn junit_escapes_untrusted_fields() {
    let dir = fixture();
    let xml = check(dir.path(), "junit");
    assert!(
        xml.contains("tests=\"1\" failures=\"1\" errors=\"0\""),
        "{xml}"
    );
    assert!(xml.contains("name=\"a&amp;b.pem\""), "{xml}");
    assert!(xml.contains("&lt;/failure&gt;&amp;&quot;?"), "{xml}");
    assert_eq!(xml.matches("</failure>").count(), 1, "{xml}");
    assert!(!xml.contains('\u{1b}'), "{xml}");
}

#[test]
fn ndjson_prints_one_object_per_target() {
    let dir = fixture();
    let text = check(dir.path(), "ndjson");
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["schema_version"], 1);
    assert_eq!(lines[0]["passed"], false);
}

#[test]
fn scan_reports_unreachable_hosts() {
    let dir = fixture();
    let target = closed_target();

    let out = sslx(dir.path(), &["scan", &target, "--format", "junit"]);
    assert_eq!(out.status.code(), Some(1));
    let xml = String::from_utf8(out.stdout).unwrap();
    assert!(xml.contains("errors=\"1\""), "{xml}");
    assert!(xml.contains("<error type="), "{xml}");

    let out = sslx(dir.path(), &["scan", &target, "--format", "ndjson"]);
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(row["status"], "error");

    let out = sslx(dir.path(), &["scan", &target, "--format", "sarif"]);
    let log: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(log["runs"][0]["results"].as_array().unwrap().len(), 1);
}

#[test]
fn unknown_or_conflicting_format_is_a_usage_error() {
    let dir = fixture();
    for args in [
        ["--json", "scan", "localhost", "--format", "yaml"],
        ["--json", "scan", "localhost", "--format", "sarif"],
    ] {
        let out = sslx(dir.path(), &args);
        assert_eq!(out.status.code(), Some(10));
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["error"]["code"], "usage", "{body}");
    }
}
