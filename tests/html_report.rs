//! `report` turns `scan --json` output into one HTML file.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::{json, Value};

fn sslx(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("failed to run sslx")
}

fn row(target: &str, status: &str, subject: &str, days: i64) -> Value {
    json!({
        "target": target,
        "status": status,
        "subject": subject,
        "expires": "2027-01-01",
        "days_remaining": days,
        "tls_version": "TLSv1.3",
        "trust_error": null,
        "violations": [],
        "error": null,
        "error_code": null,
        "hint": null
    })
}

fn write(dir: &Path, name: &str, rows: &[Value]) {
    let scan = json!({
        "schema_version": 1,
        "total": rows.len(),
        "failed": 0,
        "results": rows,
    });
    std::fs::write(dir.join(name), scan.to_string()).unwrap();
}

#[test]
fn escapes_untrusted_fields_and_has_no_script() {
    let dir = tempfile::tempdir().unwrap();
    let subject = "<script>alert('x')</script>&\"\u{1b}\u{202e}";
    write(
        dir.path(),
        "now.json",
        &[row("a.test:443", "ok", subject, 30)],
    );

    let out = sslx(dir.path(), &["report", "now.json", "--out", "r.html"]);
    assert!(out.status.success(), "{out:?}");
    let html = std::fs::read_to_string(dir.path().join("r.html")).unwrap();
    assert!(!html.contains("<script"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;??"),
        "{html}"
    );
    assert!(!html.contains("Changes since last scan"), "{html}");
}

#[test]
fn previous_lists_new_removed_and_changed() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "old.json",
        &[
            row("same.test:443", "ok", "CN=same", 31),
            row("moved.test:443", "ok", "CN=moved", 31),
            row("gone.test:443", "ok", "CN=gone", 31),
        ],
    );
    write(
        dir.path(),
        "now.json",
        &[
            row("same.test:443", "ok", "CN=same", 30),
            row("moved.test:443", "expired", "CN=moved", -1),
            row("added.test:443", "ok", "CN=added", 30),
        ],
    );

    let out = sslx(
        dir.path(),
        &[
            "--json",
            "report",
            "now.json",
            "--out",
            "r.html",
            "--previous",
            "old.json",
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["total"], 3);
    assert_eq!(body["failed"], 1);
    assert_eq!(
        body["changes"],
        json!({
            "new": ["added.test:443"],
            "removed": ["gone.test:443"],
            "changed": ["moved.test:443"]
        })
    );

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v1/report.schema.json");
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(jsonschema::validator_for(&schema).unwrap().is_valid(&body));
}

#[test]
fn bad_input_reports_a_code() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bad.json"), "{}").unwrap();
    for (input, code) in [
        ("bad.json", "invalid_input"),
        ("none.json", "file_not_found"),
    ] {
        let out = sslx(dir.path(), &["--json", "report", input, "--out", "r.html"]);
        assert_eq!(out.status.code(), Some(10), "{out:?}");
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["error"]["code"], code, "{body}");
    }
}
