//! `explain`, `schema`, `check` and `scan` against their published schemas.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use sslx::error::ErrorCode;

fn sslx(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .current_dir(dir)
        .env_remove("SSLX_SCAN_CONCURRENCY")
        .args(args)
        .output()
        .expect("failed to run sslx")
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

/// Runs with `--json`, checks the exit code and that stdout alone matches the schema.
fn check(dir: &Path, name: &str, exit: i32, args: &[&str]) -> Value {
    let mut args = args.to_vec();
    args.insert(0, "--json");
    let output = sslx(dir, &args);
    assert_eq!(output.status.code(), Some(exit), "{:?}: {:?}", args, output);
    assert!(output.stderr.is_empty(), "{:?}: {:?}", args, output);
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout is not JSON");

    let path = format!(
        "{}/schema/v1/{}.schema.json",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).expect(&path);
    let mut schema: Value = serde_json::from_str(&text).expect(&path);
    close(&mut schema);
    let validator = jsonschema::validator_for(&schema).expect(name);
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{}: {:?}\n{}", name, errors, value);
    value
}

fn fails(dir: &Path, code: ErrorCode, args: &[&str]) {
    let value = check(dir, "error", 10, args);
    assert_eq!(value["error"]["code"], code.as_str(), "{:?}", args);
}

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("temp dir");
    let out = sslx(dir.path(), &["generate", "--cn", "commands.test"]);
    assert!(out.status.success(), "{:?}", out);
    std::fs::write(dir.path().join("open.json"), "{}").unwrap();
    std::fs::write(
        dir.path().join("strict.json"),
        r#"{"forbid_self_signed": true}"#,
    )
    .unwrap();
    dir
}

#[test]
fn explain_lists_every_code() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let all = check(d, "explain", 0, &["explain"]);
    let listed: Vec<&str> = all["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["code"].as_str().unwrap())
        .collect();
    for code in ErrorCode::ALL {
        assert!(listed.contains(&code.as_str()), "{code}");
    }
    assert!(listed.contains(&"san_missing"));

    let one = check(d, "explain", 0, &["explain", "dns_failed"]);
    assert_eq!(one["codes"].as_array().unwrap().len(), 1);
    fails(d, ErrorCode::InvalidArgument, &["explain", "nope"]);
}

#[test]
fn schema_describes_commands_and_flags() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let all = check(d, "schema", 0, &["schema"]);
    let commands = all["commands"].as_array().unwrap();
    for c in commands {
        let name = c["name"].as_str().unwrap();
        assert!(
            name == "mcp" || c["output_schema"].is_object(),
            "no output schema for {name}"
        );
    }
    assert!(!commands.iter().any(|c| c["name"] == "help"));

    let scan = check(d, "schema", 0, &["schema", "scan"]);
    let scan = &scan["commands"][0];
    assert_eq!(scan["args"][0]["name"], "targets");
    assert_eq!(scan["args"][0]["multiple"], true);
    let flags: Vec<&Value> = scan["flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| &f["long"])
        .collect();
    assert_eq!(flags, ["--from", "--concurrency", "--policy", "--format"]);
    fails(d, ErrorCode::InvalidArgument, &["schema", "nope"]);
}

#[test]
fn check_exits_1_on_violations() {
    let dir = workspace();
    let d = dir.path();
    let ok = check(
        d,
        "check",
        0,
        &["check", "cert.pem", "--policy", "open.json"],
    );
    assert_eq!(ok["passed"], true);

    let bad = check(
        d,
        "check",
        1,
        &["check", "cert.pem", "--policy", "strict.json"],
    );
    assert_eq!(bad["results"][0]["violations"][0]["code"], "self_signed");

    std::fs::write(d.join("typo.json"), r#"{"forbid_selfsigned": true}"#).unwrap();
    fails(
        d,
        ErrorCode::InvalidInput,
        &["check", "cert.pem", "--policy", "typo.json"],
    );
    fails(
        d,
        ErrorCode::FileNotFound,
        &["check", "cert.pem", "--policy", "none.json"],
    );
}

#[test]
fn scan_reports_each_target_in_order() {
    let dir = workspace();
    let d = dir.path();
    // Nothing listens on these ports
    std::fs::write(d.join("hosts"), "# comment\n\n127.0.0.1:2\n").unwrap();
    let report = check(
        d,
        "scan",
        1,
        &[
            "scan",
            "127.0.0.1:1",
            "--from",
            "hosts",
            "--concurrency",
            "2",
        ],
    );
    assert_eq!(report["total"], 2);
    assert_eq!(report["results"][0]["target"], "127.0.0.1:1");
    assert_eq!(report["results"][1]["target"], "127.0.0.1:2");
    assert_eq!(report["results"][1]["error_code"], "connect_failed");

    fails(d, ErrorCode::InvalidArgument, &["scan"]);
    fails(
        d,
        ErrorCode::InvalidArgument,
        &["scan", "127.0.0.1:1", "--concurrency", "0"],
    );
}
