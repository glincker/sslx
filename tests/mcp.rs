use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn session(dir: &Path, lines: &[String]) -> Vec<Value> {
    session_env(dir, &[], lines)
}

fn session_env(dir: &Path, envs: &[(&str, &str)], lines: &[String]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sslx"))
        .arg("mcp")
        .current_dir(dir)
        .env_remove("SSLX_MCP_ROOT")
        .env_remove("SSLX_MCP_BLOCK_PRIVATE")
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to start sslx mcp");
    let mut stdin = child.stdin.take().unwrap();
    for line in lines {
        writeln!(stdin, "{line}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("stdout must carry protocol only"))
        .collect()
}

fn request(id: u32, method: &str, params: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string()
}

fn call(id: u32, name: &str, arguments: Value) -> String {
    request(
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

#[test]
fn handshake_and_tool_list() {
    let dir = tempfile::tempdir().unwrap();
    let replies = session(
        dir.path(),
        &[
            request(1, "initialize", json!({"protocolVersion": "2025-06-18"})),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
            request(2, "tools/list", json!({})),
            request(3, "server/discover", json!({})),
        ],
    );
    assert_eq!(replies.len(), 3);
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-06-18");
    let names: Vec<_> = replies[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["inspect", "verify", "connect", "grade", "doctor", "expiry"]
    );
    assert_eq!(replies[2]["result"]["supportedVersions"][0], "2026-07-28");
}

#[test]
fn protocol_errors() {
    let dir = tempfile::tempdir().unwrap();
    let meta = json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "1900-01-01"}});
    let replies = session(
        dir.path(),
        &[
            "not json".to_string(),
            request(1, "nope", json!({})),
            call(2, "generate", json!({})),
            request(3, "tools/list", meta),
        ],
    );
    let codes: Vec<_> = replies.iter().map(|r| r["error"]["code"].clone()).collect();
    assert_eq!(codes, [-32700, -32601, -32602, -32022]);
}

#[test]
fn inspect_runs_the_cli() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["mcp.test".to_string()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();

    let replies = session(
        dir.path(),
        &[call(1, "inspect", json!({"file": "cert.pem"}))],
    );
    let result = &replies[0]["result"];
    assert_eq!(result["isError"], false);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("mcp.test"), "{text}");
    serde_json::from_str::<Value>(text).expect("tool output is the CLI JSON");
}

#[test]
fn hostile_arguments_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        ("inspect", json!({"file": "-"})),
        ("inspect", json!({"file": "--help"})),
        ("inspect", json!({"file": "."})),
        ("inspect", json!({"file": 7})),
        ("connect", json!({"host": "localhost", "sni": "-x"})),
        ("connect", json!({"host": "localhost", "insecure": true})),
        ("grade", json!({"host": "a\nb"})),
        ("expiry", json!({"hosts": []})),
        ("expiry", json!({"hosts": ["ok", "--json"]})),
    ];
    let lines: Vec<_> = cases
        .iter()
        .zip(1..)
        .map(|((name, args), id)| call(id, name, args.clone()))
        .collect();

    let replies = session(dir.path(), &lines);
    assert_eq!(replies.len(), cases.len());
    for (reply, case) in replies.iter().zip(&cases) {
        assert_eq!(reply["result"]["isError"], true, "{case:?}");
    }
}

fn assert_refused(replies: &[Value], needle: &str) {
    for reply in replies {
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(needle), "{text}");
    }
}

#[test]
fn files_outside_the_root_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let outside = dir.path().join("secret.pem");
    std::fs::write(&outside, "secret").unwrap();
    let mut paths = vec![
        "../secret.pem".to_string(),
        outside.to_str().unwrap().to_string(),
        "../missing.pem".to_string(),
    ];
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.join("link.pem")).unwrap();
        paths.push("link.pem".to_string());
    }
    let lines: Vec<_> = paths
        .iter()
        .zip(1..)
        .map(|(path, id)| call(id, "inspect", json!({"file": path})))
        .collect();

    assert_refused(&session(&root, &lines), "under the MCP root");
    let env = [("SSLX_MCP_ROOT", root.to_str().unwrap())];
    assert_refused(&session_env(dir.path(), &env, &lines), "under the MCP root");
}

#[test]
fn blocked_addresses_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = [
        call(1, "connect", json!({"host": "169.254.169.254"})),
        call(2, "grade", json!({"host": "[fd00:ec2::254]:80"})),
        call(3, "doctor", json!({"host": "[::ffff:169.254.169.254]:443"})),
        call(4, "expiry", json!({"hosts": ["100.100.100.200"]})),
    ];
    assert_refused(&session(dir.path(), &metadata), "blocked address");

    let local = [call(1, "connect", json!({"host": "127.0.0.1:1"}))];
    let env = [("SSLX_MCP_BLOCK_PRIVATE", "1")];
    assert_refused(&session_env(dir.path(), &env, &local), "blocked address");
}
