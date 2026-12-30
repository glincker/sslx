use std::path::Path;
use std::process::{Command, Output};

fn sslx(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to run sslx")
}

fn ok(dir: &Path, args: &[&str]) {
    let out = sslx(dir, args);
    assert!(out.status.success(), "{args:?}: {out:?}");
}

/// The command must fail and leave `file` as it was.
fn refused(dir: &Path, args: &[&str], file: &str) {
    std::fs::write(dir.join(file), "keep").unwrap();
    assert!(!sslx(dir, args).status.success(), "{args:?}");
    assert_eq!(std::fs::read_to_string(dir.join(file)).unwrap(), "keep");
}

#[test]
fn generate_and_csr_overwrite_nothing_without_force() {
    for (args, file) in [
        (&["generate"][..], "cert.pem"),
        (&["generate"][..], "key.pem"),
        (&["csr", "--cn", "a.test"][..], "csr.pem"),
        (&["csr", "--cn", "a.test"][..], "key.pem"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        refused(dir.path(), args, file);
        // Nothing else was written before the refusal.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        ok(dir.path(), &[args, &["--force"]].concat());
    }
}

#[test]
fn convert_needs_force_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    ok(d, &["generate"]);
    let args = ["convert", "cert.pem", "--to", "der", "--out", "c.der"];
    refused(d, &args, "c.der");
    ok(d, &[&args[..], &["--force"]].concat());
    assert_ne!(std::fs::read(d.join("c.der")).unwrap(), b"keep");
}

#[test]
fn extract_needs_force_to_overwrite() {
    // Reuse the unit-test PKCS12 fixture; `convert` does the base64 decoding.
    let b64 = include_str!("../src/cert/pkcs12.rs")
        .split_once("const MODERN: &str = \"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .unwrap()
        .0;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let pem = format!("-----BEGIN PKCS12-----\n{b64}\n-----END PKCS12-----\n");
    std::fs::write(d.join("p12.pem"), pem).unwrap();
    ok(d, &["convert", "p12.pem", "--to", "der", "--out", "a.p12"]);

    let args = ["extract", "a.p12", "--password", "sslx-test"];
    refused(d, &args, "chain.pem");
    assert!(!d.join("cert.pem").exists());
    ok(d, &[&args[..], &["--force"]].concat());
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn keys_are_owner_only_even_when_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key.pem");
        ok(dir.path(), &["generate"]);
        assert_eq!(mode(&key), 0o600);

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        ok(dir.path(), &["csr", "--cn", "a.test", "--force"]);
        assert_eq!(mode(&key), 0o600);

        ok(dir.path(), &["convert", "key.pem", "--to", "der"]);
        assert_eq!(mode(&dir.path().join("key.der")), 0o600);
    }

    #[test]
    fn dangling_symlinks_are_refused() {
        for args in [&["generate"][..], &["generate", "--force"][..]] {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("elsewhere");
            symlink(&target, dir.path().join("key.pem")).unwrap();
            assert!(!sslx(dir.path(), args).status.success(), "{args:?}");
            assert!(!target.exists());
            assert!(!dir.path().join("cert.pem").exists());
        }
    }

    #[test]
    fn force_replaces_a_link_and_not_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "keep").unwrap();
        symlink(&target, dir.path().join("key.pem")).unwrap();
        ok(dir.path(), &["generate", "--force"]);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert_eq!(mode(&dir.path().join("key.pem")), 0o600);
    }

    /// One `inspect` call with the working directory and HOME under control.
    fn mcp_inspect(cwd: &Path, home: &Path, root: Option<&Path>, file: &str) -> String {
        use std::io::Write;
        let mut command = Command::new(env!("CARGO_BIN_EXE_sslx"));
        command
            .arg("mcp")
            .current_dir(cwd)
            .env("HOME", home)
            .env_remove("SSLX_MCP_ROOT")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped());
        if let Some(root) = root {
            command.env("SSLX_MCP_ROOT", root);
        }
        let mut child = command.spawn().unwrap();
        let call = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "inspect", "arguments": {"file": file}},
        });
        writeln!(child.stdin.take().unwrap(), "{call}").unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
    }

    #[test]
    fn mcp_refuses_a_defaulted_root_of_slash_or_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        ok(home, &["generate"]);
        let cert = home.join("cert.pem");
        let cert = cert.to_str().unwrap();

        for cwd in [home, Path::new("/")] {
            let reply = mcp_inspect(cwd, home, None, cert);
            assert!(reply.contains("set SSLX_MCP_ROOT"), "{reply}");
        }
        let reply = mcp_inspect(home, home, Some(home), cert);
        assert!(reply.contains("\"isError\":false"), "{reply}");
    }
}

#[cfg(unix)]
#[test]
fn der_private_key_converts_to_an_owner_only_labelled_pem() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("key.der");
    let out = dir.path().join("out.pem");
    let key = rcgen::KeyPair::generate().unwrap();
    std::fs::write(&input, key.serialize_der()).unwrap();

    let ok = std::process::Command::new(env!("CARGO_BIN_EXE_sslx"))
        .arg("convert")
        .arg(&input)
        .args(["--to", "pem", "--out"])
        .arg(&out)
        .status()
        .unwrap()
        .success();

    assert!(ok);
    assert!(std::fs::read_to_string(&out)
        .unwrap()
        .starts_with("-----BEGIN PRIVATE KEY-----"));
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
}
