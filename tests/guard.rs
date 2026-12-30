//! `SSLX_DIAL_GUARD` is applied to the address being dialled, whatever name led there.

use std::net::TcpListener;
use std::process::Command;

fn listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Stdout and stderr of one run.
fn sslx(guard: &str, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_sslx"))
        .args(args)
        .env("SSLX_DIAL_GUARD", guard)
        .env("SSLX_DOCTOR_TIMEOUT_SECS", "1")
        .env("SSLX_FETCH_TIMEOUT", "1")
        .output()
        .expect("failed to run sslx");
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

#[test]
fn every_dial_site_refuses_blocked_addresses() {
    let (listener, port) = listener();
    for host in ["127.0.0.1", "localhost"] {
        let target = format!("{host}:{port}");
        for command in ["connect", "grade", "expiry", "scan", "fetch", "doctor"] {
            let text = sslx("private", &["--json", command, &target]);
            assert!(
                text.contains("blocked address"),
                "{command} {target}: {text}"
            );
        }
    }
    assert!(listener.accept().is_err(), "a blocked address was dialled");
}

#[test]
fn metadata_mode_refuses_only_metadata() {
    let text = sslx("metadata", &["--json", "fetch", "169.254.169.254:443"]);
    assert!(text.contains("blocked address"), "{text}");

    let (listener, port) = listener();
    let target = format!("127.0.0.1:{port}");
    let text = sslx("metadata", &["--json", "doctor", &target]);
    assert!(!text.contains("blocked address"), "{text}");
    assert!(listener.accept().is_ok());
}
