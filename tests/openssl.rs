//! `sslx openssl` translations, checked against the real command line parser.

use std::process::{Command, Output};

use serde_json::Value;

fn sslx(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .args(args)
        .output()
        .expect("failed to run sslx")
}

fn translate(openssl: &str) -> (i32, Value) {
    let mut args = vec!["--json", "openssl"];
    args.extend(openssl.split_whitespace());
    let output = sslx(&args);
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout is not JSON");

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v1/openssl.schema.json");
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&value), "{value}");

    (output.status.code().unwrap(), value)
}

#[test]
fn translations_use_flags_that_exist() {
    let cases = [
        ("x509 -in c.pem -noout -text", "sslx inspect c.pem"),
        (
            "x509 -inform DER -in c.der -out c.pem",
            "sslx convert c.der --to pem --out c.pem",
        ),
        (
            "s_client -connect a.test:25 -servername a.test -starttls smtp -CAfile ca.pem",
            "sslx connect a.test:25 --sni a.test --starttls smtp --ca ca.pem",
        ),
        ("verify -CAfile ca.pem c.pem", "sslx verify c.pem --ca ca.pem"),
        (
            "req -x509 -newkey ed25519 -nodes -subj /CN=a.test -addext subjectAltName=DNS:a.test,IP:127.0.0.1",
            "sslx generate --cn a.test --san a.test,127.0.0.1 --days 30 --key-type ed25519",
        ),
        (
            "req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -subj /CN=a.test",
            "sslx csr --cn a.test --key-type ec384",
        ),
        (
            "pkcs12 -in a.p12 -passin pass:secret -nodes",
            "sslx extract a.p12 --password secret",
        ),
        ("asn1parse -in c.pem -i", "sslx asn1 c.pem"),
    ];
    for (openssl, expected) in cases {
        let (code, value) = translate(openssl);
        assert_eq!(code, 0, "{openssl}: {value}");
        assert_eq!(value["command"], expected, "{openssl}");

        // --help after the real flags makes clap reject any it does not define
        let mut args: Vec<&str> = value["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        args.push("--help");
        assert!(sslx(&args).status.success(), "{openssl}: {args:?}");
    }
}

#[test]
fn says_when_there_is_no_equivalent() {
    for openssl in [
        "enc -aes-256-cbc -in a",
        "x509 -in c.pem -noout -modulus",
        "s_client -connect a.test:443 -tls1_2",
        "verify c.pem",
        "req -x509 -newkey rsa:2048 -nodes -subj /CN=a",
        "pkcs12 -export -in c.pem",
    ] {
        let (code, value) = translate(openssl);
        assert_eq!(code, 1, "{openssl}: {value}");
        assert_eq!(value["translated"], false, "{openssl}");
    }
}

#[test]
fn quotes_for_the_shell() {
    let output = sslx(&["openssl", "x509", "-in", "a b'; rm -rf ~.pem", "-noout"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "sslx inspect 'a b'\\''; rm -rf ~.pem'\n"
    );
}
