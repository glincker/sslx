//! `sslx jwt` accepts real signatures and rejects forged or confused ones.

use std::path::Path;
use std::process::{Command, Output};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self, KeyPair as _};
use base64::Engine;
use serde_json::{json, Value};

const FUTURE: u64 = 4_000_000_000;

struct Signer {
    alg: &'static str,
    key: rcgen::KeyPair,
}

fn signer(alg: &'static str) -> Signer {
    let kind = match alg {
        "ES256" => &rcgen::PKCS_ECDSA_P256_SHA256,
        "ES384" => &rcgen::PKCS_ECDSA_P384_SHA384,
        "EdDSA" => &rcgen::PKCS_ED25519,
        _ => &rcgen::PKCS_RSA_SHA256,
    };
    Signer {
        alg,
        key: rcgen::KeyPair::generate_for(kind).unwrap(),
    }
}

fn b64(data: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn input(header: &Value, claims: &Value) -> String {
    format!("{}.{}", b64(header.to_string()), b64(claims.to_string()))
}

impl Signer {
    fn rsa(&self) -> signature::RsaKeyPair {
        signature::RsaKeyPair::from_pkcs8(&self.key.serialize_der()).unwrap()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        let der = self.key.serialize_der();
        let padding: &'static dyn signature::RsaEncoding = match self.alg {
            "ES256" | "ES384" => {
                let alg = if self.alg == "ES256" {
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING
                } else {
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING
                };
                let key = signature::EcdsaKeyPair::from_pkcs8(alg, &der).unwrap();
                return key.sign(&rng, message).unwrap().as_ref().to_vec();
            }
            "EdDSA" => {
                let key = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).unwrap();
                return key.sign(message).as_ref().to_vec();
            }
            "RS384" => &signature::RSA_PKCS1_SHA384,
            "RS512" => &signature::RSA_PKCS1_SHA512,
            "PS256" => &signature::RSA_PSS_SHA256,
            _ => &signature::RSA_PKCS1_SHA256,
        };
        let key = self.rsa();
        let mut out = vec![0; key.public_modulus_len()];
        key.sign(padding, &rng, message, &mut out).unwrap();
        out
    }

    fn token_with(&self, header: Value, claims: Value) -> String {
        let input = input(&header, &claims);
        let sig = b64(self.sign(input.as_bytes()));
        format!("{}.{}", input, sig)
    }

    fn token(&self) -> String {
        self.token_with(json!({"alg": self.alg}), json!({"exp": FUTURE}))
    }

    fn pem(&self) -> String {
        self.key.public_key_pem()
    }

    fn jwk(&self, kid: &str) -> Value {
        let raw = self.key.public_key_raw();
        match self.alg {
            "ES256" | "ES384" => {
                let (x, y) = raw[1..].split_at(raw.len() / 2);
                let crv = if self.alg == "ES256" {
                    "P-256"
                } else {
                    "P-384"
                };
                json!({"kty": "EC", "crv": crv, "kid": kid, "x": b64(x), "y": b64(y)})
            }
            "EdDSA" => json!({"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64(raw)}),
            _ => {
                let key = self.rsa();
                let public = key.public_key();
                json!({
                    "kty": "RSA",
                    "kid": kid,
                    "n": b64(public.modulus().big_endian_without_leading_zero()),
                    "e": b64(public.exponent().big_endian_without_leading_zero()),
                })
            }
        }
    }
}

fn sslx(dir: &Path, token: &str, key: &str) -> Output {
    std::fs::write(dir.join("key"), key).unwrap();
    Command::new(env!("CARGO_BIN_EXE_sslx"))
        .current_dir(dir)
        .env_remove("SSLX_JWT_LEEWAY_SECS")
        .args(["--json", "jwt", token, "--key", "key"])
        .output()
        .expect("failed to run sslx")
}

/// Runs, checks the published schema and returns (exit code, body).
fn verify(token: &str, key: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    let output = sslx(dir.path(), token, key);
    let body: Value = serde_json::from_slice(&output.stdout).expect("stdout is not JSON");
    let code = output.status.code().unwrap();
    if code != 10 {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v1/jwt.schema.json");
        let mut schema: Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        schema["additionalProperties"] = json!(false);
        assert!(jsonschema::is_valid(&schema, &body), "{}", body);
    }
    (code, body)
}

fn rejected(token: &str, key: &str, reason: &str) {
    let (code, body) = verify(token, key);
    assert_eq!(code, 3, "{}", body);
    assert_eq!(body["valid"], false);
    assert_eq!(body["signature_valid"], false);
    assert_eq!(body["reason"], reason, "{}", body);
}

fn accepted(token: &str, key: &str) {
    let (code, body) = verify(token, key);
    assert_eq!(code, 0, "{}", body);
    assert_eq!(body["valid"], true);
}

#[test]
fn every_algorithm_verifies_with_pem_and_jwks() {
    for alg in [
        "RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA",
    ] {
        let signer = signer(alg);
        let token = signer.token_with(
            json!({"alg": alg, "kid": "a"}),
            json!({"exp": FUTURE, "nbf": 0}),
        );
        accepted(&token, &signer.pem());
        accepted(&token, &json!({"keys": [signer.jwk("a")]}).to_string());
    }
}

#[test]
fn forged_tokens_are_rejected() {
    for alg in ["RS256", "ES256", "EdDSA"] {
        let trusted = signer(alg);
        let attacker = signer(alg);
        rejected(&attacker.token(), &trusted.pem(), "bad_signature");

        let token = trusted.token();
        let parts: Vec<&str> = token.split('.').collect();
        let payload = b64(json!({"exp": FUTURE, "admin": true}).to_string());
        let tampered = format!("{}.{}.{}", parts[0], payload, parts[2]);
        rejected(&tampered, &trusted.pem(), "bad_signature");
        let stripped = format!("{}.{}.", parts[0], parts[1]);
        rejected(&stripped, &trusted.pem(), "bad_signature");

        // A key embedded in the header is never trusted.
        let embedded =
            attacker.token_with(json!({"alg": alg, "jwk": attacker.jwk("x")}), json!({}));
        rejected(&embedded, &trusted.pem(), "bad_signature");
    }
}

#[test]
fn alg_none_and_hmac_with_the_public_key_are_rejected() {
    let trusted = signer("RS256");
    let pem = trusted.pem();
    let jwks = json!({"keys": [trusted.jwk("a")]}).to_string();

    for alg in ["none", "None", "NONE", "HS256", "HS384", "HS512"] {
        let signed = input(&json!({"alg": alg}), &json!({"exp": FUTURE}));
        let mac = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, pem.as_bytes());
        let tag = b64(aws_lc_rs::hmac::sign(&mac, signed.as_bytes()));
        for sig in ["", tag.as_str()] {
            let token = format!("{}.{}", signed, sig);
            rejected(&token, &pem, "alg_not_allowed");
            rejected(&token, &jwks, "alg_not_allowed");
        }
    }
}

#[test]
fn the_key_type_must_match_the_alg() {
    let rsa = signer("RS256");
    let ec = signer("ES256");
    let p384 = signer("ES384");
    let ed = signer("EdDSA");

    for (signer, key) in [(&rsa, &ec), (&ec, &rsa), (&ec, &p384), (&ed, &rsa)] {
        rejected(&signer.token(), &key.pem(), "no_matching_key");
        let jwks = json!({"keys": [key.jwk("a")]}).to_string();
        rejected(&signer.token(), &jwks, "no_matching_key");
    }

    // Same RSA key, but the header names a different padding.
    let token = rsa.token_with(json!({"alg": "RS256"}), json!({}));
    let parts: Vec<&str> = token.split('.').collect();
    let relabelled = format!("{}.{}.{}", b64(r#"{"alg":"PS256"}"#), parts[1], parts[2]);
    rejected(&relabelled, &rsa.pem(), "bad_signature");

    let mut pinned = rsa.jwk("a");
    pinned["alg"] = json!("PS256");
    rejected(&token, &pinned.to_string(), "no_matching_key");
}

#[test]
fn jwks_selection_honors_kid_and_use() {
    let first = signer("ES256");
    let second = signer("ES256");
    let jwks = json!({"keys": [first.jwk("one"), second.jwk("two")]}).to_string();

    accepted(&second.token(), &jwks);
    let named = |kid: &str| second.token_with(json!({"alg": "ES256", "kid": kid}), json!({}));
    accepted(&named("two"), &jwks);
    rejected(&named("one"), &jwks, "bad_signature");
    rejected(&named("three"), &jwks, "no_matching_key");

    let mut encryption = second.jwk("two");
    encryption["use"] = json!("enc");
    let (code, body) = verify(&named("two"), &encryption.to_string());
    assert_eq!(code, 10, "{}", body);
    assert_eq!(body["error"]["code"], "invalid_input");
}

#[test]
fn time_claims_are_enforced() {
    let signer = signer("EdDSA");
    let cases = [
        (json!({"exp": 1}), 1, "expired"),
        (json!({"nbf": FUTURE}), 1, "not_yet_valid"),
        (json!({"exp": "4000000000"}), 3, "invalid_claim"),
        (json!({"nbf": null}), 3, "invalid_claim"),
    ];
    for (claims, exit, reason) in cases {
        let token = signer.token_with(json!({"alg": "EdDSA"}), claims);
        let (code, body) = verify(&token, &signer.pem());
        assert_eq!(code, exit, "{}", body);
        assert_eq!(body["reason"], reason);
        assert_eq!(body["signature_valid"], true);
        assert_eq!(body["valid"], false);
    }
}

#[test]
fn unusable_input_is_an_error() {
    let signer = signer("ES256");
    let token = signer.token();
    let private = signer.key.serialize_pem();
    let cases = [
        (token.as_str(), private.as_str()),
        (token.as_str(), "secret"),
        (token.as_str(), r#"{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"#),
        ("a.b", &signer.pem()),
        ("a.b.c.d.e", &signer.pem()),
    ];
    for (token, key) in cases {
        let (code, body) = verify(token, key);
        assert_eq!(code, 10, "{}", body);
        assert_eq!(body["error"]["code"], "invalid_input");
    }

    let critical = signer.token_with(json!({"alg": "ES256", "crit": ["x"], "x": 1}), json!({}));
    rejected(&critical, &signer.pem(), "unsupported_header");
}
