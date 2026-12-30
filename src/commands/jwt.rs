//! JWT signature verification. Every unrecognised case fails closed.

use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use aws_lc_rs::signature::{self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine;
use serde_json::{json, Map, Value};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::error::{Error, ErrorCode, ResultExt};

const LEEWAY_ENV: &str = "SSLX_JWT_LEEWAY_SECS";

/// Allow list. `none` and HMAC are absent so a public key can never act as a secret.
#[derive(Clone, Copy, PartialEq)]
enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Es256,
    Es384,
    EdDsa,
}

impl Alg {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "RS256" => Self::Rs256,
            "RS384" => Self::Rs384,
            "RS512" => Self::Rs512,
            "PS256" => Self::Ps256,
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            "EdDSA" => Self::EdDsa,
            _ => return None,
        })
    }

    fn family(self) -> Family {
        match self {
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 => Family::Rsa,
            Self::Es256 => Family::P256,
            Self::Es384 => Family::P384,
            Self::EdDsa => Family::Ed25519,
        }
    }

    fn rsa_params(self) -> Option<&'static RsaParameters> {
        Some(match self {
            Self::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            Self::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            Self::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            Self::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Family {
    Rsa,
    P256,
    P384,
    Ed25519,
}

enum Key {
    /// DER `SubjectPublicKeyInfo` or PKCS1, from PEM.
    Der(Family, Vec<u8>),
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// Uncompressed EC point or raw Ed25519 key, from a JWK.
    Raw(Family, Vec<u8>),
}

impl Key {
    fn family(&self) -> Family {
        match self {
            Self::Der(family, _) | Self::Raw(family, _) => *family,
            Self::Rsa { .. } => Family::Rsa,
        }
    }

    fn verifies(&self, alg: Alg, message: &[u8], sig: &[u8]) -> bool {
        if self.family() != alg.family() {
            return false;
        }
        let bytes = match self {
            Self::Rsa { n, e } => {
                return alg.rsa_params().is_some_and(|params| {
                    RsaPublicKeyComponents { n, e }
                        .verify(params, message, sig)
                        .is_ok()
                });
            }
            Self::Der(_, bytes) | Self::Raw(_, bytes) => bytes,
        };
        match alg {
            Alg::Es256 => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, bytes)
                .verify(message, sig),
            Alg::Es384 => UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, bytes)
                .verify(message, sig),
            Alg::EdDsa => UnparsedPublicKey::new(&signature::ED25519, bytes).verify(message, sig),
            _ => match alg.rsa_params() {
                Some(params) => UnparsedPublicKey::new(params, bytes).verify(message, sig),
                None => return false,
            },
        }
        .is_ok()
    }
}

struct Jwk {
    kid: Option<String>,
    alg: Option<String>,
    key: Key,
}

enum Keys {
    Pem(Key),
    Jwks(Vec<Jwk>),
}

struct Token {
    alg: String,
    kid: Option<String>,
    critical: bool,
    claims: Map<String, Value>,
    signed: String,
    signature: Vec<u8>,
}

struct Outcome {
    signature_valid: bool,
    failure: Option<(&'static str, String)>,
    exp: Option<Value>,
    nbf: Option<Value>,
}

impl Outcome {
    fn rejected(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            signature_valid: false,
            failure: Some((reason, message.into())),
            exp: None,
            nbf: None,
        }
    }
}

/// Exit 0 valid, 1 outside its validity period, 3 not authentic.
pub fn run(token: &str, key: &str, json: bool) -> Result<i32> {
    let token = if token == "-" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| Error::read("Failed to read the token from stdin", e))?;
        text
    } else {
        token.to_string()
    };
    let token = parse_token(token.trim())?;
    let data = std::fs::read_to_string(key)
        .map_err(|e| Error::read(format!("Failed to read key file: {}", key), e))?;
    let keys = load_keys(&data)?;
    let leeway = leeway()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .or_code(ErrorCode::Internal, || "system clock is before 1970")?
        .as_secs_f64();

    let outcome = evaluate(&token, &keys, now, leeway);
    let valid = outcome.failure.is_none();
    let exit = match &outcome.failure {
        None => 0,
        Some(("expired" | "not_yet_valid", _)) => 1,
        Some(_) => 3,
    };
    let key_source = match keys {
        Keys::Pem(_) => "pem",
        Keys::Jwks(_) => "jwks",
    };

    if json {
        let (reason, error) = outcome.failure.unzip();
        crate::output::json::print(&json!({
            "valid": valid,
            "signature_valid": outcome.signature_valid,
            "alg": token.alg,
            "kid": token.kid,
            "key_source": key_source,
            "exp": outcome.exp,
            "nbf": outcome.nbf,
            "reason": reason,
            "error": error,
        }))?;
    } else {
        // Header values are attacker controlled, so they are printed escaped.
        match &outcome.failure {
            None => println!("\n  JWT signature valid"),
            Some((_, message)) => println!("\n  JWT rejected: {}", message),
        }
        println!("    Algorithm: {:?}", token.alg);
        if let Some(kid) = &token.kid {
            println!("    Key ID:    {:?}", kid);
        }
        println!("    Key:       {}\n", key_source);
    }
    Ok(exit)
}

fn leeway() -> Result<f64> {
    match std::env::var(LEEWAY_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(0.0),
        value => value
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .map(f64::from)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!("{} must be a whole number of seconds", LEEWAY_ENV),
                )
                .into()
            }),
    }
}

fn evaluate(token: &Token, keys: &Keys, now: f64, leeway: f64) -> Outcome {
    let Some(alg) = Alg::parse(&token.alg) else {
        return Outcome::rejected(
            "alg_not_allowed",
            format!("algorithm {:?} is not accepted", token.alg),
        );
    };
    if token.critical {
        return Outcome::rejected(
            "unsupported_header",
            "the token uses header extensions (crit or b64) that are not supported",
        );
    }

    let candidates: Vec<&Key> = match keys {
        Keys::Pem(key) => vec![key],
        Keys::Jwks(jwks) => jwks
            .iter()
            .filter(|jwk| token.kid.is_none() || jwk.kid == token.kid)
            .filter(|jwk| jwk.alg.as_ref().is_none_or(|a| *a == token.alg))
            .map(|jwk| &jwk.key)
            .collect(),
    };
    let candidates: Vec<&Key> = candidates
        .into_iter()
        .filter(|key| key.family() == alg.family())
        .collect();
    if candidates.is_empty() {
        return Outcome::rejected(
            "no_matching_key",
            "no key matches the token's kid and algorithm",
        );
    }
    if !candidates
        .iter()
        .any(|key| key.verifies(alg, token.signed.as_bytes(), &token.signature))
    {
        return Outcome::rejected("bad_signature", "the signature does not verify");
    }

    // Claims are only read once the signature is proven.
    let mut outcome = Outcome {
        signature_valid: true,
        failure: None,
        exp: None,
        nbf: None,
    };
    for name in ["exp", "nbf"] {
        let Some(value) = token.claims.get(name) else {
            continue;
        };
        let Some(time) = value.as_f64() else {
            outcome.failure = Some(("invalid_claim", format!("{} is not a number", name)));
            return outcome;
        };
        if name == "exp" {
            outcome.exp = Some(value.clone());
            if now >= time + leeway {
                outcome.failure = Some(("expired", "the token has expired".to_string()));
            }
        } else {
            outcome.nbf = Some(value.clone());
            if now + leeway < time && outcome.failure.is_none() {
                outcome.failure = Some(("not_yet_valid", "the token is not yet valid".to_string()));
            }
        }
    }
    outcome
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidInput, message)
}

/// Strict base64url: no padding, no standard alphabet.
fn b64(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

fn json_part(part: &str, name: &str) -> Result<Map<String, Value>> {
    b64(part)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| invalid(format!("the token {} is not base64url JSON", name)).into())
}

fn parse_token(token: &str) -> Result<Token> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header, payload, sig] = parts[..] else {
        return Err(invalid("a signed JWT has exactly three dot separated parts").into());
    };
    let header_map = json_part(header, "header")?;
    let alg = header_map
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("the token header has no alg"))?
        .to_string();
    let kid = match header_map.get("kid") {
        None => None,
        Some(Value::String(kid)) => Some(kid.clone()),
        Some(_) => return Err(invalid("the token kid is not a string").into()),
    };
    Ok(Token {
        alg,
        kid,
        critical: header_map.contains_key("crit") || header_map.contains_key("b64"),
        claims: json_part(payload, "payload")?,
        signed: format!("{}.{}", header, payload),
        signature: b64(sig).ok_or_else(|| invalid("the token signature is not base64url"))?,
    })
}

/// Only keys from the `--key` file are trusted, never ones embedded in a token.
fn load_keys(data: &str) -> Result<Keys> {
    if data.trim_start().starts_with('{') {
        let value: Value = serde_json::from_str(data).or_code(ErrorCode::InvalidInput, || {
            "the JWKS file is not valid JSON"
        })?;
        let entries = match value.get("keys") {
            Some(Value::Array(keys)) => keys.clone(),
            _ if value.get("kty").is_some() => vec![value],
            _ => return Err(invalid("the JWKS file has no keys array").into()),
        };
        // Unusable entries are skipped, as RFC 7517 section 5 asks.
        let keys: Vec<Jwk> = entries.iter().filter_map(parse_jwk).collect();
        if keys.is_empty() {
            return Err(invalid("the JWKS file has no usable public signing key").into());
        }
        return Ok(Keys::Jwks(keys));
    }
    load_pem(data).map(Keys::Pem)
}

fn load_pem(data: &str) -> Result<Key> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(data.trim_start().as_bytes())
        .map_err(|_| invalid("the key file is neither a PEM public key nor a JWKS"))?;
    match pem.label.as_str() {
        "RSA PUBLIC KEY" => Ok(Key::Der(Family::Rsa, pem.contents)),
        "PUBLIC KEY" => {
            let family = spki_family(&pem.contents).ok_or_else(|| {
                invalid("unsupported public key type, use RSA, P-256, P-384 or Ed25519")
            })?;
            Ok(Key::Der(family, pem.contents))
        }
        label => Err(invalid(format!("expected a PEM public key, found {:?}", label)).into()),
    }
}

fn spki_family(der: &[u8]) -> Option<Family> {
    let (rest, spki) = SubjectPublicKeyInfo::from_der(der).ok()?;
    if !rest.is_empty() {
        return None;
    }
    match spki.algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.1" => Some(Family::Rsa),
        "1.3.101.112" => Some(Family::Ed25519),
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref()?.as_oid().ok()?;
            match curve.to_id_string().as_str() {
                "1.2.840.10045.3.1.7" => Some(Family::P256),
                "1.3.132.0.34" => Some(Family::P384),
                _ => None,
            }
        }
        _ => None,
    }
}

fn parse_jwk(jwk: &Value) -> Option<Jwk> {
    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
    let bytes = |name: &str| text(name).and_then(b64);
    if jwk.get("use").is_some() && text("use") != Some("sig") {
        return None;
    }
    if let Some(ops) = jwk.get("key_ops") {
        if !ops.as_array()?.iter().any(|op| op == "verify") {
            return None;
        }
    }
    let optional = |name: &str| match jwk.get(name) {
        None => Some(None),
        Some(value) => value.as_str().map(|s| Some(s.to_string())),
    };

    let key = match (text("kty")?, text("crv")) {
        ("RSA", _) => Key::Rsa {
            n: bytes("n")?,
            e: bytes("e")?,
        },
        ("EC", Some(curve)) => {
            let (family, size) = match curve {
                "P-256" => (Family::P256, 32),
                "P-384" => (Family::P384, 48),
                _ => return None,
            };
            let (x, y) = (bytes("x")?, bytes("y")?);
            if x.len() != size || y.len() != size {
                return None;
            }
            Key::Raw(family, [&[0x04][..], &x, &y].concat())
        }
        ("OKP", Some("Ed25519")) => {
            let x = bytes("x")?;
            if x.len() != 32 {
                return None;
            }
            Key::Raw(Family::Ed25519, x)
        }
        _ => return None,
    };
    Some(Jwk {
        kid: optional("kid")?,
        alg: optional("alg")?,
        key,
    })
}
