//! JSON policy rules checked against parsed certificates, for CI gating.
//!
//! The first certificate is treated as the leaf, the rest as its chain.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::{CertInfo, KeyType};

/// Violation codes. CI scripts match on these, so never rename them.
pub mod codes {
    pub const NO_CERTIFICATES: &str = "no_certificates";
    pub const MIN_DAYS_REMAINING: &str = "min_days_remaining";
    pub const KEY_TYPE_NOT_ALLOWED: &str = "key_type_not_allowed";
    pub const KEY_TOO_SMALL: &str = "key_too_small";
    pub const SELF_SIGNED: &str = "self_signed";
    pub const SAN_MISSING: &str = "san_missing";
    pub const VALIDITY_TOO_LONG: &str = "validity_too_long";
}

/// Unknown fields are rejected so a typo cannot silently disable a rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Applies to every certificate, since an expiring intermediate breaks the chain.
    pub min_days_remaining: Option<u32>,
    /// Key algorithms accepted on any certificate. Absent means all.
    pub allowed_keys: Option<Vec<KeyRule>>,
    pub forbid_self_signed: bool,
    /// Each pattern must match a leaf SAN. `*` matches within one DNS label.
    pub required_san_patterns: Vec<String>,
    /// Applies to the leaf and other non-CA certificates.
    pub max_validity_days: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRule {
    #[serde(rename = "type")]
    pub algorithm: KeyAlgorithm,
    #[serde(default)]
    pub min_bits: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyAlgorithm {
    Rsa,
    Ecdsa,
    Ed25519,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Violation {
    pub code: &'static str,
    pub message: String,
    pub hint: String,
    /// Position in the input list, absent for list-wide violations.
    pub cert_index: Option<usize>,
    pub subject: Option<String>,
}

impl Policy {
    pub fn from_json(json: &str) -> Result<Self> {
        let policy: Policy = serde_json::from_str(json).context("invalid policy")?;
        if policy.allowed_keys.as_ref().is_some_and(Vec::is_empty) {
            bail!("invalid policy: allowed_keys is empty, remove it to allow any key");
        }
        Ok(policy)
    }

    pub fn evaluate(&self, certs: &[CertInfo]) -> Vec<Violation> {
        // Nothing to check must not read as a pass.
        if certs.is_empty() {
            return vec![Violation {
                code: codes::NO_CERTIFICATES,
                message: "no certificates to check".to_string(),
                hint: "Check that the input file or host returns a certificate".to_string(),
                cert_index: None,
                subject: None,
            }];
        }

        let mut found = Vec::new();
        for (index, cert) in certs.iter().enumerate() {
            let mut add = |code, message: String, hint: String| {
                found.push(Violation {
                    code,
                    message,
                    hint,
                    cert_index: Some(index),
                    subject: Some(cert.subject.clone()),
                });
            };
            // `openssl req -x509` marks server certs as CA, so the leaf always counts.
            let end_entity = index == 0 || !cert.is_ca;

            if let Some(min) = self.min_days_remaining {
                let left = cert.days_remaining();
                if left < i64::from(min) {
                    let message = if left < 0 {
                        format!("certificate expired, policy requires {min} days remaining")
                    } else {
                        format!("{left} days remaining, policy requires {min}")
                    };
                    add(
                        codes::MIN_DAYS_REMAINING,
                        message,
                        "Renew the certificate and redeploy it".to_string(),
                    );
                }
            }

            if let Some(rules) = &self.allowed_keys {
                check_key(rules, cert, &mut add);
            }

            // Subject equal to issuer is the test: CertInfo carries no signature.
            if self.forbid_self_signed && end_entity && cert.subject == cert.issuer {
                add(
                    codes::SELF_SIGNED,
                    "certificate is self signed".to_string(),
                    "Issue the certificate from a trusted or internal CA".to_string(),
                );
            }

            if let Some(max) = self.max_validity_days {
                let seconds = cert.not_after.timestamp - cert.not_before.timestamp;
                if end_entity && seconds > i64::from(max) * 86400 {
                    // Round up so the message never shows a value within the limit.
                    let days = (seconds + 86399) / 86400;
                    add(
                        codes::VALIDITY_TOO_LONG,
                        format!("valid for {days} days, policy allows {max}"),
                        format!("Reissue with a validity of {max} days or less"),
                    );
                }
            }

            if index == 0 {
                for pattern in &self.required_san_patterns {
                    if !cert.sans.iter().any(|san| san_matches(pattern, san)) {
                        add(
                            codes::SAN_MISSING,
                            format!("no SAN matches required pattern '{pattern}'"),
                            format!("Reissue with a matching SAN, found: {:?}", cert.sans),
                        );
                    }
                }
            }
        }
        found
    }
}

fn check_key(
    rules: &[KeyRule],
    cert: &CertInfo,
    add: &mut impl FnMut(&'static str, String, String),
) {
    let algorithm = match &cert.key_type {
        KeyType::Rsa => Some(KeyAlgorithm::Rsa),
        KeyType::Ec(_) => Some(KeyAlgorithm::Ecdsa),
        KeyType::Ed25519 => Some(KeyAlgorithm::Ed25519),
        KeyType::Unknown(_) => None,
    };
    let matching = || rules.iter().filter(|r| Some(r.algorithm) == algorithm);

    if matching().next().is_none() {
        add(
            codes::KEY_TYPE_NOT_ALLOWED,
            format!("key type {} is not allowed", cert.key_type),
            "Generate a new key with an algorithm listed in allowed_keys".to_string(),
        );
        return;
    }
    // With repeated rules for one algorithm, the strictest wins.
    let min = matching().filter_map(|r| r.min_bits).max().unwrap_or(0);
    if cert.key_bits < min {
        add(
            codes::KEY_TOO_SMALL,
            format!("{} is below the {min} bit minimum", cert.key_description()),
            format!("Generate a new key of at least {min} bits"),
        );
    }
}

/// Case-insensitive glob where `*` never crosses a dot.
fn san_matches(pattern: &str, san: &str) -> bool {
    let mut wanted = pattern.split('.');
    let mut actual = san.split('.');
    loop {
        match (wanted.next(), actual.next()) {
            (None, None) => return true,
            (Some(p), Some(s)) if label_matches(p.as_bytes(), s.as_bytes()) => {}
            _ => return false,
        }
    }
}

// Backtracks to the last `*` only, so hostile patterns stay quadratic.
fn label_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star = None;
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            star = Some((p, t));
            p += 1;
        } else if pattern
            .get(p)
            .is_some_and(|c| c.eq_ignore_ascii_case(&text[t]))
        {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = star {
            p = sp + 1;
            t = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::super::CertTime;
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn cert() -> CertInfo {
        let start = now() - 86400;
        CertInfo {
            subject: "CN=api.example.com".to_string(),
            issuer: "CN=Test CA".to_string(),
            serial_hex: "01".to_string(),
            not_before: CertTime::from_timestamp(start),
            not_after: CertTime::from_timestamp(start + 90 * 86400),
            key_type: KeyType::Rsa,
            key_bits: 2048,
            sans: vec!["api.example.com".to_string()],
            sha256_fingerprint: String::new(),
            public_key_sha256: String::new(),
            is_ca: false,
            version: 2,
        }
    }

    fn check(json: &str, certs: &[CertInfo]) -> Vec<&'static str> {
        let policy = Policy::from_json(json).unwrap();
        policy.evaluate(certs).iter().map(|v| v.code).collect()
    }

    #[test]
    fn empty_policy_passes() {
        assert!(check("{}", &[cert()]).is_empty());
    }

    #[test]
    fn empty_cert_list_fails() {
        assert_eq!(check("{}", &[]), [codes::NO_CERTIFICATES]);
    }

    #[test]
    fn rejects_bad_policies() {
        for json in [
            r#"{"min_days_remaning": 5}"#,
            r#"{"allowed_keys": [{"type": "rsa", "bits": 2048}]}"#,
            r#"{"allowed_keys": [{"type": "dsa"}]}"#,
            r#"{"allowed_keys": []}"#,
            r#"{"min_days_remaining": -1}"#,
            "not json",
        ] {
            assert!(Policy::from_json(json).is_err(), "accepted {json}");
        }
    }

    #[test]
    fn min_days_covers_every_certificate() {
        let mut expired = cert();
        expired.is_ca = true;
        expired.not_after = CertTime::from_timestamp(now() - 3600);
        let policy = r#"{"min_days_remaining": 0}"#;
        assert_eq!(
            check(policy, &[cert(), expired]),
            [codes::MIN_DAYS_REMAINING]
        );
        assert_eq!(
            check(r#"{"min_days_remaining": 100}"#, &[cert()]),
            [codes::MIN_DAYS_REMAINING]
        );
    }

    #[test]
    fn key_type_and_size() {
        let policy = r#"{"allowed_keys": [{"type": "rsa", "min_bits": 3072}]}"#;
        assert_eq!(check(policy, &[cert()]), [codes::KEY_TOO_SMALL]);

        let mut ed = cert();
        ed.key_type = KeyType::Ed25519;
        assert_eq!(check(policy, &[ed.clone()]), [codes::KEY_TYPE_NOT_ALLOWED]);
        assert!(check(r#"{"allowed_keys": [{"type": "ed25519"}]}"#, &[ed]).is_empty());
    }

    #[test]
    fn self_signed_leaf_fails_even_when_marked_ca() {
        let mut leaf = cert();
        leaf.issuer = leaf.subject.clone();
        leaf.is_ca = true;
        let policy = r#"{"forbid_self_signed": true}"#;
        assert_eq!(check(policy, &[leaf.clone()]), [codes::SELF_SIGNED]);
        // The same certificate further up the chain is a trust anchor.
        assert!(check(policy, &[cert(), leaf]).is_empty());
    }

    #[test]
    fn validity_limit_is_exact_and_skips_ca() {
        assert!(check(r#"{"max_validity_days": 90}"#, &[cert()]).is_empty());

        let policy = r#"{"max_validity_days": 89}"#;
        assert_eq!(check(policy, &[cert()]), [codes::VALIDITY_TOO_LONG]);

        let mut ca = cert();
        ca.is_ca = true;
        ca.not_after = CertTime::from_timestamp(now() + 3650 * 86400);
        assert!(check(r#"{"max_validity_days": 90}"#, &[cert(), ca]).is_empty());
    }

    #[test]
    fn required_sans_checked_on_leaf() {
        let policy = r#"{"required_san_patterns": ["*.example.com", "example.com"]}"#;
        let found = Policy::from_json(policy)
            .unwrap()
            .evaluate(&[cert(), cert()]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].code, codes::SAN_MISSING);
        assert_eq!(found[0].cert_index, Some(0));
    }

    #[test]
    fn san_glob() {
        assert!(san_matches("*.example.com", "API.Example.com"));
        assert!(san_matches("*.example.com", "*.example.com"));
        assert!(san_matches("api-*.example.com", "api-eu.example.com"));
        assert!(san_matches("a*b*c", "aXbYbZc"));
        assert!(!san_matches("*.example.com", "a.b.example.com"));
        assert!(!san_matches("*.example.com", "example.com"));
        assert!(!san_matches("example.com", "example.com.evil.test"));
    }
}
