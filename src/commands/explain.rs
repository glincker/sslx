use anyhow::Result;
use serde_json::{json, Value};

use crate::cert::policy::codes;
use crate::error::{Error, ErrorCode};
use crate::output::colors;

/// Policy violation codes with their meaning and default fix.
const POLICY_CODES: &[(&str, &str, &str)] = &[
    (
        codes::NO_CERTIFICATES,
        "There was no certificate to check",
        "Check that the input file or host returns a certificate.",
    ),
    (
        codes::MIN_DAYS_REMAINING,
        "A certificate expires sooner than the policy allows",
        "Renew the certificate and redeploy it.",
    ),
    (
        codes::KEY_TYPE_NOT_ALLOWED,
        "A key algorithm is not listed in allowed_keys",
        "Generate a new key with an algorithm listed in allowed_keys.",
    ),
    (
        codes::KEY_TOO_SMALL,
        "A key is below the policy minimum size",
        "Generate a larger key.",
    ),
    (
        codes::SELF_SIGNED,
        "A certificate is self signed and the policy forbids it",
        "Issue the certificate from a trusted or internal CA.",
    ),
    (
        codes::SAN_MISSING,
        "No SAN on the leaf matches a required pattern",
        "Reissue the certificate with a matching SAN.",
    ),
    (
        codes::VALIDITY_TOO_LONG,
        "A certificate is valid for longer than the policy allows",
        "Reissue with a shorter validity.",
    ),
];

/// Stage codes `doctor` reports that are not also error codes.
const DOCTOR_CODES: &[(&str, &str, &str)] = &[
    (
        "hostname_mismatch",
        "The host name is not in the certificate SANs",
        "Reissue the certificate with the name as a SAN, or connect using a listed name.",
    ),
    (
        "cert_expiring",
        "A certificate expires within SSLX_DOCTOR_WARN_DAYS",
        "Renew the certificate, deploy it and reload the server.",
    ),
    (
        "weak_key",
        "An RSA key is smaller than SSLX_DOCTOR_MIN_RSA_BITS",
        "Generate a larger key, or ECDSA P-256, and reissue.",
    ),
    (
        "unknown_key_type",
        "The strength of the leaf key cannot be judged",
        "Use an RSA, ECDSA or Ed25519 key.",
    ),
];

struct Entry {
    code: &'static str,
    kind: &'static str,
    description: &'static str,
    hint: &'static str,
}

fn entries() -> impl Iterator<Item = Entry> {
    let errors = ErrorCode::ALL.iter().map(|c| Entry {
        code: c.as_str(),
        kind: "error",
        description: c.description(),
        hint: c.hint(),
    });
    let policy = POLICY_CODES.iter().map(|&(code, description, hint)| Entry {
        code,
        kind: "policy",
        description,
        hint,
    });
    let doctor = DOCTOR_CODES.iter().map(|&(code, description, hint)| Entry {
        code,
        kind: "doctor",
        description,
        hint,
    });
    errors.chain(policy).chain(doctor)
}

pub fn run(code: Option<&str>, json: bool, no_color: bool) -> Result<i32> {
    let found: Vec<Entry> = entries()
        .filter(|e| code.is_none_or(|c| e.code.eq_ignore_ascii_case(c)))
        .collect();
    if found.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("unknown code: {}", code.unwrap_or_default()),
        )
        .with_hint("Run `sslx explain` to list all codes.")
        .into());
    }

    if json {
        let list: Vec<Value> = found
            .iter()
            .map(|e| {
                json!({
                    "code": e.code,
                    "kind": e.kind,
                    "description": e.description,
                    "hint": e.hint,
                })
            })
            .collect();
        crate::output::json::print(&json!({ "codes": list }))?;
        return Ok(0);
    }

    let (bold, dim, reset) = if !no_color && colors::should_color() {
        (colors::BOLD, colors::DIM, colors::RESET)
    } else {
        ("", "", "")
    };
    println!();
    for e in &found {
        println!("  {bold}{}{reset} {dim}({}){reset}", e.code, e.kind);
        println!("    {}", e.description);
        println!("    {dim}Hint: {}{reset}", e.hint);
    }
    println!();
    Ok(0)
}
