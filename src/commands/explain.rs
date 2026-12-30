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
    errors.chain(policy)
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
