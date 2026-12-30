//! SARIF, JUnit and NDJSON renderings of `check` and `scan` results.

use std::fmt::Write;

use serde::Serialize;
use serde_json::{json, Value};

use crate::commands::check::printable;
use crate::error::{Error, ErrorCode};
use crate::output::json::Versioned;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Sarif,
    Junit,
    Ndjson,
}

impl Format {
    /// `--json` picks its own shape, so it only combines with `text`.
    pub fn parse(value: &str, json: bool) -> crate::error::Result<Self> {
        let format = match value {
            "text" => Self::Text,
            "sarif" => Self::Sarif,
            "junit" => Self::Junit,
            "ndjson" => Self::Ndjson,
            other => {
                return Err(Error::new(
                    ErrorCode::Usage,
                    format!("unknown report format: {}", printable(other)),
                )
                .with_hint("Use text, sarif, junit or ndjson."));
            }
        };
        if json && format != Self::Text {
            return Err(Error::new(
                ErrorCode::Usage,
                format!("--json can't be combined with --format {value}"),
            )
            .with_hint("Drop one of the two flags."));
        }
        Ok(format)
    }
}

/// One problem with a target.
pub struct Finding {
    pub rule: &'static str,
    pub message: String,
    pub hint: String,
    pub subject: Option<String>,
}

/// One checked file or host. It passed when it has no findings.
pub struct Case {
    pub target: String,
    /// The target could not be checked at all, as opposed to failing a check.
    pub errored: bool,
    pub findings: Vec<Finding>,
}

/// Renders a SARIF 2.1.0 log with one run.
pub fn sarif(cases: &[Case]) -> serde_json::Result<String> {
    let mut rules: Vec<&str> = Vec::new();
    let mut results: Vec<Value> = Vec::new();
    for case in cases {
        for finding in &case.findings {
            let index = rules
                .iter()
                .position(|r| *r == finding.rule)
                .unwrap_or_else(|| {
                    rules.push(finding.rule);
                    rules.len() - 1
                });
            let mut text = printable(&finding.message);
            if let Some(subject) = &finding.subject {
                let _ = write!(text, " (subject: {})", printable(subject));
            }
            if !finding.hint.is_empty() {
                let _ = write!(text, " Hint: {}", printable(&finding.hint));
            }
            results.push(json!({
                "ruleId": finding.rule,
                "ruleIndex": index,
                "level": "error",
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri(&case.target) }
                    },
                    "logicalLocations": [{ "fullyQualifiedName": printable(&case.target) }]
                }]
            }));
        }
    }
    let rules: Vec<Value> = rules.iter().map(|id| json!({ "id": id })).collect();

    serde_json::to_string_pretty(&json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "sslx",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": env!("CARGO_PKG_HOMEPAGE"),
                "rules": rules,
            }},
            "results": results,
        }]
    }))
}

/// Percent-encodes a path or `host:port` into a relative URI reference.
fn uri(target: &str) -> String {
    let mut out = String::with_capacity(target.len());
    for byte in target.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Certificate fields are untrusted, and XML 1.0 forbids most control characters outright.
fn xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in printable(text).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{fffe}' | '\u{ffff}' => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

/// Renders JUnit XML with one testcase per target.
pub fn junit(command: &str, cases: &[Case]) -> String {
    let errors = cases.iter().filter(|c| c.errored).count();
    let failures = cases
        .iter()
        .filter(|c| !c.errored && !c.findings.is_empty())
        .count();
    let counts = format!(
        "tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\"",
        cases.len()
    );
    let command = xml(command);

    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(out, "<testsuites {counts}>");
    let _ = writeln!(out, "  <testsuite name=\"sslx {command}\" {counts}>");
    for case in cases {
        let head = format!(
            "    <testcase classname=\"sslx.{command}\" name=\"{}\"",
            xml(&case.target)
        );
        let Some(first) = case.findings.first() else {
            let _ = writeln!(out, "{head}/>");
            continue;
        };
        let tag = if case.errored { "error" } else { "failure" };
        let _ = writeln!(out, "{head}>");
        let _ = write!(
            out,
            "      <{tag} type=\"{}\" message=\"{}\">",
            xml(first.rule),
            xml(&first.message)
        );
        for finding in &case.findings {
            let _ = write!(out, "\n{}: {}", xml(finding.rule), xml(&finding.message));
            if let Some(subject) = &finding.subject {
                let _ = write!(out, "\n  {}", xml(subject));
            }
            if !finding.hint.is_empty() {
                let _ = write!(out, "\n  Hint: {}", xml(&finding.hint));
            }
        }
        let _ = writeln!(out, "\n      </{tag}>");
        let _ = writeln!(out, "    </testcase>");
    }
    out.push_str("  </testsuite>\n</testsuites>");
    out
}

/// One compact versioned JSON object per line.
pub fn ndjson<T: Serialize>(items: &[T]) -> serde_json::Result<String> {
    let lines = items
        .iter()
        .map(|item| serde_json::to_string(&Versioned::new(item)))
        .collect::<serde_json::Result<Vec<_>>>()?;
    Ok(lines.join("\n"))
}
