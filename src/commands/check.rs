use anyhow::Result;
use serde_json::{json, Value};

use crate::cert::parser::parse_cert_file;
use crate::cert::policy::{Policy, Violation};
use crate::error::{Error, ErrorCode};
use crate::output::report::{self, Case, Finding, Format};
use crate::output::{box_chars, colors};

/// Reads and parses a policy file, shared with `scan`.
pub(crate) fn load_policy(path: &str) -> crate::error::Result<Policy> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::read(format!("can't read policy {path}"), e))?;
    Policy::from_json(&text).map_err(|e| {
        Error::new(ErrorCode::InvalidInput, format!("{path}: {e:#}"))
            .with_hint("Fix the policy JSON, unknown fields are rejected.")
    })
}

/// Certificate fields are untrusted, so control characters never reach the terminal.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

pub fn run(
    files: &[String],
    policy: &str,
    format: &str,
    json: bool,
    no_color: bool,
) -> Result<i32> {
    let format = Format::parse(format, json)?;
    let rules = load_policy(policy)?;

    // Each file is its own chain: first certificate is the leaf.
    let mut results: Vec<(&str, usize, Vec<Violation>)> = Vec::new();
    for file in files {
        let certs = parse_cert_file(file)?;
        results.push((file, certs.len(), rules.evaluate(&certs)));
    }
    let passed = results.iter().all(|(_, _, found)| found.is_empty());

    let entries = || -> Vec<Value> {
        results
            .iter()
            .map(|(file, certificates, found)| {
                json!({
                    "file": file,
                    "certificates": certificates,
                    "passed": found.is_empty(),
                    "violations": found,
                })
            })
            .collect()
    };

    if format != Format::Text {
        let out = match format {
            Format::Sarif => report::sarif(&cases(&results))?,
            Format::Junit => report::junit("check", &cases(&results)),
            _ => report::ndjson(&entries())?,
        };
        println!("{out}");
    } else if json {
        let list = entries();
        crate::output::json::print(&json!({
            "policy": policy,
            "passed": passed,
            "results": list,
        }))?;
    } else {
        let color = !no_color && colors::should_color();
        let paint = |code: &'static str| if color { code } else { "" };
        let reset = paint(colors::RESET);
        println!();
        for (file, _, found) in &results {
            let (mark, tint) = if found.is_empty() {
                (box_chars::CHECK, paint(colors::BOLD_GREEN))
            } else {
                (box_chars::CROSS, paint(colors::BOLD_RED))
            };
            println!("  {tint}{mark}{reset} {}", printable(file));
            for v in found {
                println!("    {}: {}", v.code, printable(&v.message));
                if let Some(subject) = &v.subject {
                    println!("      {}", printable(subject));
                }
                println!(
                    "      {}Hint: {}{reset}",
                    paint(colors::DIM),
                    printable(&v.hint)
                );
            }
        }
        println!();
    }

    Ok(if passed { 0 } else { 1 })
}

fn cases(results: &[(&str, usize, Vec<Violation>)]) -> Vec<Case> {
    results
        .iter()
        .map(|(file, _, found)| Case {
            target: file.to_string(),
            errored: false,
            findings: found
                .iter()
                .map(|v| Finding {
                    rule: v.code,
                    message: v.message.clone(),
                    hint: v.hint.clone(),
                    subject: v.subject.clone(),
                })
                .collect(),
        })
        .collect()
}
