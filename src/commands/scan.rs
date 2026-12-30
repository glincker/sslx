use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::Result;
use serde::Serialize;
use serde_json::json;

use super::check::{load_policy, printable};
use crate::cert::policy::{Policy, Violation};
use crate::cert::tls;
use crate::error::{Error, ErrorCode, ErrorReport};
use crate::output::report::{self, Case, Finding, Format};
use crate::output::util::parse_host_port;
use crate::output::{box_chars, colors};

const CONCURRENCY_ENV: &str = "SSLX_SCAN_CONCURRENCY";
const DEFAULT_CONCURRENCY: usize = 8;
/// Ceiling on OS threads, whatever was asked for.
const MAX_WORKERS: usize = 256;
const TIMEOUT_SECS: u64 = 10;

#[derive(Serialize)]
struct Row {
    target: String,
    status: &'static str,
    subject: Option<String>,
    expires: Option<String>,
    days_remaining: Option<i64>,
    tls_version: Option<String>,
    trust_error: Option<String>,
    violations: Vec<Violation>,
    error: Option<String>,
    error_code: Option<ErrorCode>,
    hint: Option<String>,
}

pub fn run(
    targets: &[String],
    from: Option<&str>,
    concurrency: Option<usize>,
    policy: Option<&str>,
    format: &str,
    json: bool,
    no_color: bool,
) -> Result<i32> {
    let format = Format::parse(format, json)?;
    let mut all = targets.to_vec();
    if let Some(path) = from {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::read(format!("can't read {path}"), e))?;
        all.extend(
            text.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_string),
        );
    }
    if all.is_empty() {
        return Err(Error::new(ErrorCode::InvalidArgument, "no targets to scan")
            .with_hint("Pass hosts as arguments or with --from <file>.")
            .into());
    }
    let workers = resolve_concurrency(concurrency)?
        .min(all.len())
        .min(MAX_WORKERS);
    let rules = policy.map(load_policy).transpose()?;

    let rows = scan_all(&all, workers, rules.as_ref());
    let failed = rows.iter().filter(|r| r.status != "ok").count();

    if format != Format::Text {
        let out = match format {
            Format::Sarif => report::sarif(&cases(&rows))?,
            Format::Junit => report::junit("scan", &cases(&rows)),
            _ => report::ndjson(&rows)?,
        };
        println!("{out}");
    } else if json {
        crate::output::json::print(&json!({
            "total": rows.len(),
            "failed": failed,
            "results": rows,
        }))?;
    } else {
        print_text(&rows, failed, !no_color && colors::should_color());
    }

    Ok(if failed == 0 { 0 } else { 1 })
}

fn resolve_concurrency(flag: Option<usize>) -> crate::error::Result<usize> {
    let invalid = |what: String| {
        Error::new(ErrorCode::InvalidArgument, what).with_hint("Use a whole number of 1 or more.")
    };
    let value = match flag {
        Some(n) => n,
        None => match std::env::var(CONCURRENCY_ENV) {
            Ok(raw) => raw
                .trim()
                .parse()
                .map_err(|_| invalid(format!("invalid {CONCURRENCY_ENV}: {raw}")))?,
            Err(_) => DEFAULT_CONCURRENCY,
        },
    };
    if value == 0 {
        return Err(invalid("concurrency must not be 0".to_string()));
    }
    Ok(value)
}

/// Workers pull from a shared index, results come back in input order.
fn scan_all(targets: &[String], workers: usize, policy: Option<&Policy>) -> Vec<Row> {
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(targets.len()));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(target) = targets.get(index) else {
                    break;
                };
                let row = scan_one(target, policy);
                done.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((index, row));
            });
        }
    });

    let mut done = done.into_inner().unwrap_or_else(|e| e.into_inner());
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, row)| row).collect()
}

fn scan_one(target: &str, policy: Option<&Policy>) -> Row {
    let (host, port) = parse_host_port(target);
    let mut row = Row {
        target: format!("{host}:{port}"),
        status: "ok",
        subject: None,
        expires: None,
        days_remaining: None,
        tls_version: None,
        trust_error: None,
        violations: Vec::new(),
        error: None,
        error_code: None,
        hint: None,
    };

    // Insecure so a bad chain is still reported in full, via trust_error.
    match tls::connect(&host, port, None, None, TIMEOUT_SECS, true) {
        Ok(info) => {
            if let Some(policy) = policy {
                row.violations = policy.evaluate(&info.peer_certs);
            }
            let leaf = info.peer_certs.first();
            row.subject = leaf.map(|c| c.subject.clone());
            row.expires = leaf.map(|c| c.not_after.format("%Y-%m-%d"));
            row.days_remaining = leaf.map(|c| c.days_remaining());
            row.status = if leaf.is_some_and(|c| c.is_expired()) {
                "expired"
            } else if leaf.is_none() || info.trust_error.is_some() {
                "untrusted"
            } else if !row.violations.is_empty() {
                "violations"
            } else {
                "ok"
            };
            row.tls_version = Some(info.tls_version);
            row.trust_error = info.trust_error;
        }
        Err(e) => {
            let report = ErrorReport::from_chain(&e);
            row.status = "error";
            row.error = Some(report.message);
            row.error_code = Some(report.code);
            row.hint = Some(report.hint);
        }
    }
    row
}

fn cases(rows: &[Row]) -> Vec<Case> {
    rows.iter().map(case).collect()
}

fn case(row: &Row) -> Case {
    let finding = |rule, message: String| Finding {
        rule,
        message,
        hint: String::new(),
        subject: row.subject.clone(),
    };
    let mut findings = Vec::new();
    if let (Some(code), Some(message)) = (row.error_code, &row.error) {
        findings.push(Finding {
            hint: row.hint.clone().unwrap_or_default(),
            ..finding(code.as_str(), message.clone())
        });
    }
    if row.status == "expired" {
        findings.push(finding("expired", "certificate has expired".to_string()));
    }
    if let Some(reason) = &row.trust_error {
        findings.push(finding("untrusted", reason.clone()));
    } else if row.status == "untrusted" {
        findings.push(finding("untrusted", "no certificate received".to_string()));
    }
    findings.extend(row.violations.iter().map(|v| Finding {
        rule: v.code,
        message: v.message.clone(),
        hint: v.hint.clone(),
        subject: v.subject.clone(),
    }));
    Case {
        target: row.target.clone(),
        errored: row.status == "error",
        findings,
    }
}

fn print_text(rows: &[Row], failed: usize, color: bool) {
    let paint = |code: &'static str| if color { code } else { "" };
    let reset = paint(colors::RESET);
    println!();
    for row in rows {
        let (mark, tint) = if row.status == "ok" {
            (box_chars::CHECK, paint(colors::BOLD_GREEN))
        } else {
            (box_chars::CROSS, paint(colors::BOLD_RED))
        };
        let days = row
            .days_remaining
            .map_or_else(|| "-".to_string(), |d| d.to_string());
        println!(
            "  {tint}{mark}{reset} {:<40} {:>6}  {tint}{}{reset}",
            printable(&row.target),
            days,
            row.status
        );
        for reason in row.error.iter().chain(row.trust_error.iter()) {
            println!("    {}{}{reset}", paint(colors::DIM), printable(reason));
        }
        for v in &row.violations {
            println!("    {}: {}", v.code, printable(&v.message));
        }
    }
    println!("\n  {} scanned, {failed} failed\n", rows.len());
}
