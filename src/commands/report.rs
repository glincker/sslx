use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use anyhow::Result;
use serde::Deserialize;
use serde_json::json;

use crate::error::{Error, ErrorCode, ResultExt};

#[derive(Deserialize)]
struct Scan {
    results: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    target: String,
    status: String,
    subject: Option<String>,
    expires: Option<String>,
    days_remaining: Option<i64>,
    tls_version: Option<String>,
    trust_error: Option<String>,
    #[serde(default)]
    violations: Vec<Violation>,
    error: Option<String>,
    error_code: Option<String>,
}

#[derive(Deserialize)]
struct Violation {
    code: String,
    message: String,
}

#[derive(Default)]
struct Changes<'a> {
    new: Vec<&'a Row>,
    removed: Vec<&'a Row>,
    changed: Vec<(&'a Row, &'a Row)>,
}

pub fn run(input: &str, out: &str, previous: Option<&str>, json: bool) -> Result<i32> {
    let scan = load(input)?;
    let previous = previous.map(load).transpose()?;
    let changes = previous
        .as_ref()
        .map(|p| compare(&p.results, &scan.results));
    let failed = scan.results.iter().filter(|r| r.status != "ok").count();

    std::fs::write(out, render(&scan.results, failed, changes.as_ref()))
        .or_code(ErrorCode::WriteFailed, || format!("can't write {out}"))?;

    if json {
        crate::output::json::print(&json!({
            "out": out,
            "total": scan.results.len(),
            "failed": failed,
            "changes": changes.as_ref().map(|c| json!({
                "new": targets(c.new.iter().copied()),
                "removed": targets(c.removed.iter().copied()),
                "changed": targets(c.changed.iter().map(|(_, now)| *now)),
            })),
        }))?;
    } else {
        println!(
            "Wrote {out}: {} targets, {failed} failing",
            scan.results.len()
        );
    }
    Ok(0)
}

fn load(path: &str) -> Result<Scan> {
    let text =
        std::fs::read_to_string(path).map_err(|e| Error::read(format!("can't read {path}"), e))?;
    let scan = serde_json::from_str(&text).or_code(ErrorCode::InvalidInput, || {
        format!("{path} is not `sslx scan --json` output")
    })?;
    Ok(scan)
}

fn targets<'a>(rows: impl Iterator<Item = &'a Row>) -> Vec<&'a str> {
    rows.map(|r| r.target.as_str()).collect()
}

/// `days_remaining` is left out on purpose: it moves every day without anything changing.
fn differs(a: &Row, b: &Row) -> bool {
    let codes = |r: &Row| {
        let mut codes: Vec<String> = r.violations.iter().map(|v| v.code.clone()).collect();
        codes.sort();
        codes
    };
    a.status != b.status
        || a.subject != b.subject
        || a.expires != b.expires
        || a.tls_version != b.tls_version
        || a.trust_error != b.trust_error
        || a.error_code != b.error_code
        || codes(a) != codes(b)
}

fn compare<'a>(before: &'a [Row], now: &'a [Row]) -> Changes<'a> {
    let old: HashMap<&str, &Row> = before.iter().map(|r| (r.target.as_str(), r)).collect();
    let current: HashSet<&str> = now.iter().map(|r| r.target.as_str()).collect();
    let mut changes = Changes::default();
    for row in now {
        match old.get(row.target.as_str()) {
            None => changes.new.push(row),
            Some(was) if differs(was, row) => changes.changed.push((was, row)),
            Some(_) => {}
        }
    }
    changes.removed = before
        .iter()
        .filter(|r| !current.contains(r.target.as_str()))
        .collect();
    changes
}

/// Certificate fields are attacker controlled, so control and bidi characters go too.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => out.push('?'),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

const HEAD: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sslx fleet report</title>
<style>
:root { color-scheme: light dark; }
body { font: 14px/1.5 system-ui, sans-serif; margin: 2rem; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #8886; padding: .4rem .6rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
.ok { color: #15803d; }
.bad { color: #dc2626; font-weight: 600; }
</style>
</head>
<body>
<h1>sslx fleet report</h1>
"#;

fn render(rows: &[Row], failed: usize, changes: Option<&Changes>) -> String {
    let mut html = String::from(HEAD);
    let _ = writeln!(html, "<p>{} targets, {failed} failing</p>", rows.len());

    if let Some(c) = changes {
        html.push_str("<h2>Changes since last scan</h2>\n");
        if c.new.is_empty() && c.removed.is_empty() && c.changed.is_empty() {
            html.push_str("<p>No changes.</p>\n");
        }
        section(&mut html, "New", &c.new);
        section(&mut html, "Removed", &c.removed);
        if !c.changed.is_empty() {
            open_table(&mut html, "Changed", &["Target", "Before", "Now"]);
            for (was, now) in &c.changed {
                let _ = writeln!(
                    html,
                    "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape(&now.target),
                    summary(was),
                    summary(now)
                );
            }
            html.push_str("</table></div>\n");
        }
    }

    let all: Vec<&Row> = rows.iter().collect();
    section(&mut html, "All targets", &all);
    html.push_str("</body>\n</html>\n");
    html
}

fn open_table(html: &mut String, title: &str, columns: &[&str]) {
    let _ = write!(
        html,
        "<h3>{title}</h3>\n<div class=\"scroll\"><table>\n<tr>"
    );
    for column in columns {
        let _ = write!(html, "<th>{column}</th>");
    }
    html.push_str("</tr>\n");
}

fn section(html: &mut String, title: &str, rows: &[&Row]) {
    if rows.is_empty() {
        return;
    }
    let columns = [
        "Target",
        "Status",
        "Subject",
        "Expires",
        "Days left",
        "TLS",
        "Problems",
    ];
    open_table(html, title, &columns);
    for row in rows {
        let class = if row.status == "ok" { "ok" } else { "bad" };
        let days = row
            .days_remaining
            .map(|d| d.to_string())
            .unwrap_or_default();
        let _ = writeln!(
            html,
            "<tr><td>{}</td><td class=\"{class}\">{}</td><td>{}</td><td>{}</td><td>{days}</td><td>{}</td><td>{}</td></tr>",
            escape(&row.target),
            escape(&row.status),
            escape(row.subject.as_deref().unwrap_or_default()),
            escape(row.expires.as_deref().unwrap_or_default()),
            escape(row.tls_version.as_deref().unwrap_or_default()),
            problems(row),
        );
    }
    html.push_str("</table></div>\n");
}

fn problems(row: &Row) -> String {
    row.trust_error
        .iter()
        .chain(&row.error)
        .map(|text| escape(text))
        .chain(
            row.violations
                .iter()
                .map(|v| format!("{}: {}", escape(&v.code), escape(&v.message))),
        )
        .collect::<Vec<_>>()
        .join("<br>")
}

fn summary(row: &Row) -> String {
    let mut parts = vec![escape(&row.status)];
    for (label, value) in [
        ("subject", &row.subject),
        ("expires", &row.expires),
        ("TLS", &row.tls_version),
    ] {
        if let Some(value) = value {
            parts.push(format!("{label} {}", escape(value)));
        }
    }
    let problems = problems(row);
    if !problems.is_empty() {
        parts.push(problems);
    }
    parts.join("<br>")
}
