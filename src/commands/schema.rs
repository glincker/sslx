//! Describes the CLI for tools and agents. The command tree is read from clap's
//! own `-h` output of this binary, so it cannot drift from the definitions.

use std::process::Command;

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::error::{Error, ErrorCode};

macro_rules! schemas {
    ($($name:literal),+) => {
        &[$((
            $name,
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/schema/v1/", $name, ".schema.json")),
        )),+]
    };
}

/// Published `--json` output shapes, by command name.
const SCHEMAS: &[(&str, &str)] = schemas!(
    "asn1", "check", "connect", "convert", "csr", "decode", "diff", "doctor", "expiry", "explain",
    "extract", "fetch", "generate", "grade", "inspect", "jwt", "match", "openssl", "report",
    "scan", "schema", "verify"
);

struct Item {
    spec: String,
    description: String,
}

#[derive(Default)]
struct Help {
    about: String,
    usage: String,
    commands: Vec<Item>,
    args: Vec<Item>,
    options: Vec<Item>,
}

pub fn run(command: Option<&str>, json: bool) -> Result<i32> {
    let root = help(None)?;
    let names: Vec<&str> = root
        .commands
        .iter()
        .map(|c| c.spec.as_str())
        .filter(|name| *name != "help")
        .filter(|name| command.is_none_or(|wanted| wanted == *name))
        .collect();
    if names.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("unknown command: {}", command.unwrap_or_default()),
        )
        .with_hint("Run `sslx schema` to list all commands.")
        .into());
    }

    let global: Vec<Value> = root.options.iter().filter_map(flag).collect();
    let mut commands = Vec::new();
    for name in names {
        let help = help(Some(name))?;
        let output = SCHEMAS
            .iter()
            .find(|(schema, _)| *schema == name)
            .map(|(_, text)| serde_json::from_str::<Value>(text))
            .transpose()
            .with_context(|| format!("embedded schema for {name} is not JSON"))?;
        let flags: Vec<Value> = help
            .options
            .iter()
            .filter(|o| !root.options.iter().any(|g| g.spec == o.spec))
            .filter_map(flag)
            .collect();
        commands.push(json!({
            "name": name,
            "about": help.about,
            "usage": help.usage,
            "args": help.args.iter().map(argument).collect::<Vec<_>>(),
            "flags": flags,
            "output_schema": output,
        }));
    }

    if json {
        crate::output::json::print(&json!({
            "name": "sslx",
            "version": env!("CARGO_PKG_VERSION"),
            "global_flags": global,
            "commands": commands,
        }))?;
    } else {
        println!();
        for c in &commands {
            println!("  {}", c["usage"].as_str().unwrap_or_default());
            println!("    {}", c["about"].as_str().unwrap_or_default());
        }
        println!("\n  Use --json for flags and output shapes.\n");
    }
    Ok(0)
}

fn help(command: Option<&str>) -> Result<Help> {
    let exe = std::env::current_exe().context("can't locate the sslx binary")?;
    let output = Command::new(exe)
        .args(command)
        .arg("-h")
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .output()
        .context("can't read command help")?;
    anyhow::ensure!(output.status.success(), "can't read command help");
    Ok(parse(&String::from_utf8_lossy(&output.stdout)))
}

fn parse(text: &str) -> Help {
    let mut help = Help::default();
    let mut section = "";
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(usage) = line.strip_prefix("Usage: ") {
            help.usage = usage.trim().to_string();
            continue;
        }
        if !line.starts_with(' ') {
            if trimmed.ends_with(':') {
                section = trimmed;
            } else if help.usage.is_empty() {
                help.about = trimmed.to_string();
            }
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let (list, starts) = match section {
            "Commands:" => (&mut help.commands, indent == 2),
            "Arguments:" => (
                &mut help.args,
                indent < 8 && trimmed.starts_with(['<', '[']),
            ),
            "Options:" => (&mut help.options, indent < 8 && trimmed.starts_with('-')),
            _ => continue,
        };
        if starts {
            let (spec, description) = trimmed.split_once("  ").unwrap_or((trimmed, ""));
            list.push(Item {
                spec: spec.to_string(),
                description: description.trim().to_string(),
            });
        } else if let Some(last) = list.last_mut() {
            // clap moves long help onto following lines
            if !last.description.is_empty() {
                last.description.push(' ');
            }
            last.description.push_str(trimmed);
        }
    }
    help
}

/// Splits a trailing `[default: x]` off a description.
fn split_default(description: &str) -> (&str, Option<&str>) {
    match description.split_once("[default: ") {
        Some((text, rest)) => (text.trim_end(), rest.split_once(']').map(|(v, _)| v)),
        None => (description, None),
    }
}

fn argument(item: &Item) -> Value {
    let (description, default) = split_default(&item.description);
    let name = item.spec.trim_end_matches('.');
    json!({
        "name": name.trim_matches(['<', '>', '[', ']']).to_ascii_lowercase(),
        "required": name.starts_with('<'),
        "multiple": item.spec.ends_with("..."),
        "description": description,
        "default": default,
    })
}

/// `-o, --out <OUT>` into its parts. Help and version are left out.
fn flag(item: &Item) -> Option<Value> {
    let (short, rest) = match item.spec.split_once(", ") {
        Some((short, rest)) => (Some(short), rest),
        None => (None, item.spec.as_str()),
    };
    let (long, value) = match rest.split_once(' ') {
        Some((long, value)) => (long, Some(value.trim_matches(['<', '>', '[', ']', '.']))),
        None => (rest, None),
    };
    if long == "--help" || long == "--version" {
        return None;
    }
    let (description, default) = split_default(&item.description);
    Some(json!({
        "long": long,
        "short": short,
        "value": value,
        "description": description,
        "default": default,
    }))
}
