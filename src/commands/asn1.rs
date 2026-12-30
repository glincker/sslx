//! Prints the DER tree of a file. Octet strings, bit strings and large integers
//! are never shown, so private key material cannot leak into output.

use std::io::{Read, Write};

use anyhow::Result;
use serde::Serialize;
use serde_json::json;

use crate::cert::parser::parse_pem_blocks;
use crate::error::{Error, ErrorCode, ResultExt};

const MAX_BYTES: (&str, usize) = ("SSLX_ASN1_MAX_BYTES", 1 << 20);
const MAX_DEPTH: (&str, usize) = ("SSLX_ASN1_MAX_DEPTH", 32);
const MAX_NODES: (&str, usize) = ("SSLX_ASN1_MAX_NODES", 10_000);
/// Recursion bound that holds whatever the environment asks for.
const DEPTH_CEILING: usize = 256;
const MAX_VALUE_CHARS: usize = 128;

#[derive(Serialize)]
struct Node {
    offset: usize,
    depth: usize,
    header_length: usize,
    length: usize,
    class: &'static str,
    tag: u32,
    name: String,
    constructed: bool,
    value: Option<String>,
}

#[derive(Serialize)]
struct Block {
    label: Option<String>,
    length: usize,
    nodes: Vec<Node>,
}

struct Walker {
    max_depth: usize,
    nodes_left: usize,
    truncated: bool,
}

struct Header {
    class: u8,
    constructed: bool,
    tag: u32,
    header_length: usize,
    length: usize,
}

fn limit((name, default): (&str, usize)) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

fn malformed(offset: usize, what: &str) -> Error {
    Error::new(
        ErrorCode::InvalidInput,
        format!("Malformed DER at offset {}: {}", offset, what),
    )
}

/// Reads one tag and length. `data` ends where the enclosing element ends.
fn header(data: &[u8], start: usize) -> std::result::Result<Header, Error> {
    let mut pos = start;
    let mut next = || {
        let byte = data.get(pos).copied();
        pos += 1;
        byte.ok_or_else(|| malformed(start, "truncated header"))
    };

    let first = next()?;
    let mut tag = u32::from(first & 0x1f);
    if tag == 0x1f {
        tag = 0;
        loop {
            let byte = next()?;
            if tag > u32::MAX >> 7 {
                return Err(malformed(start, "tag too large"));
            }
            tag = (tag << 7) | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                break;
            }
        }
    }

    let byte = next()?;
    let length = match byte {
        0..=0x7f => usize::from(byte),
        0x80 => return Err(malformed(start, "indefinite length is not DER")),
        _ => {
            let mut length = 0usize;
            for _ in 0..byte & 0x7f {
                let digit = next()?;
                length = length
                    .checked_mul(256)
                    .and_then(|l| l.checked_add(usize::from(digit)))
                    .ok_or_else(|| malformed(start, "length too large"))?;
            }
            length
        }
    };

    if length > data.len().saturating_sub(pos) {
        return Err(malformed(start, "length runs past the end"));
    }
    Ok(Header {
        class: first >> 6,
        constructed: first & 0x20 != 0,
        tag,
        header_length: pos - start,
        length,
    })
}

impl Walker {
    fn walk(
        &mut self,
        data: &[u8],
        start: usize,
        depth: usize,
        nodes: &mut Vec<Node>,
    ) -> std::result::Result<(), Error> {
        let mut pos = start;
        while pos < data.len() {
            if self.nodes_left == 0 {
                self.truncated = true;
                return Ok(());
            }
            self.nodes_left -= 1;

            let h = header(data, pos)?;
            let content = pos + h.header_length;
            let end = content + h.length;
            let value = if h.class == 0 && !h.constructed {
                value(h.tag, &data[content..end])
            } else {
                None
            };
            nodes.push(Node {
                offset: pos,
                depth,
                header_length: h.header_length,
                length: h.length,
                class: ["universal", "application", "context", "private"][usize::from(h.class)],
                tag: h.tag,
                name: name(h.class, h.tag),
                constructed: h.constructed,
                value,
            });
            if h.constructed && h.length > 0 {
                if depth + 1 < self.max_depth {
                    // Slicing at `end` keeps children inside their parent
                    self.walk(&data[..end], content, depth + 1, nodes)?;
                } else {
                    self.truncated = true;
                }
            }
            pos = end;
        }
        Ok(())
    }
}

fn name(class: u8, tag: u32) -> String {
    let universal = match tag {
        1 => "BOOLEAN",
        2 => "INTEGER",
        3 => "BIT STRING",
        4 => "OCTET STRING",
        5 => "NULL",
        6 => "OBJECT IDENTIFIER",
        10 => "ENUMERATED",
        12 => "UTF8String",
        16 => "SEQUENCE",
        17 => "SET",
        18 => "NumericString",
        19 => "PrintableString",
        20 => "T61String",
        22 => "IA5String",
        23 => "UTCTime",
        24 => "GeneralizedTime",
        26 => "VisibleString",
        30 => "BMPString",
        _ => "",
    };
    match class {
        0 if !universal.is_empty() => universal.to_string(),
        0 => format!("universal [{}]", tag),
        1 => format!("application [{}]", tag),
        2 => format!("[{}]", tag),
        _ => format!("private [{}]", tag),
    }
}

/// Text for the types that cannot carry key material.
fn value(tag: u32, content: &[u8]) -> Option<String> {
    match tag {
        1 => content.first().map(|&b| (b != 0).to_string()),
        2 | 10 if !content.is_empty() && content.len() <= 8 => Some(
            content
                .iter()
                .fold("0x".to_string(), |s, b| s + &format!("{:02x}", b)),
        ),
        6 => oid(content),
        12 | 18 | 19 | 20 | 22 | 23 | 24 | 26 => Some(printable(&String::from_utf8_lossy(content))),
        30 => {
            let units: Vec<u16> = content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            Some(printable(&String::from_utf16_lossy(&units)))
        }
        _ => None,
    }
}

/// Stops file contents from driving the terminal.
fn printable(text: &str) -> String {
    text.chars()
        .take(MAX_VALUE_CHARS)
        .map(|c| if c.is_control() { '.' } else { c })
        .collect()
}

fn oid(content: &[u8]) -> Option<String> {
    let mut arcs: Vec<u128> = Vec::new();
    let mut arc = 0u128;
    for &byte in content.iter().take(MAX_VALUE_CHARS) {
        if arc > u128::MAX >> 7 {
            return None;
        }
        arc = (arc << 7) | u128::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (arc / 40).min(2);
                arcs.push(first);
                arcs.push(arc - first * 40);
            } else {
                arcs.push(arc);
            }
            arc = 0;
        }
    }
    if arcs.is_empty() || content.last().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    Some(
        arcs.iter()
            .map(u128::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn read_limited(path: &str, max: usize) -> Result<Vec<u8>> {
    let failed = |e| Error::read(format!("Failed to read {}", path), e);
    let mut data = Vec::new();
    std::fs::File::open(path)
        .map_err(failed)?
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut data)
        .map_err(failed)?;
    if data.len() > max {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            format!("{} is larger than {} bytes", path, max),
        )
        .with_hint(format!("Raise {} to read it.", MAX_BYTES.0))
        .into());
    }
    Ok(data)
}

/// The DER payloads of a file with their PEM labels.
fn der_blocks(data: Vec<u8>) -> Result<Vec<(Option<String>, Vec<u8>)>> {
    let is_pem = data.first() != Some(&0x30) && data.windows(11).any(|w| w == b"-----BEGIN ");
    if !is_pem {
        return Ok(vec![(None, data)]);
    }
    let blocks = parse_pem_blocks(&data)?;
    let text = std::str::from_utf8(&data).or_code(ErrorCode::InvalidInput, || {
        "PEM file contains invalid UTF-8"
    })?;
    let mut labels = text.lines().filter_map(|line| {
        let label = line.trim().strip_prefix("-----END ")?;
        Some(printable(label.trim_end_matches('-')))
    });
    Ok(blocks.into_iter().map(|b| (labels.next(), b)).collect())
}

pub fn run(file: &str, json: bool) -> Result<i32> {
    let data = read_limited(file, limit(MAX_BYTES))?;
    let mut walker = Walker {
        max_depth: limit(MAX_DEPTH).min(DEPTH_CEILING),
        nodes_left: limit(MAX_NODES),
        truncated: false,
    };

    let mut blocks = Vec::new();
    for (label, der) in der_blocks(data)? {
        let mut nodes = Vec::new();
        walker.walk(&der, 0, 0, &mut nodes)?;
        blocks.push(Block {
            label,
            length: der.len(),
            nodes,
        });
    }
    if blocks.iter().all(|b| b.length == 0) {
        return Err(Error::new(ErrorCode::InvalidInput, format!("No DER data in {}", file)).into());
    }

    if json {
        crate::output::json::print(&json!({
            "file": file,
            "truncated": walker.truncated,
            "blocks": blocks,
        }))?;
        return Ok(0);
    }

    let mut out = std::io::stdout().lock();
    for block in &blocks {
        if let Some(label) = &block.label {
            writeln!(out, "{}", label)?;
        }
        for n in &block.nodes {
            writeln!(
                out,
                "{:>6}  hl={} l={:<5} {:indent$}{}{}{}",
                n.offset,
                n.header_length,
                n.length,
                "",
                n.name,
                if n.value.is_some() { ": " } else { "" },
                n.value.as_deref().unwrap_or(""),
                indent = n.depth * 2,
            )?;
        }
    }
    if walker.truncated {
        writeln!(out, "(truncated at the depth or node limit)")?;
    }
    Ok(0)
}
