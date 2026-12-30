use crate::cert::parser::{
    parse_cert_data, parse_cert_file, verbose_parse_cert_data, verbose_parse_cert_file,
};
use crate::error::{Error, ErrorCode, ResultExt};
use crate::output::colors;
use crate::output::json::JsonCert;
use crate::output::json::JsonCertOutput;
use crate::output::terminal;
use anyhow::Result;
use std::io::Read;

pub fn run(path: &str, json: bool, verbose: bool, no_color: bool) -> Result<i32> {
    if !verbose {
        let certs = if path == "-" {
            let mut buf = Vec::new();
            read_stdin(&mut buf)?;
            parse_cert_data(&buf)?
        } else {
            parse_cert_file(path)?
        };
        run_certs(&certs, json, no_color)
    } else {
        let certs = if path == "-" {
            let mut buf = Vec::new();
            read_stdin(&mut buf)?;
            verbose_parse_cert_data(&buf)?
        } else {
            verbose_parse_cert_file(path)?
        };
        verbose_run_certs(&certs, json, no_color)
    }
}

fn read_stdin(buf: &mut Vec<u8>) -> crate::error::Result<usize> {
    std::io::stdin()
        .read_to_end(buf)
        .or_code(ErrorCode::ReadFailed, || "Failed to read stdin")
}

/// Render already-parsed certs (used by `decode` to avoid re-reading the source).
pub fn run_certs(certs: &[crate::cert::CertInfo], json: bool, no_color: bool) -> Result<i32> {
    let use_color = !no_color && !json && colors::should_color();

    if json {
        let output = JsonCertOutput {
            certificates: certs.iter().map(JsonCert::from).collect(),
        };
        crate::output::json::print(&output)?;
        return Ok(exit_code_for_certs(certs));
    }
    let total = certs.len();
    for (i, cert) in certs.iter().enumerate() {
        println!("{}", terminal::render_cert(cert, i, total, use_color));
        if i < total - 1 {
            println!("{}", terminal::render_chain_arrow(use_color));
        }
    }

    Ok(exit_code_for_certs(certs))
}

fn exit_code_for_certs(certs: &[crate::cert::CertInfo]) -> i32 {
    if certs.iter().any(|c| c.is_expired()) {
        1 // expired
    } else {
        0 // valid
    }
}

pub fn verbose_run_certs(
    certs: &[crate::cert::VerboseCert],
    json: bool,
    no_color: bool,
) -> Result<i32> {
    let use_color = !no_color && !json && colors::should_color();

    if json {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "Verbose json output not yet supported",
        )
        .with_hint("Use --json without --verbose.")
        .into());
    }

    let total = certs.len();
    for (i, cert) in certs.iter().enumerate() {
        println!(
            "{}",
            terminal::render_verbose_cert(cert, i, total, use_color)
        );
        if i < total - 1 {
            println!("{}", terminal::render_chain_arrow(use_color));
        }
    }

    Ok(exit_code_for_verbose_certs(certs))
}

fn exit_code_for_verbose_certs(certs: &[crate::cert::VerboseCert]) -> i32 {
    if certs.iter().any(|c| c.is_expired()) {
        1 // expired
    } else {
        0 // valid
    }
}
