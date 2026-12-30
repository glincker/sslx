use anyhow::{bail, Result};
use std::path::Path;

use crate::cert::pkcs12;
use crate::error::{Error, ErrorCode, ResultExt};
use crate::output::util::{der_to_pem, print_status, write_output};
use crate::output::{box_chars, colors};

#[allow(clippy::too_many_arguments)]
pub fn run(
    input: &str,
    to_format: &str,
    key_path: Option<&str>,
    password: Option<&str>,
    output_path: Option<&str>,
    force: bool,
    json: bool,
    no_color: bool,
) -> Result<i32> {
    let use_color = !no_color && !json && colors::should_color();

    let data =
        std::fs::read(input).map_err(|e| Error::read(format!("Failed to read: {}", input), e))?;

    let from_format = detect_format(&data, input);
    let to = to_format.to_lowercase();

    let (out_data, out_ext) = match (from_format.as_str(), to.as_str()) {
        ("pem", "der") => {
            let der = pem_to_der_bytes(&data)?;
            (der, "der")
        }
        ("der", "pem") => {
            let pem = der_to_pem(&data, der_label(&data));
            (pem.into_bytes(), "pem")
        }
        ("pem", "pkcs12") | ("pem", "p12") | ("pem", "pfx") => {
            let key_file = key_path.ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "Private key required for PKCS12 conversion.\n\
                     Usage: sslx convert cert.pem --to pkcs12 --key key.pem",
                )
            })?;
            let key_data = std::fs::read(key_file)
                .map_err(|e| Error::read(format!("Failed to read key: {}", key_file), e))?;
            let pass = password.unwrap_or("");
            let p12 = build_pkcs12(&data, &key_data, pass)?;
            (p12, "p12")
        }
        ("pkcs12", "pem") | ("p12", "pem") | ("pfx", "pem") => {
            let pass = password.unwrap_or("");
            let pem = pkcs12_to_pem(&data, pass)?;
            (pem.into_bytes(), "pem")
        }
        (from, to_fmt) if from == to_fmt => {
            bail!(Error::new(
                ErrorCode::InvalidArgument,
                format!("Input is already in {} format", to_fmt.to_uppercase()),
            ));
        }
        (from, to_fmt) => {
            bail!(Error::new(
                ErrorCode::Unsupported,
                format!(
                    "Conversion from {} to {} is not supported.\n\
                     Supported: PEM ↔ DER, PEM ↔ PKCS12",
                    from.to_uppercase(),
                    to_fmt.to_uppercase()
                ),
            ));
        }
    };

    // Determine output path
    let out_path = if let Some(p) = output_path {
        p.to_string()
    } else {
        let stem = Path::new(input)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("output");
        format!("{}.{}", stem, out_ext)
    };

    // Anything that is not clearly public may hold a key.
    let private = match from_format.as_str() {
        "der" => der_label(&data) != "CERTIFICATE",
        _ => data.windows(11).any(|w| w == b"PRIVATE KEY"),
    };
    write_output(Path::new(&out_path), &out_data, private, force)?;

    if json {
        let output = serde_json::json!({
            "input": input,
            "input_format": from_format,
            "output": out_path,
            "output_format": to,
            "size_bytes": out_data.len(),
        });
        crate::output::json::print(&output)?;
    } else {
        let msg = format!(
            "Converted {} → {}",
            from_format.to_uppercase(),
            to.to_uppercase()
        );
        print_status(box_chars::CHECK, &msg, colors::BOLD_GREEN, use_color);
        println!("    Input:   {}", input);
        println!("    Output:  {} ({} bytes)", out_path, out_data.len());
        println!();
    }

    Ok(0)
}

fn der_label(der: &[u8]) -> &'static str {
    use rustls::pki_types::PrivateKeyDer;
    match PrivateKeyDer::try_from(der) {
        Ok(PrivateKeyDer::Pkcs1(_)) => "RSA PRIVATE KEY",
        Ok(PrivateKeyDer::Sec1(_)) => "EC PRIVATE KEY",
        Ok(_) => "PRIVATE KEY",
        Err(_) => "CERTIFICATE",
    }
}

fn detect_format(data: &[u8], filename: &str) -> String {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    if data.starts_with(b"-----BEGIN ") {
        return "pem".to_string();
    }
    match ext.as_str() {
        "p12" | "pfx" => "pkcs12".to_string(),
        "der" => "der".to_string(),
        _ if !data.is_empty() && data[0] == 0x30 => "der".to_string(),
        _ => "unknown".to_string(),
    }
}

fn pem_to_der_bytes(pem_data: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(pem_data)
        .or_code(ErrorCode::InvalidInput, || "Invalid UTF-8 in PEM file")?;
    let mut base64_buf = String::new();
    let mut in_block = false;

    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            in_block = true;
            base64_buf.clear();
        } else if line.starts_with("-----END ") {
            if in_block {
                return Ok(crate::cert::parser::base64_decode_str(&base64_buf)?);
            }
        } else if in_block {
            base64_buf.push_str(line);
        }
    }

    bail!(Error::new(
        ErrorCode::InvalidInput,
        "No PEM block found in input"
    ))
}

fn build_pkcs12(cert_pem: &[u8], key_pem: &[u8], _password: &str) -> Result<Vec<u8>> {
    let _cert_der = pem_to_der_bytes(cert_pem)?;
    let _key_der = pem_to_der_bytes(key_pem)?;

    // FIXME: PKCS12 export needs proper key serialization
    bail!(Error::new(
        ErrorCode::Unsupported,
        "PKCS12 export is not yet implemented."
    )
    .with_hint("Use `openssl pkcs12 -export` for now. Coming in sslx v0.3."))
}

fn pkcs12_to_pem(data: &[u8], password: &str) -> Result<String> {
    let contents = pkcs12::read(data, password)?;
    Ok(contents
        .certs
        .iter()
        .map(|der| der_to_pem(der, "CERTIFICATE"))
        .collect())
}
