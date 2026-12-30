use anyhow::Result;
use std::path::Path;

use crate::cert::pkcs12;
use crate::error::{Error, ErrorCode, ResultExt};
use crate::output::util::{der_to_pem, print_status};
use crate::output::{box_chars, colors};

pub fn run(
    input: &str,
    password: Option<&str>,
    out_dir: &str,
    json: bool,
    no_color: bool,
) -> Result<i32> {
    let use_color = !no_color && !json && colors::should_color();

    let data =
        std::fs::read(input).map_err(|e| Error::read(format!("Failed to read: {}", input), e))?;
    let pass = password.unwrap_or("");

    let pkcs12::Contents { certs, has_key } = pkcs12::read(&data, pass)?;

    let out = Path::new(out_dir);
    std::fs::create_dir_all(out).or_code(ErrorCode::WriteFailed, || {
        format!("Failed to create output directory: {}", out_dir)
    })?;

    let mut written_files = Vec::new();

    // Write leaf cert
    if let Some(cert_der) = certs.first() {
        let cert_pem = der_to_pem(cert_der, "CERTIFICATE");
        let path = out.join("cert.pem");
        std::fs::write(&path, &cert_pem).or_code(ErrorCode::WriteFailed, || {
            format!("Failed to write {}", path.display())
        })?;
        written_files.push(("cert.pem".to_string(), "Leaf certificate".to_string()));
    }

    // Write chain (intermediate certs)
    if certs.len() > 1 {
        let mut chain_pem = String::new();
        for cert_der in &certs[1..] {
            chain_pem.push_str(&der_to_pem(cert_der, "CERTIFICATE"));
        }
        let path = out.join("chain.pem");
        std::fs::write(&path, &chain_pem).or_code(ErrorCode::WriteFailed, || {
            format!("Failed to write {}", path.display())
        })?;
        written_files.push((
            "chain.pem".to_string(),
            format!("{} intermediate certificate(s)", certs.len() - 1),
        ));
    }

    if has_key {
        written_files.push((
            "(key)".to_string(),
            "Private key detected but PKCS8 extraction requires openssl for now".to_string(),
        ));
    }

    if json {
        let output = serde_json::json!({
            "input": input,
            "output_dir": out_dir,
            "files": written_files.iter().map(|(f, d)| serde_json::json!({"file": f, "description": d})).collect::<Vec<_>>(),
            "total_certs": certs.len(),
            "has_private_key": has_key,
        });
        crate::output::json::print(&output)?;
    } else {
        let msg = format!("Extracted {} certificate(s)", certs.len());
        print_status(box_chars::CHECK, &msg, colors::BOLD_GREEN, use_color);
        for (file, desc) in &written_files {
            println!("    {:<16}{}", file, desc);
        }
        println!();
    }

    Ok(0)
}
