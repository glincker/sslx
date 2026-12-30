use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, ErrorCode, Result, ResultExt};
use crate::output::colors;

/// Parse "host:port" or just "host" (defaults to 443)
pub fn parse_host_port(input: &str) -> (String, u16) {
    crate::cert::hostport::split(input)
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(data.len().div_ceil(3) * 4);

    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        result.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        result.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }

    result
}

pub fn der_to_pem(der_data: &[u8], label: &str) -> String {
    let b64 = base64_encode(der_data);
    let mut pem = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {}-----\n", label));
    pem
}

pub fn print_status(icon: &str, msg: &str, color: &str, use_color: bool) {
    if use_color {
        println!("\n  {}{} {}{}\n", color, icon, msg, colors::RESET);
    } else {
        println!("\n  {} {}\n", icon, msg);
    }
}

/// Call for every target before writing any, so a refusal leaves nothing half done.
/// `private` marks key material; `force` allows replacing what is there.
pub fn ensure_writable(path: &Path, private: bool, force: bool) -> Result<()> {
    let Ok(meta) = path.symlink_metadata() else {
        return Ok(());
    };
    let reason = if meta.file_type().is_symlink() && !path.exists() {
        "is a dangling symlink, remove it first"
    } else if !force {
        "already exists, pass --force to overwrite it"
    } else if path.exists() && !path.is_file() {
        // Renaming over a device or directory would replace it.
        "is not a regular file"
    } else {
        return Ok(());
    };
    let code = if private {
        ErrorCode::KeyExists
    } else {
        ErrorCode::WriteFailed
    };
    let error = Error::new(code, format!("{} {reason}", path.display()));
    Err(error.with_hint("Pass --force to overwrite it, or choose another --out."))
}

/// Never writes through a symlink. A forced write goes to a new file that is
/// renamed into place, so it cannot inherit the old file's permissions.
pub fn write_output(path: &Path, data: &[u8], private: bool, force: bool) -> Result<()> {
    ensure_writable(path, private, force)?;
    let written = if force {
        replace(path, data, private)
    } else {
        create(path, data, private)
    };
    written.or_code(ErrorCode::WriteFailed, || {
        format!("Failed to write {}", path.display())
    })
}

/// Fails if anything is at `path`; private files are owner-only from the start.
fn create(path: &Path, data: &[u8], private: bool) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path)?;
    let written = file.write_all(data);
    if written.is_err() {
        // The file is ours and partial; the write error is the one to report.
        let _ = std::fs::remove_file(path);
    }
    written
}

fn replace(path: &Path, data: &[u8], private: bool) -> io::Result<()> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{}.{nanos}.tmp", std::process::id()));
    let temp = path.with_file_name(name);
    create(&temp, data, private)?;
    let renamed = std::fs::rename(&temp, path);
    if renamed.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    renamed
}
