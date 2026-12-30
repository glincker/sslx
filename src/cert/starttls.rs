//! Plaintext STARTTLS upgrades for SMTP, IMAP, POP3 and Postgres.
//!
//! Run [`upgrade`] on a fresh connection, then start the TLS handshake on the same stream.
//! Set read and write timeouts on the socket first: this module does not time out.

use anyhow::{anyhow, bail, Context, Result};
use std::io::{Read, Write};

const DEFAULT_MAX_LINE: usize = 4096;
const DEFAULT_MAX_LINES: usize = 256;

/// Postgres SSLRequest: length 8, request code 80877103.
const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Protocol {
    Smtp,
    Imap,
    Pop3,
    Postgres,
}

/// Bounds on what a server may send before it is rejected.
#[derive(Debug, Clone, Copy)]
struct Limits {
    line: usize,
    lines: usize,
}

impl Limits {
    fn from_env() -> Self {
        let read = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&n| n > 0)
                .unwrap_or(default)
        };
        Limits {
            line: read("SSLX_STARTTLS_MAX_LINE", DEFAULT_MAX_LINE),
            lines: read("SSLX_STARTTLS_MAX_LINES", DEFAULT_MAX_LINES),
        }
    }
}

/// Asks the server to switch to TLS. Returns once it agrees, leaving every later byte unread.
pub fn upgrade<S: Read + Write>(stream: &mut S, protocol: Protocol) -> Result<()> {
    upgrade_with(stream, protocol, Limits::from_env())
}

fn upgrade_with<S: Read + Write>(stream: &mut S, protocol: Protocol, limits: Limits) -> Result<()> {
    match protocol {
        Protocol::Smtp => smtp(stream, limits),
        Protocol::Imap => imap(stream, limits),
        Protocol::Pop3 => pop3(stream, limits),
        Protocol::Postgres => postgres(stream),
    }
}

fn smtp<S: Read + Write>(stream: &mut S, limits: Limits) -> Result<()> {
    smtp_expect(stream, limits, "220", "SMTP greeting")?;
    send(stream, b"EHLO sslx\r\n")?;
    smtp_expect(stream, limits, "250", "SMTP EHLO")?;
    send(stream, b"STARTTLS\r\n")?;
    smtp_expect(stream, limits, "220", "SMTP STARTTLS")
}

/// Reads one reply, possibly spread over `250-` continuation lines, and checks its code.
fn smtp_expect<S: Read>(stream: &mut S, limits: Limits, code: &str, step: &str) -> Result<()> {
    for _ in 0..limits.lines {
        let line = read_line(stream, limits.line)?;
        let bytes = line.as_bytes();
        let well_formed = bytes.len() >= 3
            && bytes[..3].iter().all(u8::is_ascii_digit)
            && matches!(bytes.get(3), None | Some(b' ' | b'-'));
        if !well_formed {
            bail!("{step}: unexpected reply: {line}");
        }
        if &line[..3] != code {
            bail!("{step} refused by server: {line}");
        }
        if bytes.get(3) != Some(&b'-') {
            return Ok(());
        }
    }
    bail!("{step}: reply has more than {} lines", limits.lines)
}

fn imap<S: Read + Write>(stream: &mut S, limits: Limits) -> Result<()> {
    let greeting = read_line(stream, limits.line)?;
    if !has_words(&greeting, "*", "OK") {
        bail!("IMAP greeting does not allow STARTTLS: {greeting}");
    }
    send(stream, b"a1 STARTTLS\r\n")?;
    for _ in 0..limits.lines {
        let line = read_line(stream, limits.line)?;
        if has_words(&line, "a1", "OK") {
            return Ok(());
        }
        if !line.starts_with("* ") {
            bail!("IMAP STARTTLS refused by server: {line}");
        }
    }
    bail!("IMAP STARTTLS: reply has more than {} lines", limits.lines)
}

fn pop3<S: Read + Write>(stream: &mut S, limits: Limits) -> Result<()> {
    pop3_expect(stream, limits, "POP3 greeting")?;
    send(stream, b"STLS\r\n")?;
    pop3_expect(stream, limits, "POP3 STLS")
}

fn pop3_expect<S: Read>(stream: &mut S, limits: Limits, step: &str) -> Result<()> {
    let line = read_line(stream, limits.line)?;
    match line.split_whitespace().next() {
        Some("+OK") => Ok(()),
        _ => Err(anyhow!("{step} refused by server: {line}")),
    }
}

/// The answer is a single byte. Nothing else is read, so an error body stays unparsed.
fn postgres<S: Read + Write>(stream: &mut S) -> Result<()> {
    send(stream, &PG_SSL_REQUEST)?;
    match read_byte(stream)? {
        b'S' => Ok(()),
        b'N' => bail!("Postgres server refused TLS (SSL is not enabled)"),
        b'E' => bail!("Postgres server answered the TLS request with an error"),
        other => bail!("Postgres server sent an unexpected reply byte 0x{other:02x}"),
    }
}

fn has_words(line: &str, first: &str, second: &str) -> bool {
    let mut words = line.split_whitespace();
    words.next() == Some(first) && words.next().is_some_and(|w| w.eq_ignore_ascii_case(second))
}

fn send<S: Write>(stream: &mut S, bytes: &[u8]) -> Result<()> {
    stream
        .write_all(bytes)
        .and_then(|()| stream.flush())
        .context("failed to send STARTTLS request")
}

/// Unbuffered on purpose: buffering could swallow bytes that belong to the TLS handshake.
fn read_byte<S: Read>(stream: &mut S) -> Result<u8> {
    let mut byte = [0u8; 1];
    stream
        .read_exact(&mut byte)
        .context("server closed the connection or stopped responding during STARTTLS")?;
    Ok(byte[0])
}

/// One line without its ending. Control characters are replaced so errors are safe to print.
fn read_line<S: Read>(stream: &mut S, max: usize) -> Result<String> {
    let mut line = Vec::new();
    loop {
        match read_byte(stream)? {
            b'\n' => break,
            _ if line.len() >= max => bail!("server sent a line longer than {max} bytes"),
            byte => line.push(byte),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(String::from_utf8_lossy(&line)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const LIMITS: Limits = Limits { line: 64, lines: 4 };
    /// Stands in for the first TLS bytes, which `upgrade` must not consume.
    const TLS: &[u8] = b"\x16\x03\x03tls";

    struct Fake {
        replies: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Fake {
        fn new(replies: &[u8]) -> Self {
            Fake {
                replies: Cursor::new(replies.to_vec()),
                sent: Vec::new(),
            }
        }

        fn unread(&self) -> &[u8] {
            &self.replies.get_ref()[self.replies.position() as usize..]
        }
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.replies.read(buf)
        }
    }

    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sent.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn accepts(protocol: Protocol, replies: &[u8], sent: &[u8]) {
        let mut fake = Fake::new(&[replies, TLS].concat());
        upgrade_with(&mut fake, protocol, LIMITS).unwrap();
        assert_eq!(fake.sent, sent);
        assert_eq!(fake.unread(), TLS);
    }

    fn rejects(protocol: Protocol, replies: &[u8]) -> String {
        let mut fake = Fake::new(replies);
        format!(
            "{:#}",
            upgrade_with(&mut fake, protocol, LIMITS).unwrap_err()
        )
    }

    #[test]
    fn smtp_upgrades_with_multiline_replies() {
        accepts(
            Protocol::Smtp,
            b"220-mail\r\n220 ready\r\n250-mail\r\n250 STARTTLS\r\n220 go\r\n",
            b"EHLO sslx\r\nSTARTTLS\r\n",
        );
    }

    #[test]
    fn smtp_reports_refusal() {
        let err = rejects(
            Protocol::Smtp,
            b"220 hi\r\n250 ok\r\n454 TLS not available\r\n",
        );
        assert!(err.contains("SMTP STARTTLS refused"), "{err}");
        assert!(err.contains("454 TLS not available"), "{err}");
    }

    #[test]
    fn smtp_rejects_malformed_and_endless_replies() {
        assert!(rejects(Protocol::Smtp, b"hello\r\n").contains("unexpected reply"));
        let endless = b"220-a\r\n".repeat(5);
        assert!(rejects(Protocol::Smtp, &endless).contains("more than 4 lines"));
    }

    #[test]
    fn imap_upgrades_past_untagged_lines() {
        accepts(
            Protocol::Imap,
            b"* OK ready\r\n* CAPABILITY IMAP4rev1\r\na1 ok begin TLS\r\n",
            b"a1 STARTTLS\r\n",
        );
    }

    #[test]
    fn imap_reports_refusal() {
        let err = rejects(Protocol::Imap, b"* OK ready\r\na1 NO not supported\r\n");
        assert!(err.contains("IMAP STARTTLS refused"), "{err}");
        let err = rejects(Protocol::Imap, b"* PREAUTH welcome\r\n");
        assert!(err.contains("does not allow STARTTLS"), "{err}");
    }

    #[test]
    fn pop3_upgrades() {
        accepts(Protocol::Pop3, b"+OK ready\r\n+OK begin\r\n", b"STLS\r\n");
    }

    #[test]
    fn pop3_reports_refusal() {
        let err = rejects(Protocol::Pop3, b"+OK ready\r\n-ERR unknown command\r\n");
        assert!(err.contains("POP3 STLS refused"), "{err}");
    }

    #[test]
    fn postgres_upgrades() {
        accepts(Protocol::Postgres, b"S", &PG_SSL_REQUEST);
    }

    #[test]
    fn postgres_reports_refusal() {
        assert!(rejects(Protocol::Postgres, b"N").contains("refused TLS"));
        assert!(rejects(Protocol::Postgres, b"E").contains("with an error"));
        assert!(rejects(Protocol::Postgres, b"H").contains("0x48"));
    }

    #[test]
    fn bounds_line_length() {
        let err = rejects(Protocol::Pop3, &[b'a'; 100]);
        assert!(err.contains("longer than 64 bytes"), "{err}");
    }

    #[test]
    fn reports_early_close() {
        for protocol in [
            Protocol::Smtp,
            Protocol::Imap,
            Protocol::Pop3,
            Protocol::Postgres,
        ] {
            assert!(rejects(protocol, b"").contains("closed the connection"));
        }
    }

    #[test]
    fn strips_control_characters_from_server_text() {
        let err = rejects(Protocol::Pop3, b"-ERR \x1b[2J\r\n");
        assert!(!err.contains('\x1b'), "{err:?}");
    }
}
