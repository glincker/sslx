//! Saves the certificate chain a server presents, trusted or not.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::json;

use crate::cert::parser::{parse_der_cert, sha256_of};
use crate::error::{Error, ErrorCode, ResultExt};
use crate::output::util::der_to_pem;

const TIMEOUT_ENV: &str = "SSLX_FETCH_TIMEOUT";
const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// Records why the chain is untrusted but lets the handshake finish, so it can be saved.
/// Handshake signatures are still verified.
#[derive(Debug)]
struct Recorder {
    inner: Arc<WebPkiServerVerifier>,
    trust_error: Mutex<Option<String>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Err(e) = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            if let Ok(mut slot) = self.trust_error.lock() {
                *slot = Some(e.to_string());
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

type Chain = (Vec<CertificateDer<'static>>, Option<String>);

fn presented_chain(host: &str, port: u16, timeout: Duration) -> Result<Chain> {
    let server_name = ServerName::try_from(host.to_string()).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("Invalid server name: {}", host),
        )
    })?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .or_code(ErrorCode::Internal, || "can't build certificate verifier")?;
    let recorder = Arc::new(Recorder {
        inner,
        trust_error: Mutex::new(None),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .or_code(ErrorCode::Internal, || "unsupported TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();

    let addr = (host, port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .ok_or_else(|| Error::new(ErrorCode::DnsFailed, "DNS resolution failed"))?;
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::TimedOut {
            ErrorCode::Timeout
        } else {
            ErrorCode::ConnectFailed
        };
        Error::new(code, format!("connection refused: {}:{}", host, port)).with_source(e)
    })?;
    tcp.set_read_timeout(Some(timeout))
        .and_then(|()| tcp.set_write_timeout(Some(timeout)))
        .or_code(ErrorCode::ConnectFailed, || "Failed to set socket timeout")?;

    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .or_code(ErrorCode::Internal, || "Failed to create TLS connection")?;
    let mut stream = &tcp;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream).map_err(|e| {
            use std::io::ErrorKind::{TimedOut, WouldBlock};
            let code = if matches!(e.kind(), WouldBlock | TimedOut) {
                ErrorCode::Timeout
            } else {
                ErrorCode::TlsHandshakeFailed
            };
            Error::new(code, "TLS handshake failed").with_source(e)
        })?;
    }
    while conn.wants_write() && conn.write_tls(&mut stream).is_ok() {}

    let certs: Vec<CertificateDer<'static>> = conn
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|c| c.clone().into_owned())
        .collect();
    if certs.is_empty() {
        return Err(Error::new(
            ErrorCode::TlsHandshakeFailed,
            "The server presented no certificate",
        )
        .into());
    }
    let trust_error = recorder.trust_error.lock().ok().and_then(|s| s.clone());
    Ok((certs, trust_error))
}

/// Creates the file, never replacing an existing one.
fn write_new(path: &str, contents: &str) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            let exists = e.kind() == std::io::ErrorKind::AlreadyExists;
            let error = Error::new(ErrorCode::WriteFailed, format!("Failed to write {}", path))
                .with_source(e);
            if exists {
                error.with_hint("The file already exists. Choose another --out.")
            } else {
                error
            }
        })?;
    file.write_all(contents.as_bytes())
        .or_code(ErrorCode::WriteFailed, || {
            format!("Failed to write {}", path)
        })?;
    Ok(())
}

pub fn run(host: &str, port: u16, out: Option<&str>, json: bool) -> Result<i32> {
    let seconds = std::env::var(TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&s: &u64| s > 0)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    let (certs, trust_error) = presented_chain(host, port, Duration::from_secs(seconds))?;
    let pem: String = certs
        .iter()
        .map(|c| der_to_pem(c.as_ref(), "CERTIFICATE"))
        .collect();

    if let Some(reason) = &trust_error {
        eprintln!(
            "warning: the chain from {}:{} is not trusted: {}",
            host, port, reason
        );
    }
    if let Some(path) = out {
        write_new(path, &pem)?;
    }

    if json {
        let certificates: Vec<_> = certs
            .iter()
            .map(|der| {
                let info = parse_der_cert(der.as_ref()).ok();
                json!({
                    "subject": info.as_ref().map(|i| &i.subject),
                    "issuer": info.as_ref().map(|i| &i.issuer),
                    "sha256_fingerprint": sha256_of(der.as_ref()),
                })
            })
            .collect();
        crate::output::json::print(&json!({
            "host": host,
            "port": port,
            "trusted": trust_error.is_none(),
            "trust_error": trust_error,
            "output": out,
            "certificates": certificates,
            "pem": pem,
        }))?;
    } else if let Some(path) = out {
        println!("Saved {} certificate(s) to {}", certs.len(), path);
    } else {
        std::io::stdout().write_all(pem.as_bytes())?;
    }
    Ok(0)
}
