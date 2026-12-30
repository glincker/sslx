use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::RootCertStore;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cert::guard;
use crate::cert::hostport::hostname_matches;
use crate::cert::parser::parse_der_cert;
use crate::cert::starttls::{self, Protocol};
use crate::cert::CertInfo;
use crate::error::{Error, ErrorCode, Result, ResultExt};

pub struct TlsConnectionInfo {
    pub host: String,
    pub port: u16,
    pub tls_version: String,
    pub cipher_suite: String,
    pub alpn: Option<String>,
    pub peer_certs: Vec<CertInfo>,
    /// Why the chain is not trusted. Only set with `insecure`, otherwise connect fails.
    pub trust_error: Option<String>,
}

/// Optional settings. The default is public roots, no client certificate, TLS from the first byte.
#[derive(Default)]
pub struct TlsOptions {
    roots: Option<RootCertStore>,
    client: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    starttls: Option<Protocol>,
}

impl TlsOptions {
    /// Reads the files up front, so a bad one fails before any connection is made.
    pub fn load(
        ca: Option<&str>,
        client: Option<(&str, &str)>,
        starttls: Option<Protocol>,
    ) -> Result<Self> {
        Ok(TlsOptions {
            roots: ca.map(load_roots).transpose()?,
            client: client
                .map(|(cert, key)| Ok::<_, Error>((load_certs(cert)?, load_key(key)?)))
                .transpose()?,
            starttls,
        })
    }

    pub fn custom_ca(&self) -> bool {
        self.roots.is_some()
    }

    pub fn has_client_cert(&self) -> bool {
        self.client.is_some()
    }

    pub fn starttls(&self) -> Option<Protocol> {
        self.starttls
    }

    /// A custom CA replaces the public roots, it never adds to them.
    fn roots(&self) -> RootCertStore {
        self.roots.clone().unwrap_or_else(public_roots)
    }
}

fn read_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| Error::read(format!("Failed to read {}", path), e))
}

fn is_pem(data: &[u8]) -> bool {
    data.windows(11).any(|w| w == b"-----BEGIN ")
}

/// All certificates in a PEM bundle, or a single DER one. Never returns an empty list.
fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let data = read_file(path)?;
    let invalid = || format!("Not a certificate file: {}", path);
    let certs = if is_pem(&data) {
        CertificateDer::pem_slice_iter(&data)
            .collect::<std::result::Result<Vec<_>, _>>()
            .or_code(ErrorCode::InvalidInput, invalid)?
    } else {
        vec![CertificateDer::from(data)]
    };
    if certs.is_empty() {
        return Err(Error::new(ErrorCode::InvalidInput, invalid()));
    }
    Ok(certs)
}

fn load_roots(path: &str) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path)? {
        roots.add(cert).or_code(ErrorCode::InvalidInput, || {
            format!("Unusable CA certificate in {}", path)
        })?;
    }
    Ok(roots)
}

fn load_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let data = read_file(path)?;
    let key = if is_pem(&data) {
        PrivateKeyDer::from_pem_slice(&data).ok()
    } else {
        PrivateKeyDer::try_from(data).ok()
    };
    // The parse error is dropped on purpose: it can quote lines of the key file
    key.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidInput,
            format!("Not an unencrypted private key: {}", path),
        )
    })
}

pub fn connect(
    host: &str,
    port: u16,
    sni: Option<&str>,
    alpn: Option<&[String]>,
    timeout_secs: u64,
    insecure: bool,
) -> Result<TlsConnectionInfo> {
    let options = TlsOptions::default();
    connect_with(host, port, sni, alpn, timeout_secs, insecure, &options)
}

pub fn connect_with(
    host: &str,
    port: u16,
    sni: Option<&str>,
    alpn: Option<&[String]>,
    timeout_secs: u64,
    insecure: bool,
    options: &TlsOptions,
) -> Result<TlsConnectionInfo> {
    let sni_name = sni.unwrap_or(host);
    let server_name = ServerName::try_from(sni_name.to_string()).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("Invalid server name: {}", sni_name),
        )
    })?;

    // Build TLS config
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .or_code(ErrorCode::Internal, || "unsupported TLS protocol versions")?;
    let builder = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
    } else {
        builder.with_root_certificates(options.roots())
    };
    let mut config = match &options.client {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .or_code(ErrorCode::InvalidInput, || {
                "Client certificate and key can't be used"
            })?,
        None => builder.with_no_client_auth(),
    };

    // Set ALPN if requested
    if let Some(protos) = alpn {
        config.alpn_protocols = protos.iter().map(|p| p.as_bytes().to_vec()).collect();
    } else {
        // HTTP names would make some mail and database servers drop the handshake
        config.alpn_protocols = match options.starttls {
            None => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            Some(Protocol::Postgres) => vec![b"postgresql".to_vec()],
            Some(_) => Vec::new(),
        };
    }

    let config = Arc::new(config);

    // TCP connect with timeout
    use std::net::ToSocketAddrs;
    // The tuple form handles IPv6 literals as well as names
    let socket_addr = (host, port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.next())
        .ok_or_else(|| Error::new(ErrorCode::DnsFailed, "DNS resolution failed"))?;
    let timeout = Duration::from_secs(timeout_secs);
    // Started before the dial, so STARTTLS and the handshake share what is left
    let end = deadline(timeout);
    let tcp = guard::connect(&socket_addr, timeout).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::TimedOut {
            ErrorCode::Timeout
        } else {
            ErrorCode::ConnectFailed
        };
        Error::new(code, format!("connection refused: {}:{}", host, port)).with_source(e)
    })?;

    let mut tcp_ref = Deadline { tcp: &tcp, end };
    if let Some(protocol) = options.starttls {
        starttls::upgrade(&mut tcp_ref, protocol).map_err(starttls_error)?;
    }

    // TLS handshake
    let mut conn = rustls::ClientConnection::new(config, server_name.clone())
        .or_code(ErrorCode::Internal, || "Failed to create TLS connection")?;

    // Fails on rejected certificates and non-TLS peers
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp_ref)
            .map_err(|e| Error::new(handshake_code(&e), "TLS handshake failed").with_source(e))?;
    }
    // The last flight carries the client certificate. A peer that already left is not an error
    while conn.wants_write() && conn.write_tls(&mut tcp_ref).is_ok() {}

    // Extract TLS info
    let tls_version = conn
        .protocol_version()
        .map(|v| {
            let s = format!("{:?}", v);
            // Convert "TLSv1_3" to "TLS 1.3"
            s.replace("TLSv1_", "TLS 1.")
        })
        .unwrap_or_else(|| "Unknown".to_string());

    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "Unknown".to_string());

    let alpn_proto = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string());

    let trust_error = match conn.peer_certificates() {
        Some([leaf, intermediates @ ..]) if insecure => {
            check_trust(leaf, intermediates, &server_name, options.roots())?
        }
        _ => None,
    };

    let peer_certs = parse_chain(conn.peer_certificates().unwrap_or(&[]))?;

    Ok(TlsConnectionInfo {
        host: host.to_string(),
        port,
        tls_version,
        cipher_suite,
        alpn: alpn_proto,
        peer_certs,
        trust_error,
    })
}

pub(crate) fn deadline(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(u32::MAX.into()))
}

/// A socket with one time budget for all its reads and writes, so trickled bytes can't extend it.
pub(crate) struct Deadline<'a> {
    pub(crate) tcp: &'a TcpStream,
    pub(crate) end: Instant,
}

impl Deadline<'_> {
    fn remaining(&self) -> std::io::Result<Duration> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection deadline exceeded",
            ));
        }
        Ok(left)
    }
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.remaining()?))?;
        self.tcp.read(buf)
    }
}

impl Write for Deadline<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.remaining()?))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// The leaf must parse, or an intermediate would be reported in its place. Never empty.
fn parse_chain(certs: &[CertificateDer<'_>]) -> Result<Vec<CertInfo>> {
    let Some((leaf, rest)) = certs.split_first() else {
        return Err(Error::new(
            ErrorCode::TlsHandshakeFailed,
            "The server presented no certificate",
        ));
    };
    let mut chain = vec![parse_der_cert(leaf.as_ref())?];
    chain.extend(rest.iter().filter_map(|c| parse_der_cert(c.as_ref()).ok()));
    Ok(chain)
}

/// Why the leaf does not cover `host`, if it does not.
pub fn name_error(leaf: &CertInfo, host: &str) -> Option<String> {
    let covered = leaf.sans.iter().any(|san| hostname_matches(san, host));
    (!covered).then(|| format!("certificate does not match host name {host}"))
}

fn handshake_code(err: &std::io::Error) -> ErrorCode {
    use std::io::ErrorKind;

    let tls = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>());
    match (tls, err.kind()) {
        (Some(rustls::Error::InvalidCertificate(_)), _) => ErrorCode::CertificateUntrusted,
        // A read timeout is WouldBlock on Unix and TimedOut on Windows
        (None, ErrorKind::WouldBlock | ErrorKind::TimedOut) => ErrorCode::Timeout,
        _ => ErrorCode::TlsHandshakeFailed,
    }
}

fn starttls_error(err: anyhow::Error) -> Error {
    use std::io::ErrorKind;

    let timed_out = err.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(|io| matches!(io.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
    });
    let code = if timed_out {
        ErrorCode::Timeout
    } else {
        ErrorCode::TlsHandshakeFailed
    };
    Error::new(code, format!("STARTTLS failed: {:#}", err))
}

fn public_roots() -> rustls::RootCertStore {
    rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

/// Returns why the chain does not lead to a trusted root, if it does not.
fn check_trust(
    leaf: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    server_name: &ServerName<'_>,
    roots: rustls::RootCertStore,
) -> Result<Option<String>> {
    use rustls::{CertificateError, Error};

    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .or_code(ErrorCode::Internal, || "can't build certificate verifier")?;

    Ok(
        match verifier.verify_server_cert(leaf, intermediates, server_name, &[], UnixTime::now()) {
            // The name is checked after the chain, and grade reports it separately
            Ok(_)
            | Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => None,
            Err(e) => Some(e.to_string()),
        },
    )
}

// --insecure: skip cert verification entirely
#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    // The chain is not enforced, but the peer must still prove it holds the leaf's key
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &signature_algorithms())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &signature_algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        signature_algorithms().supported_schemes()
    }
}

fn signature_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    fn roots_with(cert: &rcgen::Certificate) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        roots
    }

    #[test]
    fn unusable_chain_is_an_error() {
        assert!(parse_chain(&[]).is_err());
        let good = rcgen::generate_simple_self_signed(vec!["a.example.com".to_string()]).unwrap();
        let bad = CertificateDer::from(vec![0u8; 8]);
        assert!(parse_chain(&[bad.clone(), good.cert.der().clone()]).is_err());
        assert_eq!(
            parse_chain(&[good.cert.der().clone(), bad]).unwrap().len(),
            1
        );
    }

    #[test]
    fn test_check_trust() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf = CertificateParams::new(vec!["a.example.com".to_string()])
            .unwrap()
            .signed_by(&KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        let name = ServerName::try_from("a.example.com").unwrap();
        let other = ServerName::try_from("b.example.com").unwrap();

        let trusted = check_trust(leaf.der(), &[], &name, roots_with(&ca)).unwrap();
        assert_eq!(trusted, None);
        // A name mismatch alone is not a trust failure
        let mismatch = check_trust(leaf.der(), &[], &other, roots_with(&ca)).unwrap();
        assert_eq!(mismatch, None);
        let untrusted = check_trust(leaf.der(), &[], &name, public_roots()).unwrap();
        assert!(untrusted.unwrap().contains("UnknownIssuer"));
    }
}
