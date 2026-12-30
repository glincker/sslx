use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use crate::cert::parser::parse_der_cert;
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

pub fn connect(
    host: &str,
    port: u16,
    sni: Option<&str>,
    alpn: Option<&[String]>,
    timeout_secs: u64,
    insecure: bool,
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
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(public_roots())
            .with_no_client_auth()
    };

    // Set ALPN if requested
    if let Some(protos) = alpn {
        config.alpn_protocols = protos.iter().map(|p| p.as_bytes().to_vec()).collect();
    } else {
        // Default: try h2 and http/1.1
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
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
    let tcp = TcpStream::connect_timeout(&socket_addr, timeout).map_err(|e| {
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

    // TLS handshake
    let mut conn = rustls::ClientConnection::new(config, server_name.clone())
        .or_code(ErrorCode::Internal, || "Failed to create TLS connection")?;

    // Fails on rejected certificates and non-TLS peers
    let mut tcp_ref = &tcp;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp_ref)
            .map_err(|e| Error::new(handshake_code(&e), "TLS handshake failed").with_source(e))?;
    }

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
            check_trust(leaf, intermediates, &server_name, public_roots())?
        }
        _ => None,
    };

    // Extract peer certificates
    let peer_certs: Vec<CertInfo> = conn
        .peer_certificates()
        .unwrap_or(&[])
        .iter()
        .filter_map(|cert| parse_der_cert(cert.as_ref()).ok())
        .collect();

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

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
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
