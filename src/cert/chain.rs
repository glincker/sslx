use std::time::Duration;

use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use webpki::{
    anchor_from_trusted_cert, EndEntityCert, Error, ExtendedKeyUsageValidator, KeyPurposeIdIter,
    VerifiedPath,
};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::cert::parser::{parse_pem_blocks, parse_pem_certs};
use crate::cert::CertInfo;
use crate::error::{self, ErrorCode};

pub struct VerifyResult {
    pub valid: bool,
    pub error: Option<String>,
    pub chain_length: usize,
    pub hint: Option<String>,
    /// Why validation failed, unset when valid.
    pub code: Option<ErrorCode>,
}

pub fn verify_chain(cert_path: &str, ca_path: &str) -> error::Result<VerifyResult> {
    let read = |path: &str| {
        std::fs::read(path).map_err(|e| error::Error::read(format!("can't read {}", path), e))
    };
    let cert_data = read(cert_path)?;
    let ca_data = read(ca_path)?;

    let certs = parse_pem_certs(&cert_data)
        .map_err(|e| e.context(format!("bad certificate: {}", cert_path)))?;
    let ca_certs =
        parse_pem_certs(&ca_data).map_err(|e| e.context(format!("bad CA bundle: {}", ca_path)))?;

    if certs.is_empty() {
        return Ok(VerifyResult {
            valid: false,
            error: Some("No certificates found in file".to_string()),
            chain_length: 0,
            code: Some(ErrorCode::InvalidInput),
            hint: Some("Check that the file contains a valid PEM certificate".to_string()),
        });
    }

    let cert = &certs[0];
    let chain_length = certs.len() + ca_certs.len();

    // Check expiry
    if cert.is_expired() {
        let days = -cert.days_remaining();
        return Ok(VerifyResult {
            valid: false,
            error: Some(format!(
                "Certificate has expired ({} on {}, {} days ago)",
                cert.subject, cert.not_after, days
            )),
            chain_length,
            code: Some(ErrorCode::CertExpired),
            hint: Some(
                "Check if the server's certificate has been renewed.\n\
                 Use `sslx connect <host>` to fetch the current certificate."
                    .to_string(),
            ),
        });
    }

    // Check not yet valid
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    if cert.not_before.timestamp > now {
        return Ok(VerifyResult {
            valid: false,
            error: Some(format!(
                "Certificate is not yet valid (starts {})",
                cert.not_before
            )),
            chain_length,
            code: Some(ErrorCode::CertNotYetValid),
            hint: Some(
                "Check your system clock, or wait until the validity period begins.".to_string(),
            ),
        });
    }

    let ders = parse_pem_blocks(&cert_data)?;
    let ca_ders = parse_pem_blocks(&ca_data)?;

    if let Err(err) = validate_path(&ders, &ca_ders) {
        let supplied: Vec<&CertInfo> = certs.iter().chain(&ca_certs).collect();
        let code = code_for(&err);
        let (error, hint) = describe(err, cert, &supplied, ca_path);
        return Ok(VerifyResult {
            valid: false,
            error: Some(error),
            chain_length,
            code: Some(code),
            hint: Some(hint),
        });
    }

    Ok(VerifyResult {
        valid: true,
        error: None,
        chain_length,
        hint: None,
        code: None,
    })
}

/// `verify` has no purpose argument, so like `openssl verify` any EKU is accepted.
struct AnyUsage;

impl ExtendedKeyUsageValidator for AnyUsage {
    fn validate(&self, _: KeyPurposeIdIter<'_, '_>) -> Result<(), Error> {
        Ok(())
    }
}

/// Builds a path from `ders[0]` to a self-issued certificate in the CA bundle.
/// Everything else, from either file, is only an untrusted intermediate.
fn validate_path(ders: &[Vec<u8>], ca_ders: &[Vec<u8>]) -> Result<(), Error> {
    let leaf = &ders[0];

    // webpki cannot anchor a certificate to itself; an exact copy in the bundle is trusted.
    if is_self_issued(leaf) && ca_ders.contains(leaf) {
        return Ok(());
    }

    let mut roots = Vec::new();
    let mut intermediates: Vec<CertificateDer> = ders[1..]
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    for der in ca_ders {
        let cert = CertificateDer::from(der.as_slice());
        if is_self_issued(der) {
            roots.push(cert);
        } else {
            intermediates.push(cert);
        }
    }

    let anchored: Vec<(TrustAnchor, &[u8])> = roots
        .iter()
        .filter_map(|der| Some((anchor_from_trusted_cert(der).ok()?, der.as_ref())))
        .collect();
    let anchors: Vec<TrustAnchor> = anchored.iter().map(|(a, _)| a.clone()).collect();

    let leaf = CertificateDer::from(leaf.as_slice());
    let now = UnixTime::now();
    let check = |path: &VerifiedPath<'_>| check_path(path, &anchored, now);

    EndEntityCert::try_from(&leaf)?
        .verify_for_usage(
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .all,
            &anchors,
            &intermediates,
            now,
            AnyUsage,
            None,
            Some(&check),
        )
        .map(|_| ())
}

/// Checks webpki leaves out: the root's own constraints and the keyCertSign usage.
fn check_path(
    path: &VerifiedPath<'_>,
    roots: &[(TrustAnchor<'_>, &[u8])],
    now: UnixTime,
) -> Result<(), Error> {
    let mut depth = 0;
    for cert in path.intermediate_certificates() {
        let der = cert.der();
        if !may_sign_certs(&parse(&der)?) {
            return Err(Error::EndEntityUsedAsCa);
        }
        if !is_self_issued(&der) {
            depth += 1;
        }
    }

    // Several roots can share a name and key (a renewed CA); one good one is enough.
    let anchor = path.anchor();
    let mut result = Err(Error::UnknownIssuer);
    for (_, der) in roots.iter().filter(|(a, _)| {
        a.subject == anchor.subject && a.subject_public_key_info == anchor.subject_public_key_info
    }) {
        result = check_root(&parse(der)?, depth, now);
        if result.is_ok() {
            break;
        }
    }
    result
}

fn check_root(root: &X509Certificate, depth: u32, now: UnixTime) -> Result<(), Error> {
    let time = |ts: i64| UnixTime::since_unix_epoch(Duration::from_secs(ts.max(0) as u64));
    let not_before = time(root.validity().not_before.timestamp());
    let not_after = time(root.validity().not_after.timestamp());
    if now < not_before {
        return Err(Error::CertNotValidYet {
            time: now,
            not_before,
        });
    }
    if now > not_after {
        return Err(Error::CertExpired {
            time: now,
            not_after,
        });
    }

    let constraints = root.basic_constraints().map_err(|_| Error::BadDer)?;
    let is_ca = match &constraints {
        Some(ext) => ext.value.ca,
        // v1 roots predate extensions; v3 ones without constraints need keyCertSign.
        None => root.version().0 == 0 || matches!(root.key_usage(), Ok(Some(_))),
    };
    if !is_ca || !may_sign_certs(root) {
        return Err(Error::EndEntityUsedAsCa);
    }
    match constraints.and_then(|ext| ext.value.path_len_constraint) {
        Some(max) if depth > max => Err(Error::PathLenConstraintViolated),
        _ => Ok(()),
    }
}

fn may_sign_certs(cert: &X509Certificate) -> bool {
    match cert.key_usage() {
        Ok(Some(usage)) => usage.value.key_cert_sign(),
        Ok(None) => true,
        Err(_) => false,
    }
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, Error> {
    X509Certificate::from_der(der)
        .map(|(_, cert)| cert)
        .map_err(|_| Error::BadDer)
}

fn is_self_issued(der: &[u8]) -> bool {
    parse(der).is_ok_and(|c| c.subject().as_raw() == c.issuer().as_raw())
}

fn code_for(err: &Error) -> ErrorCode {
    match err {
        Error::UnknownIssuer | Error::CaUsedAsEndEntity => ErrorCode::UntrustedIssuer,
        Error::InvalidSignatureForPublicKey => ErrorCode::BadSignature,
        Error::CertExpired { .. } => ErrorCode::CertExpired,
        Error::CertNotValidYet { .. } => ErrorCode::CertNotYetValid,
        _ => ErrorCode::InvalidChain,
    }
}

/// Turns a path validation error into the reason and hint shown to the user.
fn describe(
    err: Error,
    leaf: &CertInfo,
    supplied: &[&CertInfo],
    ca_path: &str,
) -> (String, String) {
    let chain_hint = format!(
        "The CA bundle at '{}' must contain the root CA that signed this chain.\n\
         Put intermediate CAs after the certificate in its file.",
        ca_path
    );
    let (error, hint) = match err {
        // `openssl req -x509` marks self-signed certs CA:TRUE, hence the second variant.
        Error::UnknownIssuer | Error::CaUsedAsEndEntity if leaf.subject == leaf.issuer => (
            "Self-signed certificate is not in the CA bundle".to_string(),
            "Only trust it if you know its origin, by adding this exact certificate to --ca."
                .to_string(),
        ),
        Error::UnknownIssuer if !supplied.iter().any(|c| c.subject == leaf.issuer) => (
            format!("Issuer '{}' not found in CA bundle", leaf.issuer),
            chain_hint,
        ),
        Error::UnknownIssuer => (
            "No chain to a trusted root CA in the CA bundle".to_string(),
            chain_hint,
        ),
        Error::InvalidSignatureForPublicKey => (
            "Certificate signature verification failed".to_string(),
            "A CA with the expected name did not sign this chain. It may be forged, \
             or the CA was re-keyed and the bundle is out of date."
                .to_string(),
        ),
        Error::CertExpired { .. } => (
            match supplied.iter().find(|c| c.is_expired()) {
                Some(c) => format!(
                    "Certificate in chain has expired ({} on {})",
                    c.subject, c.not_after
                ),
                None => "Certificate in chain has expired".to_string(),
            },
            "Get a renewed CA certificate from the issuer.".to_string(),
        ),
        Error::CertNotValidYet { .. } => (
            "A certificate in the chain is not yet valid".to_string(),
            "Check your system clock, or wait until the validity period begins.".to_string(),
        ),
        Error::EndEntityUsedAsCa => (
            "A certificate used as issuer is not allowed to sign certificates".to_string(),
            "Issuers need basicConstraints CA:TRUE and, if keyUsage is set, keyCertSign."
                .to_string(),
        ),
        Error::PathLenConstraintViolated => (
            "CA path length constraint exceeded".to_string(),
            "A CA in the chain does not permit this many intermediates below it.".to_string(),
        ),
        Error::CaUsedAsEndEntity => (
            "Certificate is a CA certificate, not an end-entity certificate".to_string(),
            "Verify a certificate issued by this CA instead.".to_string(),
        ),
        Error::UnsupportedCertVersion => (
            "Unsupported certificate version (only X.509 v3 can be verified)".to_string(),
            "Reissue the certificate as X.509 v3.".to_string(),
        ),
        other => (
            format!("Certificate chain validation failed: {:?}", other),
            "Use `sslx inspect --verbose` to examine each certificate.".to_string(),
        ),
    };
    (error, hint)
}
