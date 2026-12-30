use std::process::Command;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

type Ca = Issuer<'static, KeyPair>;

fn params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, cn);
    p
}

fn ca_params(cn: &str, constraint: BasicConstraints) -> CertificateParams {
    let mut p = params(cn);
    p.is_ca = IsCa::Ca(constraint);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p
}

/// Signs `p` with `parent`, or self-signs it. Returns the PEM and the new issuer.
fn issue(p: CertificateParams, parent: Option<&Ca>) -> (String, Ca) {
    let key = KeyPair::generate().unwrap();
    let cert = match parent {
        Some(parent) => p.signed_by(&key, parent),
        None => p.self_signed(&key),
    }
    .unwrap();
    (cert.pem(), Issuer::new(p, key))
}

fn root(cn: &str) -> (String, Ca) {
    issue(ca_params(cn, BasicConstraints::Unconstrained), None)
}

fn verify(chain: &[&str], bundle: &[&str]) -> (i32, String) {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("cert.pem");
    let ca = dir.path().join("ca.pem");
    std::fs::write(&cert, chain.concat()).unwrap();
    std::fs::write(&ca, bundle.concat()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sslx"))
        .arg("verify")
        .arg(&cert)
        .arg("--ca")
        .arg(&ca)
        .arg("--json")
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let code = out.status.code().unwrap();
    assert_eq!(json["valid"], code == 0);
    (code, json["error"].as_str().unwrap_or_default().to_string())
}

fn assert_rejected(chain: &[&str], bundle: &[&str], reason: &str) {
    let (code, error) = verify(chain, bundle);
    assert_eq!(code, 3, "{error}");
    assert!(error.contains(reason), "{error}");
}

#[test]
fn valid_chain_with_intermediate() {
    let (root_pem, root) = root("Root");
    let (inter_pem, inter) = issue(
        ca_params("Inter", BasicConstraints::Constrained(0)),
        Some(&root),
    );
    let (leaf, _) = issue(params("leaf"), Some(&inter));
    assert_eq!(verify(&[&leaf, &inter_pem], &[&root_pem]).0, 0);
    // openssl also builds through intermediates that sit in the CA file.
    assert_eq!(verify(&[&leaf], &[&inter_pem, &root_pem]).0, 0);
}

#[test]
fn client_certificate_is_accepted() {
    let (root_pem, root) = root("Root");
    let mut p = params("client");
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let (leaf, _) = issue(p, Some(&root));
    assert_eq!(verify(&[&leaf], &[&root_pem]).0, 0);
}

#[test]
fn forged_ca_with_same_name() {
    let (root_pem, _) = root("Test Root CA");
    let (fake_pem, fake) = root("Test Root CA");
    let (leaf, _) = issue(params("leaf"), Some(&fake));
    assert_rejected(&[&leaf], &[&root_pem], "signature");
    // A CA shipped with the certificate is never trusted.
    assert_rejected(&[&leaf, &fake_pem], &[&root_pem], "signature");
}

#[test]
fn unrelated_self_signed() {
    let (root_pem, _) = root("Root");
    let (rogue, _) = issue(params("rogue.example"), None);
    assert_rejected(&[&rogue], &[&root_pem], "Self-signed");
    let (rogue_ca, _) = root("rogue.example");
    assert_rejected(&[&rogue_ca], &[&root_pem], "Self-signed");
}

#[test]
fn trusted_self_signed() {
    let (cert, _) = issue(params("self"), None);
    assert_eq!(verify(&[&cert], &[&cert]).0, 0);
    let (ca, _) = root("Root");
    assert_eq!(verify(&[&ca], &[&ca]).0, 0);
}

#[test]
fn intermediate_alone_is_not_an_anchor() {
    let (_, root) = root("Root");
    let (inter_pem, inter) = issue(
        ca_params("Inter", BasicConstraints::Unconstrained),
        Some(&root),
    );
    let (leaf, _) = issue(params("leaf"), Some(&inter));
    assert_rejected(&[&leaf], &[&inter_pem], "No chain");
}

#[test]
fn expired_intermediate_and_root() {
    let expired = |cn| {
        let mut p = ca_params(cn, BasicConstraints::Unconstrained);
        p.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(30);
        p.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(2);
        p
    };
    let (root_pem, good) = root("Root");
    let (inter_pem, inter) = issue(expired("Old Inter"), Some(&good));
    let (leaf, _) = issue(params("leaf"), Some(&inter));
    assert_rejected(&[&leaf, &inter_pem], &[&root_pem], "Old Inter");

    let (old_pem, old) = issue(expired("Old Root"), None);
    let (leaf, _) = issue(params("leaf"), Some(&old));
    assert_rejected(&[&leaf], &[&old_pem], "Old Root");
}

#[test]
fn non_ca_used_as_issuer() {
    let (root_pem, root) = root("Root");
    let (mid_pem, mid) = issue(params("not-a-ca"), Some(&root));
    let (leaf, _) = issue(params("leaf"), Some(&mid));
    assert_rejected(&[&leaf, &mid_pem], &[&root_pem], "not allowed to sign");

    let mut p = ca_params("No Sign", BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let (mid_pem, mid) = issue(p, Some(&root));
    let (leaf, _) = issue(params("leaf"), Some(&mid));
    assert_rejected(&[&leaf, &mid_pem], &[&root_pem], "not allowed to sign");

    let (plain_pem, plain) = issue(params("plain root"), None);
    let (leaf, _) = issue(params("leaf"), Some(&plain));
    assert_rejected(&[&leaf], &[&plain_pem], "not allowed to sign");
}

#[test]
fn path_length_exceeded() {
    for limit_root in [true, false] {
        let limit = |limited| match limited {
            true => BasicConstraints::Constrained(0),
            false => BasicConstraints::Unconstrained,
        };
        let (root_pem, root) = issue(ca_params("Root", limit(limit_root)), None);
        let (a_pem, a) = issue(ca_params("A", limit(!limit_root)), Some(&root));
        let (b_pem, b) = issue(ca_params("B", limit(false)), Some(&a));
        let (leaf, _) = issue(params("leaf"), Some(&b));
        assert_rejected(&[&leaf, &b_pem, &a_pem], &[&root_pem], "path length");
    }
}
