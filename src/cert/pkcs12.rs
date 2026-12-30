use p12_keystore::{error::Error as P12Error, Pkcs12Archive};

use crate::error::{Error, ErrorCode, Result};

/// Certificates (DER, leaf first) and whether a private key is present.
/// Key bytes are deliberately not kept: no caller needs them.
pub struct Contents {
    pub certs: Vec<Vec<u8>>,
    pub has_key: bool,
}

/// Reads PBES2 and legacy PBE files; the MAC is verified whenever one is present.
pub fn read(data: &[u8], password: &str) -> Result<Contents> {
    let mut archive = Pkcs12Archive::from_pkcs12(data, password).map_err(describe)?;

    // Bag order is up to the producer, so match the leaf to the key by id.
    let key_id = archive.keys.iter().find_map(|k| k.local_key_id.as_ref());
    if let Some(id) = key_id {
        archive
            .certs
            .sort_by_key(|c| c.local_key_id.as_deref() != Some(AsRef::<[u8]>::as_ref(id)));
    }

    if archive.certs.is_empty() {
        return Err(Error::new(
            ErrorCode::Pkcs12Failed,
            "No certificates found in PKCS12 file",
        ));
    }

    Ok(Contents {
        has_key: !archive.keys.is_empty(),
        certs: archive
            .certs
            .iter()
            .map(|c| c.cert.as_der().to_vec())
            .collect(),
    })
}

// Fixed messages only: library errors are never echoed, so no decrypted bytes leak.
fn describe(err: P12Error) -> Error {
    let mut password_problem = false;
    let reason = match err {
        P12Error::MacError(_) | P12Error::Pkcs5Error(_) | P12Error::UnpadError => {
            password_problem = true;
            "wrong password or corrupted file"
        }
        P12Error::UnsupportedEncryptionScheme | P12Error::UnsupportedMacAlgorithm => {
            "unsupported encryption or MAC algorithm"
        }
        P12Error::InvalidParameters => "key derivation parameters are invalid or too expensive",
        P12Error::DerError(_) => "not a DER encoded PKCS12 file (BER is not supported)",
        _ => "invalid or unsupported PKCS12 content",
    };
    let error = Error::new(
        ErrorCode::Pkcs12Failed,
        format!("Failed to read PKCS12: {}", reason),
    );
    if password_problem {
        error.with_hint("Check the password. Use --password to specify it.")
    } else {
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::parser::base64_decode_str;

    // Throwaway EC keys, made with OpenSSL: `openssl pkcs12 -export` with a CA
    // in -certfile, then the same with `-legacy` and with `-nomac`.
    const PASSWORD: &str = "sslx-test";
    const MODERN: &str = "MIIFpAIBAzCCBVIGCSqGSIb3DQEHAaCCBUMEggU/MIIFOzCCA+oGCSqGSIb3DQEHBqCCA9swggPXAgEAMIID0AYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBC8w771RUxO9lDyzQPOPNEPAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQH2eC48ScFMfH20j7tb6prYCCA2BguUTmujvJass+lAddFn5D7E+NBsz2Gkyc4TDKdLxr2i7WzVeihpcmsVAfZcnkpajXMV+3apnAyNSfg4O8Ct3LYlAd2BgwqAfyOA9poCGP8Ed72SBLBJKz7UQjJJg3+7G//uZZcuGdTbuRvhFQPsIGni4TeC9RsyHthjvnJDIzHMQJ0Y+Y/kwPLIPw6zy6FinG7Oz/O4BYtfAON80fUHd4dwBvKg51Uo/epjhCdqbr8ZsXcaiqdos1rmzIzUUhDvm8LShDozvnLhhnZekT9V1khhX27NhJ+sCoX/yzonJaEKSsbUBeS/4eIgFHUp/ZsSki7r2wbe1TIlOLvB0IxRlIok9Uoqr4i2cyBw4r18p2yF3ITD7e9SkvF4pgE5WJZzurOtO84irzDvrNfUOlIapT9kEmiJd6BTvRj8S7o0g7OuJfDKhIbWNbVYlBtXFHEtOwLGpjzYzkISb6OEwPhOD5a/a+dYXeRcuIzsmlc4Eqa4kpizjqEcb9HXkMsZlkvSiUZksiseHZ45fHKNQ6CSu3t7TTkRXBYY4AV0fZLtKMCuWxDQCXw/5yUIJXwTFkOc5AAsZIwzkUzfk9RjdeLphkUmvldQJw4IXWZQKrh9kSuCo7A4eaqDrS5WRMlUQ2kBKVGHxP+V+hX0MZIfXAdA09hYYAHTdZljn00mmQ6pn3QLumeygVsXfM0AIx/Wae6BLgpMRxkPDKQ6a4oOqtIPZTlb/Kmzf+VP4ljB9H9wpDsmz55Kv374VTnIW9cphub5Tdr5N0AgxFymSqRFzWyzrSj+2tQZv+O2kYKlE46zWH2fDDGiY4lYMp+rKdaaj0fLbrrAy8t3AkE6Fb7AZd2FDxUg+txa87Ncx7z/fnSlubXnl+ZMLm9+aINEcy/1G82RdqaKYD9cMOqvsH7Hu6Vf+Tz013mRPBBhNjK652HcYK/spUQUCf/ghEmw+61Nobs0fpnGAOgZLQIjbfAaS13EzusqHTBJ55et2TZ4NZAv22lwwvPSgZFZ2d1NaZNPJxTkXx81RL5jU/vl42UCW3g1IiP94nPEQ6KraTiPj5V3jsw9Vv3QjpAcd3GQs2Ehdtkf0+B5iMX3V2tDB7FAAmJLJ7+vhNlrr85u20LRUX3oKbXll8dpG54svuSxKhfq4C12YwggFJBgkqhkiG9w0BBwGgggE6BIIBNjCCATIwggEuBgsqhkiG9w0BDAoBAqCB9zCB9DBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQ+0KBU07mOCO+uSpQzCkVGQICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEENbJBDdczmQJuHK8+hdy1usEgZD1yv7Q3lPee90pLOD1j0uQjW7nScnIJEdAAXCK/GFxMPV9BxRcWQMNN178aNpOPYki0pvs3TLhdz/+EFQQKM/4dYYvPSH43vTb0hVm+Ce6ddppH6BU0te/Ze4t3RxYtKvAA8faDTB00E+jFVVBW9xdvQ7HVe5IGIRrYrgdQwe0p1U6Tn1Dn1jD0Q2bEGXmw9MxJTAjBgkqhkiG9w0BCRUxFgQUCsQ5nabFhYZswKpQd4ds8maGYj0wSTAxMA0GCWCGSAFlAwQCAQUABCDJyl3mpqrFXObeLY+/VGQLMo4w49gJ7qKmf57uJ3F8OwQQkLOP7Anmm458LVTgJv8vQAICCAA=";
    const LEGACY: &str = "MIIFAgIBAzCCBMAGCSqGSIb3DQEHAaCCBLEEggStMIIEqTCCA58GCSqGSIb3DQEHBqCCA5AwggOMAgEAMIIDhQYJKoZIhvcNAQcBMBwGCiqGSIb3DQEMAQYwDgQITR5QdOfn2y0CAggAgIIDWGpUL9MSdnRZ2Z42w+T5NkmZhIFD0Qs6X4Vt10jiFFrSmjesA2g3SRUj9frWd8Kv8mzFolsxsmEVfW108jr1j2Q4/ZV8LBSb+/7ccZif63hRRwqLGYg3m5B2b/F/6Bt3tSINJ3a0m2geXMGIYNTeH3lhBN3al6l5o+R75hx/i3jegXXZFDP+rZBr0RgjwGx/UGRVpAWy3HNsKTmM8RMgD+nkST47HVHwtejFiBV1FCFDotQ2QZhEdsrauYf5mGWF7q4EmFfC7DSxzdOusnUlzXu0AOna2BnpDnxgKbq3il/RZkavWx71CHOY044Ry6gU5zjfr3uZFb/rNaJTuwnamkH8w3TQtfB+aNZIGeAyrpiHCudibIeuVh3eKhq4Vk5y+583tHphJBbDbFsIiwOOo5VenxUuT3TwmYDcGWJq74N51yE8ADR0eW7UrzaucuvK/WIStER39vauK4NJDKZx9T+tlBdwFIKSzRTKR4O4hhOKY/DK03aClL9otPfa1oiA4i/fOidIFJche8YJSB0el1S9w7o5knJFT9DPb7tX1iCs33t8rtmmP9vDwBAhRM3ryOx0KAVeTSd7y/my4rupDAEbYbQLYGf/rHIPFnzW6WeyXFuwZsLLWq7Fm7tjS0BixwkZ9wzcDB2tXil458fd2NjljRWJscu5Tg1UC2v4L3elJ2SRoNX4wCJB8qZoBA5QDrLA/hGeCZTF551hkywWfzlUJ0x4nuvXKEnwy/NZhyL92WHKKagXysJ8jP+TJz/TqlGoAfmiJkY2uKhO0z+g5DSYP/CLn9dxQUZnjHqk4+GTilf3KBlxEjMcnjOwGw6ys3bp0CiAZ1XlE8FVi6zjsCOcY8WiFoKJjlgrBGJNA29BL7cQ57Ja1qIQUtMPV6VC3aNowTLL8mT85jU8CatFk7aiblwlkhUVKYvMKRB1JTRrqAUdNfnCSYRKL1Sig+E7tmlfpKveQJ6etwbyHI/di5K3UrTmtlAmS8AIHxEJq/4M72Vw8fdT3WCWpjkz0ewXVbDip8jIjdn3k2SjVJEZ/QcvKy8sMf0lWBMy3B8KmG/N6yBAF5Nwrt0uZ+bkUI8yjA2ChZhOQRcbVFWCB1crG49xlPbdzpNrpRxU/mDS9payhD2r1P5WurwwggECBgkqhkiG9w0BBwGggfQEgfEwge4wgesGCyqGSIb3DQEMCgECoIG0MIGxMBwGCiqGSIb3DQEMAQMwDgQIbwqwMjyuwC8CAggABIGQDNmf9oZVFCUxI7/3c3sPeKN5mQMOlm0sCFFbnHEB9AaDK7D+blQS1tLQ5vzfuqANJ/jR8vYyOLA6/TRaSJ07Eav91vCKFNlCAuB9HWGfg5AS5b1Vg0oEbBihgOA5rmcRaraWh1Zrjes0tQQ6XUrJf9Mjpbq8OPzAr2GfPCP3BQatYLBhPkgfVbldwmZep4JjMSUwIwYJKoZIhvcNAQkVMRYEFArEOZ2mxYWGbMCqUHeHbPJmhmI9MDkwITAJBgUrDgMCGgUABBSi/pwdvXGZbC0wH7b3x3dyPfAk3wQQMO1wrfL+IOGSDYdvqUvToAICCAA=";
    const NOMAC: &str = "MIIE0gIBAzCCBMsGCSqGSIb3DQEHAaCCBLwEggS4MIIEtDCCA2MGCSqGSIb3DQEHAaCCA1QEggNQMIIDTDCCAbYGCyqGSIb3DQEMCgEDoIIBfjCCAXoGCiqGSIb3DQEJFgGgggFqBIIBZjCCAWIwggEHoAMCAQICAQIwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLcDEyLXRlc3QtY2EwIBcNMjYxMjMwMDQxNTM3WhgPMjEyNjEyMDYwNDE1MzdaMBgxFjAUBgNVBAMMDXAxMi10ZXN0LWxlYWYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASVOymRlU/lhLxnOIg3LPII+Oa621mS91re9pwPaWLe9laLyIt030Imv4AeEZz7g6fZRyiHoZk2qpuyltGj8ElJo0IwQDAdBgNVHQ4EFgQU/Mk4zLaqmm8KBqCWuNdGuVuetpIwHwYDVR0jBBgwFoAUKYhcJEA6/1RMvL3P6Di6kiwV36swCgYIKoZIzj0EAwIDSQAwRgIhANqiksXi+v37KnUxVuNAWjpPUYhZJAaYvS/JrffHHIylAiEAqn6/LTCOfDS5E4SBW8erPdQffwsoIjsOPB3H+hEF8WkxJTAjBgkqhkiG9w0BCRUxFgQUCsQ5nabFhYZswKpQd4ds8maGYj0wggGOBgsqhkiG9w0BDAoBA6CCAX0wggF5BgoqhkiG9w0BCRYBoIIBaQSCAWUwggFhMIIBCKADAgECAhQNVCFa6alKaXTP1Z6jvDqrwE3hPDAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtwMTItdGVzdC1jYTAgFw0yNjEyMzAwNDE1MzdaGA8yMTI2MTIwNjA0MTUzN1owFjEUMBIGA1UEAwwLcDEyLXRlc3QtY2EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ6EyyImPjH/Q45p3BMmP5eWVHYIJuMMcG2Y1md2A63UQE+KwxH0sH9OQOIi1IqRaprE1NySOjAmZVNDXiu6BWaozIwMDAdBgNVHQ4EFgQUKYhcJEA6/1RMvL3P6Di6kiwV36swDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiB6EGgCKjUXY92arDrYP3RRVIZmv3W5wEfodHEF/y6YmwIgGBr21gwI1gKbgXiBzVpBNd6kIbaK/ebbkPReQXd6cl0wggFJBgkqhkiG9w0BBwGgggE6BIIBNjCCATIwggEuBgsqhkiG9w0BDAoBAqCB9zCB9DBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQ8NBKcYdKhrDSN9w2ynYb/AICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEM7xj7jUYp9WGLWczdjiKVkEgZD7Mm9WJ8iPQ9ycCD79w/SvkTveLH4as4ZIW8ggJaLrRJFtjRF6bDfGgdHa3l1yEQbDG80T4AUVdqD2yD/3xVEKyZN2lpROOP2OobGXjUP1Xuysf/ue5cje9W/SiK0mNjpBSaomIFKB4xLvTvbRHgEoovdNKXryVzSmtpUIqHFaZAYCFbhin8qF13jGUDrFsAgxJTAjBgkqhkiG9w0BCRUxFgQUCsQ5nabFhYZswKpQd4ds8maGYj0=";

    fn fixture(b64: &str) -> Vec<u8> {
        base64_decode_str(b64).unwrap()
    }

    fn subjects(contents: &Contents) -> Vec<String> {
        contents
            .certs
            .iter()
            .map(|der| {
                let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
                cert.subject().to_string()
            })
            .collect()
    }

    fn error_for(data: &[u8], password: &str) -> String {
        match read(data, password) {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn reads_modern_legacy_and_macless_files() {
        for b64 in [MODERN, LEGACY, NOMAC] {
            let contents = read(&fixture(b64), PASSWORD).unwrap();
            assert!(contents.has_key);
            assert_eq!(subjects(&contents), ["CN=p12-test-leaf", "CN=p12-test-ca"]);
        }
    }

    #[test]
    fn rejects_wrong_password() {
        for b64 in [MODERN, LEGACY] {
            assert!(error_for(&fixture(b64), "nope").contains("wrong password"));
        }
    }

    #[test]
    fn rejects_tampered_mac() {
        let mut data = fixture(MODERN);
        // The MAC digest sits before the salt and iteration count at the end.
        let at = data.len() - 30;
        data[at] ^= 1;
        assert!(error_for(&data, PASSWORD).contains("wrong password or corrupted"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(error_for(b"not a pkcs12", PASSWORD).starts_with("Failed to read PKCS12"));
    }
}
