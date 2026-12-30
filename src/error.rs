//! Typed errors with stable, machine readable codes.

use std::error::Error as StdError;
use std::fmt;

use serde::{Serialize, Serializer};

macro_rules! error_codes {
    ($($variant:ident => $code:literal, $description:literal, $hint:literal;)+) => {
        /// Stable error codes. Never rename or reuse one; add a new variant instead.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum ErrorCode {
            $($variant,)+
        }

        impl ErrorCode {
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant,)+];

            pub fn as_str(self) -> &'static str {
                match self { $(ErrorCode::$variant => $code,)+ }
            }

            /// What the code means.
            pub fn description(self) -> &'static str {
                match self { $(ErrorCode::$variant => $description,)+ }
            }

            /// Default fix, used when the failure has nothing more specific to say.
            pub fn hint(self) -> &'static str {
                match self { $(ErrorCode::$variant => $hint,)+ }
            }
        }
    };
}

error_codes! {
    Usage => "usage", "The command line could not be parsed",
        "Run `sslx --help` or `sslx <command> --help`.";
    InvalidArgument => "invalid_argument", "An argument value is not acceptable",
        "Check the argument values.";
    Unsupported => "unsupported", "The requested operation is not supported",
        "See `sslx <command> --help` for what is supported.";
    FileNotFound => "file_not_found", "An input file does not exist",
        "Check the path.";
    ReadFailed => "read_failed", "An input could not be read",
        "Check the path and its permissions.";
    WriteFailed => "write_failed", "An output could not be written",
        "Check that the output directory exists and is writable.";
    KeyExists => "key_exists", "A private key already exists at the output path",
        "Pass --force to overwrite it, or choose another --out.";
    InvalidInput => "invalid_input", "The input is not a readable certificate, key or token",
        "Provide PEM or DER data.";
    Pkcs12Failed => "pkcs12_failed", "A PKCS12 file could not be parsed, decrypted or used",
        "Check the file and the --password value.";
    DnsFailed => "dns_failed", "The host name could not be resolved",
        "Check the host name and your DNS.";
    ConnectFailed => "connect_failed", "The TCP connection failed",
        "Check the host, port and firewall.";
    Timeout => "timeout", "The connection timed out",
        "Check the host and port, or raise --timeout.";
    TlsHandshakeFailed => "tls_handshake_failed", "The TLS handshake failed",
        "Check that the port speaks TLS.";
    CertificateUntrusted => "certificate_untrusted", "The server certificate was rejected",
        "Run `sslx connect <host> --insecure` to inspect the chain.";
    CertExpired => "cert_expired", "A certificate in the chain has expired",
        "Renew the expired certificate.";
    CertNotYetValid => "cert_not_yet_valid", "A certificate in the chain is not yet valid",
        "Check your system clock, or wait until the validity period begins.";
    UntrustedIssuer => "untrusted_issuer", "No chain leads to a root in the CA bundle",
        "Add the signing root CA to the --ca bundle.";
    BadSignature => "bad_signature", "A certificate signature does not verify",
        "Get the current CA bundle from the issuer.";
    InvalidChain => "invalid_chain", "The chain breaks a certificate constraint",
        "Use `sslx inspect --verbose` to examine each certificate.";
    UnknownFormat => "unknown_format", "`decode` could not detect the format",
        "Supported: PEM/DER certificates, CSRs, private keys, public keys, JWTs.";
    Internal => "internal", "An unexpected failure",
        "Please report this at https://github.com/glincker/sslx/issues.";
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[derive(Debug)]
pub struct Error {
    code: ErrorCode,
    message: String,
    hint: Option<String>,
    source: Option<Box<dyn StdError + Send + Sync + 'static>>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            source: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_source(mut self, source: impl StdError + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    /// Adds an outer message and keeps the code.
    pub fn context(self, message: impl Into<String>) -> Self {
        Self::new(self.code, message).with_source(self)
    }

    /// A failed read, separating a missing file from other causes.
    pub fn read(message: impl Into<String>, source: std::io::Error) -> Self {
        let code = if source.kind() == std::io::ErrorKind::NotFound {
            ErrorCode::FileNotFound
        } else {
            ErrorCode::ReadFailed
        };
        Self::new(code, message).with_source(source)
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// The fix specific to this failure, if any. See also [`ErrorCode::hint`].
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        for line in self.hint.iter().flat_map(|h| h.lines()) {
            write!(f, "\nHint: {}", line)?;
        }
        Ok(())
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|s| s as &(dyn StdError + 'static))
    }
}

/// Attaches a code and message to a foreign error.
pub trait ResultExt<T> {
    fn or_code<M: Into<String>>(self, code: ErrorCode, message: impl FnOnce() -> M) -> Result<T>;
}

impl<T, E: StdError + Send + Sync + 'static> ResultExt<T> for std::result::Result<T, E> {
    fn or_code<M: Into<String>>(self, code: ErrorCode, message: impl FnOnce() -> M) -> Result<T> {
        self.map_err(|e| Error::new(code, message()).with_source(e))
    }
}

/// The `{code, message, hint}` object reported for a failure.
#[derive(Debug, Serialize)]
pub struct ErrorReport {
    pub code: ErrorCode,
    pub message: String,
    pub hint: String,
}

impl ErrorReport {
    /// Code from the outermost typed error, hint from the first that has one.
    pub fn from_chain(err: &(dyn StdError + 'static)) -> Self {
        let chain = || std::iter::successors(Some(err), |e| (*e).source());
        let typed = || chain().filter_map(|e| e.downcast_ref::<Error>());

        let code = match typed().next() {
            Some(e) => e.code,
            None if chain().any(|e| e.is::<std::io::Error>()) => ErrorCode::ReadFailed,
            None => ErrorCode::Internal,
        };
        let hint = typed()
            .find_map(|e| e.hint.clone())
            .unwrap_or_else(|| code.hint().to_string());
        let message = chain()
            .map(|e| match e.downcast_ref::<Error>() {
                Some(typed) => typed.message.clone(),
                None => e.to_string(),
            })
            .collect::<Vec<_>>()
            .join(": ");

        Self {
            code,
            message,
            hint,
        }
    }
}
