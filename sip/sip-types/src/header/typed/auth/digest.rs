use std::fmt::{self, Display};

use bytesstr::BytesStr;

use crate::print::quoted;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestUsername {
    Username(BytesStr),
    UsernameNonASCII(BytesStr),
}

impl DigestUsername {
    /// Create a new [`Username`]
    pub fn new(username: BytesStr) -> Self {
        DigestUsername::Username(username)
    }
}

impl fmt::Display for DigestUsername {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DigestUsername::Username(username) => {
                write!(f, "username={}", quoted(username))
            }
            DigestUsername::UsernameNonASCII(username_non_ascii) => {
                write!(f, r#"username*={username_non_ascii}"#)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestQopOption {
    Auth,
    AuthInt,
    Other(BytesStr),
}

impl From<BytesStr> for DigestQopOption {
    fn from(value: BytesStr) -> Self {
        match value.to_ascii_lowercase().as_str() {
            "auth" => Self::Auth,
            "auth-int" => Self::AuthInt,
            _ => Self::Other(value),
        }
    }
}

impl Display for DigestQopOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DigestQopOption::Auth => f.write_str("auth"),
            DigestQopOption::AuthInt => f.write_str("auth-int"),
            DigestQopOption::Other(token) => f.write_str(token),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestAlgorithm {
    AkaNamespace(DigestAkaVersion, DigestAlgorithmValue),
    AlgorithmValue(DigestAlgorithmValue),
}

impl From<BytesStr> for DigestAlgorithm {
    fn from(value: BytesStr) -> Self {
        // Check if it is an aka-namespace
        if let Some((version, algorithm)) = value.split_once('-') {
            // 5 characters, starting with case-insensitive "AKAv", followed by single-digit number
            if version.len() == 5
                && version
                    .get(0..4)
                    .is_some_and(|s| s.eq_ignore_ascii_case("AKAv"))
                && version.as_bytes()[4].is_ascii_digit()
            {
                return DigestAlgorithm::AkaNamespace(
                    DigestAkaVersion::from(BytesStr::from(version)),
                    DigestAlgorithmValue::from(BytesStr::from(algorithm)),
                );
            }
        }
        // Otherwise, is only an algorithm-value
        DigestAlgorithm::AlgorithmValue(DigestAlgorithmValue::from(value))
    }
}

impl Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DigestAlgorithm::AlgorithmValue(algorithm) => write!(f, "{algorithm}"),
            DigestAlgorithm::AkaNamespace(version, algorithm) => write!(f, "{version}-{algorithm}"),
        }
    }
}

/// AKA versions
/// <https://www.iana.org/assignments/aka-version-namespace/aka-version-namespace.xhtml>
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestAkaVersion {
    /// <https://datatracker.ietf.org/doc/html/rfc3310>
    AKAv1,
    /// <https://datatracker.ietf.org/doc/html/rfc4169>
    AKAv2,
    Other(BytesStr),
}

impl From<BytesStr> for DigestAkaVersion {
    fn from(value: BytesStr) -> Self {
        if value.eq_ignore_ascii_case("AKAv1") {
            DigestAkaVersion::AKAv1
        } else if value.eq_ignore_ascii_case("AKAv2") {
            DigestAkaVersion::AKAv2
        } else {
            DigestAkaVersion::Other(value)
        }
    }
}

impl fmt::Display for DigestAkaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DigestAkaVersion::AKAv1 => f.write_str("AKAv1"),
            DigestAkaVersion::AKAv2 => f.write_str("AKAv2"),
            DigestAkaVersion::Other(other) => f.write_str(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestAlgorithmValue {
    MD5,
    MD5Sess,
    SHA256,
    SHA256Sess,
    SHA512256,
    SHA512256Sess,
    Other(BytesStr),
}

impl From<BytesStr> for DigestAlgorithmValue {
    fn from(value: BytesStr) -> Self {
        if value.eq_ignore_ascii_case("MD5") {
            DigestAlgorithmValue::MD5
        } else if value.eq_ignore_ascii_case("MD5-sess") {
            DigestAlgorithmValue::MD5Sess
        } else if value.eq_ignore_ascii_case("SHA-256") {
            DigestAlgorithmValue::SHA256
        } else if value.eq_ignore_ascii_case("SHA-256-sess") {
            DigestAlgorithmValue::SHA256Sess
        } else if value.eq_ignore_ascii_case("SHA-512-256") {
            DigestAlgorithmValue::SHA512256
        } else if value.eq_ignore_ascii_case("SHA-512-256-sess") {
            DigestAlgorithmValue::SHA512256Sess
        } else {
            DigestAlgorithmValue::Other(value)
        }
    }
}

impl fmt::Display for DigestAlgorithmValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DigestAlgorithmValue::MD5 => f.write_str("MD5"),
            DigestAlgorithmValue::MD5Sess => f.write_str("MD5-sess"),
            DigestAlgorithmValue::SHA256 => f.write_str("SHA-256"),
            DigestAlgorithmValue::SHA256Sess => f.write_str("SHA-256-sess"),
            DigestAlgorithmValue::SHA512256 => f.write_str("SHA-512-256"),
            DigestAlgorithmValue::SHA512256Sess => f.write_str("SHA-512-256-sess"),
            DigestAlgorithmValue::Other(other) => f.write_str(other),
        }
    }
}
