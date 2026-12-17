use std::{fmt, io};

/// Everything that can go wrong.
///
/// Failures that an attacker could provoke are deliberately coarse: they say that the data cannot
/// be trusted, not which check rejected it.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Reading or writing failed.
    Io(io::Error),
    /// The input is not a Postcifra file of the expected kind.
    NotPostcifra(&'static str),
    /// The file was written by a newer version, or with an algorithm this one does not know.
    Unsupported(&'static str, u8),
    /// The structure of the file is invalid.
    Malformed(&'static str),
    /// The passphrase, or the identity, does not open this file.
    WrongKey,
    /// The contents were modified, reordered or cut short.
    Tampered,
    /// The signature does not match the file and the public key.
    BadSignature,
    /// The file is locked with a passphrase and an identity was given, or the other way round.
    WrongUnlock(&'static str),
    /// The caller asked for something that is not allowed.
    Invalid(&'static str),
    /// The cryptographic library failed. This is not expected to happen.
    Crypto,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::NotPostcifra(kind) => write!(f, "this is not a Postcifra {kind}"),
            Self::Unsupported(what, n) => {
                write!(
                    f,
                    "{what} {n} is not supported by this version of postcifra"
                )
            }
            Self::Malformed(what) => write!(f, "damaged file: {what}"),
            Self::WrongKey => write!(f, "this key or passphrase does not open the file"),
            Self::Tampered => write!(f, "the file was modified or cut short"),
            Self::BadSignature => write!(f, "the signature is NOT valid"),
            Self::WrongUnlock(what) | Self::Invalid(what) => write!(f, "{what}"),
            Self::Crypto => write!(f, "the cryptographic library reported an internal failure"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::Crypto
    }
}
