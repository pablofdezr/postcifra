//! Text wrapping for keys and signatures, so that they survive an e-mail or a chat.

use crate::Error;
use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

const COLUMNS: usize = 64;

pub(crate) fn encode(label: &str, data: &[u8]) -> Zeroizing<String> {
    let body = Zeroizing::new(Base64::encode_string(data));
    let lines = body.len() / COLUMNS + 4;
    // Reserved in full: growing would leave copies of a secret behind in freed memory.
    let mut out = Zeroizing::new(String::with_capacity(
        body.len() + lines + 2 * label.len() + 40,
    ));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(COLUMNS));
        out.push_str(line);
        out.push('\n');
        rest = tail;
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

pub(crate) fn decode(
    label: &str,
    kind: &'static str,
    text: &str,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let body = text
        .trim()
        .strip_prefix("-----BEGIN ")
        .and_then(|t| t.strip_prefix(label))
        .and_then(|t| t.strip_prefix("-----"))
        .and_then(|t| t.strip_suffix("-----"))
        .and_then(|t| t.strip_suffix(label))
        .and_then(|t| t.strip_suffix("-----END "))
        .ok_or(Error::NotPostcifra(kind))?;
    let mut compact = Zeroizing::new(String::with_capacity(body.len()));
    compact.extend(body.chars().filter(|c| !c.is_ascii_whitespace()));
    Base64::decode_vec(&compact)
        .map(Zeroizing::new)
        .map_err(|_| Error::Malformed("invalid base64"))
}
