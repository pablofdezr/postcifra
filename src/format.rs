//! The encrypted file: header, then body. `docs/FORMAT.md` describes every byte.

use crate::{
    Error, Identity, PublicKey,
    crypto::{self, Argon2Cost, Cipher, Secret, Suite, WRAP_OVERHEAD},
    keys::{CT, X, hybrid_context},
    stream,
};
use aws_lc_rs::hmac;
use std::io::{ErrorKind, Read, Write};
use zeroize::Zeroizing;

const MAGIC: &[u8; 7] = b"POSTCIF";
const VERSION: u8 = 1;
const HYBRID: u8 = 1;
const PASSPHRASE: u8 = 2;
const WRAPPED_KEY: usize = 32 + WRAP_OVERHEAD;
const SALT: usize = 32;
const MAC: usize = 64;
const MAX_RECIPIENTS: u16 = 1024;

/// What opens a file.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    /// The identity of one of the recipients.
    Identity(&'a Identity),
    /// The passphrase it was encrypted with.
    Passphrase(&'a [u8]),
}

/// How a file is locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// For this many recipients. The file does not say who they are.
    Recipients(u16),
    /// With a passphrase.
    Passphrase(Argon2Cost),
}

/// What can be known about an encrypted file without opening it. None of it is authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// The cipher of the contents.
    pub suite: Suite,
    /// What is needed to open it.
    pub lock: Lock,
}

enum Stanza {
    Hybrid {
        ct: Box<[u8; CT]>,
        epk: [u8; X],
        wrapped: [u8; WRAPPED_KEY],
    },
    Passphrase {
        salt: [u8; 16],
        cost: [u8; Argon2Cost::BYTES],
        wrapped: [u8; WRAPPED_KEY],
    },
}

fn passphrase_context(suite: Suite, salt: &[u8; 16], cost: &[u8; Argon2Cost::BYTES]) -> [u8; 64] {
    crypto::transcript("postcifra/v1/passphrase", &[&[suite.id()], salt, cost])
}

/// The keys that depend on the file key and the salt: one authenticates the header and the other
/// encrypts the body.
fn file_keys(file_key: &[u8], salt: &[u8; SALT]) -> Result<(hmac::Key, Secret), Error> {
    let prk = crypto::extract(salt, file_key);
    let mac = crypto::expand::<64>(&prk, &[b"postcifra/v1/header"])?;
    let body = crypto::expand::<32>(&prk, &[b"postcifra/v1/body"])?;
    Ok((hmac::Key::new(hmac::HMAC_SHA512, mac.as_slice()), body))
}

fn write_file(
    from: impl Read,
    mut to: impl Write,
    suite: Suite,
    count: u16,
    stanzas: &[u8],
    file_key: &Secret,
) -> Result<(), Error> {
    let salt = crypto::random::<SALT>()?;
    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&[VERSION, suite.id()]);
    header.extend_from_slice(&count.to_be_bytes());
    header.extend_from_slice(stanzas);
    header.extend_from_slice(salt.as_slice());

    let (mac_key, body_key) = file_keys(file_key.as_slice(), &salt)?;
    to.write_all(&header)?;
    to.write_all(hmac::sign(&mac_key, &header).as_ref())?;
    stream::seal(&Cipher::new(suite, &body_key)?, from, to)
}

/// Encrypts for one or more recipients. Any of them can open the file on their own.
///
/// This does not say who wrote it: anyone who has the public keys can do it. Sign the result
/// ([`Identity::sign`]) if the recipient needs to know.
///
/// # Errors
/// If there are no recipients, if one of the keys is not valid, or if reading or writing fails.
pub fn encrypt(
    from: impl Read,
    to: impl Write,
    recipients: &[&PublicKey],
    suite: Suite,
) -> Result<(), Error> {
    let count = u16::try_from(recipients.len())
        .ok()
        .filter(|n| (1..=MAX_RECIPIENTS).contains(n))
        .ok_or(Error::Invalid(
            "there must be between 1 and 1024 recipients",
        ))?;
    let file_key = crypto::random::<32>()?;
    let mut stanzas = Vec::new();
    for to in recipients {
        let e = to.encapsulate()?;
        let context = hybrid_context(suite, &e.ct, &e.epk, to);
        let wrapped = crypto::wrap(suite, e.ikm.as_slice(), &context, file_key.as_slice())?;
        stanzas.push(HYBRID);
        stanzas.extend_from_slice(&e.ct);
        stanzas.extend_from_slice(&e.epk);
        stanzas.extend_from_slice(&wrapped);
    }
    write_file(from, to, suite, count, &stanzas, &file_key)
}

/// Encrypts with a passphrase. The file is only as strong as the passphrase is hard to guess.
///
/// # Errors
/// If the passphrase is empty, if the cost is not valid, or if reading or writing fails.
pub fn encrypt_with_passphrase(
    from: impl Read,
    to: impl Write,
    passphrase: &[u8],
    cost: Argon2Cost,
    suite: Suite,
) -> Result<(), Error> {
    if passphrase.is_empty() {
        return Err(Error::Invalid("the passphrase is empty"));
    }
    let file_key = crypto::random::<32>()?;
    let salt = crypto::random::<16>()?;
    let cost_raw = cost.to_bytes();
    Argon2Cost::from_bytes(&cost_raw)?;
    let ikm = crypto::stretch(passphrase, &salt, cost)?;
    let context = passphrase_context(suite, &salt, &cost_raw);
    let wrapped = crypto::wrap(suite, ikm.as_slice(), &context, file_key.as_slice())?;

    let mut stanza = vec![PASSPHRASE];
    stanza.extend_from_slice(salt.as_slice());
    stanza.extend_from_slice(&cost_raw);
    stanza.extend_from_slice(&wrapped);
    write_file(from, to, suite, 1, &stanza, &file_key)
}

struct Header {
    suite: Suite,
    stanzas: Vec<Stanza>,
    salt: [u8; SALT],
    mac: [u8; MAC],
    /// Everything before the MAC, exactly as it was read.
    raw: Vec<u8>,
}

/// Reads while keeping a copy, so that the MAC covers the real bytes and not a reconstruction.
struct Recorder<R> {
    inner: R,
    raw: Vec<u8>,
}

impl<R: Read> Recorder<R> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        self.inner.read_exact(&mut out).map_err(cut_short)?;
        self.raw.extend_from_slice(&out);
        Ok(out)
    }
}

fn cut_short(e: std::io::Error) -> Error {
    if e.kind() == ErrorKind::UnexpectedEof {
        Error::Malformed("the header is incomplete")
    } else {
        e.into()
    }
}

fn read_header(from: &mut impl Read) -> Result<Header, Error> {
    let mut r = Recorder {
        inner: &mut *from,
        raw: Vec::new(),
    };
    match r.take() {
        Ok(magic) if &magic == MAGIC => {}
        Ok(_) | Err(Error::Malformed(_)) => return Err(Error::NotPostcifra("encrypted file")),
        Err(e) => return Err(e),
    }
    let [version] = r.take()?;
    if version != VERSION {
        return Err(Error::Unsupported("file version", version));
    }
    let [suite] = r.take()?;
    let suite = Suite::from_id(suite)?;
    let count = u16::from_be_bytes(r.take()?);
    if !(1..=MAX_RECIPIENTS).contains(&count) {
        return Err(Error::Malformed("invalid number of recipients"));
    }
    let mut stanzas = Vec::new();
    for _ in 0..count {
        let [kind] = r.take()?;
        stanzas.push(match kind {
            HYBRID => Stanza::Hybrid {
                ct: Box::new(r.take()?),
                epk: r.take()?,
                wrapped: r.take()?,
            },
            // On its own: whoever adds a recipient next to a passphrase weakens both.
            PASSPHRASE if count == 1 => Stanza::Passphrase {
                salt: r.take()?,
                cost: r.take()?,
                wrapped: r.take()?,
            },
            PASSPHRASE => return Err(Error::Malformed("a passphrase cannot have company")),
            n => return Err(Error::Unsupported("recipient type", n)),
        });
    }
    let salt = r.take()?;
    let raw = r.raw;
    let mut mac = [0u8; MAC];
    from.read_exact(&mut mac).map_err(cut_short)?;
    Ok(Header {
        suite,
        stanzas,
        salt,
        mac,
        raw,
    })
}

impl Header {
    fn file_key(&self, unlock: Unlock<'_>) -> Result<Zeroizing<Vec<u8>>, Error> {
        for stanza in &self.stanzas {
            let found = match (stanza, unlock) {
                (Stanza::Hybrid { ct, epk, wrapped }, Unlock::Identity(id)) => {
                    let Some(ikm) = id.decapsulate(ct, epk)? else {
                        continue;
                    };
                    let context = hybrid_context(self.suite, ct, epk, id.public());
                    crypto::unwrap(self.suite, ikm.as_slice(), &context, wrapped)?
                }
                (
                    Stanza::Passphrase {
                        salt,
                        cost,
                        wrapped,
                    },
                    Unlock::Passphrase(p),
                ) => {
                    let ikm = crypto::stretch(p, salt, Argon2Cost::from_bytes(cost)?)?;
                    let context = passphrase_context(self.suite, salt, cost);
                    crypto::unwrap(self.suite, ikm.as_slice(), &context, wrapped)?
                }
                (Stanza::Hybrid { .. }, Unlock::Passphrase(_)) => {
                    return Err(Error::WrongUnlock(
                        "this file was encrypted for someone's key: an identity is needed",
                    ));
                }
                (Stanza::Passphrase { .. }, Unlock::Identity(_)) => {
                    return Err(Error::WrongUnlock(
                        "this file was encrypted with a passphrase, not for a key",
                    ));
                }
            };
            if let Some(key) = found {
                return Ok(key);
            }
        }
        Err(Error::WrongKey)
    }
}

/// Decrypts a file.
///
/// Each 64 KiB chunk is authenticated before it is written, but the end of the file is only known
/// to be genuine when this returns `Ok`. **Discard what was written if it returns an error.**
///
/// # Errors
/// [`Error::WrongKey`] if the key does not open it and [`Error::Tampered`] if it was modified.
pub fn decrypt(mut from: impl Read, to: impl Write, unlock: Unlock<'_>) -> Result<(), Error> {
    let header = read_header(&mut from)?;
    let file_key = header.file_key(unlock)?;
    let (mac_key, body_key) = file_keys(&file_key, &header.salt)?;
    hmac::verify(&mac_key, &header.raw, &header.mac).map_err(|_| Error::Tampered)?;
    stream::open(&Cipher::new(header.suite, &body_key)?, from, to)
}

/// Reads the header without opening the file.
///
/// # Errors
/// If it is not an encrypted file.
pub fn inspect(mut from: impl Read) -> Result<Info, Error> {
    let header = read_header(&mut from)?;
    let lock = match header.stanzas.first() {
        Some(Stanza::Passphrase { cost, .. }) => Lock::Passphrase(Argon2Cost::from_bytes(cost)?),
        _ => Lock::Recipients(u16::try_from(header.stanzas.len()).unwrap_or(u16::MAX)),
    };
    Ok(Info {
        suite: header.suite,
        lock,
    })
}
