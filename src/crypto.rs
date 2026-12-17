//! The few cryptographic operations the rest of the crate is built from.

use crate::Error;
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    constant_time::verify_slices_are_equal,
    digest::{Context, SHA512},
    hkdf::{HKDF_SHA512, KeyType, Prk, Salt},
    rand,
};
use zeroize::Zeroizing;

/// A 256-bit secret, erased when dropped.
pub(crate) type Secret = Zeroizing<[u8; 32]>;

pub(crate) const TAG: usize = 16;
pub(crate) const COMMIT: usize = 32;
/// What [`wrap`] adds to the secret it protects.
pub(crate) const WRAP_OVERHEAD: usize = COMMIT + TAG;

/// The cipher that protects the contents of a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Suite {
    /// AES-256-GCM. The fastest choice on any processor with AES instructions.
    #[default]
    Aes256Gcm,
    /// ChaCha20-Poly1305. Fast everywhere, and the way out if AES is ever in doubt.
    ChaCha20Poly1305,
}

impl Suite {
    pub(crate) fn id(self) -> u8 {
        match self {
            Self::Aes256Gcm => 1,
            Self::ChaCha20Poly1305 => 2,
        }
    }

    pub(crate) fn from_id(id: u8) -> Result<Self, Error> {
        match id {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::ChaCha20Poly1305),
            n => Err(Error::Unsupported("cipher suite", n)),
        }
    }

    fn algorithm(self) -> &'static Algorithm {
        match self {
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

impl std::fmt::Display for Suite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Aes256Gcm => "AES-256-GCM",
            Self::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        })
    }
}

pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    rand::fill(out.as_mut_slice())?;
    Ok(out)
}

/// SHA-512 over a label and fields whose lengths are all fixed by the format, so that joining them
/// is unambiguous.
pub(crate) fn transcript(label: &str, fields: &[&[u8]]) -> [u8; 64] {
    let mut h = Context::new(&SHA512);
    h.update(label.as_bytes());
    for f in fields {
        h.update(f);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(h.finish().as_ref());
    out
}

struct Len(usize);
impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

pub(crate) fn extract(salt: &[u8], ikm: &[u8]) -> Prk {
    Salt::new(HKDF_SHA512, salt).extract(ikm)
}

pub(crate) fn expand<const N: usize>(
    prk: &Prk,
    info: &[&[u8]],
) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    prk.expand(info, Len(N))?.fill(out.as_mut_slice())?;
    Ok(out)
}

/// An AEAD key. Callers guarantee that no nonce is ever used twice with it.
pub(crate) struct Cipher(LessSafeKey);

impl Cipher {
    pub(crate) fn new(suite: Suite, key: &Secret) -> Result<Self, Error> {
        let key = UnboundKey::new(suite.algorithm(), key.as_slice())?;
        Ok(Self(LessSafeKey::new(key)))
    }

    /// Encrypts `data` in place and appends the tag.
    pub(crate) fn seal(&self, nonce: [u8; 12], data: &mut Vec<u8>) -> Result<(), Error> {
        let nonce = Nonce::assume_unique_for_key(nonce);
        Ok(self.0.seal_in_place_append_tag(nonce, Aad::empty(), data)?)
    }

    /// Decrypts in place. `None` means that the data is not authentic.
    pub(crate) fn open<'a>(&self, nonce: [u8; 12], data: &'a mut [u8]) -> Option<&'a [u8]> {
        let nonce = Nonce::assume_unique_for_key(nonce);
        match self.0.open_in_place(nonce, Aad::empty(), data) {
            Ok(plain) => Some(plain),
            Err(_) => None,
        }
    }
}

/// Protects `secret` with a key derived from `ikm`, bound to `context`. `ikm` must be fresh: it is
/// used for this one message, which is what makes the fixed nonce safe.
///
/// Neither AES-GCM nor ChaCha20-Poly1305 commits to its key: a ciphertext can be built that opens
/// under many of them, and with passphrases that lets an attacker test several guesses at once.
/// The 32 bytes written first close that door, because they are a hash of the key.
pub(crate) fn wrap(
    suite: Suite,
    ikm: &[u8],
    context: &[u8; 64],
    secret: &[u8],
) -> Result<Vec<u8>, Error> {
    let (key, commit) = wrap_keys(ikm, context)?;
    let mut sealed = Vec::with_capacity(secret.len() + TAG);
    sealed.extend_from_slice(secret);
    Cipher::new(suite, &key)?.seal([0; 12], &mut sealed)?;
    let mut out = commit.to_vec();
    out.append(&mut sealed);
    Ok(out)
}

/// Undoes [`wrap`]. `None` means that `ikm` is not the right one, or that the data was modified.
pub(crate) fn unwrap(
    suite: Suite,
    ikm: &[u8],
    context: &[u8; 64],
    wrapped: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
    let Some((commit, sealed)) = wrapped.split_at_checked(COMMIT) else {
        return Ok(None);
    };
    let (key, expected) = wrap_keys(ikm, context)?;
    if !same(expected.as_slice(), commit) {
        return Ok(None);
    }
    let mut data = Zeroizing::new(sealed.to_vec());
    let Some(len) = Cipher::new(suite, &key)?
        .open([0; 12], &mut data)
        .map(<[u8]>::len)
    else {
        return Ok(None);
    };
    data.truncate(len);
    Ok(Some(data))
}

fn wrap_keys(ikm: &[u8], context: &[u8; 64]) -> Result<(Secret, Secret), Error> {
    let prk = extract(b"postcifra/v1/wrap", ikm);
    Ok((
        expand(&prk, &[b"key", context])?,
        expand(&prk, &[b"commit", context])?,
    ))
}

/// Constant-time comparison.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    verify_slices_are_equal(a, b).is_ok()
}

/// How much work Argon2id does for each passphrase guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Cost {
    /// Memory, in KiB.
    pub memory_kib: u32,
    /// Number of passes over the memory.
    pub passes: u32,
    /// Number of lanes.
    pub lanes: u32,
}

impl Default for Argon2Cost {
    /// 256 MiB, 3 passes, 4 lanes.
    fn default() -> Self {
        Self {
            memory_kib: 256 * 1024,
            passes: 3,
            lanes: 4,
        }
    }
}

impl Argon2Cost {
    pub(crate) const BYTES: usize = 12;

    pub(crate) fn to_bytes(self) -> [u8; Self::BYTES] {
        let [m, t, p] = [self.memory_kib, self.passes, self.lanes].map(u32::to_be_bytes);
        let mut out = [0u8; Self::BYTES];
        for (slot, byte) in out.iter_mut().zip(m.into_iter().chain(t).chain(p)) {
            *slot = byte;
        }
        out
    }

    /// Reads a cost from a file. The file is not trusted yet, so it must not be able to ask for
    /// more than a laptop can give.
    pub(crate) fn from_bytes(b: &[u8; Self::BYTES]) -> Result<Self, Error> {
        let [m0, m1, m2, m3, t0, t1, t2, t3, p0, p1, p2, p3] = *b;
        let cost = Self {
            memory_kib: u32::from_be_bytes([m0, m1, m2, m3]),
            passes: u32::from_be_bytes([t0, t1, t2, t3]),
            lanes: u32::from_be_bytes([p0, p1, p2, p3]),
        };
        if cost.memory_kib > 1024 * 1024 || cost.passes > 16 || cost.lanes > 16 {
            return Err(Error::Malformed("unreasonable Argon2 cost"));
        }
        Ok(cost)
    }
}

pub(crate) fn stretch(
    passphrase: &[u8],
    salt: &[u8; 16],
    cost: Argon2Cost,
) -> Result<Zeroizing<[u8; 64]>, Error> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(64))
        .map_err(|_| Error::Malformed("invalid Argon2 cost"))?;
    let mut out = Zeroizing::new([0u8; 64]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, out.as_mut_slice())
        .map_err(|_| Error::Crypto)?;
    Ok(out)
}
