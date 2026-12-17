//! Identities (secret) and public keys.

use crate::{
    Error, armor,
    crypto::{self, Argon2Cost, Suite, WRAP_OVERHEAD},
    sign,
};
use aws_lc_rs::{
    agreement::{self, PrivateKey, UnparsedPublicKey, X25519},
    digest::{self, SHA3_256},
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024},
    signature::{Ed25519KeyPair, KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair},
};
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const X: usize = 32;
pub(crate) const EK: usize = 1568;
pub(crate) const CT: usize = 1568;
const DK: usize = 3168;
const ED_PUB: usize = 32;
const DSA_PUB: usize = 2592;
const SEED: usize = 32;
const PUBLIC: usize = X + EK + ED_PUB + DSA_PUB;
const SECRET: usize = X + DK + SEED + SEED;
const FINGERPRINT: usize = 32;
const VERSION: u8 = 1;

const PUBLIC_LABEL: &str = "POSTCIFRA PUBLIC KEY";
const IDENTITY_LABEL: &str = "POSTCIFRA IDENTITY";
const PLAIN: u8 = 0;
const LOCKED: u8 = 1;

/// What you give to other people: they encrypt to it and verify your signatures with it.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub(crate) x: [u8; X],
    pub(crate) ek: [u8; EK],
    pub(crate) ed: [u8; ED_PUB],
    pub(crate) dsa: [u8; DSA_PUB],
}

impl PublicKey {
    /// A 256-bit digest of the whole key. Compare it over a channel you trust (in person, by
    /// phone) before relying on a key that reached you over the network.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; FINGERPRINT] {
        let mut h = digest::Context::new(&SHA3_256);
        h.update(b"postcifra/v1/fingerprint");
        for part in [&self.x[..], &self.ek, &self.ed, &self.dsa] {
            h.update(part);
        }
        let mut out = [0u8; FINGERPRINT];
        out.copy_from_slice(h.finish().as_ref());
        out
    }

    /// The fingerprint as text: sixteen groups of four hexadecimal digits.
    #[must_use]
    pub fn fingerprint_text(&self) -> String {
        let groups: Vec<String> = self
            .fingerprint()
            .chunks(2)
            .map(|c| c.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        groups.join(" ")
    }

    /// The contents of a public key file.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = Vec::with_capacity(1 + PUBLIC + FINGERPRINT);
        out.push(VERSION);
        for part in [&self.x[..], &self.ek, &self.ed, &self.dsa] {
            out.extend_from_slice(part);
        }
        // Without this a damaged key would still look valid, and whatever was encrypted to it
        // would be lost.
        out.extend_from_slice(&self.fingerprint());
        armor::encode(PUBLIC_LABEL, &out).to_string()
    }

    /// Reads a public key file.
    ///
    /// # Errors
    /// If the text is not a valid public key.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let data = armor::decode(PUBLIC_LABEL, "public key", text)?;
        let mut r = Fields(&data);
        let [version] = r.take()?;
        if version != VERSION {
            return Err(Error::Unsupported("public key version", version));
        }
        let key = Self {
            x: r.take()?,
            ek: r.take()?,
            ed: r.take()?,
            dsa: r.take()?,
        };
        let sum: [u8; FINGERPRINT] = r.take()?;
        r.end()?;
        if sum != key.fingerprint() {
            return Err(Error::Malformed("the public key has errors"));
        }
        Ok(key)
    }

    /// X25519 and ML-KEM-1024 towards this key.
    pub(crate) fn encapsulate(&self) -> Result<Encapsulated, Error> {
        let (ephemeral, _) = x25519_private()?;
        let epk = x25519_public(&ephemeral)?;
        let shared_x =
            agree(&ephemeral, &self.x)?.ok_or(Error::Malformed("the public key is not valid"))?;

        let ek = EncapsulationKey::new(&ML_KEM_1024, &self.ek)
            .map_err(|_| Error::Malformed("the public key is not valid"))?;
        let (ct, shared_pq) = ek
            .encapsulate()
            .map_err(|_| Error::Malformed("the public key is not valid"))?;
        let ct: [u8; CT] = ct.as_ref().try_into().map_err(|_| Error::Crypto)?;

        Ok(Encapsulated {
            ikm: combine(shared_pq.as_ref(), shared_x.as_slice())?,
            epk,
            ct,
        })
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint_text())
    }
}

pub(crate) struct Encapsulated {
    pub(crate) ikm: Zeroizing<[u8; 64]>,
    pub(crate) epk: [u8; X],
    pub(crate) ct: [u8; CT],
}

/// The hybrid secret: both shared secrets, one after the other. HKDF turns it into a key, together
/// with a transcript of both ciphertexts and both public keys.
fn combine(pq: &[u8], x: &[u8]) -> Result<Zeroizing<[u8; 64]>, Error> {
    let mut out = Zeroizing::new([0u8; 64]);
    let (a, b) = out.split_at_mut(32);
    if pq.len() != a.len() || x.len() != b.len() {
        return Err(Error::Crypto);
    }
    a.copy_from_slice(pq);
    b.copy_from_slice(x);
    Ok(out)
}

/// Binds a wrapped key to everything that was public in the exchange.
pub(crate) fn hybrid_context(
    suite: Suite,
    ct: &[u8; CT],
    epk: &[u8; X],
    to: &PublicKey,
) -> [u8; 64] {
    crypto::transcript(
        "postcifra/v1/hybrid/x25519+ml-kem-1024",
        &[&[suite.id()], ct, epk, &to.ek, &to.x],
    )
}

/// Your secret keys: one pair to decrypt and one pair to sign.
pub struct Identity {
    x_raw: Zeroizing<[u8; X]>,
    x: PrivateKey,
    dk_raw: Zeroizing<Vec<u8>>,
    dk: DecapsulationKey,
    pub(crate) ed: Ed25519KeyPair,
    ed_seed: Zeroizing<[u8; SEED]>,
    pub(crate) dsa: PqdsaKeyPair,
    dsa_seed: Zeroizing<[u8; SEED]>,
    public: PublicKey,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({})", self.public.fingerprint_text())
    }
}

impl Identity {
    /// Creates a new identity from the operating system's random generator.
    ///
    /// # Errors
    /// If the system cannot provide random numbers.
    pub fn generate() -> Result<Self, Error> {
        let dk = DecapsulationKey::generate(&ML_KEM_1024)?;
        let dk_raw = Zeroizing::new(dk.key_bytes()?.as_ref().to_vec());
        Self::assemble(
            crypto::random()?,
            dk_raw,
            crypto::random()?,
            crypto::random()?,
        )
    }

    fn assemble(
        x_raw: Zeroizing<[u8; X]>,
        dk_raw: Zeroizing<Vec<u8>>,
        ed_seed: Zeroizing<[u8; SEED]>,
        dsa_seed: Zeroizing<[u8; SEED]>,
    ) -> Result<Self, Error> {
        let broken = || Error::Malformed("the identity is not valid");

        // FIPS 203 stores the decapsulation key as dk_pke(1536) ‖ ek(1568) ‖ SHA3-256(ek) ‖ z(32).
        let mut r = Fields(&dk_raw);
        let _: [u8; 1536] = r.take()?;
        let ek: [u8; EK] = r.take()?;
        let ek_hash: [u8; 32] = r.take()?;
        if digest::digest(&SHA3_256, &ek).as_ref() != ek_hash {
            return Err(broken());
        }
        let dk = DecapsulationKey::new(&ML_KEM_1024, &dk_raw).map_err(|_| broken())?;

        let x = PrivateKey::from_private_key(&X25519, x_raw.as_slice()).map_err(|_| broken())?;
        let ed = Ed25519KeyPair::from_seed_unchecked(ed_seed.as_slice()).map_err(|_| broken())?;
        let dsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, dsa_seed.as_slice())
            .map_err(|_| broken())?;

        let public = PublicKey {
            x: x25519_public(&x)?,
            ek,
            ed: ed
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_| Error::Crypto)?,
            dsa: dsa
                .public_key()
                .as_ref()
                .try_into()
                .map_err(|_| Error::Crypto)?,
        };
        Ok(Self {
            x_raw,
            x,
            dk_raw,
            dk,
            ed,
            ed_seed,
            dsa,
            dsa_seed,
            public,
        })
    }

    /// The public half, to hand out.
    #[must_use]
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// Signs whatever `data` yields. See [`crate::Signature`].
    ///
    /// # Errors
    /// If reading fails.
    pub fn sign(&self, data: impl std::io::Read) -> Result<crate::Signature, Error> {
        sign::sign(self, data)
    }

    /// Recovers the hybrid secret. `None` means that the X25519 half is not a usable point.
    ///
    /// ML-KEM never reports a wrong key: it returns an unrelated secret, and the commitment of the
    /// wrapped key is what tells them apart.
    pub(crate) fn decapsulate(
        &self,
        ct: &[u8; CT],
        epk: &[u8; X],
    ) -> Result<Option<Zeroizing<[u8; 64]>>, Error> {
        let Some(shared_x) = agree(&self.x, epk)? else {
            return Ok(None);
        };
        let shared_pq = self.dk.decapsulate(Ciphertext::from(&ct[..]))?;
        combine(shared_pq.as_ref(), shared_x.as_slice()).map(Some)
    }

    fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET + FINGERPRINT));
        out.extend_from_slice(self.x_raw.as_slice());
        out.extend_from_slice(&self.dk_raw);
        out.extend_from_slice(self.ed_seed.as_slice());
        out.extend_from_slice(self.dsa_seed.as_slice());
        out.extend_from_slice(&self.public.fingerprint());
        out
    }

    fn from_secret_bytes(data: &[u8]) -> Result<Self, Error> {
        let mut r = Fields(data);
        let x = Zeroizing::new(r.take()?);
        let dk = Zeroizing::new(r.slice(DK)?.to_vec());
        let ed = Zeroizing::new(r.take()?);
        let dsa = Zeroizing::new(r.take()?);
        let sum: [u8; FINGERPRINT] = r.take()?;
        r.end()?;
        let id = Self::assemble(x, dk, ed, dsa)?;
        if sum != id.public.fingerprint() {
            return Err(Error::Malformed("the identity has errors"));
        }
        Ok(id)
    }

    /// The contents of an identity file protected with a passphrase.
    ///
    /// # Errors
    /// If the passphrase is empty or the cost is not valid.
    pub fn to_locked_text(
        &self,
        passphrase: &[u8],
        cost: Argon2Cost,
    ) -> Result<Zeroizing<String>, Error> {
        if passphrase.is_empty() {
            return Err(Error::Invalid("the passphrase is empty"));
        }
        let salt = crypto::random::<16>()?;
        let cost_raw = cost.to_bytes();
        Argon2Cost::from_bytes(&cost_raw)?;
        let key = crypto::stretch(passphrase, &salt, cost)?;
        let wrapped = crypto::wrap(
            Suite::Aes256Gcm,
            key.as_slice(),
            &lock_context(&salt, &cost_raw),
            &self.secret_bytes(),
        )?;
        let mut out = vec![VERSION, LOCKED];
        out.extend_from_slice(salt.as_slice());
        out.extend_from_slice(&cost_raw);
        out.extend_from_slice(&wrapped);
        Ok(armor::encode(IDENTITY_LABEL, &out))
    }

    /// The contents of an identity file with no protection: whoever reads it has the keys.
    #[must_use]
    pub fn to_unprotected_text(&self) -> Zeroizing<String> {
        let secret = self.secret_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(2 + secret.len()));
        out.extend_from_slice(&[VERSION, PLAIN]);
        out.extend_from_slice(&secret);
        armor::encode(IDENTITY_LABEL, &out)
    }
}

fn lock_context(salt: &[u8; 16], cost: &[u8; Argon2Cost::BYTES]) -> [u8; 64] {
    crypto::transcript("postcifra/v1/identity", &[salt, cost])
}

/// An identity file that has been read but perhaps not unlocked.
#[derive(Debug)]
pub enum IdentityFile {
    /// It had no passphrase.
    Open(Box<Identity>),
    /// It needs [`IdentityFile::unlock`].
    Locked(LockedIdentity),
}

/// An identity still protected by its passphrase.
#[derive(Debug)]
pub struct LockedIdentity {
    salt: [u8; 16],
    cost: [u8; Argon2Cost::BYTES],
    wrapped: Vec<u8>,
}

impl IdentityFile {
    /// Reads an identity file.
    ///
    /// # Errors
    /// If the text is not a valid identity.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let data = armor::decode(IDENTITY_LABEL, "identity", text)?;
        let mut r = Fields(&data);
        let [version, protection] = r.take()?;
        if version != VERSION {
            return Err(Error::Unsupported("identity version", version));
        }
        match protection {
            PLAIN => Ok(Self::Open(Box::new(Identity::from_secret_bytes(r.0)?))),
            LOCKED => {
                let salt = r.take()?;
                let cost = r.take()?;
                let wrapped = r.slice(SECRET + FINGERPRINT + WRAP_OVERHEAD)?.to_vec();
                r.end()?;
                Ok(Self::Locked(LockedIdentity {
                    salt,
                    cost,
                    wrapped,
                }))
            }
            n => Err(Error::Unsupported("identity protection", n)),
        }
    }

    /// Opens the identity, asking for the passphrase only if there is one.
    ///
    /// # Errors
    /// [`Error::WrongKey`] if the passphrase is not correct.
    pub fn unlock<P: AsRef<[u8]>>(
        self,
        passphrase: impl FnOnce() -> Result<P, Error>,
    ) -> Result<Identity, Error> {
        match self {
            Self::Open(id) => Ok(*id),
            Self::Locked(l) => {
                let cost = Argon2Cost::from_bytes(&l.cost)?;
                let key = crypto::stretch(passphrase()?.as_ref(), &l.salt, cost)?;
                let secret = crypto::unwrap(
                    Suite::Aes256Gcm,
                    key.as_slice(),
                    &lock_context(&l.salt, &l.cost),
                    &l.wrapped,
                )?
                .ok_or(Error::WrongKey)?;
                Identity::from_secret_bytes(&secret)
            }
        }
    }
}

fn x25519_private() -> Result<(PrivateKey, Zeroizing<[u8; X]>), Error> {
    let raw = crypto::random::<X>()?;
    let key = PrivateKey::from_private_key(&X25519, raw.as_slice()).map_err(|_| Error::Crypto)?;
    Ok((key, raw))
}

fn x25519_public(key: &PrivateKey) -> Result<[u8; X], Error> {
    key.compute_public_key()?
        .as_ref()
        .try_into()
        .map_err(|_| Error::Crypto)
}

/// `None` if the peer sent a point of small order, which would make the secret predictable.
fn agree(mine: &PrivateKey, theirs: &[u8; X]) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
    let peer = UnparsedPublicKey::new(&X25519, &theirs[..]);
    let shared = agreement::agree(mine, peer, (), |s| {
        let mut out = Zeroizing::new([0u8; 32]);
        if s.len() != out.len() {
            return Err(());
        }
        out.copy_from_slice(s);
        Ok(out)
    });
    Ok(shared
        .ok()
        .filter(|s| !crypto::same(s.as_slice(), &[0u8; 32])))
}

/// Reads fixed-size fields one after another.
pub(crate) struct Fields<'a>(pub(crate) &'a [u8]);

impl<'a> Fields<'a> {
    pub(crate) fn slice(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or(Error::Malformed("it is incomplete"))?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.slice(N)?
            .try_into()
            .map_err(|_| Error::Malformed("it is incomplete"))
    }

    pub(crate) fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("there is extra data at the end"))
        }
    }
}
