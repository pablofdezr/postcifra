//! Detached signatures: Ed25519 and ML-DSA-87 over the same message. Both must verify.

use crate::{Error, Identity, PublicKey, armor, keys::Fields};
use aws_lc_rs::{
    digest::{Context, SHA3_512},
    signature::{ED25519, ML_DSA_87, UnparsedPublicKey},
};
use std::io::{ErrorKind, Read};

const LABEL: &str = "POSTCIFRA SIGNATURE";
const VERSION: u8 = 1;
const ED_SIG: usize = 64;
const DSA_SIG: usize = 4627;

/// A detached signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    ed: [u8; ED_SIG],
    dsa: Vec<u8>,
}

/// What is really signed: a label, who signs and the SHA3-512 of the data.
///
/// The label keeps either half from being mistaken for a signature made by another program, and
/// the fingerprint covers both public keys, so the halves cannot be used with another partner.
fn message(signer: &PublicKey, mut data: impl Read) -> Result<Vec<u8>, Error> {
    let mut h = Context::new(&SHA3_512);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match data.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(buf.get(..n).ok_or(Error::Crypto)?),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut out = b"postcifra/v1/signature".to_vec();
    out.extend_from_slice(&signer.fingerprint());
    out.extend_from_slice(h.finish().as_ref());
    Ok(out)
}

pub(crate) fn sign(id: &Identity, data: impl Read) -> Result<Signature, Error> {
    let msg = message(id.public(), data)?;
    let ed = id
        .ed
        .sign(&msg)
        .as_ref()
        .try_into()
        .map_err(|_| Error::Crypto)?;
    let mut dsa = vec![0u8; DSA_SIG];
    if id.dsa.sign(&msg, &mut dsa)? != DSA_SIG {
        return Err(Error::Crypto);
    }
    Ok(Signature { ed, dsa })
}

impl Signature {
    /// Checks that `signer` signed exactly this data.
    ///
    /// # Errors
    /// [`Error::BadSignature`] if either half does not verify.
    pub fn verify(&self, signer: &PublicKey, data: impl Read) -> Result<(), Error> {
        let msg = message(signer, data)?;
        let ed = UnparsedPublicKey::new(&ED25519, signer.ed).verify(&msg, &self.ed);
        let dsa = UnparsedPublicKey::new(&ML_DSA_87, signer.dsa).verify(&msg, &self.dsa);
        if ed.is_ok() && dsa.is_ok() {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// The contents of a signature file.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.ed);
        out.extend_from_slice(&self.dsa);
        armor::encode(LABEL, &out).to_string()
    }

    /// Reads a signature file.
    ///
    /// # Errors
    /// If the text is not a signature.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let data = armor::decode(LABEL, "signature", text)?;
        let mut r = Fields(&data);
        let [version] = r.take()?;
        if version != VERSION {
            return Err(Error::Unsupported("signature version", version));
        }
        let ed = r.take()?;
        let dsa = r.slice(DSA_SIG)?.to_vec();
        r.end()?;
        Ok(Self { ed, dsa })
    }
}
