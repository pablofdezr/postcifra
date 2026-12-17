//! Postcifra: hybrid post-quantum file encryption and signing.
//!
//! Every file gets a random 256-bit key. That key is wrapped for each recipient with X25519 *and*
//! ML-KEM-1024, so an attacker has to break both to recover it. Signatures work the same way:
//! Ed25519 and ML-DSA-87 must both verify.
//!
//! The primitives come from AWS-LC (through `aws-lc-rs`) and from RustCrypto's `argon2`. What is
//! defined here is how they are combined; `docs/FORMAT.md` has the exact bytes.
//!
//! **This format has not been audited.**
//!
//! ```
//! use postcifra::{Identity, Suite, Unlock, decrypt, encrypt};
//!
//! # fn main() -> Result<(), postcifra::Error> {
//! let ana = Identity::generate()?;
//! let mut sealed = Vec::new();
//! encrypt(&b"hola"[..], &mut sealed, &[ana.public()], Suite::default())?;
//!
//! let mut opened = Vec::new();
//! decrypt(&sealed[..], &mut opened, Unlock::Identity(&ana))?;
//! assert_eq!(opened, b"hola");
//! # Ok(())
//! # }
//! ```

mod armor;
mod crypto;
mod error;
mod format;
mod keys;
mod sign;
mod stream;

pub use crypto::{Argon2Cost, Suite};
pub use error::Error;
pub use format::{Info, Lock, Unlock, decrypt, encrypt, encrypt_with_passphrase, inspect};
pub use keys::{Identity, IdentityFile, LockedIdentity, PublicKey};
pub use sign::Signature;
