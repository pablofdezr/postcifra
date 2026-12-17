//! Files written by version 0.1.0. If one of these fails, the format has changed and whoever
//! encrypted something before can no longer open it: the version number must go up instead.
//! The identity is a test one, public in this repository.

use postcifra::*;

const IDENTITY: &str = include_str!("vectors/v1.identity");
const PUBLIC: &str = include_str!("vectors/v1.pub");
const TEXT: &[u8] = include_bytes!("vectors/v1.txt");

fn open(file: &[u8], unlock: Unlock) -> Vec<u8> {
    let mut out = Vec::new();
    decrypt(file, &mut out, unlock).unwrap();
    out
}

#[test]
fn files_from_version_1_still_open() {
    let id = IdentityFile::from_text(IDENTITY).unwrap();
    let id = id.unlock(|| Ok(b"")).unwrap();
    assert_eq!(id.public(), &PublicKey::from_text(PUBLIC).unwrap());
    for file in [
        &include_bytes!("vectors/v1.aes.postcifra")[..],
        include_bytes!("vectors/v1.chacha.postcifra"),
    ] {
        assert_eq!(open(file, Unlock::Identity(&id)), TEXT);
    }
    let file = include_bytes!("vectors/v1.passphrase.postcifra");
    assert_eq!(open(file, Unlock::Passphrase(b"postcifra")), TEXT);

    let locked = IdentityFile::from_text(include_str!("vectors/v1.locked.identity")).unwrap();
    locked.unlock(|| Ok(b"postcifra")).unwrap();

    Signature::from_text(include_str!("vectors/v1.txt.sig"))
        .unwrap()
        .verify(id.public(), TEXT)
        .unwrap();
}
