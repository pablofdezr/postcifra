//! Every file is read by a second decryptor, written from `docs/FORMAT.md` with other people's
//! code: RustCrypto and dalek instead of AWS-LC. If the two ever disagree, one of them does not
//! follow the standards or the document.

use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::Mac;
use ml_dsa::{MlDsa87, signature::Verifier};
use ml_kem::kem::Decapsulate;
use postcifra::*;
use sha2::{Digest, Sha512};
use sha3::{Sha3_256, Sha3_512};

const CHEAP: Argon2Cost = Argon2Cost {
    memory_kib: 64,
    passes: 2,
    lanes: 2,
};

/// The inside of `-----BEGIN…`, decoded.
fn unarmor(text: &str) -> Vec<u8> {
    use base64ct::{Base64, Encoding};
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    Base64::decode_vec(&body).unwrap()
}

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha512::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().to_vec()
}

fn kdf(salt: &[u8], ikm: &[u8], info: &[u8], n: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .unwrap();
    out
}

fn aead_open(suite: u8, key: &[u8], nonce: &[u8; 12], data: &[u8]) -> Option<Vec<u8>> {
    match suite {
        1 => Aes256Gcm::new_from_slice(key)
            .unwrap()
            .decrypt(&(*nonce).into(), data)
            .ok(),
        2 => ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .decrypt(&(*nonce).into(), data)
            .ok(),
        _ => unreachable!(),
    }
}

fn unwrap_key(suite: u8, ikm: &[u8], context: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    let info = |label: &[u8]| [label, context].concat();
    if kdf(b"postcifra/v1/wrap", ikm, &info(b"commit"), 32) != wrapped[..32] {
        return None;
    }
    let key = kdf(b"postcifra/v1/wrap", ikm, &info(b"key"), 32);
    Some(aead_open(suite, &key, &[0; 12], &wrapped[32..]).expect("committed but not authentic"))
}

/// Opens the header after the file key is known, and then the body.
fn open_body(file: &[u8], header_len: usize, file_key: &[u8]) -> Vec<u8> {
    let (header, rest) = file.split_at(header_len);
    let (mac, body) = rest.split_at(64);
    let salt = &header[header_len - 32..];
    let mac_key = kdf(salt, file_key, b"postcifra/v1/header", 64);
    let mut h = <hmac::Hmac<Sha512> as hmac::KeyInit>::new_from_slice(&mac_key).unwrap();
    h.update(header);
    h.verify_slice(mac).unwrap();

    let key = kdf(salt, file_key, b"postcifra/v1/body", 32);
    let chunks: Vec<_> = body.chunks(65536 + 16).collect();
    let mut out = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&(i as u64).to_be_bytes());
        nonce[11] = u8::from(i + 1 == chunks.len());
        out.extend(aead_open(file[8], &key, &nonce, chunk).unwrap());
    }
    out
}

struct Reference {
    x: x25519_dalek::StaticSecret,
    dk: ml_kem::ml_kem_1024::DecapsulationKey,
    ek: Vec<u8>,
    public: Vec<u8>,
}

impl Reference {
    fn load(id: &Identity) -> Self {
        let raw = unarmor(&id.to_unprotected_text());
        assert_eq!(raw[..2], [1, 0]);
        let x: [u8; 32] = raw[2..34].try_into().unwrap();
        let dk = &raw[34..34 + 3168];
        #[allow(deprecated)]
        let key =
            ml_kem::ml_kem_1024::DecapsulationKey::from_expanded(&dk.try_into().unwrap()).unwrap();
        Self {
            x: x.into(),
            dk: key,
            ek: dk[1536..1536 + 1568].to_vec(),
            public: unarmor(&id.public().to_text()),
        }
    }

    fn open(&self, file: &[u8]) -> Option<Vec<u8>> {
        assert_eq!(&file[..8], b"POSTCIF\x01");
        let suite = file[8];
        let count = usize::from(u16::from_be_bytes([file[9], file[10]]));
        const STANZA: usize = 1 + 1568 + 32 + 80;
        let key = file[11..].chunks(STANZA).take(count).find_map(|s| {
            assert_eq!(s[0], 1);
            let (ct, epk, wrapped) = (&s[1..1569], &s[1569..1601], &s[1601..]);
            let pq = self.dk.decapsulate(&ct.try_into().unwrap());
            let epk_key = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(epk).unwrap());
            let x = self.x.diffie_hellman(&epk_key);
            let my_x = x25519_dalek::PublicKey::from(&self.x);
            let context = hash(&[
                b"postcifra/v1/hybrid/x25519+ml-kem-1024",
                &[suite],
                ct,
                epk,
                &self.ek,
                my_x.as_bytes(),
            ]);
            unwrap_key(suite, &[&pq[..], x.as_bytes()].concat(), &context, wrapped)
        })?;
        Some(open_body(file, 11 + count * STANZA + 32, &key))
    }
}

#[test]
fn another_implementation_opens_files_for_a_key() {
    let (a, b, c) = (
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
    );
    for suite in [Suite::Aes256Gcm, Suite::ChaCha20Poly1305] {
        for n in [0usize, 5, 65536, 65537, 200_000] {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let mut file = Vec::new();
            encrypt(&data[..], &mut file, &[a.public(), b.public()], suite).unwrap();
            assert_eq!(Reference::load(&a).open(&file).unwrap(), data);
            assert_eq!(Reference::load(&b).open(&file).unwrap(), data);
            assert!(Reference::load(&c).open(&file).is_none());
        }
    }
}

#[test]
fn another_implementation_opens_files_with_a_passphrase() {
    let mut file = Vec::new();
    encrypt_with_passphrase(&b"hola"[..], &mut file, b"clave", CHEAP, Suite::default()).unwrap();
    let (salt, cost, wrapped) = (&file[12..28], &file[28..40], &file[40..120]);
    assert_eq!(cost, [0, 0, 0, 64, 0, 0, 0, 2, 0, 0, 0, 2]);
    let mut ikm = [0; 64];
    argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(64, 2, 2, Some(64)).unwrap(),
    )
    .hash_password_into(b"clave", salt, &mut ikm)
    .unwrap();
    let context = hash(&[b"postcifra/v1/passphrase", &[1], salt, cost]);
    let key = unwrap_key(1, &ikm, &context, wrapped).unwrap();
    assert_eq!(open_body(&file, 120 + 32, &key), b"hola");
}

#[test]
fn another_implementation_checks_signatures_and_fingerprints() {
    let id = Identity::generate().unwrap();
    let public = Reference::load(&id).public;
    assert_eq!(public.len(), 1 + 32 + 1568 + 32 + 2592 + 32);
    let mut h = Sha3_256::new();
    h.update(b"postcifra/v1/fingerprint");
    h.update(&public[1..4225]);
    let fingerprint = h.finalize();
    assert_eq!(fingerprint[..], id.public().fingerprint());
    assert_eq!(fingerprint[..], public[4225..]);

    let sig = unarmor(&id.sign(&b"hola"[..]).unwrap().to_text());
    let msg = [
        &b"postcifra/v1/signature"[..],
        &fingerprint,
        &Sha3_512::digest(b"hola"),
    ]
    .concat();
    let ed: [u8; 32] = public[1601..1633].try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&ed)
        .unwrap()
        .verify_strict(
            &msg,
            &ed25519_dalek::Signature::from_slice(&sig[1..65]).unwrap(),
        )
        .unwrap();
    let dsa = ml_dsa::VerifyingKey::<MlDsa87>::decode(&public[1633..4225].try_into().unwrap());
    dsa.verify(&msg, &ml_dsa::Signature::try_from(&sig[65..]).unwrap())
        .unwrap();
}
