//! Behaviour: what goes in comes out, and anything modified is rejected.

use postcifra::*;

const CHEAP: Argon2Cost = Argon2Cost {
    memory_kib: 64,
    passes: 1,
    lanes: 1,
};
const CHUNK: usize = 64 * 1024;
const STANZA: usize = 1 + 1568 + 32 + 80;

fn seal(data: &[u8], to: &[&PublicKey], suite: Suite) -> Vec<u8> {
    let mut out = Vec::new();
    encrypt(data, &mut out, to, suite).unwrap();
    out
}

fn open(data: &[u8], id: &Identity) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    decrypt(data, &mut out, Unlock::Identity(id)).map(|()| out)
}

fn sample(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn every_size_around_a_chunk_boundary_comes_back() {
    let id = Identity::generate().unwrap();
    for suite in [Suite::Aes256Gcm, Suite::ChaCha20Poly1305] {
        for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7] {
            let data = sample(n);
            assert_eq!(
                open(&seal(&data, &[id.public()], suite), &id).unwrap(),
                data
            );
        }
    }
}

/// Network and pipes deliver in pieces of any size.
#[test]
fn a_reader_that_gives_one_byte_at_a_time_works() {
    struct Drip<'a>(&'a [u8]);
    impl std::io::Read for Drip<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(1).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    let id = Identity::generate().unwrap();
    let data = sample(CHUNK + 5);
    let mut sealed = Vec::new();
    encrypt(Drip(&data), &mut sealed, &[id.public()], Suite::default()).unwrap();
    let mut out = Vec::new();
    decrypt(Drip(&sealed), &mut out, Unlock::Identity(&id)).unwrap();
    assert_eq!(out, data);
}

#[test]
fn each_recipient_opens_it_and_nobody_else() {
    let (a, b, c) = (
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
        Identity::generate().unwrap(),
    );
    let sealed = seal(b"hola", &[a.public(), b.public()], Suite::default());
    assert_eq!(open(&sealed, &a).unwrap(), b"hola");
    assert_eq!(open(&sealed, &b).unwrap(), b"hola");
    assert!(matches!(open(&sealed, &c), Err(Error::WrongKey)));
    assert!(encrypt(&b""[..], Vec::new(), &[], Suite::default()).is_err());
}

#[test]
fn the_same_file_never_encrypts_to_the_same_bytes() {
    let id = Identity::generate().unwrap();
    let (x, y) = (
        seal(b"hola", &[id.public()], Suite::default()),
        seal(b"hola", &[id.public()], Suite::default()),
    );
    let equal = x[11..].iter().zip(&y[11..]).filter(|(a, b)| a == b).count();
    assert!(equal < x.len() / 50, "{equal} equal bytes of {}", x.len());
}

#[test]
fn flipping_any_bit_of_a_small_file_is_detected() {
    let id = Identity::generate().unwrap();
    for suite in [Suite::Aes256Gcm, Suite::ChaCha20Poly1305] {
        let good = seal(b"transfer 10 euros", &[id.public()], suite);
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1 << (i % 8);
            assert!(open(&bad, &id).is_err(), "byte {i} of {}", good.len());
        }
    }
}

#[test]
fn cutting_a_file_anywhere_is_detected() {
    let id = Identity::generate().unwrap();
    let small = seal(b"hola", &[id.public()], Suite::default());
    for n in 0..small.len() {
        assert!(open(&small[..n], &id).is_err(), "cut at {n}");
    }
    // Exactly at the end of a chunk, which is where a careless format would not notice.
    let big = seal(&sample(3 * CHUNK), &[id.public()], Suite::default());
    let body = big.len() - 3 * (CHUNK + 16);
    for k in 0..3 {
        assert!(open(&big[..body + k * (CHUNK + 16)], &id).is_err());
    }
}

#[test]
fn chunks_cannot_be_swapped_repeated_or_added() {
    let id = Identity::generate().unwrap();
    let good = seal(&sample(4 * CHUNK), &[id.public()], Suite::default());
    let c = CHUNK + 16;
    let start = good.len() - 4 * c;
    let part = |i: usize| &good[start + i * c..start + (i + 1) * c];
    let head = &good[..start];
    let build = |order: &[usize]| {
        let mut v = head.to_vec();
        order.iter().for_each(|&i| v.extend_from_slice(part(i)));
        v
    };
    assert!(open(&build(&[0, 1, 2, 3]), &id).is_ok());
    for order in [
        &[1, 0, 2, 3][..],
        &[0, 1, 1, 2, 3],
        &[0, 2, 3],
        &[0, 1, 2, 3, 3],
    ] {
        assert!(open(&build(order), &id).is_err(), "{order:?}");
    }
    let mut extra = good.clone();
    extra.push(0);
    assert!(open(&extra, &id).is_err());
}

/// The body of one file under the header of another, and a recipient removed or added.
#[test]
fn parts_of_two_files_cannot_be_combined() {
    let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let x = seal(b"hola", &[a.public()], Suite::default());
    let y = seal(b"chao", &[a.public()], Suite::default());
    let body = x.len() - 20;
    assert!(open(&[&x[..body], &y[body..]].concat(), &a).is_err());

    let two = seal(b"hola", &[a.public(), b.public()], Suite::default());
    let mut without_b = two.clone();
    without_b[10] = 1;
    without_b.drain(11 + STANZA..11 + 2 * STANZA);
    assert!(matches!(open(&without_b, &a), Err(Error::Tampered)));
}

#[test]
fn passphrases() {
    let mut sealed = Vec::new();
    encrypt_with_passphrase(
        &b"hola"[..],
        &mut sealed,
        b"ni\xc3\xb1o",
        CHEAP,
        Suite::default(),
    )
    .unwrap();
    let open = |p: &[u8], data: &[u8]| {
        let mut out = Vec::new();
        decrypt(data, &mut out, Unlock::Passphrase(p)).map(|()| out)
    };
    assert_eq!(open(b"ni\xc3\xb1o", &sealed).unwrap(), b"hola");
    assert!(matches!(open(b"nino", &sealed), Err(Error::WrongKey)));

    let id = Identity::generate().unwrap();
    assert!(matches!(
        decrypt(&sealed[..], Vec::new(), Unlock::Identity(&id)),
        Err(Error::WrongUnlock(_))
    ));
    let for_key = seal(b"hola", &[id.public()], Suite::default());
    assert!(matches!(open(b"x", &for_key), Err(Error::WrongUnlock(_))));
    assert!(encrypt_with_passphrase(&b""[..], Vec::new(), b"", CHEAP, Suite::default()).is_err());
    assert_eq!(inspect(&sealed[..]).unwrap().lock, Lock::Passphrase(CHEAP));

    // A hostile file asking for 4 TiB of memory is turned away before anything is reserved.
    sealed[12 + 16..12 + 20].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(open(b"x", &sealed), Err(Error::Malformed(_))));
}

#[test]
fn identities_and_public_keys_survive_being_text() {
    let id = Identity::generate().unwrap();
    let sealed = seal(b"hola", &[id.public()], Suite::default());

    let public = PublicKey::from_text(&id.public().to_text().replace('\n', "\r\n")).unwrap();
    assert_eq!(&public, id.public());

    let plain = IdentityFile::from_text(&id.to_unprotected_text()).unwrap();
    let plain = plain.unlock(|| -> Result<&[u8], _> { panic!("there is no passphrase") });
    assert_eq!(open(&sealed, &plain.unwrap()).unwrap(), b"hola");

    let locked = id.to_locked_text(b"clave", CHEAP).unwrap();
    let unlock = |p: &'static [u8]| IdentityFile::from_text(&locked).unwrap().unlock(|| Ok(p));
    assert_eq!(open(&sealed, &unlock(b"clave").unwrap()).unwrap(), b"hola");
    assert!(matches!(unlock(b"otra"), Err(Error::WrongKey)));
    assert!(id.to_locked_text(b"", CHEAP).is_err());

    assert!(PublicKey::from_text(&locked).is_err());
    assert!(IdentityFile::from_text(&id.public().to_text()).is_err());
}

/// A public key with a typo must be refused: anything encrypted to it would be lost.
#[test]
fn a_damaged_public_key_is_refused() {
    let text = Identity::generate().unwrap().public().to_text();
    let body = text.find('\n').unwrap() + 1;
    let end = text.rfind("-----END").unwrap() - 4;
    for i in (body..end).step_by(97) {
        let mut bad = text.clone().into_bytes();
        if bad[i] == b'\n' {
            continue;
        }
        bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
        let bad = String::from_utf8(bad).unwrap();
        assert!(PublicKey::from_text(&bad).is_err(), "character {i}");
    }
}

#[test]
fn signatures() {
    let (a, b) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let sig = a.sign(&b"hola"[..]).unwrap();
    let sig = Signature::from_text(&sig.to_text()).unwrap();
    sig.verify(a.public(), &b"hola"[..]).unwrap();
    assert!(matches!(
        sig.verify(a.public(), &b"Hola"[..]),
        Err(Error::BadSignature)
    ));
    assert!(sig.verify(b.public(), &b"hola"[..]).is_err());
}

/// Random bytes after a valid beginning, to look for panics in the parser.
#[test]
fn garbage_never_panics() {
    let id = Identity::generate().unwrap();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..3000 {
        let mut data = b"POSTCIF\x01".to_vec();
        data.extend([
            (next() % 4) as u8,
            0,
            (next() % 4) as u8,
            (next() % 4) as u8,
        ]);
        data.extend((0..next() % 4000).map(|_| next() as u8));
        assert!(open(&data, &id).is_err());
        let _ = inspect(&data[..]);
    }
}
