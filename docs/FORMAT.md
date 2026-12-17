# The postcifra format, version 1

Everything needed to write another compatible program. `tests/interop.rs` is exactly that: a
decryptor written from this document with other libraries.

Numbers are big-endian. `‖` joins bytes. Labels are ASCII, without a terminator.

| Name | Meaning |
|---|---|
| `HKDF(salt, ikm, info, n)` | HKDF-SHA-512, `n` bytes |
| `AEAD` | AES-256-GCM (suite 1) or ChaCha20-Poly1305 (suite 2), 16-byte tag, no associated data |

## Encrypted file

| Bytes | Field |
|---|---|
| 7 | `POSTCIF` |
| 1 | Version: 1 |
| 1 | Suite: 1 or 2 |
| 2 | Number of recipients, 1 to 1024 |
| … | One block per recipient |
| 32 | Salt, random |
| 64 | Header seal |
| … | Contents |

### Block for a key (type 1, 1681 bytes)

| Bytes | Field |
|---|---|
| 1 | 1 |
| 1568 | `ct`: ML-KEM-1024 ciphertext (FIPS 203) |
| 32 | `epk`: single-use X25519 public key |
| 80 | File key, wrapped |

```
ikm     = ML-KEM secret ‖ X25519 secret
context = SHA-512("postcifra/v1/hybrid/x25519+ml-kem-1024" ‖ suite ‖ ct ‖ epk ‖ ek ‖ x)
```

`ek` and `x` are the recipient's ML-KEM and X25519 public keys. An all-zero X25519 secret is
rejected. The block does not say who it is for: whoever opens the file tries them all.

### Block for a passphrase (type 2, 109 bytes)

| Bytes | Field |
|---|---|
| 1 | 2 |
| 16 | `salt`, random |
| 12 | `cost`: memory in KiB, passes and lanes, 4 bytes each |
| 80 | File key, wrapped |

```
ikm     = Argon2id v1.3(passphrase, salt, cost), 64 bytes
context = SHA-512("postcifra/v1/passphrase" ‖ suite ‖ salt ‖ cost)
```

It has to be the only block. Readers reject a cost above 1 GiB, 16 passes or 16 lanes.

### Wrapping a key

```
commitment = HKDF("postcifra/v1/wrap", ikm, "commit" ‖ context, 32)
key        = HKDF("postcifra/v1/wrap", ikm, "key" ‖ context, 32)
wrapped    = commitment ‖ AEAD(key, nonce = 0, secret)
```

The nonce can be fixed because each `ikm` is used only once. The commitment is checked before
decrypting. It is needed because AES-GCM and ChaCha20-Poly1305 allow building a ciphertext that
opens under several keys, and with passphrases that would let an attacker test many at once.

### Header seal and contents

```
seal     = HMAC-SHA-512(HKDF(salt, file key, "postcifra/v1/header", 64), everything before the seal)
body key = HKDF(salt, file key, "postcifra/v1/body", 32)
chunk i  = AEAD(body key, nonce = 000000 ‖ i (8 bytes) ‖ last (1 byte), 64 KiB of contents)
```

Every chunk holds 64 KiB except the last one, which has `last = 1`. An empty chunk is only accepted
when it is the only one. The limit is 2³² chunks (256 TiB).

## Keys and signatures

They are text: base64 in lines of 64 between `-----BEGIN POSTCIFRA …-----` and
`-----END POSTCIFRA …-----`.

**`PUBLIC KEY`**: version (1) ‖ X25519 (32) ‖ ML-KEM-1024 (1568) ‖ Ed25519 (32) ‖ ML-DSA-87 (2592) ‖
fingerprint (32).

**Fingerprint**: SHA3-256("postcifra/v1/fingerprint" ‖ the four keys). A key whose fingerprint does
not match is rejected: encrypting for a damaged key would mean losing the file.

**`IDENTITY`**: version (1) ‖ protection ‖ data. The secret data is X25519 (32) ‖ expanded
ML-KEM-1024 decapsulation key (3168) ‖ Ed25519 seed (32) ‖ ML-DSA-87 seed (32) ‖ fingerprint (32).

- Protection 0: the secret data as it is.
- Protection 1: salt (16) ‖ cost (12) ‖ wrapped data, with `ikm` from Argon2id as above,
  AES-256-GCM and `context = SHA-512("postcifra/v1/identity" ‖ salt ‖ cost)`.

**`SIGNATURE`**: version (1) ‖ Ed25519 (64) ‖ ML-DSA-87 (4627). Both sign

```
"postcifra/v1/signature" ‖ fingerprint of the signer ‖ SHA3-512(file)
```

and both have to be valid. ML-DSA is used with an empty context.

## What it protects and what it does not

| Protects | Against |
|---|---|
| The contents | Anyone without the key, including those who store the file until quantum computers exist |
| Integrity | Modifying, cutting, reordering or mixing files |
| Even if one algorithm fails | X25519 **and** ML-KEM-1024 must be broken, or Ed25519 **and** ML-DSA-87 forged |

It does not cover the following:

- **It does not say who encrypted the file.** Anyone with your public key can write to you. That is
  what signatures are for.
- **It does not hide the size**, the number of recipients or the name of the file.
- **There is no forward secrecy.** Whoever gets your identity opens everything ever sent to you.
- **A recipient can encrypt other contents** with the same file key for the rest of the recipients.
- **An infected computer** sees whatever you see.
