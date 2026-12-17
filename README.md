<p align="center">
  <a href="https://postcifra.pablofr.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="web/static/logo-dark.svg">
      <img src="web/static/logo.svg" width="420" alt="postcifra">
    </picture>
  </a>
</p>

<p align="center">
  Encrypts and signs files so that they stay protected once quantum computers exist.
</p>

<p align="center">
  <a href="https://github.com/pablofdezr/postcifra/actions/workflows/ci.yml"><img src="https://github.com/pablofdezr/postcifra/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://postcifra.pablofr.com"><b>Try it in your browser</b></a>
</p>

```console
$ postcifra keygen ana --no-passphrase
Secret, do not share it:  ana.identity
Public, hand it out:      ana.pub
Fingerprint:              8b79 2584 350c 4c3b 31c4 cd40 bf1f cd20 acf6 c44b 50d4 544f efab e482 5143 1265

$ postcifra encrypt plan.pdf -t ana.pub
$ postcifra decrypt plan.pdf.postcifra -i ana.identity -o plan-copy.pdf
```

> [!WARNING]
> **It has not been audited.** The algorithms are standards and come from established libraries, but
> the way they are combined is mine and nobody independent has reviewed it. If what you protect
> matters, [age](https://age-encryption.org) has been in use for years.

## Why two locks

The key of every file is locked with X25519 and with ML-KEM-1024, and opening it takes breaking
both. Each one covers the weak spot of the other:

| If this happens | X25519 alone | ML-KEM-1024 alone | Both |
|---|---|---|---|
| A large quantum computer is built | Broken | Safe | **Safe** |
| Someone finds a flaw in ML-KEM or in its code | Safe | Broken | **Safe** |

X25519 has been under attack by researchers since 2006, but a quantum computer would break it.
ML-KEM is designed to resist one, but it became a standard in 2024 and its mathematics has had less
time to be tested. The second lock costs 32 bytes per recipient.

Signatures work the same way: Ed25519 and ML-DSA-87 have to be valid at once.

## Install

You need Rust 1.90 or later, CMake and a C compiler.

```sh
cargo install --git https://github.com/pablofdezr/postcifra postcifra
```

## Examples

### Send a file to someone

Ana creates her keys once and hands out `ana.pub`. `ana.identity` never leaves her computer.

```sh
postcifra keygen ana
postcifra encrypt plan.pdf -t ana.pub                # writes plan.pdf.postcifra
postcifra decrypt plan.pdf.postcifra -i ana.identity
```

### Send it to several people

Any of them can open it on their own, and the file does not say who they are.

```sh
postcifra encrypt plan.pdf -t ana.pub -t luis.pub -t marta.pub
```

### Use a passphrase

```sh
postcifra encrypt plan.pdf -p
postcifra decrypt plan.pdf.postcifra
```

### Encrypt a folder

`-` is standard input or output, so it works with any other program.

```sh
tar cz photos | postcifra encrypt - -t ana.pub -o photos.tgz.postcifra
postcifra decrypt photos.tgz.postcifra -i ana.identity -o - | tar xz
```

### Prove that a file is yours

```console
$ postcifra sign plan.pdf -i ana.identity
$ postcifra verify plan.pdf -k ana.pub
Valid signature, made by the key with fingerprint
8b79 2584 350c 4c3b 31c4 cd40 bf1f cd20 acf6 c44b 50d4 544f efab e482 5143 1265
```

Before trusting a public key that reached you over the internet, compare its fingerprint by phone or
in person: `postcifra fingerprint ana.pub`.

> [!IMPORTANT]
> If you lose the identity or the passphrase, nobody can recover the files. Keep a copy.

### From Rust

```rust
use postcifra::{Identity, Suite, Unlock, decrypt, encrypt};

let ana = Identity::generate()?;

let mut sealed = Vec::new();
encrypt(&b"Meet me at nine"[..], &mut sealed, &[ana.public()], Suite::default())?;

let mut opened = Vec::new();
decrypt(&sealed[..], &mut opened, Unlock::Identity(&ana))?;
```

### Over HTTP

The demo site has an API to play with. It stores nothing, but your keys and your text travel to a
server: use it to try things out, not for real secrets.

```sh
API=https://postcifra.pablofr.com/api

curl -s $API/keys > keys.json

jq '{text: "Meet me at nine", to: [.public]}' keys.json |
  curl -s $API/encrypt --json @- > sealed.json

jq -n --slurpfile k keys.json --slurpfile s sealed.json \
  '{file: $s[0].file, identity: $k[0].identity}' |
  curl -s $API/decrypt --json @-
```

## What it is made of

| For | Algorithm | Library |
|---|---|---|
| Agreeing on the key | X25519 + ML-KEM-1024 | AWS-LC |
| Mixing the two secrets | HKDF-SHA-512 | AWS-LC |
| Encrypting the contents | AES-256-GCM or ChaCha20-Poly1305 | AWS-LC |
| Signing | Ed25519 + ML-DSA-87 | AWS-LC |
| Passphrases | Argon2id, 256 MiB | RustCrypto |

The format byte by byte, and what it does not protect: [docs/FORMAT.md](docs/FORMAT.md).

## Tests

```sh
cargo test --release --workspace
```

- **Another implementation** (RustCrypto and dalek) opens the files and checks the signatures.
- **Tampering:** flipped bits, cuts, and chunks moved or repeated.
- **Frozen files** of version 1, so that the files of today can always be opened.

## The site

`web/` is the page and the API of postcifra.pablofr.com. It does not store or log what it receives.

```sh
cargo run --release -p postcifra-web     # http://localhost:3000
```

## License

MIT or Apache-2.0, at your choice.
