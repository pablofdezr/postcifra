//! The `postcifra` command.

use clap::{Parser, Subcommand, ValueEnum};
use postcifra::{
    Argon2Cost, Error, Identity, IdentityFile, Lock, PublicKey, Signature, Suite, Unlock, decrypt,
    encrypt, encrypt_with_passphrase, inspect,
};
use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

const EXTENSION: &str = "postcifra";
/// Keys and signatures are a few KiB: anything larger is the wrong file.
const MAX_TEXT: u64 = 64 * 1024;

/// Hybrid post-quantum file encryption and signing.
///
/// X25519 + ML-KEM-1024 to encrypt, Ed25519 + ML-DSA-87 to sign. Use `-` for standard input or
/// output. The format has not been audited.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Read the passphrase from the first line of this file instead of asking for it.
    #[arg(long, global = true, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
    /// Overwrite the output if it exists.
    #[arg(long, short, global = true)]
    force: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Create your keys: NAME.identity (secret) and NAME.pub (to hand out).
    Keygen {
        /// Path and name of the files, without extension.
        name: PathBuf,
        /// Store the identity without a passphrase.
        #[arg(long, conflicts_with = "passphrase_file")]
        no_passphrase: bool,
    },
    /// Encrypt a file for one or more public keys, or with a passphrase.
    Encrypt {
        input: PathBuf,
        /// Public key of a recipient. Can be repeated.
        #[arg(
            long = "to",
            short = 't',
            value_name = "PUB",
            required_unless_present = "passphrase"
        )]
        to: Vec<PathBuf>,
        /// Use a passphrase instead of public keys.
        #[arg(long, short, conflicts_with = "to")]
        passphrase: bool,
        /// Defaults to INPUT.postcifra.
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = Cipher::Aes)]
        cipher: Cipher,
    },
    /// Decrypt a file.
    Decrypt {
        input: PathBuf,
        /// Your identity. Not needed if the file was encrypted with a passphrase.
        #[arg(long, short)]
        identity: Option<PathBuf>,
        /// Defaults to INPUT without .postcifra.
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Sign a file. The signature goes to a separate file.
    Sign {
        input: PathBuf,
        #[arg(long, short)]
        identity: PathBuf,
        /// Defaults to INPUT.sig.
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Check who signed a file and that it has not changed.
    Verify {
        input: PathBuf,
        /// Public key of the signer.
        #[arg(long, short, value_name = "PUB")]
        key: PathBuf,
        /// Defaults to INPUT.sig.
        #[arg(long, short)]
        signature: Option<PathBuf>,
    },
    /// Show the fingerprint of a public key, to compare it by phone or in person.
    Fingerprint { key: PathBuf },
    /// Show how a file is encrypted, without opening it.
    Inspect { input: PathBuf },
}

#[derive(Clone, Copy, ValueEnum)]
enum Cipher {
    Aes,
    Chacha,
}

impl From<Cipher> for Suite {
    fn from(c: Cipher) -> Self {
        match c {
            Cipher::Aes => Self::Aes256Gcm,
            Cipher::Chacha => Self::ChaCha20Poly1305,
        }
    }
}

struct Failure(String);

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self(e.to_string())
    }
}

type Outcome<T = ()> = Result<T, Failure>;

/// Names the file in the message: "No such file" alone does not help anyone.
fn at<T, E: std::fmt::Display>(path: &Path, r: Result<T, E>) -> Outcome<T> {
    r.map_err(|e| Failure(format!("{}: {e}", path.display())))
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(message)) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Outcome {
    let secrets = Passphrases {
        file: cli.passphrase_file,
    };
    let force = cli.force;
    match cli.command {
        Command::Keygen {
            name,
            no_passphrase,
        } => keygen(&name, no_passphrase, &secrets, force),
        Command::Encrypt {
            input,
            to,
            passphrase,
            output,
            cipher,
        } => {
            let output = output.unwrap_or_else(|| with_suffix(&input, EXTENSION));
            let keys = to
                .iter()
                .map(|p| public_key(p))
                .collect::<Outcome<Vec<_>>>()?;
            let secret = passphrase.then(|| secrets.new_one()).transpose()?;
            let from = open(&input)?;
            save(&output, force, |out| match &secret {
                Some(p) => encrypt_with_passphrase(
                    from,
                    out,
                    p.as_bytes(),
                    Argon2Cost::default(),
                    cipher.into(),
                ),
                None => encrypt(from, out, &keys.iter().collect::<Vec<_>>(), cipher.into()),
            })
        }
        Command::Decrypt {
            input,
            identity,
            output,
        } => {
            let output = match output {
                Some(o) => o,
                None if is_std(&input) => input.clone(),
                None if input.extension().is_some_and(|e| e == EXTENSION) => {
                    input.with_extension("")
                }
                None => return Err(Failure("say where to write it with --output".into())),
            };
            let id = identity.map(|p| load_identity(&p, &secrets)).transpose()?;
            let secret = match id {
                Some(_) => None,
                None if is_std(&input) && secrets.file.is_none() => {
                    return Err(Failure(
                        "an --identity or a --passphrase-file is needed".into(),
                    ));
                }
                None => {
                    // Looked at first, so as not to ask for a passphrase that will not help.
                    if !is_std(&input)
                        && let Lock::Recipients(_) = at(&input, inspect(open(&input)?))?.lock
                    {
                        return Err(Failure(
                            "this file was encrypted for someone's key: use --identity".into(),
                        ));
                    }
                    Some(secrets.ask("Passphrase: ")?)
                }
            };
            let unlock = match (&id, &secret) {
                (Some(id), _) => Unlock::Identity(id),
                (None, Some(p)) => Unlock::Passphrase(p.as_bytes()),
                (None, None) => return Err(Failure("nothing to open the file with".into())),
            };
            let from = open(&input)?;
            save(&output, force, |out| decrypt(from, out, unlock))
        }
        Command::Sign {
            input,
            identity,
            output,
        } => {
            let output = output.unwrap_or_else(|| with_suffix(&input, "sig"));
            let id = load_identity(&identity, &secrets)?;
            let text = at(&input, id.sign(open(&input)?))?.to_text();
            save(&output, force, |out| Ok(out.write_all(text.as_bytes())?))
        }
        Command::Verify {
            input,
            key,
            signature,
        } => {
            let path = signature.unwrap_or_else(|| with_suffix(&input, "sig"));
            let signature = at(&path, Signature::from_text(&text(&path)?))?;
            let key = public_key(&key)?;
            at(&input, signature.verify(&key, open(&input)?))?;
            println!("Valid signature, made by the key with fingerprint");
            println!("{}", key.fingerprint_text());
            Ok(())
        }
        Command::Fingerprint { key } => {
            println!("{}", public_key(&key)?.fingerprint_text());
            Ok(())
        }
        Command::Inspect { input } => {
            let info = at(&input, inspect(open(&input)?))?;
            println!("Contents:  {}", info.suite);
            match info.lock {
                Lock::Recipients(n) => {
                    println!("Opens with: the identity of any of its {n} recipient(s)");
                    println!("Key wrap:  X25519 + ML-KEM-1024");
                }
                Lock::Passphrase(c) => println!(
                    "Opens with: a passphrase (Argon2id, {} MiB, {} passes, {} lanes)",
                    c.memory_kib / 1024,
                    c.passes,
                    c.lanes
                ),
            }
            Ok(())
        }
    }
}

fn keygen(name: &Path, no_passphrase: bool, secrets: &Passphrases, force: bool) -> Outcome {
    let (secret_path, public_path) = (with_suffix(name, "identity"), with_suffix(name, "pub"));
    // Losing an identity is losing everything encrypted to it: --force does not apply here.
    for path in [&secret_path, &public_path] {
        if path.exists() {
            return Err(Failure(format!(
                "{} already exists; delete it yourself if you are sure",
                path.display()
            )));
        }
    }
    let id = Identity::generate()?;
    let text = if no_passphrase {
        id.to_unprotected_text()
    } else {
        id.to_locked_text(secrets.new_one()?.as_bytes(), Argon2Cost::default())?
    };
    save(&secret_path, force, |out| {
        Ok(out.write_all(text.as_bytes())?)
    })?;
    let public = id.public().to_text();
    save(&public_path, force, |out| {
        Ok(out.write_all(public.as_bytes())?)
    })?;
    println!("Secret, do not share it:  {}", secret_path.display());
    println!("Public, hand it out:      {}", public_path.display());
    println!(
        "Fingerprint:              {}",
        id.public().fingerprint_text()
    );
    Ok(())
}

struct Passphrases {
    file: Option<PathBuf>,
}

impl Passphrases {
    fn ask(&self, prompt: &str) -> Outcome<Zeroizing<String>> {
        match &self.file {
            Some(path) => {
                let all = text(path)?;
                Ok(Zeroizing::new(
                    all.lines().next().unwrap_or_default().to_owned(),
                ))
            }
            None => rpassword::prompt_password(prompt)
                .map(Zeroizing::new)
                .map_err(|e| Failure(format!("cannot ask for the passphrase: {e}"))),
        }
    }

    /// Asked twice: a typo here would lock the file for good.
    fn new_one(&self) -> Outcome<Zeroizing<String>> {
        let first = self.ask("New passphrase: ")?;
        if first.is_empty() {
            return Err(Failure("the passphrase is empty".into()));
        }
        if self.file.is_none() && self.ask("Repeat it: ")? != first {
            return Err(Failure("the passphrases are different".into()));
        }
        Ok(first)
    }
}

fn load_identity(path: &Path, secrets: &Passphrases) -> Outcome<Identity> {
    let file = at(path, IdentityFile::from_text(&text(path)?))?;
    match file {
        IdentityFile::Open(id) => Ok(*id),
        IdentityFile::Locked(_) => {
            let p = secrets.ask(&format!("Passphrase of {}: ", path.display()))?;
            at(path, file.unlock(|| Ok(p.as_bytes())))
        }
    }
}

fn public_key(path: &Path) -> Outcome<PublicKey> {
    at(path, PublicKey::from_text(&text(path)?))
}

fn text(path: &Path) -> Outcome<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::new());
    at(path, open(path)?.take(MAX_TEXT).read_to_string(&mut out))?;
    Ok(out)
}

fn is_std(path: &Path) -> bool {
    path.as_os_str() == "-"
}

fn open(path: &Path) -> Outcome<Box<dyn Read>> {
    if is_std(path) {
        return Ok(Box::new(io::stdin().lock()));
    }
    Ok(Box::new(BufReader::new(at(path, File::open(path))?)))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    if is_std(path) {
        return path.to_owned();
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    name.into()
}

/// Writes to a temporary file next to the destination and renames it at the end. If anything
/// fails, nothing is left behind: half a decrypted file must never look like a good one.
fn save(
    path: &Path,
    force: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<(), Error>,
) -> Outcome {
    if is_std(path) {
        let out = io::stdout();
        if out.is_terminal() && !force {
            return Err(Failure(
                "refusing to write to the terminal; use --output, a pipe or --force".into(),
            ));
        }
        return Ok(write(&mut out.lock())?);
    }
    if path.exists() && !force {
        return Err(Failure(format!(
            "{} already exists; use --force to overwrite it",
            path.display()
        )));
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // Created with mode 0600, and it stays that way: identities and decrypted files are private.
    let mut tmp = at(path, tempfile::NamedTempFile::new_in(dir))?;
    {
        let mut out = BufWriter::new(tmp.as_file_mut());
        write(&mut out)?;
        at(path, out.flush())?;
    }
    at(path, tmp.as_file().sync_all())?;
    if force {
        at(path, tmp.persist(path))?;
    } else {
        at(path, tmp.persist_noclobber(path))?;
    }
    // What is meant to be handed out should not need a chmod first.
    #[cfg(unix)]
    if path.extension().is_some_and(|e| e == "pub" || e == "sig") {
        use std::os::unix::fs::PermissionsExt;
        at(
            path,
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)),
        )?;
    }
    Ok(())
}
