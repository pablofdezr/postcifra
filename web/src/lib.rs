//! The API behind the demo. It calls the same library as the `postcifra` command and keeps
//! nothing: every answer is computed from the request alone, and no message or key is logged.

mod pages;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, rejection::JsonRejection},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64ct::{Base64, Encoding};
use postcifra::{Error, Identity, IdentityFile, PublicKey, Signature, Suite, Unlock};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Longest message, in bytes.
const MAX_TEXT: usize = 32 * 1024;
const MAX_RECIPIENTS: usize = 8;
const MAX_BODY: usize = 160 * 1024;

pub fn app() -> Router {
    let api = Router::new()
        .route("/keys", post(keys).get(keys))
        .route("/encrypt", post(encrypt))
        .route("/decrypt", post(decrypt))
        .route("/sign", post(sign))
        .route("/verify", post(verify))
        .route("/health", get(|| async { "ok" }))
        .fallback(|| async {
            Failure::new(StatusCode::NOT_FOUND, "not_found", "there is nothing here")
        })
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::map_response(|mut r: Response| async {
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }));
    Router::new()
        .nest("/api", api)
        .merge(pages::routes())
        .layer(middleware::from_fn(
            |req: axum::extract::Request, next: Next| async {
                let mut r = next.run(req).await;
                let h = r.headers_mut();
                for (name, value) in [
                    (
                        header::CONTENT_SECURITY_POLICY,
                        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; \
                         img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
                         frame-ancestors 'none'",
                    ),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                    (header::REFERRER_POLICY, "strict-origin-when-cross-origin"),
                ] {
                    h.insert(name, HeaderValue::from_static(value));
                }
                r
            },
        ))
}

/// What the API answers when something fails: a fixed code for programs and a sentence for people.
#[derive(Debug)]
struct Failure {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl Failure {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn bad(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::WrongKey => "wrong_key",
            Error::Tampered => "tampered",
            Error::BadSignature => "bad_signature",
            Error::WrongUnlock(_) => "wrong_unlock",
            Error::NotPostcifra(_) | Error::Malformed(_) => "malformed",
            Error::Unsupported(..) => "unsupported",
            Error::Invalid(_) => "invalid",
            _ => {
                return Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "something failed on the server",
                );
            }
        };
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, code, e.to_string())
    }
}

impl From<JsonRejection> for Failure {
    fn from(e: JsonRejection) -> Self {
        Self::new(e.status(), "bad_request", e.body_text())
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": self.code, "message": self.message });
        (self.status, Json(body)).into_response()
    }
}

type Body<T> = Result<Json<T>, JsonRejection>;
type Answer<T> = Result<Json<T>, Failure>;

fn micros(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn check_text(text: &str) -> Result<(), Failure> {
    if text.len() > MAX_TEXT {
        return Err(Failure::bad("too_long", "the text is longer than 32 KiB"));
    }
    Ok(())
}

/// Only identities without a passphrase: unlocking one costs as much memory as its file asks for,
/// and a public server must not let visitors decide that.
fn identity(text: &str) -> Result<Identity, Failure> {
    match IdentityFile::from_text(text)? {
        IdentityFile::Open(id) => Ok(*id),
        IdentityFile::Locked(_) => Err(Failure::bad(
            "locked_identity",
            "this identity has a passphrase: use it on your own computer, not here",
        )),
    }
}

#[derive(Serialize)]
struct Keys {
    identity: String,
    public: String,
    fingerprint: String,
    micros: u64,
}

async fn keys() -> Answer<Keys> {
    let start = Instant::now();
    let id = Identity::generate()?;
    let micros = micros(start);
    Ok(Json(Keys {
        identity: id.to_unprotected_text().to_string(),
        public: id.public().to_text(),
        fingerprint: id.public().fingerprint_text(),
        micros,
    }))
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Cipher {
    #[default]
    Aes,
    Chacha,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptRequest {
    text: String,
    to: Vec<String>,
    #[serde(default)]
    cipher: Cipher,
}

#[derive(Serialize)]
struct Encrypted {
    file: String,
    bytes: usize,
    parts: Vec<Part>,
    micros: u64,
}

/// A piece of the encrypted file, so that the page can show what each byte is for.
#[derive(Serialize)]
struct Part {
    name: &'static str,
    offset: usize,
    bytes: usize,
}

fn anatomy(total: usize, recipients: usize) -> Vec<Part> {
    let mut sizes = vec![("start", 11)];
    for _ in 0..recipients {
        sizes.extend([
            ("recipient_type", 1),
            ("ml_kem", 1568),
            ("x25519", 32),
            ("wrapped_key", 80),
        ]);
    }
    sizes.extend([("salt", 32), ("header_mac", 64)]);
    let used: usize = sizes.iter().map(|(_, n)| n).sum();
    sizes.push(("contents", total.saturating_sub(used)));
    let mut offset = 0;
    sizes
        .into_iter()
        .map(|(name, bytes)| {
            let part = Part {
                name,
                offset,
                bytes,
            };
            offset += bytes;
            part
        })
        .collect()
}

async fn encrypt(body: Body<EncryptRequest>) -> Answer<Encrypted> {
    let Json(req) = body?;
    check_text(&req.text)?;
    if req.to.is_empty() || req.to.len() > MAX_RECIPIENTS {
        return Err(Failure::bad("recipients", "between 1 and 8 public keys"));
    }
    let keys = req
        .to
        .iter()
        .map(|k| PublicKey::from_text(k))
        .collect::<Result<Vec<_>, _>>()?;
    let suite = match req.cipher {
        Cipher::Aes => Suite::Aes256Gcm,
        Cipher::Chacha => Suite::ChaCha20Poly1305,
    };
    let start = Instant::now();
    let mut file = Vec::new();
    postcifra::encrypt(
        req.text.as_bytes(),
        &mut file,
        &keys.iter().collect::<Vec<_>>(),
        suite,
    )?;
    let micros = micros(start);
    Ok(Json(Encrypted {
        bytes: file.len(),
        parts: anatomy(file.len(), keys.len()),
        file: Base64::encode_string(&file),
        micros,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecryptRequest {
    file: String,
    identity: String,
}

#[derive(Serialize)]
struct Decrypted {
    text: String,
    micros: u64,
}

async fn decrypt(body: Body<DecryptRequest>) -> Answer<Decrypted> {
    let Json(req) = body?;
    let file = Base64::decode_vec(req.file.trim())
        .map_err(|_| Failure::bad("bad_request", "`file` is not valid base64"))?;
    let id = identity(&req.identity)?;
    let start = Instant::now();
    let mut text = Vec::new();
    postcifra::decrypt(&file[..], &mut text, Unlock::Identity(&id))?;
    let micros = micros(start);
    let text = String::from_utf8(text)
        .map_err(|_| Failure::bad("not_text", "it was decrypted, but it is not text"))?;
    Ok(Json(Decrypted { text, micros }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignRequest {
    text: String,
    identity: String,
}

#[derive(Serialize)]
struct Signed {
    signature: String,
    micros: u64,
}

async fn sign(body: Body<SignRequest>) -> Answer<Signed> {
    let Json(req) = body?;
    check_text(&req.text)?;
    let id = identity(&req.identity)?;
    let start = Instant::now();
    let signature = id.sign(req.text.as_bytes())?;
    let micros = micros(start);
    Ok(Json(Signed {
        signature: signature.to_text(),
        micros,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    text: String,
    signature: String,
    public: String,
}

#[derive(Serialize)]
struct Verified {
    valid: bool,
    fingerprint: String,
    micros: u64,
}

async fn verify(body: Body<VerifyRequest>) -> Answer<Verified> {
    let Json(req) = body?;
    check_text(&req.text)?;
    let signature = Signature::from_text(&req.signature)?;
    let key = PublicKey::from_text(&req.public)?;
    let start = Instant::now();
    let valid = match signature.verify(&key, req.text.as_bytes()) {
        Ok(()) => true,
        Err(Error::BadSignature) => false,
        Err(e) => return Err(e.into()),
    };
    Ok(Json(Verified {
        valid,
        fingerprint: key.fingerprint_text(),
        micros: micros(start),
    }))
}
