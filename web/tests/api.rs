//! The API from the outside, the way a visitor uses it.
#![allow(clippy::unwrap_used)]

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn post(path: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::post(format!("/api/{path}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = postcifra_web::app().oneshot(req).await.unwrap();
    assert_eq!(res.headers()["cache-control"], "no-store");
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn encrypt_and_decrypt() {
    let (_, keys) = post("keys", json!({})).await;
    for cipher in ["aes", "chacha"] {
        let text = "Nos vemos a las nueve, ¿vale? 🗼";
        let body = json!({"text": text, "to": [keys["public"]], "cipher": cipher});
        let (status, sealed) = post("encrypt", body).await;
        assert_eq!(status, StatusCode::OK, "{sealed}");

        let file = Base64::decode_vec(sealed["file"].as_str().unwrap()).unwrap();
        let parts = sealed["parts"].as_array().unwrap();
        let sum: u64 = parts.iter().map(|p| p["bytes"].as_u64().unwrap()).sum();
        assert_eq!(sum as usize, file.len());
        assert_eq!(parts.last().unwrap()["bytes"], text.len() + 16);

        let open = |file: &[u8], id: &Value| {
            post(
                "decrypt",
                json!({"file": Base64::encode_string(file), "identity": id}),
            )
        };
        let (_, opened) = open(&file, &keys["identity"]).await;
        assert_eq!(opened["text"], text);

        let (_, other) = post("keys", json!({})).await;
        let (status, e) = open(&file, &other["identity"]).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(e["error"], "wrong_key");

        // What the page invites people to do: change a bit of each piece.
        for part in parts {
            let mut bad = file.clone();
            bad[part["offset"].as_u64().unwrap() as usize] ^= 1;
            let (status, e) = open(&bad, &keys["identity"]).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{part}");
            assert!(e["text"].is_null());
        }
    }
}

#[tokio::test]
async fn sign_and_verify() {
    let (_, keys) = post("keys", json!({})).await;
    let (_, signed) = post(
        "sign",
        json!({"text": "hola", "identity": keys["identity"]}),
    )
    .await;
    for (text, valid) in [("hola", true), ("Hola", false)] {
        let body =
            json!({"text": text, "signature": signed["signature"], "public": keys["public"]});
        assert_eq!(post("verify", body).await.1["valid"], valid);
    }
}

#[tokio::test]
async fn bad_requests_get_an_explanation() {
    let (_, keys) = post("keys", json!({})).await;
    let cases = [
        ("encrypt", json!({"text": "x", "to": []}), 400),
        ("encrypt", json!({"text": "x", "to": ["nope"]}), 422),
        (
            "encrypt",
            json!({"text": "x".repeat(40_000), "to": [keys["public"]]}),
            400,
        ),
        (
            "encrypt",
            json!({"text": "x".repeat(200_000), "to": []}),
            413,
        ),
        (
            "decrypt",
            json!({"file": "%%", "identity": keys["identity"]}),
            400,
        ),
        (
            "decrypt",
            json!({"file": "", "identity": keys["identity"]}),
            422,
        ),
        ("nothing", json!({}), 404),
    ];
    for (path, body, expected) in cases {
        let (status, e) = post(path, body).await;
        assert_eq!(status, expected, "{path}: {e}");
        assert!(e["error"].is_string() && e["message"].is_string());
    }
}

/// Unlocking would reserve as much memory as the file says.
#[tokio::test]
async fn identities_with_a_passphrase_are_refused_without_trying() {
    let cost = postcifra::Argon2Cost {
        memory_kib: 64,
        passes: 1,
        lanes: 1,
    };
    let id = postcifra::Identity::generate().unwrap();
    let locked = id.to_locked_text(b"x", cost).unwrap();
    let (status, e) = post("sign", json!({"text": "x", "identity": locked.as_str()})).await;
    assert_eq!(
        (status.as_u16(), &e["error"]),
        (400, &json!("locked_identity"))
    );
}

#[tokio::test]
async fn the_page_and_its_files_are_served() {
    for (path, kind) in [
        ("/", "text/html"),
        ("/style.css", "text/css"),
        ("/app.js", "text/javascript"),
        ("/geist.woff2", "font/woff2"),
        ("/icon.svg", "image/svg+xml"),
        ("/logo.svg", "image/svg+xml"),
        ("/logo-dark.svg", "image/svg+xml"),
    ] {
        let req = Request::get(path).body(Body::empty()).unwrap();
        let res = postcifra_web::app().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let found = res.headers()["content-type"].to_str().unwrap();
        assert!(found.starts_with(kind), "{path}: {found}");
        assert!(res.headers().contains_key("content-security-policy"));
    }
}
