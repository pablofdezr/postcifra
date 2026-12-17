//! The page and what it needs, all inside the program.

use axum::{
    Router,
    http::header,
    response::{Html, IntoResponse},
    routing::get,
};
use std::hash::{DefaultHasher, Hash, Hasher};

const PAGE: &str = include_str!("../static/index.html");
const STYLE: &str = include_str!("../static/style.css");
const SCRIPT: &str = include_str!("../static/app.js");
const LOGO: &str = include_str!("../static/logo.svg");
const LOGO_DARK: &str = include_str!("../static/logo-dark.svg");
const ICON: &str = include_str!("../static/icon.svg");
const FOREVER: &str = "public, max-age=31536000, immutable";

fn asset(kind: &'static str, body: &'static [u8]) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, FOREVER),
        ],
        body,
    )
}

pub(crate) fn routes() -> Router {
    // The address of each file changes with the contents, so that a visitor never
    // mixes the page of one version with the script of another.
    let mut h = DefaultHasher::new();
    (STYLE, SCRIPT, LOGO, LOGO_DARK, ICON).hash(&mut h);
    let page = PAGE.replace("{v}", &format!("{:016x}", h.finish()));
    Router::new()
        .route(
            "/",
            get(move || {
                let page = page.clone();
                async move { ([(header::CACHE_CONTROL, "no-cache")], Html(page)) }
            }),
        )
        .route(
            "/style.css",
            get(|| async { asset("text/css; charset=utf-8", STYLE.as_bytes()) }),
        )
        .route(
            "/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", SCRIPT.as_bytes()) }),
        )
        .route(
            "/geist.woff2",
            get(|| async { asset("font/woff2", include_bytes!("../static/geist.woff2")) }),
        )
        .route(
            "/geist-mono.woff2",
            get(|| async { asset("font/woff2", include_bytes!("../static/geist-mono.woff2")) }),
        )
        .route(
            "/icon.svg",
            get(|| async { asset("image/svg+xml", ICON.as_bytes()) }),
        )
        .route(
            "/logo.svg",
            get(|| async { asset("image/svg+xml", LOGO.as_bytes()) }),
        )
        .route(
            "/logo-dark.svg",
            get(|| async { asset("image/svg+xml", LOGO_DARK.as_bytes()) }),
        )
}
