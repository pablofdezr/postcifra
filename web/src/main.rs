//! `postcifra-web` serves the demo. `postcifra-web health` asks a running one if it is well, for
//! Docker: the image has no shell and no curl.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    process::ExitCode,
    time::Duration,
};

const PORT: u16 = 3000;

#[tokio::main]
async fn main() -> ExitCode {
    let result = if std::env::args().nth(1).as_deref() == Some("health") {
        health()
    } else {
        serve().await
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> std::io::Result<()> {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(PORT);
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port))).await?;
    println!("listening on {port}");
    axum::serve(listener, postcifra_web::app())
        .with_graceful_shutdown(stop())
        .await
}

/// Docker stops a container with SIGTERM.
async fn stop() {
    use tokio::signal::unix::{SignalKind, signal};
    if let Ok(mut term) = signal(SignalKind::terminate()) {
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    } else {
        std::future::pending::<()>().await;
    }
}

fn health() -> std::io::Result<()> {
    let wait = Duration::from_secs(2);
    let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], PORT)), wait)?;
    s.set_read_timeout(Some(wait))?;
    s.write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut answer = String::new();
    s.read_to_string(&mut answer)?;
    if answer.split(' ').nth(1) == Some("200") {
        Ok(())
    } else {
        Err(std::io::Error::other("unhealthy"))
    }
}
