use anyhow::{Context, Result};
use std::net::SocketAddr;

#[derive(serde::Deserialize)]
struct Config {
    listen: SocketAddr,
    /// The name the PCs connect to: they sign it.
    host: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args().nth(1).context("usage: fogat-relay <config.json>")?;
    let config: Config = serde_json::from_slice(&std::fs::read(&path).with_context(|| path.clone())?)?;
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    println!("ready on {}", config.listen);
    let mut end = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        r = axum::serve(listener, fogat_relay::router(&config.host)) => r?,
        _ = end.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
