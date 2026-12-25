use anyhow::{Context, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let path = std::env::args().nth(1).context("usage: fogat-edge <config.json>")?;
    let config = serde_json::from_slice(&std::fs::read(&path).with_context(|| path.clone())?)?;
    let edge = fogat_edge::Edge::start(config).await?;
    println!("ready on {}", edge.addresses());
    let mut end = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = end.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    edge.close().await;
    Ok(())
}
