//! How fast one PC may use what is not the game itself, so that nobody takes
//! the whole connection of the server.
use crate::limits::lock;
use anyhow::{Context, Result};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Bytes a second, some 20 Mbit/s: plenty for the voices of 100 players.
pub const RATE: f64 = 2_500_000.0;
/// A connection with nothing to say for this long is over.
const QUIET: Duration = Duration::from_secs(600);

pub struct Pace {
    rate: f64,
    /// What is left, below zero while somebody waits, and since when.
    left: Mutex<(f64, Instant)>,
}

impl Pace {
    pub fn new(rate: f64) -> Self {
        Self { rate, left: Mutex::new((rate, Instant::now())) }
    }

    fn spend(&self, bytes: usize, wait: bool) -> Option<Duration> {
        let mut l = lock(&self.left);
        let now = Instant::now();
        // Up to one second is saved for later
        l.0 = (l.0 + now.duration_since(l.1).as_secs_f64() * self.rate).min(self.rate);
        l.1 = now;
        if !wait && l.0 < bytes as f64 {
            return None;
        }
        l.0 -= bytes as f64;
        Some(Duration::from_secs_f64((-l.0 / self.rate).max(0.0)))
    }

    pub async fn wait(&self, bytes: usize) {
        if let Some(d) = self.spend(bytes, true).filter(|d| !d.is_zero()) {
            tokio::time::sleep(d).await;
        }
    }

    /// For packets, which are better lost than late.
    pub fn allows(&self, bytes: usize) -> bool {
        self.spend(bytes, false).is_some()
    }

    pub async fn copy(&self, from: &mut (impl AsyncRead + Unpin), to: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        let mut b = vec![0; 16 * 1024];
        loop {
            let n = tokio::time::timeout(QUIET, from.read(&mut b)).await.context("quiet")??;
            if n == 0 {
                to.flush().await?;
                return Ok(());
            }
            self.wait(n).await;
            tokio::time::timeout(QUIET, to.write_all(&b[..n])).await.context("stuck")??;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nobody_goes_faster() {
        let p = Pace::new(100_000.0);
        assert!(p.allows(90_000));
        assert!(!p.allows(90_000), "the second one has to wait");
        let at = Instant::now();
        p.wait(30_000).await;
        assert!(at.elapsed() > Duration::from_millis(150));
    }
}
