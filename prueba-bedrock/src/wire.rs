//! Control messages between the edge and the agent: a length and JSON.
use anyhow::{ensure, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct Hello {
    pub token: String,
    pub hosts: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Open {
    Java { host: String, player: String },
    Status { host: String },
    Join { host: String, player: String, id: String, offer: String },
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

pub async fn write<T: Serialize>(s: &mut quinn::SendStream, v: &T) -> Result<()> {
    let b = serde_json::to_vec(v)?;
    s.write_all(&(b.len() as u32).to_be_bytes()).await?;
    s.write_all(&b).await?;
    Ok(())
}

pub async fn read<T: DeserializeOwned>(s: &mut quinn::RecvStream) -> Result<T> {
    let mut n = [0; 4];
    s.read_exact(&mut n).await?;
    let n = u32::from_be_bytes(n) as usize;
    ensure!(n <= 256 * 1024, "message too long");
    let mut b = vec![0; n];
    s.read_exact(&mut b).await?;
    Ok(serde_json::from_slice(&b)?)
}
