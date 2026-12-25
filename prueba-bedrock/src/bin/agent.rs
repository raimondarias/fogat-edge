//! What would live inside Fogat. agent <edge addr> <cert> <host> <java addr> <bedrock port>
use anyhow::{bail, Context, Result};
use edge_proto::{frames, sdp, stun, wire};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

struct Agent {
    java: SocketAddr,
    bedrock: u16,
    /// Where each session's game packets go, learnt from the server's own answer
    targets: Mutex<HashMap<String, SocketAddr>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(std::fs::read(&a[1])?.into())?;
    let mut config = quinn::ClientConfig::with_root_certificates(Arc::new(roots))?;
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    t.max_idle_timeout(Some(Duration::from_secs(20).try_into()?));
    config.transport_config(Arc::new(t));
    let mut ep = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
    ep.set_default_client_config(config);
    let c = ep.connect(a[0].parse()?, "edge")?.await?;
    let (mut tx, mut rx) = c.open_bi().await?;
    wire::write(&mut tx, &wire::Hello { token: std::env::var("PROTO_TOKEN")?, hosts: vec![a[2].clone()] }).await?;
    let mut ok = [0; 2];
    rx.read_exact(&mut ok).await?;
    println!("connected as {}", a[2]);
    let agent = Arc::new(Agent { java: a[3].parse()?, bedrock: a[4].parse()?, targets: Default::default() });
    let game = tokio::spawn(agent.clone().game(c.clone()));
    while let Ok((tx, rx)) = c.accept_bi().await {
        let agent = agent.clone();
        tokio::spawn(async move { if let Err(e) = agent.stream(tx, rx).await { println!("stream: {e:#}") } });
    }
    game.abort();
    bail!("edge gone")
}

impl Agent {
    async fn stream(&self, mut tx: quinn::SendStream, mut rx: quinn::RecvStream) -> Result<()> {
        let (request, join) = match wire::read(&mut rx).await? {
            wire::Open::Java { .. } => {
                let mut s = TcpStream::connect(self.java).await?;
                s.set_nodelay(true)?;
                let (mut r, mut w) = s.split();
                tokio::select! {
                    r = tokio::io::copy(&mut r, &mut tx) => { r?; }
                    r = tokio::io::copy(&mut rx, &mut w) => { r?; }
                }
                return Ok(());
            }
            wire::Open::Status { host } => (format!("GET /v1/join HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"), false),
            wire::Open::Join { host, player, id, offer } => (format!("POST /v1/join/{id} HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: {player}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{offer}", offer.len()), true),
        };
        let mut s = TcpStream::connect(("127.0.0.1", self.bedrock)).await.context("Bedrock is not listening")?;
        s.write_all(request.as_bytes()).await?;
        let mut b = Vec::new();
        s.take(256 * 1024).read_to_end(&mut b).await?;
        let mut h = [httparse::EMPTY_HEADER; 32];
        let mut r = httparse::Response::new(&mut h);
        let httparse::Status::Complete(n) = r.parse(&b)? else { bail!("cut answer") };
        let reply = wire::Reply { status: r.code.unwrap_or(502), body: String::from_utf8(b[n..].to_vec())? };
        if join && reply.status == 200 {
            if std::env::var("SHOW_SDP").is_ok() { for l in reply.body.lines() { println!("  | {}", &l[..l.len().min(60)]) } }
            let ufrag = sdp::value(&reply.body, "a=ice-ufrag:").context("no ufrag")?;
            let port = sdp::hosts(&reply.body).first().map_or(self.bedrock, |h| h.port());
            self.targets.lock().unwrap().insert(ufrag.to_owned(), SocketAddr::from(([127, 0, 0, 1], port)));
        }
        wire::write(&mut tx, &reply).await?;
        tx.finish()?;
        Ok(())
    }

    async fn game(self: Arc<Self>, c: quinn::Connection) {
        let mut join = frames::Joiner::default();
        let mut flows: HashMap<u32, Arc<UdpSocket>> = HashMap::new();
        while let Ok(d) = c.read_datagram().await {
            let Some((flow, data)) = join.add(d) else { continue };
            if !flows.contains_key(&flow) {
                let Some(to) = stun::server_ufrag(&data).and_then(|u| self.targets.lock().unwrap().get(u).copied()) else { continue };
                let Ok(s) = UdpSocket::bind("127.0.0.1:0").await else { continue };
                if s.connect(to).await.is_err() { continue }
                println!("flow {flow} -> {to}, datagram {:?}", c.max_datagram_size());
                let s = Arc::new(s);
                flows.insert(flow, s.clone());
                let c = c.clone();
                tokio::spawn(async move {
                    let id = AtomicU16::new(0);
                    let mut b = vec![0; 2048];
                    loop {
                        match s.recv(&mut b).await {
                            Ok(n) => for p in frames::split(flow, id.fetch_add(1, Relaxed), &b[..n], c.max_datagram_size().unwrap_or(1100)) {
                                if let Err(quinn::SendDatagramError::ConnectionLost(_)) = c.send_datagram(p) { return }
                            },
                            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                        }
                    }
                });
            }
            if let Some(s) = flows.get(&flow) { let _ = s.send(&data).await; }
        }
    }
}
