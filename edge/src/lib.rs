//! The public side of xero.lol. Everybody shares one address and Minecraft's
//! usual ports; the name each player typed says which PC they go to.
//!
//! Java: the first packet carries the name.
//! Bedrock: the game asks over HTTP, which carries the name, and gets a session.
//! Each game packet is then matched to its session by the ICE user name inside
//! STUN. The game stays encrypted between the player and the server.
//!
//! What else a server needs open, such as a voice chat, gets ports of its own.
//! Its web map is at https://name.xero.lol/map.

mod agents;
mod bedrock;
mod java;
mod limits;
mod maps;
mod pace;
mod ports;

use agents::Agent;
use anyhow::{Context, Result};
use bedrock::Game;
use limits::{lock, Limiter};
use maps::Pages;
use ports::Ports;
use rustls::ServerConfig;
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Deserialize)]
pub struct Config {
    /// The address players connect to.
    pub ip: IpAddr,
    #[serde(default = "java_port")]
    pub java: u16,
    #[serde(default = "bedrock_port")]
    pub bedrock: u16,
    /// UDP port where each Fogat connects.
    #[serde(default = "agents_port")]
    pub agents: u16,
    /// Certificate for *.xero.lol. Read again by itself when it is renewed.
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// Where nginx brings those who look at a map, inside this machine.
    #[serde(default)]
    pub maps: Option<SocketAddr>,
    /// The digests of the pages that maps may have.
    #[serde(default)]
    pub pages: Option<PathBuf>,
    /// Public key of auth.xero.lol.
    pub issuer: String,
}

fn java_port() -> u16 {
    25565
}
fn bedrock_port() -> u16 {
    19132
}
fn agents_port() -> u16 {
    7443
}

const OFF: &str = "Este servidor está apagado o no existe.\nThis server is off or does not exist.";
const SILENT: &str = "El servidor no ha respondido. Prueba en unos segundos.\nThe server did not answer. Try again in a few seconds.";
const BUSY: &str = "Demasiadas conexiones. Prueba en unos segundos.\nToo many connections. Try again in a few seconds.";

pub(crate) struct Shared {
    issuer: String,
    ip: IpAddr,
    /// Which PC is serving each name right now.
    names: Mutex<HashMap<String, Arc<Agent>>>,
    game: Game,
    ports: Ports,
    maps: Arc<Limiter>,
    pages: RwLock<Pages>,
    java: Arc<Limiter>,
    signals: Arc<Limiter>,
    agents: Arc<Limiter>,
    room: Semaphore,
    tls: RwLock<Arc<ServerConfig>>,
}

impl Shared {
    fn find(&self, host: &str) -> Option<(String, Arc<Agent>)> {
        let name = fogat_protocol::names::from_host(host)?;
        let agent = lock(&self.names).get(&name).cloned()?;
        Some((name, agent))
    }
}

pub struct Edge {
    quic: quinn::Endpoint,
    java: SocketAddr,
    bedrock: SocketAddr,
    _tasks: JoinSet<()>,
}

#[allow(deprecated)] // ring has no post-quantum exchange, but needs no C toolchain
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls(config: &Config, quic: bool) -> Result<ServerConfig> {
    let chain: Vec<CertificateDer> = CertificateDer::pem_file_iter(&config.certificate)
        .and_then(Iterator::collect)
        .with_context(|| format!("{}", config.certificate.display()))?;
    let key = PrivateKeyDer::from_pem_file(&config.private_key)
        .with_context(|| format!("{}", config.private_key.display()))?;
    let versions: &[_] = if quic { &[&rustls::version::TLS13] } else { rustls::DEFAULT_VERSIONS };
    let mut made = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    made.alpn_protocols = vec![if quic { b"fogat-edge".to_vec() } else { b"http/1.1".to_vec() }];
    Ok(made)
}

fn quic(config: &Config) -> Result<quinn::ServerConfig> {
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls(config, true)?)?;
    let mut made = quinn::ServerConfig::with_crypto(Arc::new(tls));
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    // A busy PC can go quiet for a while; leaving sends everyone away
    t.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
    // Measured with the upload full: the usual control fills the router's queue
    // and everyone's ping goes up; BBR does not, and copes better with losses.
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    t.stream_receive_window((256u32 * 1024).into());
    t.send_window(1024 * 1024);
    // Fogat only ever opens the control stream
    t.max_concurrent_bidi_streams(1u8.into());
    t.max_concurrent_uni_streams(0u8.into());
    t.datagram_send_buffer_size(512 * 1024);
    made.transport_config(Arc::new(t));
    Ok(made)
}

impl Edge {
    pub async fn start(config: Config) -> Result<Self> {
        let endpoint = quinn::Endpoint::server(quic(&config)?, (config.ip, config.agents).into())
            .context("agents port")?;
        let java = TcpListener::bind((config.ip, config.java)).await.context("Java port")?;
        let signals = TcpListener::bind((config.ip, config.bedrock)).await.context("Bedrock port")?;
        let bedrock = signals.local_addr()?;
        let udp = UdpSocket::bind(bedrock).await.context("Bedrock UDP port")?;
        let java_at = java.local_addr()?;
        let ten = Duration::from_secs(10);
        let shared = Arc::new(Shared {
            issuer: config.issuer.clone(),
            ip: config.ip,
            ports: Default::default(),
            // A map asks for many small files at once
            maps: Limiter::new(ten, 1500, 48),
            pages: RwLock::new(config.pages.as_deref().map(maps::pages).transpose()?.unwrap_or_default()),
            names: Default::default(),
            game: Game::new(udp, bedrock),
            // Generous: many players can share one address behind their operator
            java: Limiter::new(ten, 60, 64),
            signals: Limiter::new(ten, 60, 32),
            agents: Limiter::new(Duration::from_secs(60), 30, 16),
            room: Semaphore::new(4000),
            tls: RwLock::new(Arc::new(tls(&config, false)?)),
        });

        let mut tasks = JoinSet::new();
        tasks.spawn(agents::accept(shared.clone(), endpoint.clone()));
        tasks.spawn(accept_java(shared.clone(), java));
        tasks.spawn(bedrock::accept(shared.clone(), signals));
        if let Some(at) = config.maps {
            anyhow::ensure!(at.ip().is_loopback(), "the maps' door is only for nginx");
            let listener = TcpListener::bind(at).await.context("maps port")?;
            tasks.spawn(maps::accept(shared.clone(), listener));
        }
        let s = shared.clone();
        tasks.spawn(async move { s.game.carry().await });
        let s = shared.clone();
        tasks.spawn(async move {
            loop {
                tokio::time::sleep(ten).await;
                s.java.sweep();
                s.signals.sweep();
                s.agents.sweep();
                s.game.sweep();
                s.maps.sweep();
                s.ports.visitors.sweep();
            }
        });
        let e = endpoint.clone();
        tasks.spawn(async move {
            let when = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).ok();
            let stamp = |c: &Config| when(&c.certificate);
            let listed = |c: &Config| c.pages.as_ref().and_then(when);
            let (mut last, mut list) = (stamp(&config), listed(&config));
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                let now = listed(&config);
                if let Some(file) = config.pages.as_deref().filter(|_| now != list) {
                    list = now;
                    match maps::pages(file) {
                        Ok(p) => *shared.pages.write().unwrap_or_else(|e| e.into_inner()) = p,
                        Err(x) => println!("the list of pages cannot be used: {x:#}"),
                    }
                }
                let now = stamp(&config);
                if now == last {
                    continue;
                }
                match (tls(&config, false), quic(&config)) {
                    (Ok(t), Ok(q)) => {
                        *shared.tls.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(t);
                        e.set_server_config(Some(q));
                        last = now;
                        println!("new certificate in use");
                    }
                    (Err(x), _) | (_, Err(x)) => println!("the new certificate cannot be used: {x:#}"),
                }
            }
        });
        Ok(Self { quic: endpoint, java: java_at, bedrock, _tasks: tasks })
    }

    pub fn addresses(&self) -> String {
        format!("Java {}, Bedrock {}, Fogat {:?}", self.java, self.bedrock, self.quic.local_addr().ok())
    }

    /// Tells every Fogat, so they look for another server at once.
    pub async fn close(&self) {
        self.quic.close(0u8.into(), b"closing");
        let _ = tokio::time::timeout(Duration::from_secs(2), self.quic.wait_idle()).await;
    }
}

async fn accept_java(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let Ok((stream, from)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await; // out of file handles
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = java_player(&shared, stream, from.ip()).await;
        });
    }
}

/// Joins a player with their server. False if the server left without a word:
/// only then can something still be said to the player.
///
/// Both ways from the start: the game often sends its second packet on its own,
/// and the server says nothing until it has it.
/// A connection that stays quiet this long is closed, so idle players cannot
/// hold the shared places forever.
const IDLE: Duration = Duration::from_secs(300);

async fn pump<R, W>(mut from: R, mut to: W, idle: Duration) -> bool
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = match tokio::time::timeout(idle, from.read(&mut buffer)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return false,
            Ok(Ok(n)) => n,
        };
        if tokio::time::timeout(idle, to.write_all(&buffer[..n]))
            .await
            .is_err()
        {
            return false;
        }
    }
}

async fn carry<P, T, B>(player: &mut P, to: &mut T, back: &mut B) -> bool
where
    P: AsyncRead + AsyncWrite + Unpin,
    T: AsyncWrite + Unpin,
    B: AsyncRead + Unpin,
{
    let (mut r, mut w) = tokio::io::split(player);
    let answers = async {
        let mut first = [0; 4096];
        match tokio::time::timeout(IDLE, back.read(&mut first)).await {
            Ok(Ok(n)) if n > 0 => {
                if w.write_all(&first[..n]).await.is_ok() {
                    let _ = pump(back, &mut w, IDLE).await;
                }
                true
            }
            _ => false,
        }
    };
    tokio::select! {
        _ = pump(&mut r, to, IDLE) => true,
        answered = answers => answered,
    }
}

async fn java_player(shared: &Shared, mut player: tokio::net::TcpStream, from: IpAddr) -> Result<()> {
    let (Some(_permit), Ok(_room)) = (shared.java.enter(from), shared.room.try_acquire()) else {
        return Ok(());
    };
    let mut b = Vec::with_capacity(512);
    let (host, status, length) = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match java::first(&b) {
                java::First::Player { host, status, length } => return Ok((host, status, length)),
                java::First::Incomplete if b.len() <= 1200 => {}
                _ => anyhow::bail!("not Minecraft"),
            }
            if player.read_buf(&mut b).await? == 0 {
                anyhow::bail!("left");
            }
        }
    })
    .await??;

    let mut text = OFF;
    let mut asked = false;
    if let Some((name, agent)) = shared.find(&host) {
        match agent.enter() {
            Some(_place) => {
                let open = fogat_protocol::messages::Open::Java { name, player: from };
                match tokio::time::timeout(Duration::from_secs(5), agent.open(&open)).await {
                    Ok(Ok((mut to, mut back))) => {
                        player.set_nodelay(true)?;
                        to.write_all(&b).await?;
                        if carry(&mut player, &mut to, &mut back).await {
                            return Ok(());
                        }
                        asked = true;
                        text = SILENT;
                    }
                    _ => text = BUSY,
                }
            }
            None => text = BUSY,
        }
    }
    // The list asks once it has sent its second packet
    if status && !asked && b.len() == length {
        let _ = tokio::time::timeout(Duration::from_secs(3), player.read_buf(&mut b)).await;
    }
    player.write_all(&java::farewell(status, text)).await?;
    player.shutdown().await?;
    // Closing with unread data would drop the message on its way
    let _ = tokio::time::timeout(Duration::from_secs(2), player.read(&mut [0; 64])).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// The server only answers once it has both packets, as Minecraft does.
    #[tokio::test]
    async fn a_second_packet_on_its_own_also_arrives() {
        let (mut game, mut player) = duplex(1024);
        let (mut to, mut server_in) = duplex(1024);
        let (mut server_out, mut back) = duplex(1024);
        let joined = tokio::spawn(async move { carry(&mut player, &mut to, &mut back).await });
        game.write_all(b"login").await.unwrap();
        let mut b = [0; 5];
        let got = tokio::time::timeout(Duration::from_secs(1), server_in.read_exact(&mut b)).await;
        got.expect("the second packet never arrived").unwrap();
        server_out.write_all(b"hello").await.unwrap();
        game.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        drop(game);
        assert!(joined.await.unwrap());
    }

    #[tokio::test]
    async fn a_silent_server_leaves_room_for_a_message() {
        let (_game, mut player) = duplex(64);
        let (mut to, _server) = duplex(64);
        let (gone, mut back) = duplex(64);
        drop(gone);
        assert!(!carry(&mut player, &mut to, &mut back).await);
    }
}
