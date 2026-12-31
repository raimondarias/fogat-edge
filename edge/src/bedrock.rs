//! Bedrock players (NetherNet): the HTTP exchange that opens a session, and the
//! game packets that follow it over UDP.
use crate::agents::Agent;
use crate::limits::lock;
use crate::Shared;
use anyhow::{bail, Context, Result};
use fogat_protocol::messages::{self, Open, Reply};
use fogat_protocol::{names, sdp, stun};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const JOIN_TIME: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(45);
/// Joins one PC may have half done.
const PENDING: usize = 100;
/// Network paths one player may try while joining.
const PATHS: usize = 8;

struct Session {
    agent: Arc<Agent>,
    ufrag: String,
    password: String,
    born: Instant,
    paths: usize,
}

struct Flow {
    id: u32,
    ufrag: String,
    agent: Arc<Agent>,
    last: Instant,
}

#[derive(Default)]
struct Table {
    /// Servers choose the ufrag, so two may coincide; the password tells them apart.
    sessions: HashMap<String, Vec<Session>>,
    flows: HashMap<SocketAddr, Flow>,
    players: HashMap<u32, (SocketAddr, usize)>,
    next: u32,
}

pub struct Game {
    udp: UdpSocket,
    at: SocketAddr,
    table: Mutex<Table>,
}

impl Table {
    fn drop_flow(&mut self, from: SocketAddr) {
        if let Some(f) = self.flows.remove(&from) {
            self.players.remove(&f.id);
        }
    }

    /// Where a packet goes: the path it belongs to, or a new one if it carries
    /// a STUN request signed for a waiting session.
    fn route(&mut self, packet: &[u8], from: SocketAddr) -> Option<(u32, Arc<Agent>)> {
        let ufrag = stun::server_ufrag(packet);
        if let Some(f) = self.flows.get_mut(&from) {
            if ufrag.is_none_or(|u| u == f.ufrag) {
                f.last = Instant::now();
                return Some((f.id, f.agent.clone()));
            }
        }
        let ufrag = ufrag?;
        let s = self.sessions.get_mut(ufrag)?.iter_mut().find(|s| stun::is_signed_with(packet, &s.password))?;
        if s.paths >= PATHS {
            return None;
        }
        s.paths += 1;
        let agent = s.agent.clone();
        // The same player joining again, maybe another server
        self.drop_flow(from);
        // The other half is for ports
        self.next = self.next.wrapping_add(1) & !fogat_protocol::ports::FLOW;
        let id = self.next;
        self.players.insert(id, (from, agent.id()));
        self.flows.insert(from, Flow { id, ufrag: ufrag.to_string(), agent: agent.clone(), last: Instant::now() });
        Some((id, agent))
    }
}

impl Game {
    pub fn new(udp: UdpSocket, at: SocketAddr) -> Self {
        Self { udp, at, table: Default::default() }
    }

    pub async fn carry(&self) {
        let mut b = vec![0; 2048];
        loop {
            let Ok((n, from)) = self.udp.recv_from(&mut b).await else { continue };
            let to = lock(&self.table).route(&b[..n], from);
            if let Some((flow, agent)) = to {
                agent.send(flow, &b[..n]);
            }
        }
    }

    /// A packet from a PC to a player, only if the player is its own.
    pub async fn back(&self, agent: usize, flow: u32, data: &[u8]) {
        let to = lock(&self.table).players.get(&flow).copied();
        if let Some((to, _)) = to.filter(|t| t.1 == agent) {
            let _ = self.udp.send_to(data, to).await;
        }
    }

    fn expect(&self, agent: &Arc<Agent>, answer: &str) -> Result<String> {
        let ufrag = sdp::value(answer, "a=ice-ufrag:").context("no ufrag")?.to_string();
        let password = sdp::value(answer, "a=ice-pwd:").context("no password")?.to_string();
        let mut t = lock(&self.table);
        if t.sessions.values().flatten().filter(|s| s.paths == 0 && s.agent.id() == agent.id()).count() >= PENDING {
            bail!("too many joins at once");
        }
        let s = Session { agent: agent.clone(), ufrag: ufrag.clone(), password, born: Instant::now(), paths: 0 };
        t.sessions.entry(ufrag).or_default().push(s);
        Ok(sdp::with_address(answer, self.at))
    }

    pub fn sweep(&self) {
        let mut t = lock(&self.table);
        let old: Vec<_> = t.flows.iter().filter(|f| f.1.last.elapsed() > IDLE).map(|f| *f.0).collect();
        for from in old {
            t.drop_flow(from);
        }
        let Table { sessions, flows, .. } = &mut *t;
        for list in sessions.values_mut() {
            list.retain(|s| {
                s.born.elapsed() < JOIN_TIME
                    || flows.values().any(|f| f.ufrag == s.ufrag && f.agent.id() == s.agent.id())
            });
        }
        sessions.retain(|_, l| !l.is_empty());
    }

    pub fn forget(&self, agent: usize) {
        let mut t = lock(&self.table);
        let gone: Vec<_> = t.flows.iter().filter(|f| f.1.agent.id() == agent).map(|f| *f.0).collect();
        for from in gone {
            t.drop_flow(from);
        }
        for list in t.sessions.values_mut() {
            list.retain(|s| s.agent.id() != agent);
        }
    }
}

pub async fn accept(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let Ok((stream, from)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let (Some(_permit), Ok(_room)) = (shared.signals.enter(from.ip()), shared.room.try_acquire()) else {
                return;
            };
            let _ = tokio::time::timeout(Duration::from_secs(20), async {
                let mut first = [0];
                stream.peek(&mut first).await?;
                if first[0] == 0x16 {
                    let tls = shared.tls.read().unwrap_or_else(|e| e.into_inner()).clone();
                    let stream = tokio_rustls::TlsAcceptor::from(tls).accept(stream).await?;
                    signal(&shared, stream, from.ip()).await
                } else {
                    signal(&shared, stream, from.ip()).await
                }
            })
            .await;
        });
    }
}

async fn signal(shared: &Shared, mut s: impl AsyncRead + AsyncWrite + Unpin, from: IpAddr) -> Result<()> {
    let mut b = Vec::with_capacity(8192);
    loop {
        let (method, path, host, start, length) = loop {
            let mut headers = [httparse::EMPTY_HEADER; 32];
            let mut r = httparse::Request::new(&mut headers);
            if let httparse::Status::Complete(n) = r.parse(&b)? {
                let get = |k: &str| {
                    let h = r.headers.iter().find(|h| h.name.eq_ignore_ascii_case(k))?;
                    std::str::from_utf8(h.value).ok()
                };
                if get("transfer-encoding").is_some() {
                    bail!("the game always sends a length");
                }
                let length: usize = get("content-length").map_or(Ok(0), str::parse)?;
                let text = |v: Option<&str>| v.unwrap_or("").to_string();
                break (text(r.method), text(r.path), text(get("host")), n, length);
            }
            if b.len() > 16 * 1024 || s.read_buf(&mut b).await? == 0 {
                return Ok(());
            }
        };
        if length > 64 * 1024 {
            bail!("too long");
        }
        while b.len() < start + length {
            if s.read_buf(&mut b).await? == 0 {
                return Ok(());
            }
        }
        let body = String::from_utf8(b[start..start + length].to_vec())?;
        b.drain(..start + length);
        let reply = answer(shared, &method, &path, &host, body, from)
            .await
            .unwrap_or(Reply { status: 404, body: String::new() });
        let kind = if method == "GET" { "application/json" } else { "application/sdp" };
        let status = if (200..600).contains(&reply.status) { reply.status } else { 502 };
        let head =
            format!("HTTP/1.1 {status} -\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n", reply.body.len());
        s.write_all(&[head.as_bytes(), reply.body.as_bytes()].concat()).await?;
        s.flush().await?;
    }
}

/// What follows the path of the game. It also tells its version, platform and
/// so on after a `?`, which servers do not need to answer.
fn join_path(path: &str) -> Option<&str> {
    path.split_once('?').map_or(path, |(path, _)| path).strip_prefix("/v1/join")
}

/// The player's id travels on to the server inside a request line.
pub fn is_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

async fn answer(shared: &Shared, method: &str, path: &str, host: &str, body: String, from: IpAddr) -> Result<Reply> {
    let (name, agent) = shared.find(host).with_context(|| format!("nobody at .{}", names::DOMAIN))?;
    let (open, join) = match (method, join_path(path).context("not the game")?) {
        ("GET", "") => (Open::BedrockStatus { name }, false),
        ("POST", rest) => {
            let id = rest.strip_prefix('/').filter(|id| is_id(id)).context("no id")?.to_string();
            (Open::BedrockJoin { name, player: from, id, offer: sdp::without_player_address(&body) }, true)
        }
        _ => bail!("not the game"),
    };
    let _place = agent.enter().context("full")?;
    let (_to, mut back) = agent.open(&open).await?;
    let mut reply: Reply = messages::read(&mut back).await?;
    if join && reply.status == 200 {
        reply.body = shared.game.expect(&agent, &reply.body)?;
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::join_path;

    #[test]
    fn the_game_may_say_more_after_the_path() {
        assert_eq!(join_path("/v1/join"), Some(""));
        assert_eq!(join_path("/v1/join?version=1.26.70&protocol=2259&id=4572"), Some(""));
        assert_eq!(join_path("/v1/join/4572?version=1.26.70"), Some("/4572"));
        assert_eq!(join_path("/v2/join"), None);
    }
}
