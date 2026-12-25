//! What would run on the VPS. edge <public ip> <java port> <bedrock port> <agents port> <dir>
use anyhow::{bail, Context, Result};
use edge_proto::{frames, mc, sdp, stun, wire};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct Session {
    agent: quinn::Connection,
    host: String,
    password: String,
}
#[derive(Clone)]
struct Flow {
    id: u32,
    agent: quinn::Connection,
}
struct Edge {
    game: SocketAddr,
    udp: UdpSocket,
    agents: Mutex<HashMap<String, quinn::Connection>>,
    sessions: Mutex<HashMap<String, Session>>,
    flows: Mutex<HashMap<SocketAddr, Flow>>,
    players: Mutex<HashMap<u32, (SocketAddr, usize)>>,
    next: AtomicU32,
    packet: AtomicU16,
    dropped: AtomicU64,
    carried: AtomicU64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let ip: IpAddr = a[0].parse()?;
    let (java, bedrock, agents): (u16, u16, u16) = (a[1].parse()?, a[2].parse()?, a[3].parse()?);
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Stands in for the real *.xero.lol certificate
    let cert = rcgen::generate_simple_self_signed(vec!["*.xero.lol".into(), "edge".into()])?;
    std::fs::write(format!("{}/edge.der", a[4]), cert.cert.der())?;
    std::fs::write(format!("{}/edge.pem", a[4]), cert.cert.pem())?;
    let key = || rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(Duration::from_secs(20).try_into()?));
    let mut quic = quinn::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key())?;
    quic.transport_config(Arc::new(transport));
    let quic = quinn::Endpoint::server(quic, SocketAddr::new(ip, agents))?;
    let tls = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(vec![cert.cert.der().clone()], key())?;
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));

    let game = SocketAddr::new(ip, bedrock);
    let edge = Arc::new(Edge {
        game,
        udp: UdpSocket::bind(game).await?,
        agents: Default::default(),
        sessions: Default::default(),
        flows: Default::default(),
        players: Default::default(),
        next: AtomicU32::new(1),
        packet: Default::default(),
        dropped: Default::default(),
        carried: Default::default(),
    });
    let java = TcpListener::bind((ip, java)).await?;
    let signal = TcpListener::bind(game).await?;
    println!("edge ready");

    let e = edge.clone();
    tokio::spawn(async move {
        while let Some(c) = quic.accept().await {
            let e = e.clone();
            tokio::spawn(async move { if let Err(x) = e.agent(c).await { println!("agent gone: {x}") } });
        }
    });
    let e = edge.clone();
    tokio::spawn(async move {
        while let Ok((s, from)) = java.accept().await {
            let e = e.clone();
            tokio::spawn(async move { if let Err(x) = e.java(s, from).await { println!("java {x}") } });
        }
    });
    let e = edge.clone();
    tokio::spawn(async move {
        while let Ok((s, from)) = signal.accept().await {
            let (e, tls) = (e.clone(), tls.clone());
            tokio::spawn(async move {
                let mut first = [0];
                let r = async {
                    s.peek(&mut first).await?;
                    if first[0] == 0x16 { e.signal(tls.accept(s).await?, from, "https").await } else { e.signal(s, from, "http").await }
                };
                match tokio::time::timeout(Duration::from_secs(15), r).await {
                    Ok(Err(x)) => println!("signaling {x}"),
                    Err(_) => println!("signaling timeout"),
                    _ => {}
                }
            });
        }
    });
    let e = edge.clone();
    tokio::spawn(async move {
        let mut last = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let now = e.carried.load(Relaxed);
            if now != last { println!("udp carried {now} dropped {} flows {}", e.dropped.load(Relaxed), e.flows.lock().unwrap().len()); last = now; }
        }
    });
    edge.game_packets().await
}

impl Edge {
    fn find(&self, host: &str) -> Option<quinn::Connection> {
        self.agents.lock().unwrap().get(host).cloned()
    }

    async fn agent(self: Arc<Self>, c: quinn::Incoming) -> Result<()> {
        let c = c.await?;
        let (mut tx, mut rx) = c.accept_bi().await?;
        let hello: wire::Hello = wire::read(&mut rx).await?;
        if hello.token != std::env::var("PROTO_TOKEN")? {
            c.close(1u8.into(), b"token");
            bail!("bad token");
        }
        println!("agent for {:?}", hello.hosts);
        for h in &hello.hosts { self.agents.lock().unwrap().insert(h.clone(), c.clone()); }
        tx.write_all(b"ok").await?;
        let mut join = frames::Joiner::default();
        let end = loop {
            match c.read_datagram().await {
                Ok(d) => {
                    let Some((flow, data)) = join.add(d) else { continue };
                    let to = self.players.lock().unwrap().get(&flow).copied();
                    // An agent can only answer the players that are its own
                    if let Some((to, _)) = to.filter(|t| t.1 == c.stable_id()) {
                        self.carried.fetch_add(1, Relaxed);
                        let _ = self.udp.send_to(&data, to).await;
                    }
                }
                Err(e) => break e,
            }
        };
        self.agents.lock().unwrap().retain(|_, x| x.stable_id() != c.stable_id());
        self.sessions.lock().unwrap().retain(|_, x| x.agent.stable_id() != c.stable_id());
        self.flows.lock().unwrap().retain(|_, x| x.agent.stable_id() != c.stable_id());
        self.players.lock().unwrap().retain(|_, x| x.1 != c.stable_id());
        bail!("{end}")
    }

    async fn java(&self, mut s: TcpStream, from: SocketAddr) -> Result<()> {
        let mut b = Vec::with_capacity(512);
        let host = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if s.read_buf(&mut b).await? == 0 { bail!("closed early") }
                match mc::handshake(&b) {
                    mc::Handshake::Incomplete if b.len() < 1200 => {}
                    mc::Handshake::Host(h) => return Ok(h),
                    _ => bail!("not Minecraft"),
                }
            }
        })
        .await??;
        let c = self.find(&host).with_context(|| format!("no server for {host}"))?;
        println!("java -> {host}");
        let (mut tx, mut rx) = c.open_bi().await?;
        wire::write(&mut tx, &wire::Open::Java { host, player: from.to_string() }).await?;
        tx.write_all(&b).await?;
        s.set_nodelay(true)?;
        let (mut r, mut w) = s.split();
        tokio::select! {
            r = tokio::io::copy(&mut r, &mut tx) => { r?; }
            r = tokio::io::copy(&mut rx, &mut w) => { r?; }
        }
        Ok(())
    }

    async fn signal<S: AsyncRead + AsyncWrite + Unpin>(&self, mut s: S, from: SocketAddr, how: &str) -> Result<()> {
        let mut b = Vec::with_capacity(8192);
        loop {
            let (method, path, host, start, len) = loop {
                let mut h = [httparse::EMPTY_HEADER; 32];
                let mut r = httparse::Request::new(&mut h);
                if let httparse::Status::Complete(n) = r.parse(&b)? {
                    let get = |k: &str| r.headers.iter().find(|h| h.name.eq_ignore_ascii_case(k)).and_then(|h| std::str::from_utf8(h.value).ok());
                    let len: usize = get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                    break (r.method.unwrap_or("").to_owned(), r.path.unwrap_or("").to_owned(), mc::clean(get("host").unwrap_or("")), n, len);
                }
                if b.len() > 16 * 1024 { bail!("headers too long") }
                if s.read_buf(&mut b).await? == 0 { return Ok(()) }
            };
            if len > 64 * 1024 { bail!("body too long") }
            while b.len() < start + len {
                if s.read_buf(&mut b).await? == 0 { bail!("closed early") }
            }
            let body = String::from_utf8(b[start..start + len].to_vec())?;
            b.drain(..start + len);
            println!("bedrock {how} {method} {} Host={host}", if method == "GET" { &path } else { "/v1/join/…" });
            let reply = self.answer(&method, &path, &host, body, from).await.unwrap_or_else(|x| {
                println!("  refused: {x}");
                wire::Reply { status: 404, body: String::new() }
            });
            let kind = if method == "GET" { "application/json" } else { "application/sdp" };
            let head = format!("HTTP/1.1 {} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n", reply.status, reply.body.len());
            s.write_all(head.as_bytes()).await?;
            s.write_all(reply.body.as_bytes()).await?;
            s.flush().await?;
        }
    }

    async fn answer(&self, method: &str, path: &str, host: &str, body: String, from: SocketAddr) -> Result<wire::Reply> {
        let c = self.find(host).context("no such server")?;
        let host = host.to_owned();
        let open = match (method, path.strip_prefix("/v1/join")) {
            ("GET", Some("")) => wire::Open::Status { host: host.clone() },
            ("POST", Some(id)) if id.len() > 1 && id[1..].bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') => wire::Open::Join {
                host: host.clone(),
                player: from.ip().to_string(),
                id: id[1..].to_owned(),
                offer: sdp::without_player_address(&body),
            },
            _ => bail!("not NetherNet"),
        };
        let (mut tx, mut rx) = c.open_bi().await?;
        wire::write(&mut tx, &open).await?;
        let mut reply: wire::Reply = wire::read(&mut rx).await?;
        if method == "POST" && reply.status == 200 {
            let ufrag = sdp::value(&reply.body, "a=ice-ufrag:").context("answer without ufrag")?.to_owned();
            let password = sdp::value(&reply.body, "a=ice-pwd:").context("answer without password")?.to_owned();
            reply.body = sdp::with_address(&reply.body, self.game);
            self.sessions.lock().unwrap().insert(ufrag, Session { agent: c, host, password });
        }
        Ok(reply)
    }

    async fn game_packets(&self) -> Result<()> {
        let mut b = vec![0; 2048];
        loop {
            let (n, from) = match self.udp.recv_from(&mut b).await { Ok(x) => x, Err(_) => continue };
            let p = &b[..n];
            let known = self.flows.lock().unwrap().get(&from).cloned();
            let flow = match known.or_else(|| self.new_flow(p, from)) {
                Some(f) => f,
                None => { self.dropped.fetch_add(1, Relaxed); continue }
            };
            self.carried.fetch_add(1, Relaxed);
            let max = flow.agent.max_datagram_size().unwrap_or(1100);
            for part in frames::split(flow.id, self.packet.fetch_add(1, Relaxed), p, max) {
                let _ = flow.agent.send_datagram(part);
            }
        }
    }

    fn new_flow(&self, p: &[u8], from: SocketAddr) -> Option<Flow> {
        let ufrag = stun::server_ufrag(p)?;
        let sessions = self.sessions.lock().unwrap();
        let s = sessions.get(ufrag)?;
        if !stun::is_signed_with(p, &s.password) { return None }
        let f = Flow { id: self.next.fetch_add(1, Relaxed), agent: s.agent.clone() };
        println!("game  -> {} (flow {})", s.host, f.id);
        self.players.lock().unwrap().insert(f.id, (from, s.agent.stable_id()));
        self.flows.lock().unwrap().insert(from, f.clone());
        Some(f)
    }
}
