//! Ports that belong to one server, for what does not say which name it wants.
//! Who may open each one comes signed in the PC's pass.
use crate::agents::Agent;
use crate::limits::{lock, Limiter};
use crate::Shared;
use anyhow::{Context, Result};
use fogat_protocol::messages::Open;
use fogat_protocol::ports::{self, Opening};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::{AbortHandle, JoinSet};

const IDLE: Duration = Duration::from_secs(60);
/// Who may be talking to one port over UDP, in all and from one address.
const PATHS: usize = 256;
const PATHS_EACH: usize = 16;

struct Held {
    agent: usize,
    opening: Opening,
    task: AbortHandle,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Path {
    agent: usize,
    to: SocketAddr,
    socket: Arc<UdpSocket>,
    packets: u32,
    received: usize,
    sent: usize,
}

impl Path {
    /// An address can be a lie until it keeps talking: up to then it gets
    /// little more than what it sends, so nobody can be flooded from here.
    fn may_get(&mut self, bytes: usize) -> bool {
        if self.packets < 4 && self.sent + bytes > self.received * 3 + 1200 {
            return false;
        }
        self.sent = self.sent.saturating_add(bytes);
        true
    }
}

pub struct Ports {
    held: Mutex<HashMap<u16, Held>>,
    paths: Mutex<HashMap<u32, Path>>,
    next: AtomicU32,
    pub visitors: Arc<Limiter>,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            held: Default::default(),
            paths: Default::default(),
            next: Default::default(),
            visitors: Limiter::new(Duration::from_secs(10), 100, 64),
        }
    }
}

impl Ports {
    /// Leaves open for this PC just the ones it asks for.
    pub fn set(&self, shared: &Arc<Shared>, agent: &Arc<Agent>, wanted: &[Opening]) {
        let mut held = lock(&self.held);
        held.retain(|_, h| h.agent != agent.id() || wanted.contains(&h.opening));
        for o in wanted {
            if held.get(&o.port).is_some_and(|h| h.agent == agent.id()) {
                continue;
            }
            // From another connection it is the same PC coming back
            held.remove(&o.port);
            let task = tokio::spawn(open(shared.clone(), agent.clone(), *o)).abort_handle();
            held.insert(o.port, Held { agent: agent.id(), opening: *o, task });
        }
    }

    pub fn forget(&self, agent: usize) {
        lock(&self.held).retain(|_, h| h.agent != agent);
    }

    /// A packet from a PC to one of its visitors.
    pub async fn back(&self, agent: &Agent, flow: u32, data: &[u8]) {
        let to = {
            let mut paths = lock(&self.paths);
            let Some(p) = paths.get_mut(&flow).filter(|p| p.agent == agent.id()) else { return };
            if !p.may_get(data.len()) {
                return;
            }
            (p.socket.clone(), p.to)
        };
        if agent.pace.allows(data.len()) {
            let _ = to.0.send_to(data, to.1).await;
        }
    }
}

/// The one that had it before may still be leaving.
async fn insist<T, F: std::future::Future<Output = std::io::Result<T>>>(bind: impl Fn() -> F) -> Result<T> {
    for _ in 0..20 {
        match bind().await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => tokio::time::sleep(Duration::from_millis(250)).await,
            done => return Ok(done?),
        }
    }
    anyhow::bail!("busy")
}

async fn open(shared: Arc<Shared>, agent: Arc<Agent>, o: Opening) {
    let at = SocketAddr::from((shared.ip, o.port));
    let tcp = async {
        if o.tcp {
            let l = insist(|| TcpListener::bind(at)).await?;
            streams(&shared, &agent, l, o.port).await;
        }
        anyhow::Ok(())
    };
    let udp = async {
        if o.udp {
            let s = insist(|| UdpSocket::bind(at)).await?;
            packets(&shared, &agent, Arc::new(s), o.port).await;
        }
        anyhow::Ok(())
    };
    let (a, b) = tokio::join!(tcp, udp);
    if let Err(e) = a.and(b) {
        println!("port {}: {e:#}", o.port);
    }
}

async fn streams(shared: &Arc<Shared>, agent: &Arc<Agent>, listener: TcpListener, port: u16) {
    // They end with the port
    let mut all = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = all.join_next() => {}
            got = listener.accept() => {
                let Ok((stream, from)) = got else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let (shared, agent) = (shared.clone(), agent.clone());
                all.spawn(async move {
                    let _ = visit(&shared, &agent, stream, from.ip(), port).await;
                });
            }
        }
    }
}

async fn visit(shared: &Shared, agent: &Agent, mut visitor: TcpStream, player: IpAddr, port: u16) -> Result<()> {
    let _permit = shared.ports.visitors.enter(player).context("too many")?;
    let _room = shared.room.try_acquire()?;
    let _place = agent.enter().context("full")?;
    let open = Open::Port { port, player };
    let (mut to, mut back) = tokio::time::timeout(Duration::from_secs(5), agent.open(&open)).await??;
    visitor.set_nodelay(true)?;
    let (mut r, mut w) = visitor.split();
    tokio::select! {
        done = agent.pace.copy(&mut r, &mut to) => done,
        done = agent.pace.copy(&mut back, &mut w) => done,
    }
}

/// The paths of one port, which leave with it.
struct Known<'a> {
    ports: &'a Ports,
    of: HashMap<SocketAddr, (u32, Instant)>,
}

impl Drop for Known<'_> {
    fn drop(&mut self) {
        let mut all = lock(&self.ports.paths);
        for (flow, _) in self.of.values() {
            all.remove(flow);
        }
    }
}

impl Known<'_> {
    fn flow(&mut self, agent: usize, socket: &Arc<UdpSocket>, from: SocketAddr, bytes: usize) -> Option<u32> {
        if !self.of.contains_key(&from) {
            let same = self.of.keys().filter(|a| a.ip() == from.ip()).count();
            if self.of.len() >= PATHS || same >= PATHS_EACH {
                return None;
            }
            let flow = self.ports.next.fetch_add(1, Relaxed) | ports::FLOW;
            let path = Path { agent, to: from, socket: socket.clone(), packets: 0, received: 0, sent: 0 };
            lock(&self.ports.paths).insert(flow, path);
            self.of.insert(from, (flow, Instant::now()));
        }
        let known = self.of.get_mut(&from)?;
        known.1 = Instant::now();
        if let Some(p) = lock(&self.ports.paths).get_mut(&known.0) {
            p.packets = p.packets.saturating_add(1);
            p.received = p.received.saturating_add(bytes);
        }
        Some(known.0)
    }

    fn sweep(&mut self) {
        let mut all = lock(&self.ports.paths);
        self.of.retain(|_, (flow, last)| {
            let stays = last.elapsed() < IDLE;
            if !stays {
                all.remove(flow);
            }
            stays
        });
    }
}

async fn packets(shared: &Shared, agent: &Agent, socket: Arc<UdpSocket>, port: u16) {
    let mut known = Known { ports: &shared.ports, of: HashMap::new() };
    let mut b = vec![0; 2048];
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = tick.tick() => known.sweep(),
            got = socket.recv_from(&mut b) => {
                let Ok((n, from)) = got else { continue };
                if !agent.pace.allows(n) {
                    continue;
                }
                if let Some(flow) = known.flow(agent.id(), &socket, from, n) {
                    agent.send(flow, &ports::mark(port, &b[..n]));
                }
            }
        }
    }
}
