//! The PCs connected to this server.
use crate::limits::lock;
use crate::pace::{self, Pace};
use crate::Shared;
use anyhow::{bail, Context, Result};
use fogat_protocol::frames::{self, Joiner};
use fogat_protocol::keys::{self, Pass};
use fogat_protocol::messages::{self, FromEdge, Open, Refusal, ToEdge};
use fogat_protocol::{names, ports};
use quinn::{Connection, RecvStream, SendStream};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering::Relaxed};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Connections one PC may be carrying at a time.
const PLACES: usize = 400;

pub struct Agent {
    pub connection: Connection,
    packet: AtomicU16,
    places: AtomicUsize,
    /// For its ports and its maps.
    pub pace: Pace,
    /// Its names that have a map to show.
    pub maps: Mutex<HashSet<String>>,
}

pub struct Place<'a>(&'a Agent);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.places.fetch_sub(1, Relaxed);
    }
}

impl Agent {
    pub fn id(&self) -> usize {
        self.connection.stable_id()
    }

    pub fn enter(&self) -> Option<Place<'_>> {
        let place = Place(self);
        (self.places.fetch_add(1, Relaxed) < PLACES).then_some(place)
    }

    pub async fn open(&self, what: &Open) -> Result<(SendStream, RecvStream)> {
        let (mut to, back) = self.connection.open_bi().await?;
        messages::write(&mut to, what).await?;
        Ok((to, back))
    }

    pub fn send(&self, flow: u32, data: &[u8]) {
        let most = self.connection.max_datagram_size().unwrap_or(1100);
        for part in frames::split(flow, self.packet.fetch_add(1, Relaxed), data, most) {
            let _ = self.connection.send_datagram(part);
        }
    }
}

pub async fn accept(shared: Arc<Shared>, endpoint: quinn::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        if !incoming.remote_address_validated() {
            // Answers to a false address stop here
            let _ = incoming.retry();
            continue;
        }
        let Some(permit) = shared.agents.enter(incoming.remote_address().ip()) else {
            incoming.refuse();
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(connection)) = tokio::time::timeout(Duration::from_secs(10), incoming).await else { return };
            let agent = Arc::new(Agent {
                connection,
                packet: AtomicU16::new(0),
                places: AtomicUsize::new(0),
                pace: Pace::new(pace::RATE),
                maps: Default::default(),
            });
            if let Err(why) = serve(&shared, &agent).await {
                println!("a PC left: {why:#}");
            }
            agent.connection.close(0u8.into(), b"");
            lock(&shared.names).retain(|_, a| a.id() != agent.id());
            shared.game.forget(agent.id());
            shared.ports.forget(agent.id());
        });
    }
}

async fn hello(shared: &Shared, agent: &Agent) -> Result<(Pass, SendStream, RecvStream)> {
    let (mut to, mut from) = agent.connection.accept_bi().await?;
    let ToEdge::Hello { version, pass, proof } = messages::read(&mut from).await? else { bail!("no greeting") };
    let refusal = if version != messages::VERSION {
        Refusal::Version
    } else {
        let mut tie = [0; 32];
        let tied = agent.connection.export_keying_material(&mut tie, keys::EXPORTER, b"").is_ok();
        match Pass::open(&pass, &shared.issuer, keys::now()) {
            Some(p) if tied && keys::verify(&p.device, &keys::connection_text(&tie), &proof) => {
                messages::write(&mut to, &FromEdge::Welcome).await?;
                return Ok((p, to, from));
            }
            _ => Refusal::Pass,
        }
    };
    messages::write(&mut to, &FromEdge::Refused { reason: refusal }).await?;
    to.finish()?;
    let _ = tokio::time::timeout(Duration::from_secs(2), to.stopped()).await;
    bail!("refused: {refusal:?}")
}

async fn serve(shared: &Arc<Shared>, agent: &Arc<Agent>) -> Result<()> {
    let (mut pass, _to, mut from) = tokio::time::timeout(Duration::from_secs(10), hello(shared, agent)).await??;
    let mut parts = Joiner::default();
    let messages = async {
        let (mut active, mut openings) = (Vec::new(), Vec::new());
        loop {
            let left = Duration::from_secs(pass.expires.saturating_sub(keys::now()));
            let next = tokio::time::timeout(left, messages::read(&mut from)).await.context("its pass ended")?;
            match next? {
                ToEdge::Renew { pass: text } => {
                    let new = Pass::open(&text, &shared.issuer, keys::now()).context("bad pass")?;
                    if new.device != pass.device {
                        bail!("a pass from another PC");
                    }
                    pass = new;
                }
                ToEdge::Active { names, maps, ports } => {
                    *lock(&agent.maps) = maps.into_iter().filter(|n| pass.names.contains(n)).collect();
                    (active, openings) = (names, ports);
                }
                ToEdge::Hello { .. } => bail!("greeted twice"),
            }
            active.retain(|n| pass.names.contains(n));
            active.truncate(names::PER_DEVICE);
            // Only its own, and one kind of opening for each
            let mut seen = HashSet::new();
            openings.retain(|o: &ports::Opening| {
                ports::RANGE.contains(&o.port)
                    && pass.ports.iter().any(|p| p.port == o.port && active.contains(&p.name))
                    && seen.insert(o.port)
            });
            shared.ports.set(shared, agent, &openings);
            let mut all = lock(&shared.names);
            all.retain(|n, a| a.id() != agent.id() || active.contains(n));
            for n in &active {
                // The newest connection wins: it is the same PC coming back
                all.insert(n.clone(), agent.clone());
            }
            println!("{} names online", all.len());
        }
    };
    let packets = async {
        loop {
            let d = agent.connection.read_datagram().await?;
            if let Some((flow, data)) = parts.add(d) {
                if flow & ports::FLOW == 0 {
                    shared.game.back(agent.id(), flow, &data).await;
                } else {
                    shared.ports.back(agent, flow, &data).await;
                }
            }
        }
    };
    tokio::select! {
        r = messages => r,
        r = packets => r,
    }
}
