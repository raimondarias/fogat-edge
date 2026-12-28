//! Joins each PC with its phones. What passes through is sealed between them:
//! the relay sees identifiers, sizes and times. It writes none of it down.
mod limits;

use axum::body::Bytes;
use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use fogat_protocol::keys;
use fogat_protocol::relay::{self, Frame, Hello};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use limits::{lock, Limiter, Permit};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(20);
const SILENCE: Duration = Duration::from_secs(60);
/// Bytes a phone may send in each window: it only sends orders.
const FROM_PHONE: (usize, Duration) = (512 * 1024, Duration::from_secs(10));
/// And a PC: consoles and lists for all its phones.
const FROM_PC: (usize, Duration) = (32 * 1024 * 1024, Duration::from_secs(10));
const ROOMS: usize = 20_000;
/// All the bytes waiting for phones, across every room. Dropping a slow phone
/// frees its share at once.
const MAX_QUEUED: u64 = 96 * 1024 * 1024;
/// Frames a single phone may have waiting to be read.
const PHONE_QUEUE: usize = 32;

/// A frame waiting for its phone. Counts its bytes while it lives.
struct Queued {
    data: Bytes,
    budget: Arc<AtomicU64>,
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.budget.fetch_sub(self.data.len() as u64, Relaxed);
    }
}

struct Room {
    id: u64,
    to_pc: mpsc::Sender<Frame>,
    phones: Mutex<HashMap<u32, mpsc::Sender<Queued>>>,
    next: AtomicU32,
    queued: Arc<AtomicU64>,
}

struct Relay {
    host: String,
    rooms: Mutex<HashMap<String, Arc<Room>>>,
    next: AtomicU64,
    pcs: Arc<Limiter>,
    phones: Arc<Limiter>,
    queued: Arc<AtomicU64>,
}

pub fn router(host: &str) -> Router {
    let minute = Duration::from_secs(60);
    let relay = Arc::new(Relay {
        host: host.into(),
        rooms: Default::default(),
        next: AtomicU64::new(1),
        pcs: Limiter::new(minute, 60, 30),
        phones: Limiter::new(minute, 120, 60),
        queued: Default::default(),
    });
    let watched = Arc::downgrade(&relay);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(minute).await;
            let Some(relay) = watched.upgrade() else { return };
            relay.pcs.sweep();
            relay.phones.sweep();
        }
    });
    Router::new()
        .route(relay::PC_PATH, get(pc))
        .route(relay::PHONE_PATH, get(phone))
        .with_state(relay)
}

/// nginx puts the real address here; this service only listens on the machine itself.
fn enter(limiter: &Arc<Limiter>, headers: &HeaderMap) -> Option<Permit> {
    let ip = headers.get("x-real-ip").and_then(|v| v.to_str().ok()).and_then(|t| t.parse().ok());
    limiter.enter(ip.unwrap_or(IpAddr::from([127, 0, 0, 1])))
}

fn sized(ws: WebSocketUpgrade) -> WebSocketUpgrade {
    // Little is kept for whoever does not read
    ws.max_message_size(relay::LARGEST + 5).max_frame_size(relay::LARGEST + 5).max_write_buffer_size(1 << 20)
}

/// Browsers send the page's origin: only Fogat's own phone app may connect.
/// Native clients do not send one.
fn origin_allowed(relay: &Relay, headers: &HeaderMap) -> bool {
    match headers.get("origin").and_then(|v| v.to_str().ok()) {
        None => true,
        Some(origin) => origin == format!("https://{}", relay.host),
    }
}

async fn pc(State(relay): State<Arc<Relay>>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    if !origin_allowed(&relay, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match enter(&relay.pcs, &headers) {
        Some(permit) => sized(ws).on_upgrade(move |socket| async move {
            let _permit = permit;
            serve_pc(relay, socket).await;
        }),
        None => StatusCode::TOO_MANY_REQUESTS.into_response(),
    }
}

async fn phone(State(relay): State<Arc<Relay>>, headers: HeaderMap, ws: WebSocketUpgrade) -> Response {
    if !origin_allowed(&relay, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match enter(&relay.phones, &headers) {
        Some(permit) => sized(ws).on_upgrade(move |socket| async move {
            let _permit = permit;
            serve_phone(relay, socket).await;
        }),
        None => StatusCode::TOO_MANY_REQUESTS.into_response(),
    }
}

async fn read_text(socket: &mut WebSocket) -> Option<String> {
    match timeout(PATIENCE, socket.recv()).await.ok()?? {
        Ok(Message::Text(t)) => Some(t.to_string()),
        _ => None,
    }
}

struct Tempo((usize, Duration), Instant, usize);

impl Tempo {
    fn new(limit: (usize, Duration)) -> Self {
        Self(limit, Instant::now(), 0)
    }
    fn allows(&mut self, bytes: usize) -> bool {
        if self.1.elapsed() > self.0 .1 {
            (self.1, self.2) = (Instant::now(), 0);
        }
        self.2 += bytes + 64;
        self.2 <= self.0 .0
    }
}

async fn write(sink: &mut SplitSink<WebSocket, Message>, message: Message) -> Option<()> {
    timeout(PATIENCE, sink.send(message)).await.ok()?.ok()
}

/// Its room, once it proves that the key is its own.
async fn greet(relay: &Relay, socket: &mut WebSocket) -> Option<String> {
    let mut random = [0; 32];
    SystemRandom::new().fill(&mut random).ok()?;
    let nonce = B64.encode(random);
    socket.send(Message::Text(nonce.as_str().into())).await.ok()?;
    let hello: Hello = serde_json::from_str(&read_text(socket).await?).ok()?;
    let text = relay::hello_text(&relay.host, &nonce);
    let good = keys::is_public_key(&hello.key) && keys::verify(&hello.key, &text, &hello.signature);
    good.then(|| relay::room_of(&hello.key))
}

async fn serve_pc(relay: Arc<Relay>, mut socket: WebSocket) {
    let Some(name) = greet(&relay, &mut socket).await else { return };
    let (to_pc, mut outgoing) = mpsc::channel(256);
    let room = Arc::new(Room {
        id: relay.next.fetch_add(1, Relaxed),
        to_pc,
        phones: Default::default(),
        next: AtomicU32::new(1),
        queued: Arc::clone(&relay.queued),
    });
    {
        let mut rooms = lock(&relay.rooms);
        if rooms.len() >= ROOMS && !rooms.contains_key(&name) {
            return;
        }
        // The same PC again: its previous connection was lost and it drops here
        if let Some(old) = rooms.insert(name.clone(), room.clone()) {
            lock(&old.phones).clear();
        }
    }
    let _ = pass_pc(&room, socket, &mut outgoing).await;
    let mut rooms = lock(&relay.rooms);
    if rooms.get(&name).is_some_and(|r| r.id == room.id) {
        rooms.remove(&name);
    }
    drop(rooms);
    lock(&room.phones).clear();
}

async fn pass_pc(room: &Room, mut socket: WebSocket, outgoing: &mut mpsc::Receiver<Frame>) -> Option<()> {
    socket.send(Message::Text(relay::OPEN.into())).await.ok()?;
    let (mut sink, mut stream) = socket.split();
    let mut ping = tokio::time::interval(PING);
    let (mut heard, mut tempo) = (Instant::now(), Tempo::new(FROM_PC));
    loop {
        tokio::select! {
            message = stream.next() => {
                heard = Instant::now();
                let data = match message?.ok()? {
                    Message::Binary(data) => data,
                    Message::Close(_) => return None,
                    _ => continue,
                };
                if !tempo.allows(data.len()) {
                    return None;
                }
                match Frame::open(data)? {
                    Frame::Data(id, data) => {
                        // A phone that does not keep up is let go: it comes back by itself.
                        // The bytes of all queues are bounded too.
                        let bytes = data.len() as u64;
                        let previous = room.queued.fetch_add(bytes, Relaxed);
                        if previous.saturating_add(bytes) > MAX_QUEUED {
                            room.queued.fetch_sub(bytes, Relaxed);
                            lock(&room.phones).remove(&id);
                        } else {
                            let queued = Queued { data, budget: Arc::clone(&room.queued) };
                            let mut phones = lock(&room.phones);
                            if phones
                                .get(&id)
                                .is_some_and(|p| p.try_send(queued).is_err())
                            {
                                phones.remove(&id);
                            }
                        }
                    }
                    Frame::Closed(id) => { lock(&room.phones).remove(&id); }
                    Frame::Opened(_) => return None,
                }
            }
            Some(frame) = outgoing.recv() => write(&mut sink, Message::Binary(frame.seal())).await?,
            _ = ping.tick() => {
                if heard.elapsed() > SILENCE {
                    return None;
                }
                write(&mut sink, Message::Ping(Bytes::new())).await?;
            }
        }
    }
}

async fn serve_phone(relay: Arc<Relay>, mut socket: WebSocket) {
    let Some(name) = read_text(&mut socket).await else { return };
    let room = lock(&relay.rooms).get(&name).cloned();
    let Some(room) = room.filter(|_| relay::is_room(&name)) else {
        let _ = socket.send(Message::Text(relay::OFFLINE.into())).await;
        return;
    };
    let id = room.next.fetch_add(1, Relaxed);
    let (to_phone, mut outgoing) = mpsc::channel(PHONE_QUEUE);
    {
        let mut phones = lock(&room.phones);
        if phones.len() >= relay::PHONES {
            return;
        }
        phones.insert(id, to_phone);
    }
    if room.to_pc.try_send(Frame::Opened(id)).is_ok() {
        let _ = pass_phone(&room, id, socket, &mut outgoing).await;
    }
    lock(&room.phones).remove(&id);
    let _ = room.to_pc.send(Frame::Closed(id)).await;
}

async fn pass_phone(room: &Room, id: u32, mut socket: WebSocket, outgoing: &mut mpsc::Receiver<Queued>) -> Option<()> {
    socket.send(Message::Text(relay::OPEN.into())).await.ok()?;
    let (mut sink, mut stream) = socket.split();
    let mut check = tokio::time::interval(PING);
    let (mut heard, mut tempo) = (Instant::now(), Tempo::new(FROM_PHONE));
    loop {
        tokio::select! {
            message = stream.next() => {
                heard = Instant::now();
                match message?.ok()? {
                    Message::Binary(data) => {
                        if !tempo.allows(data.len()) || data.len() > relay::LARGEST {
                            return None;
                        }
                        timeout(PATIENCE, room.to_pc.send(Frame::Data(id, data))).await.ok()?.ok()?;
                    }
                    Message::Close(_) => return None,
                    _ => {}
                }
            }
            data = outgoing.recv() => match data {
                Some(queued) => {
                    let data = queued.data.clone();
                    drop(queued);
                    write(&mut sink, Message::Binary(data)).await?
                }
                None => {
                    // The PC sent it away or is gone
                    let frame = CloseFrame { code: close_code::NORMAL, reason: "".into() };
                    return write(&mut sink, Message::Close(Some(frame))).await;
                }
            },
            _ = check.tick() => {
                if heard.elapsed() > SILENCE {
                    return None;
                }
                write(&mut sink, Message::Ping(Bytes::new())).await?;
            }
        }
    }
}
