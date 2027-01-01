//! auth.xero.lol: which PC owns each subdomain. A PC is its public key, and it
//! signs every request. An account is optional: it only groups PCs, so that the
//! subdomains outlive any of them.
mod discord;
mod feedback;
mod guests;
mod secrets;
mod store;

use anyhow::{Context, Result};
use axum::extract::Query;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use discord::{Desk, Discord};
use fogat_protocol::guests::{Badge, BADGE_SECONDS};
use fogat_protocol::{keys, names};
use serde::{Deserialize, Serialize};
use serde_json::json;
use secrets::Meter;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use store::{Problem, Store};
use std::time::Duration;
use tokio::sync::Semaphore;

/// The page of the guests. Another one can only be tried in a debug build.
const PANEL: &str = "https://app.xero.lol";
const PASS_SECONDS: u64 = 3600;
const DAY: u64 = 86400;
const QUARTER: u64 = 900;

#[derive(Clone, Serialize, Deserialize)]
struct Region {
    id: String,
    city: String,
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct Config {
    listen: std::net::SocketAddr,
    database: String,
    /// A file with its key. Without it the accounts cannot be read by anyone.
    database_key: String,
    issuer_key: String,
    regions: Vec<Region>,
    #[serde(default)]
    discord: Option<discord::Settings>,
    /// A file with the address of the channel for people's comments.
    #[serde(default)]
    feedback: Option<String>,
}

struct App {
    store: Mutex<Store>,
    issuer: keys::Key,
    regions: Vec<Region>,
    meter: Mutex<Meter>,
    /// Checking a password takes memory on purpose: two at a time.
    hashing: Semaphore,
    /// Comments with files being read at once.
    uploads: Semaphore,
    /// Checked when the user does not exist, to take the same time.
    decoy: String,
    /// Without it, everything but Discord works.
    discord: Option<Discord>,
    desk: Mutex<Desk>,
    feedback: Option<feedback::Channel>,
    panel: String,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn no(status: StatusCode, error: &str) -> Response {
    (status, [("content-type", "application/json")], json!({ "error": error }).to_string()).into_response()
}

fn yes(v: serde_json::Value) -> Response {
    ([("content-type", "application/json"), ("cache-control", "no-store")], v.to_string()).into_response()
}

fn why(p: Problem) -> Response {
    match p {
        Problem::Name(names::Problem::Length) => no(StatusCode::BAD_REQUEST, "length"),
        Problem::Name(names::Problem::Characters) => no(StatusCode::BAD_REQUEST, "characters"),
        Problem::Name(names::Problem::Reserved) => no(StatusCode::CONFLICT, "reserved"),
        Problem::Taken => no(StatusCode::CONFLICT, "taken"),
        Problem::Limit => no(StatusCode::CONFLICT, "limit"),
        Problem::NotYours => no(StatusCode::NOT_FOUND, "missing"),
        Problem::Ports => no(StatusCode::CONFLICT, "ports"),
        Problem::NoPorts => no(StatusCode::CONFLICT, "no-ports"),
        Problem::User => no(StatusCode::CONFLICT, "user"),
        Problem::Linked => no(StatusCode::CONFLICT, "linked"),
        Problem::NoAccount => no(StatusCode::FORBIDDEN, "credentials"),
        Problem::Merge => no(StatusCode::CONFLICT, "merge"),
        Problem::Discord => no(StatusCode::CONFLICT, "discord-taken"),
        Problem::NoDiscord => no(StatusCode::CONFLICT, "discord-needed"),
        Problem::Guests => no(StatusCode::CONFLICT, "guests"),
        Problem::Yourself => no(StatusCode::CONFLICT, "yourself"),
        Problem::OnlyDiscord => no(StatusCode::CONFLICT, "discord-only"),
        Problem::Busy => no(StatusCode::TOO_MANY_REQUESTS, "slow"),
        Problem::Database(e) => {
            println!("database: {e}");
            no(StatusCode::INTERNAL_SERVER_ERROR, "server")
        }
    }
}

impl App {
    fn new(store: Store, issuer: keys::Key, regions: Vec<Region>, discord: Option<Discord>) -> Option<Self> {
        Some(Self {
            store: Mutex::new(store),
            issuer,
            regions,
            meter: Default::default(),
            hashing: Semaphore::new(2),
            uploads: Semaphore::new(4),
            decoy: secrets::hash("nobody has this one")?,
            discord,
            desk: Default::default(),
            feedback: None,
            panel: PANEL.into(),
        })
    }

    fn allow(&self, what: &str, who: &str, most: u32, seconds: u64) -> bool {
        lock(&self.meter).allow(what, who, most, seconds, keys::now())
    }

    /// Takes the same time when the account does not exist. One made with
    /// Discord may have no password.
    fn knows(&self, user: &str, password: &str) -> Result<bool, Response> {
        let known = lock(&self.store).password_of(user).map_err(why)?.filter(|h| !h.is_empty());
        let good = secrets::matches(password, known.as_deref().unwrap_or(&self.decoy));
        let Some(known) = known.filter(|_| good) else { return Ok(false) };
        if secrets::is_weaker(&known) {
            // Before taking the database: it is slow on purpose
            let stronger = hash(password)?;
            lock(&self.store).rehash(user, &known, &stronger).map_err(why)?;
        }
        Ok(true)
    }
}

/// The PC a request comes from, once its signature is checked.
fn device(method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Result<String, Response> {
    let get = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let (device, signature) = (get("x-fogat-device"), get("x-fogat-signature"));
    let time: u64 = get("x-fogat-time").parse().unwrap_or(0);
    let text = keys::request_text(method.as_str(), uri.path(), time, body);
    if !keys::is_public_key(device) || !keys::verify(device, &text, signature) {
        return Err(no(StatusCode::UNAUTHORIZED, "signature"));
    }
    if keys::now().abs_diff(time) > keys::CLOCK_MARGIN {
        return Err(no(StatusCode::UNAUTHORIZED, "clock"));
    }
    Ok(device.to_string())
}

#[derive(Deserialize)]
struct Claim {
    name: String,
    region: String,
    /// The name it replaces, if any.
    #[serde(default)]
    instead_of: Option<String>,
}

#[derive(Deserialize)]
struct Release {
    name: String,
}

#[derive(Deserialize)]
struct GivenBack {
    port: u16,
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    label: String,
}

#[derive(Deserialize)]
/// The password, or a ticket of the Discord it is linked to.
struct Own {
    #[serde(default)]
    password: String,
    #[serde(default)]
    ticket: String,
    #[serde(default)]
    new_password: String,
}

#[derive(Deserialize)]
struct Trip {
    port: u16,
    path: String,
}

#[derive(Deserialize)]
struct Entry {
    ticket: String,
    #[serde(default)]
    label: String,
    /// For an account that does not exist yet.
    #[serde(default)]
    username: Option<String>,
}

#[derive(Deserialize)]
struct Decision {
    id: String,
    approve: bool,
}

#[derive(Deserialize)]
struct Which {
    device: String,
}

#[derive(Deserialize)]
struct Withdrawal {
    person: String,
    server: i64,
}

/// A link that its PC takes back.
#[derive(Deserialize)]
struct Dropped {
    digest: String,
}

/// What a browser sends. Each request uses some of it.
#[derive(Deserialize)]
struct FromBrowser {
    /// The digest that stands for its secret, and later the secret itself.
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    verifier: String,
    #[serde(default)]
    ticket: String,
    /// An invitation.
    #[serde(default)]
    id: String,
    #[serde(default)]
    accept: bool,
    /// The public key it made for that PC.
    #[serde(default)]
    key: String,
    /// What it says of the link it opened.
    #[serde(default)]
    word: String,
}

/// The names a device gives to its servers, with what each server is called.
#[derive(Deserialize)]
struct Holding {
    label: String,
    have: std::collections::BTreeMap<String, String>,
    /// The one a person has just given to a server there.
    take: Option<String>,
}

/// Extra things an answer may carry, besides the pass.
type Extra = serde_json::Map<String, serde_json::Value>;
type Outcome = Result<Extra, Response>;

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(body).map_err(|_| no(StatusCode::BAD_REQUEST, "request"))
}

fn slow() -> Response {
    no(StatusCode::TOO_MANY_REQUESTS, "slow")
}

fn broken() -> Response {
    no(StatusCode::INTERNAL_SERVER_ERROR, "server")
}

fn hash(password: &str) -> Result<String, Response> {
    secrets::hash(password).ok_or_else(broken)
}

/// The codes to show once, and what is stored of them.
fn codes() -> Result<(serde_json::Value, Vec<Vec<u8>>), Response> {
    let all: Vec<String> = (0..secrets::CODES).map_while(|_| secrets::code()).collect();
    if all.len() < secrets::CODES {
        return Err(broken());
    }
    let digests = all.iter().map(|c| secrets::code_digest(c)).collect();
    Ok((json!(all), digests))
}

fn hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
        )
}

fn shown(text: &str) -> String {
    let t: String = text.chars().filter(|c| !hidden_char(*c)).take(40).collect();
    t.trim().into()
}

fn label(text: &str) -> String {
    let t = shown(text);
    if t.is_empty() { "PC".into() } else { t }
}

/// Same shape as an address, without its reserved words.
fn usable(user: &str) -> Result<(), Response> {
    match names::check(user) {
        Err(names::Problem::Length) => Err(no(StatusCode::BAD_REQUEST, "user-length")),
        Err(names::Problem::Characters) => Err(no(StatusCode::BAD_REQUEST, "user-characters")),
        Err(names::Problem::Reserved) => Err(no(StatusCode::CONFLICT, "user")),
        Ok(()) => Ok(()),
    }
}

/// That whoever is at this PC is the owner, by the password or by Discord.
fn prove(app: &App, who: &str, own: &Own, now: u64) -> Result<(), Response> {
    if !own.ticket.is_empty() {
        let person = lock(&app.desk).look(&own.ticket, who, now).ok_or_else(|| no(StatusCode::FORBIDDEN, "ticket"))?;
        if lock(&app.store).discord_of(who).map_err(why)?.as_ref() != Some(&person.id) {
            return Err(no(StatusCode::FORBIDDEN, "discord-other"));
        }
        lock(&app.desk).spend(&own.ticket);
        return Ok(());
    }
    let me = lock(&app.store).account(who, now).map_err(why)?.ok_or_else(|| why(Problem::NoAccount))?;
    if app.knows(&me.username, &own.password)? { Ok(()) } else { Err(no(StatusCode::FORBIDDEN, "current")) }
}

fn act(app: &App, who: &str, ip: &str, method: &Method, path: &str, body: &[u8]) -> Outcome {
    let now = keys::now();
    let mut extra = Extra::new();
    let store = || lock(&app.store);
    match (method.as_str(), path) {
        ("POST", "/v1/pass") => {}
        (_, "/v1/names") => {
            if !app.allow("names", ip, 40, DAY) || !app.allow("names", who, 20, DAY) {
                return Err(slow());
            }
            if *method == Method::POST {
                let c: Claim = parse(body)?;
                if !app.regions.iter().any(|r| r.id == c.region) {
                    return Err(no(StatusCode::BAD_REQUEST, "region"));
                }
                store().claim(who, &names::tidy(&c.name), &c.region, c.instead_of.as_deref(), now).map_err(why)?;
            } else {
                store().release(who, &parse::<Release>(body)?.name, now).map_err(why)?;
            }
        }
        ("POST", "/v1/holders") => {
            if !app.allow("holders", ip, 2000, DAY) || !app.allow("holders", who, 800, DAY) {
                return Err(slow());
            }
            let h: Holding = parse(body)?;
            if h.have.len() > names::PER_ACCOUNT {
                return Err(no(StatusCode::BAD_REQUEST, "request"));
            }
            let have: Vec<_> = h.have.into_iter().map(|(name, server)| (name, shown(&server))).collect();
            store().hold(who, &label(&h.label), &have, h.take.as_deref()).map_err(why)?;
        }
        (_, "/v1/ports") => {
            if !app.allow("ports", ip, 60, DAY) || !app.allow("ports", who, 40, DAY) {
                return Err(slow());
            }
            if *method == Method::POST {
                let random = secrets::random(8).and_then(|r| r.try_into().ok()).map(u64::from_be_bytes).ok_or_else(broken)?;
                let port = store().add_port(who, &parse::<Release>(body)?.name, random, now).map_err(why)?;
                extra.insert("port".into(), json!(port));
            } else {
                store().remove_port(who, parse::<GivenBack>(body)?.port).map_err(why)?;
            }
        }
        ("POST", "/v1/account/register" | "/v1/account/login" | "/v1/account/recover" | "/v1/account/ask") => {
            let c: Credentials = parse(body)?;
            let (user, label) = (names::tidy(&c.username), label(&c.label));
            // Before it becomes a key of the rate limiter: nobody gets to
            // make those grow with a long name.
            usable(&user)?;
            // By address and user together, so nobody can lock another person out;
            // the wide limit by user stops guesses that come from many places.
            if !app.allow("tries", ip, 40, QUARTER)
                || !app.allow("tries", &format!("{ip}|{user}"), 10, QUARTER)
                || !app.allow("user", &user, 200, DAY)
            {
                return Err(slow());
            }
            let kind = path.rsplit('/').next().unwrap_or("");
            if kind != "login" && !secrets::acceptable(&user, &c.password) {
                return Err(no(StatusCode::BAD_REQUEST, "password"));
            }
            match kind {
                "register" => {
                    usable(&user)?;
                    if !app.allow("register", ip, 5, DAY) {
                        return Err(slow());
                    }
                    let (shown, kept) = codes()?;
                    let hash = hash(&c.password)?;
                    store().register(who, &label, &user, &hash, &kept, now).map_err(why)?;
                    extra.insert("codes".into(), shown);
                }
                "login" => {
                    if !app.knows(&user, &c.password)? {
                        return Err(no(StatusCode::FORBIDDEN, "credentials"));
                    }
                    store().login(who, &label, &user, now).map_err(why)?;
                }
                "recover" => {
                    let code = secrets::code_digest(&c.code);
                    let hash = hash(&c.password)?;
                    store().recover(who, &label, &user, &code, &hash, now).map_err(why)?;
                }
                _ => {
                    let random = secrets::random(18).ok_or_else(broken)?;
                    let number = format!("{:02}", 10 + u32::from(random[0]) * 90 / 256);
                    let id: String = random[1..].iter().map(|b| format!("{b:02x}")).collect();
                    let hash = hash(&c.password)?;
                    store().ask(who, &label, &user, &hash, &id, &number, now).map_err(why)?;
                    extra.insert("number".into(), json!(number));
                    extra.insert("seconds".into(), json!(store::APPROVAL));
                }
            }
        }
        ("POST", "/v1/account/password" | "/v1/account/codes" | "/v1/account/delete" | "/v1/account/discord-unlink") => {
            let own: Own = parse(body)?;
            if !app.allow("own", who, 10, QUARTER) {
                return Err(slow());
            }
            let me = store().account(who, now).map_err(why)?.ok_or_else(|| why(Problem::NoAccount))?;
            // Before spending the ticket
            if path.ends_with("password") && !secrets::acceptable(&me.username, &own.new_password) {
                return Err(no(StatusCode::BAD_REQUEST, "password"));
            }
            prove(app, who, &own, now)?;
            if path.ends_with("password") {
                let hash = hash(&own.new_password)?;
                store().set_password(who, &hash).map_err(why)?;
            } else if path.ends_with("codes") {
                let (shown, kept) = codes()?;
                store().set_codes(who, &kept).map_err(why)?;
                extra.insert("codes".into(), shown);
            } else if path.ends_with("unlink") {
                store().unlink_discord(who).map_err(why)?;
            } else {
                store().delete(who, now).map_err(why)?;
            }
        }
        ("POST", "/v1/account/discord") => {
            let trip: Trip = parse(body)?;
            let Some(discord) = &app.discord else { return Err(no(StatusCode::NOT_FOUND, "discord-off")) };
            if !app.allow("trips", ip, 40, QUARTER) || !app.allow("trips", who, 15, QUARTER) {
                return Err(slow());
            }
            let state = lock(&app.desk).ask(who, trip.port, &trip.path, now);
            let state = state.ok_or_else(|| no(StatusCode::BAD_REQUEST, "request"))?;
            extra.insert("url".into(), json!(discord.door(&state).ok_or_else(broken)?));
        }
        ("POST", "/v1/account/discord-enter") => {
            let entry: Entry = parse(body)?;
            if !app.allow("own", who, 20, QUARTER) {
                return Err(slow());
            }
            let person = lock(&app.desk).look(&entry.ticket, who, now);
            let person = person.ok_or_else(|| no(StatusCode::FORBIDDEN, "ticket"))?;
            let label = label(&entry.label);
            let known = store().username_of_discord(&person.id).map_err(why)?;
            match (known, entry.username) {
                (Some(user), _) => store().login(who, &label, &user, now).map_err(why)?,
                (None, None) => {
                    // The ticket stays, for when the username is chosen
                    extra.insert("suggestion".into(), json!(discord::suggestion(&person.name)));
                    return Ok(extra);
                }
                (None, Some(user)) => {
                    let user = names::tidy(&user);
                    usable(&user)?;
                    if !app.allow("register", ip, 5, DAY) {
                        return Err(slow());
                    }
                    let (shown, kept) = codes()?;
                    store().register_with_discord(who, &label, &user, (&person.id, &person.name), &kept, now).map_err(why)?;
                    extra.insert("codes".into(), shown);
                }
            }
            lock(&app.desk).spend(&entry.ticket);
        }
        // Whoever links a Discord can come in with it later: it takes the password too
        ("POST", "/v1/account/discord-link") => {
            let own: Own = parse(body)?;
            if !app.allow("own", who, 10, QUARTER) {
                return Err(slow());
            }
            let person = lock(&app.desk).look(&own.ticket, who, now);
            let person = person.ok_or_else(|| no(StatusCode::FORBIDDEN, "ticket"))?;
            prove(app, who, &Own { password: own.password, ticket: String::new(), new_password: String::new() }, now)?;
            store().link_discord(who, &person.id, &person.name).map_err(why)?;
            lock(&app.desk).spend(&own.ticket);
        }
        ("POST", "/v1/account/decide") => {
            let d: Decision = parse(body)?;
            store().decide(who, &d.id, d.approve, now).map_err(why)?;
        }
        ("POST", "/v1/account/unlink") => store().unlink(who, &parse::<Which>(body)?.device).map_err(why)?,
        ("POST", "/v1/guests/invite") => {
            let invite: guests::Invite = parse(body)?;
            if !invite.is_sane(now) {
                return Err(no(StatusCode::BAD_REQUEST, "request"));
            }
            if !app.allow("invites", ip, 120, DAY) || !app.allow("invites", who, 60, DAY) {
                return Err(slow());
            }
            store().invite(who, &invite, now).map_err(why)?;
            extra.insert("guests".into(), json!(store().sent(who).map_err(why)?));
        }
        ("POST", "/v1/guests/link") => {
            let link: guests::Link = parse(body)?;
            if !link.is_sane(now) {
                return Err(no(StatusCode::BAD_REQUEST, "request"));
            }
            if !app.allow("invites", ip, 120, DAY) || !app.allow("invites", who, 60, DAY) {
                return Err(slow());
            }
            store().add_link(who, &link, now).map_err(why)?;
        }
        ("POST", "/v1/guests/unlink") => store().drop_link(who, &parse::<Dropped>(body)?.digest).map_err(why)?,
        ("POST", "/v1/guests/withdraw") => {
            let w: Withdrawal = parse(body)?;
            store().withdraw(who, &w.person, w.server).map_err(why)?;
            extra.insert("guests".into(), json!(store().sent(who).map_err(why)?));
        }
        // The phone app has both sides: with its account it also opens what others share with it
        ("POST", "/v1/guests/session") => {
            if !app.allow("enter", ip, 40, QUARTER) || !app.allow("enter", who, 20, QUARTER) {
                return Err(slow());
            }
            let (person, name) = store().person_of(who).map_err(why)?;
            let token = store().open_session(&person, &name, now).map_err(why)?.ok_or_else(broken)?;
            extra.insert("session".into(), json!(token));
            extra.insert("person".into(), json!(person));
            extra.insert("name".into(), json!(name));
        }
        ("POST", "/v1/guests/list") => {
            extra.insert("guests".into(), json!(store().sent(who).map_err(why)?));
        }
        _ => return Err(no(StatusCode::NOT_FOUND, "request")),
    }
    Ok(extra)
}

/// What a guest does from their browser. There is no cookie: the page itself
/// sends its secret, so no other page can do anything in its name.
fn browse(app: &App, ip: &str, token: &str, path: &str, body: &[u8]) -> Result<serde_json::Value, Response> {
    let now = keys::now();
    let b: FromBrowser = parse(body)?;
    let store = || lock(&app.store);
    match path {
        "/v1/web/discord" => {
            let Some(discord) = &app.discord else { return Err(no(StatusCode::NOT_FOUND, "discord-off")) };
            if !app.allow("trips", ip, 40, QUARTER) {
                return Err(slow());
            }
            if !keys::is_public_key(&b.challenge) {
                return Err(no(StatusCode::BAD_REQUEST, "request"));
            }
            let state = lock(&app.desk).ask_page(&format!("web:{}", b.challenge), &app.panel, now);
            let state = state.ok_or_else(slow)?;
            return Ok(json!({ "url": discord.door(&state).ok_or_else(broken)? }));
        }
        "/v1/web/enter" => {
            if !app.allow("enter", ip, 40, QUARTER) {
                return Err(slow());
            }
            let person = lock(&app.desk).look(&b.ticket, &guests::traveller(&b.verifier), now);
            let person = person.ok_or_else(|| no(StatusCode::FORBIDDEN, "ticket"))?;
            lock(&app.desk).spend(&b.ticket);
            let token = store().open_session(&person.id, &person.name, now).map_err(why)?.ok_or_else(broken)?;
            return Ok(json!({ "session": token, "name": person.name, "person": person.id }));
        }
        "/v1/web/offer" => {
            if !app.allow("links", ip, 60, QUARTER) {
                return Err(slow());
            }
            return Ok(json!(store().offer(&b.word, now).map_err(why)?));
        }
        _ => {}
    }
    let me = store().session(token, now).map_err(why)?.ok_or_else(|| no(StatusCode::UNAUTHORIZED, "session"))?;
    let mut taken = None;
    match path {
        "/v1/web/invitations" => {}
        "/v1/web/take" => {
            if !app.allow("links", ip, 60, QUARTER) {
                return Err(slow());
            }
            taken = Some(store().take_link(&me, &b.word, now).map_err(why)?);
        }
        "/v1/web/answer" => store().reply(&me, &b.id, b.accept).map_err(why)?,
        "/v1/web/badge" => {
            if !app.allow("badge", &me.person, 60, QUARTER) {
                return Err(slow());
            }
            if !keys::is_public_key(&b.key) {
                return Err(no(StatusCode::BAD_REQUEST, "request"));
            }
            let room = store().room_for(&me.person, &b.id, now).map_err(why)?;
            let badge = Badge { person: me.person, name: me.name, key: b.key, room, expires: now + BADGE_SECONDS };
            return Ok(json!({ "badge": badge.seal(&app.issuer).ok_or_else(broken)? }));
        }
        "/v1/web/leave" => {
            store().close_session(token).map_err(why)?;
            return Ok(json!({}));
        }
        _ => return Err(no(StatusCode::NOT_FOUND, "request")),
    }
    let all = store().received(&me.person, now).map_err(why)?;
    Ok(json!({ "person": me.person, "name": me.name, "invitations": all, "taken": taken }))
}

/// Only the page of the guests may read the answers.
async fn from_browser(State(app): State<Arc<App>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    if text("origin") != app.panel {
        return no(StatusCode::FORBIDDEN, "origin");
    }
    let panel = app.panel.clone();
    let mut answer = if method == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        let ip = address(&headers);
        let token = text("authorization").strip_prefix("Bearer ").unwrap_or_default().to_string();
        if app.allow("all", &ip, 600, QUARTER) {
            let path = uri.path().to_string();
            let done = tokio::task::spawn_blocking(move || match browse(&app, &ip, &token, &path, &body) {
                Ok(v) => yes(v),
                Err(r) => r,
            });
            done.await.unwrap_or_else(|_| broken())
        } else {
            slow()
        }
    };
    let all = [
        ("access-control-allow-origin", panel.as_str()),
        ("access-control-allow-methods", "POST"),
        ("access-control-allow-headers", "authorization, content-type"),
        ("access-control-max-age", "86400"),
        ("vary", "origin"),
    ];
    for (name, value) in all {
        if let Ok(value) = value.parse() {
            answer.headers_mut().insert(name, value);
        }
    }
    answer
}

/// nginx puts the real address here; this service only listens on the machine itself
fn address(headers: &HeaderMap) -> String {
    secrets::neighbour(headers.get("x-real-ip").and_then(|v| v.to_str().ok()).unwrap_or(""))
}

async fn handle(State(app): State<Arc<App>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let who = match device(&method, &uri, &headers, &body) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let ip = address(&headers);
    if !app.allow("all", &ip, 600, QUARTER) {
        return slow();
    }
    let path = uri.path().to_string();
    let held = app.clone();
    let _turn = match path.starts_with("/v1/account/") {
        true => held.hashing.acquire().await.ok(),
        false => None,
    };
    let done = tokio::task::spawn_blocking(move || {
        let mut answer = match act(&app, &who, &ip, &method, &path, &body) {
            Ok(extra) => extra,
            Err(r) => return r,
        };
        // Every answer brings a fresh pass with the names as they are now
        let now = keys::now();
        let (mine, account, ports, holders, limit) = {
            let store = lock(&app.store);
            let all = || {
                let (mine, account) = (store.of(&who, now)?, store.account(&who, now)?);
                Ok((mine, account, store.ports(&who)?, store.holders(&who)?, store.limit_of(&who)?))
            };
            match all() {
                Ok(all) => all,
                Err(p) => return why(p),
            }
        };
        let expires = now + PASS_SECONDS;
        let holder = |name: &str| {
            let h = holders.iter().find(|h| h.name == name)?;
            Some(json!({ "here": h.device == who, "device": h.label, "server": h.server }))
        };
        let shown: Vec<_> =
            mine.iter().map(|(name, region)| json!({ "name": name, "region": region, "holder": holder(name) })).collect();
        let pass = keys::Pass { device: who, names: mine.iter().map(|n| n.0.clone()).collect(), ports: ports.clone(), expires };
        let Some(pass) = pass.seal(&app.issuer) else { return broken() };
        answer.insert("pass".into(), json!(pass));
        answer.insert("expires".into(), json!(expires));
        answer.insert("names".into(), json!(shown));
        answer.insert("limit".into(), json!(limit));
        answer.insert("ports".into(), json!(ports));
        answer.insert("regions".into(), json!(app.regions));
        answer.insert("account".into(), json!(account));
        answer.insert("discord".into(), json!(app.discord.is_some()));
        yes(serde_json::Value::Object(answer))
    });
    done.await.unwrap_or_else(|_| broken())
}

#[derive(Deserialize)]
struct Returned {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: String,
}

/// The browser, back from Discord. It is not signed: all it can do is take a
/// ticket to the PC that asked.
async fn returned(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<Returned>) -> Response {
    let page = |status, text: &'static str| (status, [("cache-control", "no-store")], text).into_response();
    let ip = address(&headers);
    let Some(discord) = &app.discord else { return page(StatusCode::NOT_FOUND, "Fogat") };
    if !app.allow("returned", &ip, 60, QUARTER) {
        return page(StatusCode::TOO_MANY_REQUESTS, "Too many tries. Wait a few minutes.");
    }
    let Some(back) = lock(&app.desk).back(&q.state, keys::now()) else {
        return page(StatusCode::BAD_REQUEST, "This link is no longer valid. Go back to Fogat and try again.");
    };
    let to = if q.code.is_empty() {
        back.refused()
    } else {
        match discord.person(&q.code).await {
            Ok(person) => lock(&app.desk).arrive(&back, person, keys::now()).unwrap_or_else(|| back.refused()),
            Err(e) => {
                println!("discord: {e}");
                back.refused()
            }
        }
    };
    (StatusCode::SEE_OTHER, [("location", to.as_str()), ("cache-control", "no-store"), ("referrer-policy", "no-referrer")]).into_response()
}

/// Not signed: whoever writes does not have to be anyone, so what holds back
/// abuse is how many each address may send, and all of them together.
async fn comment(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(channel) = &app.feedback else { return no(StatusCode::NOT_FOUND, "feedback-off") };
    let comment: feedback::Comment = match parse(&body) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !comment.is_sane() {
        return no(StatusCode::BAD_REQUEST, "request");
    }
    if !may_comment(&app, &headers) {
        return slow();
    }
    if channel.send(&comment, Vec::new(), keys::now()).await { yes(json!({})) } else { no(StatusCode::BAD_GATEWAY, "server") }
}

fn may_comment(app: &App, headers: &HeaderMap) -> bool {
    let ip = address(headers);
    app.allow("comment", &ip, 3, QUARTER) && app.allow("comments", &ip, 10, DAY) && app.allow("comments", "everyone", 300, DAY)
}

/// The same with files: `comment` first, and then up to four `file`.
async fn comment_with_files(State(app): State<Arc<App>>, headers: HeaderMap, mut form: Multipart) -> Response {
    let Some(channel) = &app.feedback else { return no(StatusCode::NOT_FOUND, "feedback-off") };
    // Before reading any of it: they are kept in memory
    if !may_comment(&app, &headers) {
        return slow();
    }
    let Ok(_place) = app.uploads.try_acquire() else { return slow() };
    let bad = || no(StatusCode::BAD_REQUEST, "request");
    let read = async {
        let first = form.next_field().await.ok()??;
        if first.name() != Some("comment") {
            return None;
        }
        let comment: feedback::Comment = serde_json::from_slice(&first.bytes().await.ok()?).ok()?;
        let (mut files, mut total) = (Vec::new(), 0);
        while let Some(field) = form.next_field().await.ok()? {
            let name = field.file_name()?.to_string();
            let bytes = field.bytes().await.ok()?;
            total += bytes.len();
            if files.len() == feedback::MOST_FILES || total > feedback::MOST_BYTES {
                return None;
            }
            files.push(feedback::Attached::new(files.len(), &name, bytes.to_vec())?);
        }
        comment.is_sane().then_some((comment, files))
    };
    let Ok(Some((comment, files))) = tokio::time::timeout(Duration::from_secs(60), read).await else { return bad() };
    if channel.send(&comment, files, keys::now()).await { yes(json!({})) } else { no(StatusCode::BAD_GATEWAY, "server") }
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(|| async { "Fogat" }))
        .route("/discord", get(returned))
        .route("/v1/pass", axum::routing::post(handle))
        .route("/v1/names", axum::routing::post(handle).delete(handle))
        .route("/v1/holders", axum::routing::post(handle))
        .route("/v1/ports", axum::routing::post(handle).delete(handle))
        .route("/v1/account/{what}", axum::routing::post(handle))
        .route("/v1/guests/{what}", axum::routing::post(handle))
        .route("/v1/web/{what}", axum::routing::post(from_browser).options(from_browser))
        .layer(DefaultBodyLimit::max(4096))
        // Up to 1500 characters, of up to four bytes, some of them escaped
        .route("/v1/feedback", axum::routing::post(comment).layer(DefaultBodyLimit::max(16384)))
        .route(
            "/v1/feedback/files",
            axum::routing::post(comment_with_files).layer(DefaultBodyLimit::max(feedback::MOST_BYTES + 65536)),
        )
        .with_state(app)
}

/// A new file that only its owner can read.
fn keep(path: &str, text: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(text.as_bytes())?;
    Ok(f.sync_all()?)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [cmd, path] = &args[..] {
        if cmd == "new-database-key" {
            return keep(path, &secrets::DatabaseKey::generate().context("cannot make a key")?);
        }
        if cmd == "new-key" {
            let text = keys::Key::generate().context("cannot make a key")?;
            keep(path, &text)?;
            println!("{}", keys::Key::from_text(&text).context("bad key")?.public());
            return Ok(());
        }
    }
    let path = args.first().context("usage: fogat-auth <config.json> | new-key <file> | new-database-key <file>")?;
    let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
    let issuer = keys::Key::from_text(&std::fs::read_to_string(&config.issuer_key)?).context("bad issuer key")?;
    println!("issuer {}", issuer.public());
    // Another one can only be tried in a debug build
    let site = std::env::var("FOGAT_TEST_DISCORD").ok().filter(|_| cfg!(debug_assertions));
    let site = site.unwrap_or_else(|| "https://discord.com".into());
    let discord = config.discord.map(|s| Discord::new(s, &site)).transpose().context("Discord")?;
    println!("discord {}", if discord.is_some() { "on" } else { "off" });
    let key = std::fs::read_to_string(&config.database_key).context("the key of the database")?;
    let key = secrets::DatabaseKey::from_text(&key).context("bad key of the database")?;
    let mut app = App::new(Store::open(&config.database, &key)?, issuer, config.regions, discord).context("cannot hash")?;
    if let Some(path) = &config.feedback {
        app.feedback = Some(feedback::Channel::new(&std::fs::read_to_string(path)?).context("bad feedback address")?);
    }
    println!("feedback {}", if app.feedback.is_some() { "on" } else { "off" });
    if let Some(panel) = std::env::var("FOGAT_TEST_PANEL").ok().filter(|_| cfg!(debug_assertions)) {
        app.panel = panel;
    }
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    println!("ready on {}", config.listen);
    axum::serve(listener, router(Arc::new(app)))
        .with_graceful_shutdown(async {
            if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                s.recv().await;
            }
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn key() -> keys::Key {
        keys::Key::from_text(&keys::Key::generate().unwrap()).unwrap()
    }

    async fn call(app: &Arc<App>, k: &keys::Key, method: &str, path: &str, body: &str, time: u64) -> (u16, serde_json::Value) {
        let r = Request::builder()
            .method(method)
            .uri(path)
            .header("x-fogat-device", k.public())
            .header("x-fogat-time", time)
            .header("x-fogat-signature", k.sign(&keys::request_text(method, path, time, body.as_bytes())))
            .body(Body::from(body.to_string()))
            .unwrap();
        let r = router(app.clone()).oneshot(r).await.unwrap();
        let s = r.status().as_u16();
        (s, serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap_or_default())
    }

    #[tokio::test]
    async fn comments_arrive_and_run_out() {
        let got: Arc<Mutex<Vec<serde_json::Value>>> = Default::default();
        let kept = got.clone();
        let site = Router::new().route("/hook", axum::routing::post(move |uri: Uri, body: Bytes| async move {
            assert_eq!(uri.query(), Some("with_components=true"));
            // With files it is a form, whose message is the first part
            lock(&kept).push(serde_json::from_slice(&body).unwrap_or_else(|_| json!(body.len())));
            StatusCode::NO_CONTENT
        }).layer(DefaultBodyLimit::disable()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}/hook", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, site).await });
        let mut app = App::new(Store::in_memory(), key(), vec![], None).unwrap();
        let send = |app: Arc<App>, body: serde_json::Value| async move {
            let r = Request::post("/v1/feedback").body(Body::from(body.to_string())).unwrap();
            router(app).oneshot(r).await.unwrap().status().as_u16()
        };
        app.feedback = feedback::Channel::new(&address);
        let app = Arc::new(app);
        let good = json!({ "kind": "idea", "text": "á".repeat(1500), "version": "0.2.0", "system": "Linux", "language": "es" });
        assert_eq!(send(app.clone(), json!({ "kind": "idea", "text": "corto" })).await, 400);
        for _ in 0..3 {
            assert_eq!(send(app.clone(), good.clone()).await, 200);
        }
        assert_eq!(send(app.clone(), good.clone()).await, 429);
        assert_eq!(lock(&got).len(), 3);

        let files = |ip: &'static str, app: Arc<App>, files: Vec<(&'static str, Vec<u8>)>| {
            let mut body = format!("--x\r\ncontent-disposition: form-data; name=\"comment\"\r\n\r\n{good}\r\n").into_bytes();
            for (name, bytes) in files {
                body.extend(format!("--x\r\ncontent-disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\n").into_bytes());
                body.extend(bytes);
                body.extend(b"\r\n");
            }
            body.extend(b"--x--\r\n");
            async move {
                let r = Request::post("/v1/feedback/files").header("x-real-ip", ip).header("content-type", "multipart/form-data; boundary=x");
                router(app).oneshot(r.body(Body::from(body)).unwrap()).await.unwrap().status().as_u16()
            }
        };
        let text = |n: usize| vec![b'a'; n];
        assert_eq!(files("203.0.113.1", app.clone(), vec![("a.log", text(5)), ("b.txt", text(4 << 20))]).await, 200);
        assert_eq!(files("203.0.113.1", app.clone(), vec![("a.exe", text(5))]).await, 400);
        assert_eq!(files("203.0.113.1", app.clone(), vec![("a.log", text(5)); 5]).await, 400);
        assert_eq!(files("203.0.113.1", app.clone(), vec![]).await, 429);
        assert_eq!(files("203.0.113.2", app.clone(), vec![("a.log", text(5 << 20)), ("b.log", text(4 << 20))]).await, 400, "too much");
        assert_eq!(lock(&got).len(), 4);
        let off = Arc::new(App::new(Store::in_memory(), key(), vec![], None).unwrap());
        assert_eq!(send(off, good).await, 404);
    }

    #[tokio::test]
    async fn a_pc_gets_its_names_and_a_pass_for_them() {
        let issuer = key();
        let public = issuer.public();
        let mia = Region { id: "mia".into(), city: "Miami".into(), host: "mia.xero.lol".into(), port: 7443 };
        let app = Arc::new(App::new(Store::in_memory(), issuer, vec![mia], None).unwrap());
        let (a, b, t) = (key(), key(), keys::now());
        let claim = |n: &str| format!(r#"{{"name":"{n}","region":"mia"}}"#);
        let (s, v) = call(&app, &a, "POST", "/v1/names", &claim("Amigos"), t).await;
        assert_eq!(s, 200);
        let pass = keys::Pass::open(v["pass"].as_str().unwrap(), &public, t).unwrap();
        assert_eq!((pass.device, pass.names), (a.public(), vec!["amigos".to_string()]));

        let (s, v) = call(&app, &b, "POST", "/v1/names", &claim("amigos"), t).await;
        assert_eq!((s, v["error"].as_str()), (409, Some("taken")));
        let (s, v) = call(&app, &b, "DELETE", "/v1/names", r#"{"name":"amigos"}"#, t).await;
        assert_eq!((s, v["error"].as_str()), (404, Some("missing")));
        let (_, v) = call(&app, &b, "POST", "/v1/pass", "", t).await;
        assert_eq!(v["names"], json!([]));

        let (s, v) = call(&app, &a, "POST", "/v1/pass", "", t - 600).await;
        assert_eq!((s, v["error"].as_str()), (401, Some("clock")));
        let r = Request::post("/v1/pass").header("x-fogat-device", a.public()).header("x-fogat-time", t).body(Body::empty());
        assert_eq!(router(app.clone()).oneshot(r.unwrap()).await.unwrap().status(), 401);
    }

    #[tokio::test]
    async fn accounts_open_with_the_right_words_only() {
        let app = Arc::new(App::new(Store::in_memory(), key(), vec![], None).unwrap());
        let (a, b, t) = (key(), key(), keys::now());
        let send = |k, path, body: serde_json::Value| {
            let (app, body) = (app.clone(), body.to_string());
            async move { call(&app, k, "POST", path, &body, t).await }
        };
        let words = |p: &str| json!({ "username": "Ana-1", "password": p, "label": "macOS" });
        let (s, v) = send(&a, "/v1/account/register", words("corta")).await;
        assert_eq!((s, v["error"].as_str()), (400, Some("password")));
        let (s, v) = send(&a, "/v1/account/register", words("tres gatos verdes")).await;
        assert_eq!((s, v["account"]["username"].as_str()), (200, Some("ana-1")));
        let code = v["codes"][0].as_str().unwrap().to_string();
        assert_eq!(v["codes"].as_array().unwrap().len(), 8);

        let (s, v) = send(&b, "/v1/account/login", words("tres gatos rojos")).await;
        assert_eq!((s, v["error"].as_str()), (403, Some("credentials")));
        let (s, v) = send(&b, "/v1/account/login", json!({ "username": "nadie", "password": "tres gatos rojos" })).await;
        assert_eq!((s, v["error"].as_str()), (403, Some("credentials")));
        let recover = json!({ "username": "ana-1", "password": "cuatro perros azules", "code": code });
        assert_eq!(send(&b, "/v1/account/recover", recover.clone()).await.0, 200);
        assert_eq!(send(&a, "/v1/account/recover", recover).await.0, 403);
        let (s, v) = send(&a, "/v1/account/login", words("cuatro perros azules")).await;
        assert_eq!((s, v["account"]["devices"].as_array().unwrap().len()), (200, 2));
        let (s, v) = send(&a, "/v1/account/delete", json!({ "password": "no es esta" })).await;
        assert_eq!((s, v["error"].as_str()), (403, Some("current")));
        assert!(!v.to_string().contains("argon2"));

        let c = key();
        let mut last = 0;
        for _ in 0..12 {
            last = send(&c, "/v1/account/login", words("adivinando otra vez")).await.0;
        }
        assert_eq!(last, 429);
    }

    /// Something that answers like Discord: the code is the person.
    async fn fake_discord() -> String {
        use axum::routing::post;
        let who = |h: HeaderMap| async move {
            let id = h["authorization"].to_str().unwrap().trim_start_matches("Bearer ").to_string();
            json!({ "id": id, "username": "Ana.Lopez" }).to_string()
        };
        let token = |body: String| async move {
            let code = body.split('&').find_map(|p| p.strip_prefix("code=")).unwrap().to_string();
            if code == "bad" { Err(StatusCode::BAD_REQUEST) } else { Ok(json!({ "access_token": code }).to_string()) }
        };
        let site = Router::new()
            .route("/api/v10/oauth2/token", post(token))
            .route("/api/v10/oauth2/token/revoke", post(|| async { "{}" }))
            .route("/api/v10/users/@me", get(who));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, site).await });
        address
    }

    #[tokio::test]
    async fn discord_opens_makes_and_recovers_an_account() {
        let file = std::env::temp_dir().join(format!("fogat-discord-{}", std::process::id()));
        std::fs::write(&file, "secret\n").unwrap();
        let settings = discord::Settings {
            client_id: "123".into(),
            client_secret: file.to_string_lossy().into(),
            redirect: "https://auth.example/discord".into(),
        };
        let discord = Discord::new(settings, &fake_discord().await).unwrap();
        std::fs::remove_file(&file).unwrap();
        let app = Arc::new(App::new(Store::in_memory(), key(), vec![], Some(discord)).unwrap());
        let (a, b, t) = (key(), key(), keys::now());
        let send = |k, what: &str, body: serde_json::Value| {
            let (app, path, body) = (app.clone(), format!("/v1/account/{what}"), body.to_string());
            async move { call(&app, k, "POST", &path, &body, t).await }
        };
        let visit = |query: String| {
            let app = app.clone();
            async move {
                let r = Request::get(format!("/discord?{query}")).body(Body::empty()).unwrap();
                let r = router(app).oneshot(r).await.unwrap();
                (r.status().as_u16(), r.headers().get("location").map(|l| l.to_str().unwrap().to_string()).unwrap_or_default())
            }
        };
        let state = |k, path: &'static str| {
            let asked = send(k, "discord", json!({ "port": 5000, "path": path.repeat(32) }));
            async move {
                let (s, v) = asked.await;
                assert_eq!(s, 200, "{v}");
                let url = v["url"].as_str().unwrap().to_string();
                assert!(url.contains("scope=identify") && url.contains("client_id=123") && !url.contains("secret"));
                url.split("state=").nth(1).unwrap().to_string()
            }
        };
        let trip = |k, person: &'static str| {
            let (state, visit) = (state(k, "a"), &visit);
            async move {
                let (s, to) = visit(format!("state={}&code={person}", state.await)).await;
                assert_eq!(s, 303);
                to.split("ticket=").nth(1).unwrap_or_default().to_string()
            }
        };

        // A link sent to somebody else: the ticket is no use without the PC that asked
        let ticket = trip(&a, "77").await;
        let (s, v) = send(&b, "discord-enter", json!({ "ticket": ticket })).await;
        assert_eq!((s, v["error"].as_str()), (403, Some("ticket")));

        // New: first a username, with the same ticket, and it works only once
        let (s, v) = send(&a, "discord-enter", json!({ "ticket": ticket })).await;
        assert_eq!((s, v["suggestion"].as_str(), v["account"].is_null()), (200, Some("ana-lopez"), true));
        let (s, v) = send(&a, "discord-enter", json!({ "ticket": ticket, "username": "ana" })).await;
        assert_eq!((s, v["codes"].as_array().unwrap().len()), (200, 8));
        assert_eq!((v["account"]["discord"].as_str(), v["account"]["has_password"].as_bool()), (Some("Ana.Lopez"), Some(false)));
        assert_eq!(send(&a, "discord-enter", json!({ "ticket": ticket })).await.0, 403);
        for password in ["", "tres gatos verdes"] {
            let (s, v) = send(&b, "login", json!({ "username": "ana", "password": password })).await;
            assert_eq!((s, v["error"].as_str()), (403, Some("credentials")));
        }

        // The same account opens what others share with that Discord, and nothing without it
        let session = |k| {
            let app = app.clone();
            async move { call(&app, k, "POST", "/v1/guests/session", "{}", t).await }
        };
        let (s, v) = session(&a).await;
        assert_eq!((s, v["person"].as_str(), v["name"].as_str()), (200, Some("77"), Some("Ana.Lopez")));
        let opened = lock(&app.store).session(v["session"].as_str().unwrap(), t).unwrap().unwrap();
        assert_eq!(opened.person, "77");
        let (s, v) = session(&b).await;
        assert_eq!((s, v["error"].as_str()), (409, Some("discord-needed")));

        // Another PC comes in with the same Discord
        let (s, v) = send(&b, "discord-enter", json!({ "ticket": trip(&b, "77").await })).await;
        assert_eq!((s, v["account"]["devices"].as_array().unwrap().len()), (200, 2));

        // The only way in cannot be taken out; another person's Discord proves nothing
        let ticket = trip(&b, "77").await;
        let (s, v) = send(&b, "discord-unlink", json!({ "ticket": ticket })).await;
        assert_eq!((s, v["error"].as_str()), (409, Some("discord-only")));
        let new = "cuatro perros azules";
        let (s, v) = send(&b, "password", json!({ "ticket": trip(&b, "88").await, "new_password": new })).await;
        assert_eq!((s, v["error"].as_str()), (403, Some("discord-other")));
        let ticket = trip(&b, "77").await;
        assert_eq!(send(&b, "password", json!({ "ticket": ticket, "new_password": "corta" })).await.0, 400);
        assert_eq!(send(&b, "password", json!({ "ticket": ticket, "new_password": new })).await.0, 200);
        assert_eq!(send(&b, "discord-unlink", json!({ "password": new })).await.0, 200);

        // Linking takes the password as well as the Discord
        let ticket = trip(&b, "99").await;
        let (s, v) = send(&b, "discord-link", json!({ "ticket": ticket })).await;
        assert_eq!((s, v["error"].as_str()), (403, Some("current")));
        let (s, v) = send(&b, "discord-link", json!({ "ticket": ticket, "password": new })).await;
        assert_eq!((s, v["account"]["discord"].is_string(), v["discord"].as_bool()), (200, true, Some(true)));

        // Saying no, a code that Discord refuses and links that were used or made up
        assert!(visit(format!("state={}&error=access_denied", state(&a, "b").await)).await.1.ends_with("?refused=1"));
        let used = state(&a, "c").await;
        assert!(visit(format!("state={used}&code=bad")).await.1.ends_with("?refused=1"));
        assert_eq!(visit(format!("state={used}&code=77")).await, (400, String::new()));
        assert_eq!(visit("state=made-up&code=77".into()).await.0, 400);
    }

    #[tokio::test]
    async fn a_guest_signs_in_answers_and_gets_a_badge() {
        const OWNER: &str = "111111111111111111";
        const ANA: &str = "222222222222222222";
        let file = std::env::temp_dir().join(format!("fogat-guests-{}", std::process::id()));
        std::fs::write(&file, "secret").unwrap();
        let settings = discord::Settings {
            client_id: "123".into(),
            client_secret: file.to_string_lossy().into(),
            redirect: "https://auth.example/discord".into(),
        };
        let discord = Discord::new(settings, &fake_discord().await).unwrap();
        std::fs::remove_file(&file).unwrap();
        let app = Arc::new(App::new(Store::in_memory(), key(), vec![], Some(discord)).unwrap());
        let (pc, other, t) = (key(), key(), keys::now());
        let web = |what: &str, token: &str, body: serde_json::Value| {
            let r = Request::post(format!("/v1/web/{what}"))
                .header("origin", PANEL)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .unwrap();
            let app = app.clone();
            async move {
                let r = router(app).oneshot(r).await.unwrap();
                assert_eq!(r.headers()["access-control-allow-origin"], PANEL);
                let s = r.status().as_u16();
                (s, serde_json::from_slice::<serde_json::Value>(&r.into_body().collect().await.unwrap().to_bytes()).unwrap_or_default())
            }
        };
        let guests = |k, what: &str, body: serde_json::Value| {
            let (app, path, body) = (app.clone(), format!("/v1/guests/{what}"), body.to_string());
            async move { call(&app, k, "POST", &path, &body, t).await }
        };
        // From another page nothing is even read
        let r = Request::post("/v1/web/invitations").header("origin", "https://evil.example").body(Body::from("{}")).unwrap();
        assert_eq!(router(app.clone()).oneshot(r).await.unwrap().status().as_u16(), 403);

        // Signing in: the ticket is only good with the secret of that browser
        let verifier = "a-secret-of-this-browser";
        let challenge = guests::traveller(verifier).split_off(4);
        let (s, v) = web("discord", "", json!({ "challenge": challenge })).await;
        assert_eq!(s, 200, "{v}");
        let state = v["url"].as_str().unwrap().split("state=").nth(1).unwrap().to_string();
        let r = Request::get(format!("/discord?state={state}&code={ANA}")).body(Body::empty()).unwrap();
        let r = router(app.clone()).oneshot(r).await.unwrap();
        let to = r.headers()["location"].to_str().unwrap().to_string();
        let ticket = to.strip_prefix("https://app.xero.lol/#ticket=").unwrap().to_string();
        assert_eq!(web("enter", "", json!({ "ticket": ticket, "verifier": "another" })).await.0, 403);
        let (s, v) = web("enter", "", json!({ "ticket": ticket, "verifier": verifier })).await;
        assert_eq!((s, v["person"].as_str()), (200, Some(ANA)));
        assert_eq!(web("enter", "", json!({ "ticket": ticket, "verifier": verifier })).await.0, 403, "once");
        let ana = v["session"].as_str().unwrap().to_string();
        assert_eq!(web("invitations", "wrong", json!({})).await.0, 401);

        // Inviting takes an account with a Discord
        let mine = fogat_protocol::relay::room_of(&pc.public());
        let invite = |person: &str, may: serde_json::Value| {
            json!({ "person": person, "server": 3, "name": "Survival", "kind": "Paper", "may": may, "until": null, "room": mine, "pc": pc.public() })
        };
        assert_eq!(guests(&pc, "invite", invite(ANA, json!(["power"]))).await.1["error"], "discord-needed");
        lock(&app.store).register_with_discord(&pc.public(), "PC", "owner", (OWNER, "Owner"), &[], t).unwrap();
        assert_eq!(guests(&pc, "invite", invite(OWNER, json!([]))).await.1["error"], "yourself");
        assert_eq!(guests(&pc, "invite", invite("12", json!([]))).await.0, 400);
        assert_eq!(guests(&pc, "invite", invite(ANA, json!(["<b>"]))).await.0, 400);
        let (s, v) = guests(&pc, "invite", invite(ANA, json!(["power"]))).await;
        assert_eq!((s, v["guests"][0]["state"].as_str()), (200, Some("pending")));

        let (_, v) = web("invitations", &ana, json!({})).await;
        let one = &v["invitations"][0];
        assert_eq!((one["host"].as_str(), one["name"].as_str(), one["accepted"].as_bool()), (Some("Owner"), Some("Survival"), Some(false)));
        let id = one["id"].as_str().unwrap().to_string();
        let device = key().public();
        assert_eq!(web("badge", &ana, json!({ "id": id, "key": device })).await.0, 404, "not accepted yet");
        // Somebody else cannot answer it
        let eva = lock(&app.store).open_session("333333333333333333", "eva", t).unwrap().unwrap();
        assert_eq!(web("answer", &eva, json!({ "id": id, "accept": true })).await.0, 404);
        assert_eq!(web("answer", &ana, json!({ "id": id, "accept": true })).await.0, 200);
        assert_eq!(web("badge", &eva, json!({ "id": id, "key": device })).await.0, 404);
        let (s, v) = web("badge", &ana, json!({ "id": id, "key": device })).await;
        assert_eq!(s, 200, "{v}");
        let badge = Badge::open(v["badge"].as_str().unwrap(), &app.issuer.public(), keys::now()).unwrap();
        assert_eq!((badge.person.as_str(), &badge.key, &badge.room), (ANA, &device, &mine));

        // Changing it keeps the answer, and only its own PC can take it back
        let (_, v) = guests(&pc, "invite", invite(ANA, json!(["power", "console"]))).await;
        assert_eq!((v["guests"][0]["state"].as_str(), v["guests"].as_array().unwrap().len()), (Some("accepted"), 1));
        let gone = json!({ "person": ANA, "server": 3 });
        guests(&other, "withdraw", gone.clone()).await;
        assert_eq!(web("invitations", &ana, json!({})).await.1["invitations"][0]["may"], json!(["power", "console"]));
        guests(&pc, "withdraw", gone).await;
        assert_eq!(web("badge", &ana, json!({ "id": id, "key": device })).await.0, 404);
        // By link: seen without signing in, and taken with it
        let word = fogat_protocol::guests::link_word("a secret");
        let digest = fogat_protocol::guests::link_digest(&word);
        let mut link = invite("", json!(["files"]));
        link["digest"] = json!(digest);
        assert_eq!(guests(&pc, "invite", link.clone()).await.0, 400, "an invitation is for somebody");
        link["expires"] = json!(t + 90 * DAY);
        assert_eq!(guests(&pc, "link", link.clone()).await.0, 400, "too long");
        link["expires"] = json!(t + DAY);
        assert_eq!(guests(&pc, "link", link).await.0, 200);
        assert_eq!(web("offer", "", json!({ "word": word })).await.1["host"], "Owner");
        assert_eq!(web("take", "", json!({ "word": word })).await.0, 401);
        let (s, v) = web("take", &ana, json!({ "word": word })).await;
        assert_eq!((s, v["taken"].clone(), v["invitations"][0]["accepted"].as_bool()), (200, v["invitations"][0]["id"].clone(), Some(true)));
        assert_eq!(web("take", &eva, json!({ "word": word })).await.0, 404);
        assert_eq!(web("leave", &ana, json!({})).await.0, 200);
        assert_eq!(web("invitations", &ana, json!({})).await.0, 401);
    }

    #[test]
    fn a_link_is_for_the_first_who_takes_it() {
        let secret = fogat_protocol::guests::new_link().unwrap();
        let word = fogat_protocol::guests::link_word(&secret);
        let digest = fogat_protocol::guests::link_digest(&word);
        let mut s = Store::in_memory();
        let pc = key().public();
        let made = json!({
            "digest": digest, "expires": 100, "server": 1, "name": "Survival", "kind": "Paper", "may": ["power"],
            "until": null, "room": fogat_protocol::relay::room_of(&pc), "pc": pc,
        });
        let link: guests::Link = serde_json::from_value(made).unwrap();
        assert!(link.is_sane(0) && !link.is_sane(100));
        assert!(!link.invite.is_sane(0), "without a person it is not one of the others");
        assert!(matches!(s.add_link("pc", &link, 0), Err(Problem::NoDiscord)));
        s.register_with_discord("pc", "PC", "owner", ("9", "Owner"), &[], 0).unwrap();
        s.add_link("pc", &link, 0).unwrap();
        let who = |person: &str| guests::Session { person: person.into(), name: format!("name {person}") };
        // The whole link says nothing here: only the word made from it
        assert!(s.offer(&secret, 1).is_err() && s.offer(&digest, 1).is_err());
        let offer = s.offer(&word, 1).unwrap();
        assert_eq!((offer.host.as_str(), offer.name.as_str(), offer.may), ("Owner", "Survival", vec!["power".to_string()]));
        assert!(s.offer(&word, 100).is_err() && s.take_link(&who("1"), &word, 100).is_err(), "it runs out");
        assert!(matches!(s.take_link(&who("9"), &word, 1), Err(Problem::Yourself)));
        let id = s.take_link(&who("1"), &word, 1).unwrap();
        assert_eq!(s.take_link(&who("1"), &word, 2).unwrap(), id, "the answer may have been lost");
        assert!(s.take_link(&who("2"), &word, 2).is_err() && s.offer(&word, 2).is_err());
        assert!(s.received("1", 2).unwrap()[0].accepted && s.room_for("1", &id, 2).is_ok());
        let sent = s.sent("pc").unwrap();
        assert_eq!((sent[0].link.as_deref(), sent[0].name.as_deref()), (Some(digest.as_str()), Some("name 1")));
        // Whoever is put out does not come back with the same link
        s.withdraw("pc", "1", 1).unwrap();
        assert!(s.take_link(&who("1"), &word, 3).is_err());
        // Only its own PC takes it back
        s.add_link("pc", &link, 3).unwrap();
        s.drop_link("other", &digest).unwrap();
        assert!(s.offer(&word, 4).is_ok());
        s.drop_link("pc", &digest).unwrap();
        assert!(s.offer(&word, 4).is_err());
        s.add_link("pc", &link, 3).unwrap();
        s.delete("pc", 4).unwrap();
        assert!(s.offer(&word, 4).is_err());
    }

    #[test]
    fn sessions_and_invitations_run_out() {
        let mut s = Store::in_memory();
        let day = 86400;
        let token = s.open_session("1", "ana", 0).unwrap().unwrap();
        assert!(s.session(&token, 80 * day).unwrap().is_some());
        assert!(s.session(&token, 160 * day).unwrap().is_some(), "using it keeps it");
        assert!(s.session(&token, 260 * day).unwrap().is_none());
        for n in 0..12 {
            s.open_session("2", "leo", n).unwrap();
        }
        assert!(s.session(&token, 0).unwrap().is_some(), "only their own go");
        s.register_with_discord("pc", "PC", "owner", ("9", "Owner"), &[], 0).unwrap();
        let mut invite = guests::Invite {
            person: "1".into(),
            server: 1,
            name: "a".into(),
            kind: "Paper".into(),
            may: vec![],
            until: Some(50),
            room: "r".into(),
            pc: "k".into(),
        };
        s.invite("pc", &invite, 0).unwrap();
        assert_eq!((s.received("1", 49).unwrap().len(), s.received("1", 50).unwrap().len()), (1, 0));
        let id = s.received("1", 0).unwrap()[0].id.clone();
        let ana = guests::Session { person: "1".into(), name: "ana".into() };
        s.reply(&ana, &id, true).unwrap();
        assert!(s.room_for("1", &id, 50).is_err());
        s.reply(&ana, &id, false).unwrap();
        assert!(s.received("1", 0).unwrap().is_empty());
        invite.until = None;
        s.invite("pc", &invite, 1).unwrap();
        assert!(!s.received("1", 1).unwrap()[0].accepted, "asks again");
        s.delete("pc", 1).unwrap();
        assert!(s.received("1", 1).unwrap().is_empty());
    }
}
