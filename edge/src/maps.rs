//! https://name.xero.lol/map: the web map of a server, only to be looked at.
//! And the data and pictures of the invitation at https://name.xero.lol, whose
//! page is made of our own files: nginx serves them (deploy/join.sh).
//!
//! Anybody can change their own Fogat, and a page that could say anything here
//! would soon ask for passwords in the name of xero.lol. So the pages, scripts
//! and styles must be, byte by byte, the ones BlueMap or Dynmap published; the
//! PC only decides the data they show. What kind of file each one is is said
//! here, never by the PC.
use crate::limits::lock;
use crate::Shared;
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use fogat_protocol::design;
use fogat_protocol::invite::{Invitation, PAGE};
use fogat_protocol::messages::{self, MapReply, Open, Reply};
use fogat_protocol::names;
use ring::digest::{digest, SHA256};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const LONGEST_PAGE: u64 = 4 * 1024 * 1024;
const OFF: &str = "This map is not available: its server is off or does not share one.\nEste mapa no esta disponible: su servidor esta apagado o no comparte ninguno.\n";
const UNKNOWN: &str = "This version of the map is not supported yet.\nEsta version del mapa todavia no es compatible.\n";

/// Dynmap writes this one as it runs, so no digest can know it. It only says
/// where its data is, and that is said here: the PC is not asked.
const DYNMAP_SETTINGS: &str = "standalone/config.js";
const DYNMAP_URLS: &str = "var config = { url: { configuration: 'up/configuration', update: 'up/world/{world}/{timestamp}', \
sendmessage: 'up/sendmessage', login: 'up/login', register: 'up/register', tiles: 'tiles/', markers: 'tiles/' } };\n";

pub type Pages = HashSet<[u8; 32]>;

/// One SHA-256 per line, in hexadecimal.
pub fn pages(file: &Path) -> Result<Pages> {
    let text = std::fs::read_to_string(file).with_context(|| file.display().to_string())?;
    let mut all = Pages::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut one = [0; 32];
        anyhow::ensure!(line.len() == 64 && line.is_ascii(), "bad line");
        for (i, b) in one.iter_mut().enumerate() {
            *b = u8::from_str_radix(&line[i * 2..i * 2 + 2], 16)?;
        }
        all.insert(one);
    }
    Ok(all)
}

/// The type of a file, and whether it can do anything in the browser.
fn kind(path: &str) -> (&'static str, bool) {
    let name = path.rsplit('/').next().unwrap_or("");
    if path.is_empty() {
        return ("text/html; charset=utf-8", true);
    }
    match name.rsplit_once('.').map(|n| n.1) {
        Some("html") => ("text/html; charset=utf-8", true),
        Some("js") => ("text/javascript; charset=utf-8", true),
        Some("css") => ("text/css; charset=utf-8", true),
        Some("json" | "webmanifest") | None => ("application/json", false),
        Some("conf" | "txt") => ("text/plain; charset=utf-8", false),
        Some("png") => ("image/png", false),
        Some("jpg" | "jpeg") => ("image/jpeg", false),
        Some("webp") => ("image/webp", false),
        Some("gif") => ("image/gif", false),
        Some("ico") => ("image/x-icon", false),
        Some("svg") => ("image/svg+xml", false),
        Some("ttf") => ("font/ttf", false),
        Some("woff2") => ("font/woff2", false),
        _ => ("application/octet-stream", false),
    }
}

/// The path inside the map, if it is one. What follows `?` stays here.
fn inside(target: &str) -> Option<&str> {
    let path = target.split(['?', '#']).next()?.strip_prefix("/map/")?;
    let fine = path.len() <= 1024
        && path.bytes().all(|c| c.is_ascii_graphic() && c != b'\\')
        && !path.starts_with('/')
        && path.split('/').all(|s| {
            let s = s.to_ascii_lowercase().replace("%2e", ".");
            s != "." && s != ".." && !s.contains("%2f") && !s.contains("%5c")
        });
    fine.then_some(path)
}

/// Lets a page run its own files and the scripts written inside it.
fn policy(page: &[u8]) -> String {
    let text = String::from_utf8_lossy(page);
    let mut own = String::new();
    for part in text.split("<script").skip(1) {
        let Some((_, rest)) = part.split_once('>') else { continue };
        let Some((body, _)) = rest.split_once("</script>") else { continue };
        if !body.is_empty() {
            own += &format!(" 'sha256-{}'", B64.encode(digest(&SHA256, body.as_bytes())));
        }
    }
    format!(
        "default-src 'none'; script-src 'self'{own}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; \
         font-src 'self' data:; connect-src 'self' data: blob:; worker-src 'self' blob:; manifest-src 'self'; \
         form-action 'none'; base-uri 'none'; frame-ancestors 'self'"
    )
}

struct Asked {
    /// Only the headers.
    head: bool,
    target: String,
    host: String,
    from: IpAddr,
    gzip: bool,
    etag: Option<String>,
}

fn is_etag(e: &str) -> bool {
    e.len() <= 128 && e.bytes().all(|c| c.is_ascii_graphic())
}

async fn asked(s: &mut TcpStream) -> Result<Asked> {
    let mut b = Vec::with_capacity(2048);
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut r = httparse::Request::new(&mut headers);
        if r.parse(&b)?.is_complete() {
            let get = |k: &str| {
                let h = r.headers.iter().find(|h| h.name.eq_ignore_ascii_case(k))?;
                std::str::from_utf8(h.value).ok()
            };
            let head = match r.method {
                Some("GET") => false,
                Some("HEAD") => true,
                _ => bail!("only to look"),
            };
            return Ok(Asked {
                head,
                target: r.path.unwrap_or("").to_string(),
                host: get("host").unwrap_or("").to_string(),
                // nginx puts it: this door only opens inside the machine
                from: get("x-real-ip").context("no address")?.parse()?,
                gzip: get("accept-encoding").is_some_and(|e| e.contains("gzip")),
                etag: get("if-none-match").filter(|e| is_etag(e)).map(str::to_string),
            });
        }
        if b.len() > 16 * 1024 || s.read_buf(&mut b).await? == 0 {
            bail!("cut");
        }
    }
}

async fn say(s: &mut TcpStream, status: u16, extra: &str, text: &str) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status} -\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: close\r\n{extra}\r\n{text}",
        text.len()
    );
    s.write_all(head.as_bytes()).await?;
    Ok(s.shutdown().await?)
}

/// A HEAD answer says how long the body would be, without sending it.
async fn say_head(s: &mut TcpStream, status: u16, extra: &str, length: usize) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status} -\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {length}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: close\r\n{extra}\r\n"
    );
    s.write_all(head.as_bytes()).await?;
    Ok(s.shutdown().await?)
}

pub async fn accept(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let Ok(Ok(asked)) = tokio::time::timeout(Duration::from_secs(5), asked(&mut stream)).await else {
                let _ = say(&mut stream, 400, "", "").await;
                return;
            };
            let (Some(_permit), Ok(_room)) = (shared.maps.enter(asked.from), shared.room.try_acquire()) else {
                let _ = say(&mut stream, 429, "Retry-After: 10\r\n", "").await;
                return;
            };
            let _ = tokio::time::timeout(Duration::from_secs(120), answer(&shared, &mut stream, asked)).await;
        });
    }
}

/// What the PC says about how to join, only if it has the form it should. The
/// page is another one, ours: this is just data, and only that page reads it.
async fn invitation(shared: &Shared, host: &str) -> Option<String> {
    let (name, agent) = shared.find(host)?;
    let _place = agent.enter()?;
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        let (_to, mut back) = agent.open(&Open::Invite { name }).await?;
        anyhow::Ok(messages::read::<Reply>(&mut back).await?)
    });
    let reply = got.await.ok()?.ok().filter(|r| r.status == 200)?;
    let invitation = serde_json::from_str::<Invitation>(&reply.body).ok()?.tidy()?;
    serde_json::to_string(&invitation).ok()
}

/// A picture of the invitation. Whatever the PC sends, the browser only gets it
/// if it is a picture, and as such.
async fn picture(shared: &Shared, s: &mut TcpStream, asked: &Asked) -> Result<()> {
    let image = asked.target.strip_prefix("/invite/").filter(|i| design::is_image(i));
    let (Some(image), Some((name, agent))) = (image, shared.find(&asked.host)) else {
        return say(s, 404, "", "").await;
    };
    // It is named after what it has inside: the one it has is still the same
    let etag = format!("\"{image}\"");
    if asked.etag.as_deref() == Some(&etag) {
        return say(s, 304, "", "").await;
    }
    let Some(_place) = agent.enter() else { return say(s, 503, "Retry-After: 5\r\n", "").await };
    let got = tokio::time::timeout(Duration::from_secs(30), async {
        let (_to, mut back) = agent.open(&Open::InviteImage { name, image: image.to_string() }).await?;
        let reply: MapReply = messages::read(&mut back).await?;
        let mut bytes = Vec::new();
        if reply.status == 200 {
            (&mut back).take(design::LARGEST_IMAGE as u64 + 1).read_to_end(&mut bytes).await?;
        }
        anyhow::Ok(bytes)
    });
    let bytes = got.await.ok().and_then(Result::ok).unwrap_or_default();
    let kind = design::image_type(image, &bytes).filter(|_| bytes.len() <= design::LARGEST_IMAGE);
    let Some(kind) = kind else { return say(s, 404, "", "").await };
    let head = format!(
        "HTTP/1.1 200 -\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nETag: {etag}\r\nCache-Control: max-age=86400\r\n\
         X-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\n\
         Content-Security-Policy: default-src 'none'; sandbox\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    s.write_all(head.as_bytes()).await?;
    if !asked.head {
        agent.pace.copy(&mut bytes.as_slice(), s).await?;
    }
    Ok(s.shutdown().await?)
}

async fn answer(shared: &Shared, s: &mut TcpStream, asked: Asked) -> Result<()> {
    match asked.target.split(['?', '#']).next() {
        Some("/invite.json") => {
            let page = format!("Access-Control-Allow-Origin: https://{PAGE}.{}\r\nVary: Origin\r\n", names::DOMAIN);
            return match invitation(shared, &asked.host).await {
                Some(body) if asked.head => say_head(s, 200, &page, body.len()).await,
                Some(body) => say(s, 200, &page, &body).await,
                None => say(s, 404, &page, "").await,
            };
        }
        Some(path) if path.starts_with("/invite/") => return picture(shared, s, &asked).await,
        _ => {}
    }
    let found = shared.find(&asked.host).filter(|(name, agent)| lock(&agent.maps).contains(name));
    let Some((name, agent)) = found else { return say(s, 404, "", OFF).await };
    if asked.target.split('?').next() == Some("/map") {
        return say(s, 308, "Location: /map/\r\n", "").await;
    }
    let Some(path) = inside(&asked.target).map(str::to_string) else { return say(s, 404, "", OFF).await };
    let (kind, active) = kind(&path);
    if path == DYNMAP_SETTINGS {
        let head = format!(
            "HTTP/1.1 200 -\r\nContent-Type: {kind}\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n\
             Cache-Control: max-age=600\r\nConnection: close\r\n\r\n{}",
            DYNMAP_URLS.len(),
            if asked.head { "" } else { DYNMAP_URLS }
        );
        s.write_all(head.as_bytes()).await?;
        return Ok(s.shutdown().await?);
    }
    let Some(_place) = agent.enter() else { return say(s, 503, "Retry-After: 5\r\n", "").await };
    // What has to be checked cannot come compressed, nor be taken as known
    let open = Open::Map {
        name,
        path,
        gzip: asked.gzip && !active,
        etag: asked.etag.filter(|_| !active),
    };
    let got = tokio::time::timeout(Duration::from_secs(15), async {
        let (to, mut back) = agent.open(&open).await?;
        let reply: MapReply = messages::read(&mut back).await?;
        anyhow::Ok((to, back, reply))
    });
    let Ok(Ok((_to, mut back, reply))) = got.await else { return say(s, 502, "", OFF).await };
    match reply.status {
        200 => {}
        204 | 304 => return say(s, reply.status, "", "").await,
        404 => return say(s, 404, "", "").await,
        _ => return say(s, 502, "", "").await,
    }

    let mut head = format!("HTTP/1.1 200 -\r\nContent-Type: {kind}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n");
    if active {
        let mut page = Vec::new();
        (&mut back).take(LONGEST_PAGE + 1).read_to_end(&mut page).await?;
        let sum: [u8; 32] = digest(&SHA256, &page).as_ref().try_into()?;
        let known = shared.pages.read().unwrap_or_else(|e| e.into_inner()).contains(&sum);
        if !known || page.len() as u64 > LONGEST_PAGE {
            return say(s, 403, "", UNKNOWN).await;
        }
        head += &format!("Content-Length: {}\r\nCache-Control: max-age=600\r\nContent-Security-Policy: {}\r\n\r\n", page.len(), policy(&page));
        s.write_all(head.as_bytes()).await?;
        if !asked.head {
            agent.pace.copy(&mut page.as_slice(), s).await?;
        }
    } else {
        head += "Cache-Control: no-cache\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox\r\n";
        if let Some(n) = reply.length {
            head += &format!("Content-Length: {n}\r\n");
        }
        if reply.gzip && asked.gzip {
            head += "Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n";
        }
        if let Some(e) = reply.etag.filter(|e| is_etag(e)) {
            head += &format!("ETag: {e}\r\n");
        }
        s.write_all((head + "\r\n").as_bytes()).await?;
        if !asked.head {
            let most = reply.length.unwrap_or(u64::MAX);
            agent.pace.copy(&mut (&mut back).take(most), s).await?;
        }
    }
    Ok(s.shutdown().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_inside_the_map() {
        assert_eq!(inside("/map/"), Some(""));
        assert_eq!(inside("/map/tiles/world/a_b.png?_=12"), Some("tiles/world/a_b.png"));
        for bad in ["/", "/map", "/other/", "/map/../x", "/map/a/%2E%2e/b", "/map/a%2fb", "/map//evil.example/", "/map/a\\b", "/map/a b"] {
            assert_eq!(inside(bad), None, "{bad}");
        }
    }

    #[test]
    fn what_runs_is_known_by_its_name() {
        for a in ["", "index.html", "assets/index-C9.js", "css/a.css"] {
            assert!(kind(a).1, "{a}");
        }
        for (a, k) in [("up/configuration", "application/json"), ("x.HTML", "application/octet-stream"), ("x.xhtml", "application/octet-stream"), ("a/b.prbm", "application/octet-stream")] {
            assert_eq!(kind(a), (k, false), "{a}");
        }
    }

    #[test]
    fn a_page_runs_only_its_own_scripts() {
        let p = policy(b"<script src=\"a.js\"></script><script type=\"x\">go()</script>");
        assert_eq!(p.matches("sha256-").count(), 1);
        assert!(p.contains(&B64.encode(digest(&SHA256, b"go()"))));
    }
}
