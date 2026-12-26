//! What people say about Fogat, taken to a private channel. The app is public,
//! so it never knows where that channel is: only this service does.
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

const LEAST: usize = 10;
/// Escaped it can double, and Discord takes 4000 in a whole message.
const MOST: usize = 1500;
pub const MOST_FILES: usize = 4;
/// All of them together: Discord takes 10 MB in a message.
pub const MOST_BYTES: usize = 8 * 1024 * 1024;
const TEXTS: [&str; 9] = ["txt", "log", "json", "yml", "yaml", "toml", "properties", "cfg", "conf"];
const ICON: &str = "https://app.xero.lol/icon-192.png";

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Bug,
    Idea,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comment {
    kind: Kind,
    text: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    system: String,
    #[serde(default)]
    language: String,
}

/// Discord shows it as it was written: no headings, links or mentions.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if c.is_ascii_punctuation() && !matches!(c, '.' | ',' | '\'' | '"' | '!' | '?' | '%' | '&' | ';' | '=' | '/' | '$' | '^' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// An image, a text or a zip that somebody sends along.
pub struct Attached {
    name: String,
    image: bool,
    bytes: Vec<u8>,
}

impl Attached {
    /// Nothing that is not what its name says, and no name Discord could
    /// read as something else. `index` keeps two equal names apart.
    pub fn new(index: usize, name: &str, bytes: Vec<u8>) -> Option<Self> {
        let (stem, kind) = name.rsplit_once('.')?;
        let kind = kind.to_ascii_lowercase();
        let image = match kind.as_str() {
            "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "jpg" | "jpeg" => bytes.starts_with(b"\xff\xd8\xff"),
            "gif" => bytes.starts_with(b"GIF8"),
            "webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
            _ => false,
        };
        let fits = image
            || (kind == "zip" && bytes.starts_with(b"PK"))
            || (TEXTS.contains(&kind.as_str()) && !bytes.is_empty() && !bytes.contains(&0));
        let stem: String = stem.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).take(40).collect();
        fits.then(|| Self { name: format!("{}-{stem}.{kind}", index + 1), image, bytes })
    }
}

fn short(text: &str) -> String {
    let t: String = text.chars().filter(|c| !c.is_control()).take(60).collect();
    if t.trim().is_empty() { "?".into() } else { plain(t.trim()) }
}

impl Comment {
    pub fn is_sane(&self) -> bool {
        let long = self.text.trim().chars().count();
        (LEAST..=MOST).contains(&long)
    }

    /// Made with Discord's own components instead of an embed.
    fn message(&self, files: &[Attached], now: u64) -> Value {
        let (title, color) = match self.kind {
            Kind::Bug => ("🐞  Error", 0xE5484D),
            Kind::Idea => ("💡  Sugerencia", 0xFFB020),
            Kind::Other => ("💬  Comentario", 0x4A9FDC),
        };
        // Quoted line by line. An empty line would end the quote
        let clean: String = self.text.trim().chars().filter(|c| *c == '\n' || !c.is_control()).collect();
        let text: Vec<String> = clean.lines().map(|l| format!("> {}", plain(l.trim_end()))).collect();
        let about = format!(
            "**Versión**  {}\n**Sistema**  {}\n**Idioma**  {}",
            short(&self.version),
            short(&self.system),
            short(&self.language)
        );
        let place = |f: &Attached| json!({ "url": format!("attachment://{}", f.name) });
        let mut parts = vec![
            json!({
                "type": 9,
                "components": [{ "type": 10, "content": format!("## {title}\n{about}") }],
                "accessory": { "type": 11, "media": { "url": ICON } }
            }),
            json!({ "type": 14, "divider": true, "spacing": 2 }),
            json!({ "type": 10, "content": text.join("\n") }),
        ];
        let images: Vec<Value> = files.iter().filter(|f| f.image).map(|f| json!({ "media": place(f) })).collect();
        if !images.is_empty() {
            parts.push(json!({ "type": 12, "items": images }));
        }
        parts.extend(files.iter().filter(|f| !f.image).map(|f| json!({ "type": 13, "file": place(f) })));
        parts.push(json!({ "type": 14, "divider": true, "spacing": 1 }));
        parts.push(json!({ "type": 10, "content": format!("-# Enviado desde Fogat · <t:{now}:f>") }));
        json!({
            "username": "Fogat",
            "avatar_url": ICON,
            "flags": 1 << 15,
            "allowed_mentions": { "parse": [] },
            "components": [{
                "type": 17,
                "accent_color": color,
                "components": parts
            }]
        })
    }
}

pub struct Channel {
    address: String,
    http: reqwest::Client,
}

impl Channel {
    pub fn new(address: &str) -> Option<Self> {
        let address = address.trim();
        if !address.starts_with("https://discord.com/api/webhooks/") && !(cfg!(test) && address.starts_with("http://127.0.0.1:")) {
            return None;
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?;
        Some(Self { address: format!("{address}?with_components=true"), http })
    }

    pub async fn send(&self, comment: &Comment, files: Vec<Attached>, now: u64) -> bool {
        let message = comment.message(&files, now);
        let post = self.http.post(&self.address);
        let post = if files.is_empty() {
            post.json(&message)
        } else {
            let mut form = reqwest::multipart::Form::new().text("payload_json", message.to_string());
            for (i, file) in files.into_iter().enumerate() {
                form = form.part(format!("files[{i}]"), reqwest::multipart::Part::bytes(file.bytes).file_name(file.name));
            }
            post.multipart(form).timeout(Duration::from_secs(40))
        };
        match post.send().await {
            Ok(r) if r.status().is_success() => true,
            // Never the error itself: it carries the address
            Ok(r) => {
                println!("feedback: Discord answered {}", r.status().as_u16());
                false
            }
            Err(_) => {
                println!("feedback: Discord did not answer");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comment(text: &str) -> Comment {
        serde_json::from_value(json!({ "kind": "bug", "text": text, "version": "0.2.0", "system": "macOS\n# 15" })).unwrap()
    }

    #[test]
    fn what_is_written_cannot_become_a_link_or_a_heading() {
        let v = comment("# hola [aquí](https://x.y) **<@1>**\n\n- otra").message(&[], 5);
        let text = v["components"][0]["components"][2]["content"].as_str().unwrap();
        assert_eq!(text, "> \\# hola \\[aquí\\]\\(https\\://x.y\\) \\*\\*\\<\\@1\\>\\*\\*\n> \n> \\- otra");
        assert_eq!(v["allowed_mentions"], json!({ "parse": [] }));
        assert!(!v.to_string().contains("macOS\\n"));
    }

    #[test]
    fn neither_empty_nor_endless() {
        assert!(comment("se cierra solo al abrir").is_sane());
        assert!(!comment("   no       ").is_sane() && !comment(&"a".repeat(1501)).is_sane());
        let long = comment(&"#".repeat(1500)).message(&[], 0);
        let all: usize = long["components"][0]["components"].as_array().unwrap().iter().map(|c| c["content"].as_str().unwrap_or("").chars().count()).sum();
        assert!(all < 3800, "{all}");
        assert!(serde_json::from_value::<Comment>(json!({ "kind": "bug", "text": "x", "url": "y" })).is_err());
    }

    #[test]
    fn files_are_what_they_say() {
        let png = b"\x89PNG\r\n\x1a\n....".to_vec();
        let image = Attached::new(0, "Captura de pantalla @here.PNG", png.clone()).unwrap();
        assert_eq!((image.name.as_str(), image.image), ("1-Captura_de_pantalla__here.png", true));
        let log = Attached::new(1, "../../latest.log", b"[INFO] hi".to_vec()).unwrap();
        assert_eq!((log.name.as_str(), log.image), ("2-______latest.log", false));
        for (name, bytes) in [("a.exe", png.clone()), ("a.png", b"MZ".to_vec()), ("a.log", vec![1, 0, 2]), ("a.html", b"<p>".to_vec()), ("png", png), ("a.txt", vec![])] {
            assert!(Attached::new(0, name, bytes).is_none(), "{name}");
        }
        let v = comment("mira esta captura").message(&[image, log], 0);
        let parts = v["components"][0]["components"].as_array().unwrap().clone();
        assert_eq!(parts[3]["items"][0]["media"]["url"], "attachment://1-Captura_de_pantalla__here.png");
        assert_eq!(parts[4]["file"]["url"], "attachment://2-______latest.log");
    }

    #[test]
    fn only_to_discord() {
        assert!(Channel::new("https://discord.com/api/webhooks/1/a\n").is_some());
        assert!(Channel::new("https://example.com/").is_none());
    }
}
