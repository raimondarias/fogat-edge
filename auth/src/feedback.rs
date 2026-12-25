//! What people say about Fogat, taken to a private channel. The app is public,
//! so it never knows where that channel is: only this service does.
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

const LEAST: usize = 10;
/// Escaped it can double, and Discord takes 4000 in a whole message.
const MOST: usize = 1500;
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
    fn message(&self, now: u64) -> Value {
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
        json!({
            "username": "Fogat",
            "avatar_url": ICON,
            "flags": 1 << 15,
            "allowed_mentions": { "parse": [] },
            "components": [{
                "type": 17,
                "accent_color": color,
                "components": [
                    {
                        "type": 9,
                        "components": [{ "type": 10, "content": format!("## {title}\n{about}") }],
                        "accessory": { "type": 11, "media": { "url": ICON } }
                    },
                    { "type": 14, "divider": true, "spacing": 2 },
                    { "type": 10, "content": text.join("\n") },
                    { "type": 14, "divider": true, "spacing": 1 },
                    { "type": 10, "content": format!("-# Enviado desde Fogat · <t:{now}:f>") }
                ]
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

    pub async fn send(&self, comment: &Comment, now: u64) -> bool {
        match self.http.post(&self.address).json(&comment.message(now)).send().await {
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
        let v = comment("# hola [aquí](https://x.y) **<@1>**\n\n- otra").message(5);
        let text = v["components"][0]["components"][2]["content"].as_str().unwrap();
        assert_eq!(text, "> \\# hola \\[aquí\\]\\(https\\://x.y\\) \\*\\*\\<\\@1\\>\\*\\*\n> \n> \\- otra");
        assert_eq!(v["allowed_mentions"], json!({ "parse": [] }));
        assert!(!v.to_string().contains("macOS\\n"));
    }

    #[test]
    fn neither_empty_nor_endless() {
        assert!(comment("se cierra solo al abrir").is_sane());
        assert!(!comment("   no       ").is_sane() && !comment(&"a".repeat(1501)).is_sane());
        let long = comment(&"#".repeat(1500)).message(0);
        let all: usize = long["components"][0]["components"].as_array().unwrap().iter().map(|c| c["content"].as_str().unwrap_or("").chars().count()).sum();
        assert!(all < 3800, "{all}");
        assert!(serde_json::from_value::<Comment>(json!({ "kind": "bug", "text": "x", "url": "y" })).is_err());
    }

    #[test]
    fn only_to_discord() {
        assert!(Channel::new("https://discord.com/api/webhooks/1/a\n").is_some());
        assert!(Channel::new("https://example.com/").is_none());
    }
}
