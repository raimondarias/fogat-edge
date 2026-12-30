//! Signing in with Discord. Only the person's id and name are read, and
//! Discord's token is given back at once: nothing of it is kept.
//!
//! The PC that asks listens on its own 127.0.0.1 and the browser is sent there
//! at the end with a ticket. Whoever opens somebody else's link takes the
//! ticket to their own PC, where it is worth nothing: a ticket is only good
//! together with the signature of the PC that asked.
use crate::secrets;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;

/// Time to go to the browser and back, and then to use the ticket.
const LASTS: u64 = 600;
const MOST: usize = 10_000;

#[derive(Clone, Deserialize)]
pub struct Settings {
    pub client_id: String,
    /// A file with the secret, which is not in the settings themselves.
    pub client_secret: String,
    /// Where Discord sends the browser back, as written in its portal.
    pub redirect: String,
}

struct Asked {
    device: String,
    /// Where the browser goes at the end, up to the ticket itself.
    address: String,
    until: u64,
}

#[derive(Clone)]
pub struct Person {
    pub id: String,
    pub name: String,
}

struct Ticket {
    device: String,
    person: Person,
    until: u64,
}

/// In memory: a restart only means pressing the button again.
#[derive(Default)]
pub struct Desk {
    asked: HashMap<String, Asked>,
    tickets: HashMap<String, Ticket>,
}

fn token() -> Option<String> {
    Some(secrets::random(24)?.iter().map(|b| format!("{b:02x}")).collect())
}

/// What the browser is sent to on the PC. Its path is a secret of that PC.
pub struct Back {
    device: String,
    address: String,
}

impl Desk {
    /// Returns the state that identifies this trip.
    pub fn ask(&mut self, device: &str, port: u16, path: &str, now: u64) -> Option<String> {
        if port < 1024 || path.len() != 32 || !path.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.leave(device, format!("http://127.0.0.1:{port}/{path}?"), now)
    }

    /// The same for a page of ours. The ticket goes after the `#`, which no
    /// server gets to see, and `device` stands for a secret of that browser.
    pub fn ask_page(&mut self, device: &str, page: &str, now: u64) -> Option<String> {
        self.leave(device, format!("{page}/#"), now)
    }

    fn leave(&mut self, device: &str, address: String, now: u64) -> Option<String> {
        self.asked.retain(|_, a| a.until > now && a.device != device);
        if self.asked.len() >= MOST {
            return None;
        }
        let state = token()?;
        let asked = Asked { device: device.into(), address, until: now + LASTS };
        self.asked.insert(state.clone(), asked);
        Some(state)
    }

    /// Each state works once.
    pub fn back(&mut self, state: &str, now: u64) -> Option<Back> {
        let a = self.asked.remove(state).filter(|a| a.until > now)?;
        Some(Back { device: a.device, address: a.address })
    }

    /// The address with the ticket for that person.
    pub fn arrive(&mut self, back: &Back, person: Person, now: u64) -> Option<String> {
        self.tickets.retain(|_, t| t.until > now && t.device != back.device);
        if self.tickets.len() >= MOST {
            return None;
        }
        let ticket = token()?;
        self.tickets.insert(ticket.clone(), Ticket { device: back.device.clone(), person, until: now + LASTS });
        Some(format!("{}ticket={ticket}", back.address))
    }

    pub fn look(&self, ticket: &str, device: &str, now: u64) -> Option<Person> {
        self.tickets.get(ticket).filter(|t| t.device == device && t.until > now).map(|t| t.person.clone())
    }

    pub fn spend(&mut self, ticket: &str) {
        self.tickets.remove(ticket);
    }
}

impl Back {
    pub fn refused(&self) -> String {
        format!("{}refused=1", self.address)
    }
}

pub struct Discord {
    settings: Settings,
    secret: String,
    http: reqwest::Client,
    /// Another one only in tests.
    site: String,
}

impl Discord {
    pub fn new(settings: Settings, site: &str) -> anyhow::Result<Self> {
        let secret = std::fs::read_to_string(&settings.client_secret)?.trim().to_string();
        anyhow::ensure!(!secret.is_empty(), "the Discord secret is empty");
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .https_only(site.starts_with("https://"))
            .build()?;
        Ok(Self { settings, secret, http, site: site.into() })
    }

    /// Where the person says yes. Only who they are is asked for.
    pub fn door(&self, state: &str) -> Option<String> {
        let mut url = reqwest::Url::parse(&format!("{}/oauth2/authorize", self.site)).ok()?;
        url.query_pairs_mut()
            .append_pair("client_id", &self.settings.client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", &self.settings.redirect)
            .append_pair("scope", "identify")
            .append_pair("state", state);
        Some(url.into())
    }

    /// Errors go without their address, which carries the code.
    pub async fn person(&self, code: &str) -> Result<Person, String> {
        #[derive(Deserialize)]
        struct Token {
            access_token: String,
        }
        #[derive(Deserialize)]
        struct User {
            id: String,
            username: String,
        }
        let plain = |e: reqwest::Error| e.without_url().to_string();
        let form = [("grant_type", "authorization_code"), ("code", code), ("redirect_uri", &self.settings.redirect)];
        let me = (&self.settings.client_id, Some(&self.secret));
        let answer = self.http.post(format!("{}/api/v10/oauth2/token", self.site)).basic_auth(me.0, me.1).form(&form);
        let answer = answer.send().await.and_then(|r| r.error_for_status()).map_err(plain)?;
        let token: Token = answer.json().await.map_err(plain)?;
        let user = self.http.get(format!("{}/api/v10/users/@me", self.site)).bearer_auth(&token.access_token);
        let user = async { user.send().await?.error_for_status()?.json::<User>().await }.await.map_err(plain);
        let gone = [("token", token.access_token.as_str())];
        let _ = self.http.post(format!("{}/api/v10/oauth2/token/revoke", self.site)).basic_auth(me.0, me.1).form(&gone).send().await;
        let user = user?;
        if user.id.is_empty() || user.id.len() > 20 || !user.id.bytes().all(|b| b.is_ascii_digit()) {
            return Err("odd id".into());
        }
        Ok(Person { id: user.id, name: user.username.chars().filter(|c| !c.is_control()).take(32).collect() })
    }
}

/// A username close to the person's name there, if one can be made.
pub fn suggestion(name: &str) -> String {
    let plain: String = name.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let mut out = String::new();
    for part in plain.split('-').filter(|p| !p.is_empty()) {
        if !out.is_empty() {
            out.push('-');
        }
        out.push_str(part);
    }
    out.truncate(24);
    out.trim_end_matches('-').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_only_for_who_asked_and_for_a_while() {
        let mut d = Desk::default();
        let path = "a".repeat(32);
        assert!(d.ask("pc", 80, &path, 0).is_none() && d.ask("pc", 5000, "../evil", 0).is_none());
        let state = d.ask("pc", 5000, &path, 0).unwrap();
        let back = d.back(&state, 1).unwrap();
        assert!(d.back(&state, 1).is_none(), "once");
        let to = d.arrive(&back, Person { id: "1".into(), name: "Ana".into() }, 1).unwrap();
        let ticket = to.strip_prefix(&format!("http://127.0.0.1:5000/{path}?ticket=")).unwrap();
        assert!(d.look(ticket, "other", 2).is_none());
        assert_eq!(d.look(ticket, "pc", 2).unwrap().id, "1");
        assert!(d.look(ticket, "pc", 1 + LASTS).is_none());
        d.spend(ticket);
        assert!(d.look(ticket, "pc", 2).is_none());
        let late = d.ask("pc", 5000, &path, 0).unwrap();
        assert!(d.back(&late, LASTS).is_none());
    }

    #[test]
    fn suggestions_fit_the_rules() {
        assert_eq!(suggestion("Ana_Lopez.99"), "ana-lopez-99");
        assert_eq!(suggestion("...ñ..."), "");
        assert_eq!(suggestion(&"abc_".repeat(10)).len(), 23);
    }
}
