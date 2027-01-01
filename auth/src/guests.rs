//! People invited to one server of somebody else's PC, and the browser they use
//! for it. Only the PC decides what a guest may do: here is who was invited,
//! what they are told, and the word that whoever calls is who they say.
use crate::secrets;
use crate::store::{Problem, Store};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use fogat_protocol::guests::is_person;
use fogat_protocol::{keys, relay};
use ring::digest::{digest, SHA256};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

const DAY: u64 = 86400;
/// A browser that is not used for this long has to sign in again.
const SESSION: u64 = 90 * DAY;
const SESSIONS_EACH: i64 = 10;
/// An invitation nobody answers goes away.
const UNANSWERED: u64 = 30 * DAY;
const EACH_PC: i64 = 100;
/// Unanswered ones a person can have, from everybody.
const EACH_PERSON: i64 = 50;
/// An invitation by link that nobody uses, and how many a PC can have.
const LINK: u64 = 8 * DAY;
const LINKS_EACH_PC: i64 = 50;

pub const TABLES: &str = "CREATE TABLE IF NOT EXISTS sessions (
         digest BLOB PRIMARY KEY,
         person TEXT NOT NULL,
         name TEXT NOT NULL,
         used INTEGER NOT NULL
     ) STRICT;
     CREATE INDEX IF NOT EXISTS sessions_person ON sessions (person);
     CREATE TABLE IF NOT EXISTS invitations (
         id TEXT PRIMARY KEY,
         device TEXT NOT NULL,
         person TEXT NOT NULL,
         server INTEGER NOT NULL,
         host TEXT NOT NULL,
         room TEXT NOT NULL,
         pc TEXT NOT NULL,
         server_name TEXT NOT NULL,
         kind TEXT NOT NULL,
         may TEXT NOT NULL,
         until INTEGER,
         state TEXT NOT NULL,
         name TEXT,
         made INTEGER NOT NULL,
         UNIQUE (device, server, person)
     ) STRICT;
     CREATE INDEX IF NOT EXISTS invitations_person ON invitations (person);
     CREATE TABLE IF NOT EXISTS links (
         digest BLOB PRIMARY KEY,
         device TEXT NOT NULL,
         server INTEGER NOT NULL,
         room TEXT NOT NULL,
         pc TEXT NOT NULL,
         server_name TEXT NOT NULL,
         kind TEXT NOT NULL,
         may TEXT NOT NULL,
         until INTEGER,
         expires INTEGER NOT NULL,
         person TEXT
     ) STRICT;
     CREATE INDEX IF NOT EXISTS links_device ON links (device);";

type Done<T = ()> = Result<T, Problem>;

/// As the PC sends it. All of it is shown to the guest.
#[derive(Deserialize)]
pub struct Invite {
    /// Nobody yet in one by link.
    #[serde(default)]
    pub person: String,
    pub server: i64,
    pub name: String,
    pub kind: String,
    pub may: Vec<String>,
    pub until: Option<u64>,
    /// Where the PC is found, and its public key for the encryption.
    pub room: String,
    pub pc: String,
}

/// An invitation for whoever has the link first. What the page shows of the
/// link here is only good for taking it: entering takes the rest of the link,
/// which the PC checks by itself and never comes here.
#[derive(Deserialize)]
pub struct Link {
    /// Of the word that the page of the guest sends.
    pub digest: String,
    pub expires: u64,
    #[serde(flatten)]
    pub invite: Invite,
}

impl Link {
    pub fn is_sane(&self, now: u64) -> bool {
        self.invite.is_sane_for_anyone(now) && self.expires > now && self.expires <= now + LINK && read_digest(&self.digest).is_some()
    }
}

pub fn read_digest(text: &str) -> Option<Vec<u8>> {
    B64.decode(text).ok().filter(|d| d.len() == 32)
}

/// What whoever opens a link sees before saying who they are.
#[derive(Serialize)]
pub struct Offer {
    pub host: String,
    pub name: String,
    pub kind: String,
    pub may: Vec<String>,
    pub until: Option<i64>,
}

fn words(may: String) -> Vec<String> {
    may.split(',').filter(|m| !m.is_empty()).map(String::from).collect()
}

fn new_id() -> Done<String> {
    let bytes = secrets::random(16).ok_or(Problem::Busy)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl Invite {
    pub fn is_sane(&self, now: u64) -> bool {
        is_person(&self.person) && self.is_sane_for_anyone(now)
    }

    fn is_sane_for_anyone(&self, now: u64) -> bool {
        let word = |t: &str| (1..=20).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric());
        !self.name.trim().is_empty()
            && self.name.chars().count() <= 60
            && word(&self.kind)
            && self.may.len() <= 20
            && self.may.iter().all(|m| word(m))
            && self.until.is_none_or(|u| u > now && u < now + 3660 * DAY)
            && relay::is_room(&self.room)
            && keys::is_public_key(&self.pc)
    }
}

/// How the owner sees each one.
#[derive(Serialize)]
pub struct Sent {
    pub person: String,
    pub server: i64,
    pub state: String,
    /// The guest's name, once they have answered.
    pub name: Option<String>,
    /// The digest of the link they took, for the PC to know it.
    pub link: Option<String>,
}

/// And how the guest does.
#[derive(Serialize)]
pub struct Received {
    pub id: String,
    /// The owner's name on Discord.
    pub host: String,
    pub room: String,
    pub pc: String,
    pub server: i64,
    pub name: String,
    pub kind: String,
    pub may: Vec<String>,
    pub until: Option<i64>,
    pub accepted: bool,
}

pub struct Session {
    pub person: String,
    pub name: String,
}

/// What stands for a browser's secret on the way to Discord and back.
pub fn traveller(verifier: &str) -> String {
    format!("web:{}", B64.encode(digest(&SHA256, verifier.as_bytes())))
}

fn secret_digest(token: &str) -> Vec<u8> {
    digest(&SHA256, token.as_bytes()).as_ref().to_vec()
}

impl Store {
    /// The secret for the browser. Only its digest stays here.
    pub fn open_session(&mut self, person: &str, name: &str, now: u64) -> Done<Option<String>> {
        let Some(token) = secrets::random(32).map(|r| B64.encode(r)) else { return Ok(None) };
        let t = self.0.transaction()?;
        t.execute("DELETE FROM sessions WHERE used < ?1", [now.saturating_sub(SESSION) as i64])?;
        t.execute(
            "DELETE FROM sessions WHERE person = ?1 AND digest NOT IN
             (SELECT digest FROM sessions WHERE person = ?1 ORDER BY used DESC LIMIT ?2)",
            params![person, SESSIONS_EACH - 1],
        )?;
        t.execute("INSERT INTO sessions VALUES (?1, ?2, ?3, ?4)", params![secret_digest(&token), person, name, now as i64])?;
        t.commit()?;
        Ok(Some(token))
    }

    pub fn session(&self, token: &str, now: u64) -> Done<Option<Session>> {
        let digest = secret_digest(token);
        let found = self
            .0
            .query_row(
                "SELECT person, name, used FROM sessions WHERE digest = ?1 AND used >= ?2",
                params![digest, now.saturating_sub(SESSION) as i64],
                |r| Ok((Session { person: r.get(0)?, name: r.get(1)? }, r.get::<_, i64>(2)?)),
            )
            .optional()?;
        let Some((session, used)) = found else { return Ok(None) };
        if used + (DAY as i64) < now as i64 {
            self.0.execute("UPDATE sessions SET used = ?2 WHERE digest = ?1", params![digest, now as i64])?;
        }
        Ok(Some(session))
    }

    pub fn close_session(&self, token: &str) -> Done {
        self.0.execute("DELETE FROM sessions WHERE digest = ?1", [secret_digest(token)])?;
        Ok(())
    }

    /// Invites, or changes what was said in an invitation. One that was turned
    /// down asks again; one that was accepted stays accepted.
    pub fn invite(&mut self, device: &str, i: &Invite, now: u64) -> Done {
        let linked = match self.discord_of(device) {
            Err(Problem::NoAccount) => None,
            other => other?,
        };
        let person = linked.ok_or(Problem::NoDiscord)?;
        if person == i.person {
            return Err(Problem::Yourself);
        }
        let t = self.0.transaction()?;
        let host: String = t.query_row("SELECT coalesce(discord_name, '') FROM accounts WHERE discord = ?1", [person], |r| r.get(0))?;
        t.execute(
            "DELETE FROM invitations WHERE until <= ?1 OR (state <> 'accepted' AND made < ?2)",
            params![now as i64, now.saturating_sub(UNANSWERED) as i64],
        )?;
        let (here, waiting): (i64, i64) = t.query_row(
            "SELECT (SELECT count(*) FROM invitations WHERE device = ?1),
                    (SELECT count(*) FROM invitations WHERE person = ?2 AND state = 'pending')",
            [device, &i.person],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if here >= EACH_PC || waiting >= EACH_PERSON {
            return Err(Problem::Guests);
        }
        let id = new_id()?;
        t.execute(
            "INSERT INTO invitations VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'pending', NULL, ?12)
             ON CONFLICT (device, server, person) DO UPDATE SET
                 host = excluded.host, room = excluded.room, pc = excluded.pc, server_name = excluded.server_name,
                 kind = excluded.kind, may = excluded.may, until = excluded.until, made = excluded.made,
                 state = CASE state WHEN 'declined' THEN 'pending' ELSE state END",
            params![
                id,
                device,
                i.person,
                i.server,
                host,
                i.room,
                i.pc,
                i.name.trim(),
                i.kind,
                i.may.join(","),
                i.until.map(|u| u as i64),
                now as i64
            ],
        )?;
        Ok(t.commit()?)
    }

    pub fn sent(&self, device: &str) -> Done<Vec<Sent>> {
        let mut q = self.0.prepare(
            "SELECT person, server, state, name,
                    (SELECT digest FROM links l WHERE l.device = i.device AND l.server = i.server AND l.person = i.person
                     ORDER BY expires DESC LIMIT 1)
             FROM invitations i WHERE device = ?1 ORDER BY made",
        )?;
        let rows = q.query_map([device], |r| {
            let link: Option<Vec<u8>> = r.get(4)?;
            Ok(Sent { person: r.get(0)?, server: r.get(1)?, state: r.get(2)?, name: r.get(3)?, link: link.map(|d| B64.encode(d)) })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn withdraw(&self, device: &str, person: &str, server: i64) -> Done {
        self.0.execute(
            "DELETE FROM invitations WHERE device = ?1 AND person = ?2 AND server = ?3",
            params![device, person, server],
        )?;
        // Nor can the link that brought them bring them back.
        self.0.execute(
            "DELETE FROM links WHERE device = ?1 AND person = ?2 AND server = ?3",
            params![device, person, server],
        )?;
        Ok(())
    }

    pub fn add_link(&mut self, device: &str, link: &Link, now: u64) -> Done {
        let linked = match self.discord_of(device) {
            Err(Problem::NoAccount) => None,
            other => other?,
        };
        linked.ok_or(Problem::NoDiscord)?;
        let digest = read_digest(&link.digest).ok_or(Problem::NotYours)?;
        let t = self.0.transaction()?;
        t.execute("DELETE FROM links WHERE expires <= ?1", [now as i64])?;
        let here: i64 = t.query_row("SELECT count(*) FROM links WHERE device = ?1", [device], |r| r.get(0))?;
        if here >= LINKS_EACH_PC {
            return Err(Problem::Guests);
        }
        let i = &link.invite;
        t.execute(
            "INSERT INTO links VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
            params![
                digest,
                device,
                i.server,
                i.room,
                i.pc,
                i.name.trim(),
                i.kind,
                i.may.join(","),
                i.until.map(|u| u as i64),
                link.expires as i64
            ],
        )?;
        Ok(t.commit()?)
    }

    /// A link stops working. Whoever took it already stays until the PC says.
    pub fn drop_link(&self, device: &str, digest: &str) -> Done {
        let digest = read_digest(digest).ok_or(Problem::NotYours)?;
        self.0.execute("DELETE FROM links WHERE device = ?1 AND digest = ?2", params![device, digest])?;
        Ok(())
    }

    /// What a link offers, while nobody has taken it.
    pub fn offer(&self, word: &str, now: u64) -> Done<Offer> {
        let found = self.0.query_row(
            "SELECT a.discord_name, l.server_name, l.kind, l.may, l.until
             FROM links l JOIN devices d ON d.device = l.device JOIN accounts a ON a.id = d.account
             WHERE l.digest = ?1 AND l.person IS NULL AND l.expires > ?2 AND (l.until IS NULL OR l.until > ?2)
                   AND a.discord IS NOT NULL",
            params![secret_digest(word), now as i64],
            |r| {
                let host: Option<String> = r.get(0)?;
                Ok(Offer { host: host.unwrap_or_default(), name: r.get(1)?, kind: r.get(2)?, may: words(r.get(3)?), until: r.get(4)? })
            },
        );
        found.optional()?.ok_or(Problem::NotYours)
    }

    /// The first who takes a link keeps it: for them it is an invitation they
    /// accepted. Taking it again changes nothing, as the answer can be lost.
    pub fn take_link(&mut self, who: &Session, word: &str, now: u64) -> Done<String> {
        let digest = secret_digest(word);
        let t = self.0.transaction()?;
        let owner: Option<(String, Option<String>)> = t
            .query_row(
                "SELECT a.discord, a.discord_name FROM links l JOIN devices d ON d.device = l.device JOIN accounts a ON a.id = d.account
                 WHERE l.digest = ?1 AND (l.person IS NULL OR l.person = ?2) AND l.expires > ?3
                       AND (l.until IS NULL OR l.until > ?3) AND a.discord IS NOT NULL",
                params![digest, who.person, now as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (owner, host) = owner.ok_or(Problem::NotYours)?;
        if owner == who.person {
            return Err(Problem::Yourself);
        }
        t.execute("UPDATE links SET person = ?2 WHERE digest = ?1", params![digest, who.person])?;
        t.execute(
            "INSERT INTO invitations
             SELECT ?2, device, person, server, ?3, room, pc, server_name, kind, may, until, 'accepted', ?4, ?5 FROM links WHERE digest = ?1
             ON CONFLICT (device, server, person) DO UPDATE SET
                 host = excluded.host, room = excluded.room, pc = excluded.pc, server_name = excluded.server_name,
                 kind = excluded.kind, may = excluded.may, until = excluded.until, made = excluded.made,
                 state = 'accepted', name = excluded.name",
            params![digest, new_id()?, host.unwrap_or_default(), who.name, now as i64],
        )?;
        let id = t.query_row(
            "SELECT i.id FROM invitations i JOIN links l ON l.device = i.device AND l.server = i.server AND l.person = i.person
             WHERE l.digest = ?1",
            [&digest],
            |r| r.get(0),
        )?;
        t.commit()?;
        Ok(id)
    }

    pub fn received(&self, person: &str, now: u64) -> Done<Vec<Received>> {
        let mut q = self.0.prepare(
            "SELECT id, host, room, pc, server, server_name, kind, may, until, state = 'accepted' FROM invitations
             WHERE person = ?1 AND state <> 'declined' AND (until IS NULL OR until > ?2) ORDER BY made DESC",
        )?;
        let rows = q.query_map(params![person, now as i64], |r| {
            Ok(Received {
                id: r.get(0)?,
                host: r.get(1)?,
                room: r.get(2)?,
                pc: r.get(3)?,
                server: r.get(4)?,
                name: r.get(5)?,
                kind: r.get(6)?,
                may: words(r.get(7)?),
                until: r.get(8)?,
                accepted: r.get(9)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn reply(&self, who: &Session, id: &str, accept: bool) -> Done {
        let state = if accept { "accepted" } else { "declined" };
        let n = self.0.execute(
            "UPDATE invitations SET state = ?3, name = ?4 WHERE id = ?1 AND person = ?2",
            params![id, who.person, state, who.name],
        )?;
        if n == 0 { Err(Problem::NotYours) } else { Ok(()) }
    }

    /// The room of an invitation this person accepted and is still good.
    pub fn room_for(&self, person: &str, id: &str, now: u64) -> Done<String> {
        let room = self.0.query_row(
            "SELECT room FROM invitations WHERE id = ?1 AND person = ?2 AND state = 'accepted' AND (until IS NULL OR until > ?3)",
            params![id, person, now as i64],
            |r| r.get(0),
        );
        room.optional()?.ok_or(Problem::NotYours)
    }
}
