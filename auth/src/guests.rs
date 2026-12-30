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
     CREATE INDEX IF NOT EXISTS invitations_person ON invitations (person);";

type Done<T = ()> = Result<T, Problem>;

/// As the PC sends it. All of it is shown to the guest.
#[derive(Deserialize)]
pub struct Invite {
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

impl Invite {
    pub fn is_sane(&self, now: u64) -> bool {
        let word = |t: &str| (1..=20).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric());
        is_person(&self.person)
            && !self.name.trim().is_empty()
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
        let id: String = match secrets::random(16) {
            Some(r) => r.iter().map(|b| format!("{b:02x}")).collect(),
            None => return Err(Problem::Busy),
        };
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
        let mut q = self.0.prepare("SELECT person, server, state, name FROM invitations WHERE device = ?1 ORDER BY made")?;
        let rows = q.query_map([device], |r| {
            Ok(Sent { person: r.get(0)?, server: r.get(1)?, state: r.get(2)?, name: r.get(3)? })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn withdraw(&self, device: &str, person: &str, server: i64) -> Done {
        self.0.execute(
            "DELETE FROM invitations WHERE device = ?1 AND person = ?2 AND server = ?3",
            params![device, person, server],
        )?;
        Ok(())
    }

    pub fn received(&self, person: &str, now: u64) -> Done<Vec<Received>> {
        let mut q = self.0.prepare(
            "SELECT id, host, room, pc, server, server_name, kind, may, until, state = 'accepted' FROM invitations
             WHERE person = ?1 AND state <> 'declined' AND (until IS NULL OR until > ?2) ORDER BY made DESC",
        )?;
        let rows = q.query_map(params![person, now as i64], |r| {
            let may: String = r.get(7)?;
            Ok(Received {
                id: r.get(0)?,
                host: r.get(1)?,
                room: r.get(2)?,
                pc: r.get(3)?,
                server: r.get(4)?,
                name: r.get(5)?,
                kind: r.get(6)?,
                may: may.split(',').filter(|m| !m.is_empty()).map(String::from).collect(),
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
