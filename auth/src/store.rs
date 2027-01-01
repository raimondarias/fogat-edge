use crate::secrets::DatabaseKey;
use fogat_protocol::{names, ports};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

/// Days a freed name waits for its owner, so nobody else can receive its players.
const HOLD: u64 = 14 * 86400;
/// Time without use after which a name with no account is free again.
const UNUSED: u64 = 120 * 86400;
/// The same with an account, which is there to keep them.
const UNUSED_ACCOUNT: u64 = 365 * 86400;
/// How long another device has to approve a new one.
pub const APPROVAL: u64 = 600;

#[derive(Debug)]
pub enum Problem {
    Name(names::Problem),
    Taken,
    Limit,
    NotYours,
    /// This name has all the ports it may have.
    Ports,
    /// Every port is somebody's.
    NoPorts,
    /// The username exists.
    User,
    /// Already in an account.
    Linked,
    NoAccount,
    /// This PC's names and the account's are more than allowed.
    Merge,
    /// That Discord is in another account, or this one has another.
    Discord,
    /// To invite, the account needs a Discord, so that the guest sees whose it is.
    NoDiscord,
    /// Too many people invited, or too many invitations for one person.
    Guests,
    /// The one who invites is the guest.
    Yourself,
    /// Nothing else would be left to come in with.
    OnlyDiscord,
    /// Too many devices are already waiting to be approved.
    Busy,
    Database(rusqlite::Error),
}

impl From<rusqlite::Error> for Problem {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e)
    }
}

/// Requests made after this moment can still be approved.
fn still_valid(now: u64) -> i64 {
    now as i64 - APPROVAL as i64
}

type Done<T = ()> = Result<T, Problem>;

#[derive(serde::Serialize)]
pub struct Device {
    pub id: String,
    pub label: String,
    pub added: u64,
}

#[derive(serde::Serialize)]
pub struct Waiting {
    pub id: String,
    pub label: String,
    pub number: String,
}

#[derive(serde::Serialize)]
pub struct Account {
    pub username: String,
    pub devices: Vec<Device>,
    pub codes: i64,
    /// The name of the Discord it is linked to.
    pub discord: Option<String>,
    /// An account made with Discord may have none.
    pub has_password: bool,
    pub waiting: Vec<Waiting>,
}

/// The server a name leads to now, and the device it is on.
#[derive(Debug, PartialEq, Eq)]
pub struct Holder {
    pub name: String,
    pub device: String,
    pub label: String,
    pub server: String,
}

pub struct Store(pub(crate) Connection);

fn account_of(c: &Connection, device: &str) -> Done<Option<i64>> {
    Ok(c.query_row("SELECT account FROM devices WHERE device = ?1", [device], |r| r.get(0)).optional()?)
}

/// Names belong to the account, or to the PC while it has none.
fn owner(c: &Connection, device: &str) -> Done<String> {
    Ok(account_of(c, device)?.map_or_else(|| format!("d:{device}"), |a| format!("a:{a}")))
}

fn count(c: &Connection, owner: &str) -> Done<usize> {
    let n: i64 = c.query_row("SELECT count(*) FROM names WHERE owner = ?1 AND freed IS NULL", [owner], |r| r.get(0))?;
    Ok(n as usize)
}

fn free(c: &Connection, owner: &str, name: &str, now: u64) -> Done {
    let n = c.execute(
        "UPDATE names SET freed = ?3 WHERE name = ?1 AND owner = ?2 AND freed IS NULL",
        params![name, owner, now as i64],
    )?;
    if n == 0 {
        return Err(Problem::NotYours);
    }
    c.execute("DELETE FROM ports WHERE name = ?1", [name])?;
    c.execute("DELETE FROM holders WHERE name = ?1", [name])?;
    Ok(())
}

/// How many names an owner may have.
fn limit(owner: &str) -> usize {
    if owner.starts_with("a:") { names::PER_ACCOUNT } else { names::PER_DEVICE }
}

fn ports_of(c: &Connection, name: &str) -> Done<Vec<u16>> {
    let mut q = c.prepare("SELECT port FROM ports WHERE name = ?1 ORDER BY port")?;
    let rows = q.query_map([name], |r| r.get(0))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn mine(c: &Connection, device: &str, name: &str) -> Done {
    let n: i64 = c.query_row(
        "SELECT count(*) FROM names WHERE name = ?1 AND owner = ?2 AND freed IS NULL",
        params![name, owner(c, device)?],
        |r| r.get(0),
    )?;
    if n == 0 { Err(Problem::NotYours) } else { Ok(()) }
}

/// Puts a PC in an account, with the names it had.
fn link(t: &Transaction, account: i64, device: &str, label: &str, now: u64) -> Done {
    match account_of(t, device)? {
        Some(a) if a == account => return Ok(()),
        Some(_) => return Err(Problem::Linked),
        None => {}
    }
    let (from, to) = (format!("d:{device}"), format!("a:{account}"));
    if count(t, &from)? + count(t, &to)? > names::PER_ACCOUNT {
        return Err(Problem::Merge);
    }
    t.execute("UPDATE names SET owner = ?2 WHERE owner = ?1", [from, to])?;
    t.execute("INSERT INTO devices VALUES (?1, ?2, ?3, ?4)", params![device, account, label, now as i64])?;
    t.execute("DELETE FROM approvals WHERE device = ?1", [device])?;
    Ok(())
}

fn put_codes(t: &Transaction, account: i64, codes: &[Vec<u8>]) -> Done {
    t.execute("DELETE FROM codes WHERE account = ?1", [account])?;
    for c in codes {
        t.execute("INSERT INTO codes VALUES (?1, ?2)", params![account, c])?;
    }
    Ok(())
}

fn beside(path: &str, end: &str) -> String {
    format!("{path}{end}")
}

/// Encrypts a database from when it was not. The old one only goes once the
/// new one is whole, and a try cut in half starts again.
fn encrypt(path: &str, key: &DatabaseKey) -> anyhow::Result<()> {
    use std::io::Read;
    const PLAIN: &[u8] = b"SQLite format 3\0";
    let mut start = [0; PLAIN.len()];
    let plain = std::fs::File::open(path).is_ok_and(|mut f| f.read_exact(&mut start).is_ok()) && start == PLAIN;
    if !plain {
        return Ok(());
    }
    let new = beside(path, ".encrypted");
    for end in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(beside(&new, end));
    }
    let c = Connection::open(path)?;
    // Everything into the file itself, so that nothing stays in the others
    c.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get::<_, String>(0))?;
    c.execute("ATTACH DATABASE ?1 AS encrypted KEY ?2", [&new, &key.pragma()])?;
    c.query_row("SELECT sqlcipher_export('encrypted')", [], |_| Ok(()))?;
    let tables = |schema: &str| -> rusqlite::Result<Vec<(String, i64)>> {
        let mut q = c.prepare(&format!("SELECT name FROM {schema}.sqlite_master WHERE type = 'table' ORDER BY name"))?;
        let names: Vec<String> = q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        names
            .into_iter()
            .map(|n| Ok((n.clone(), c.query_row(&format!("SELECT count(*) FROM {schema}.\"{n}\""), [], |r| r.get(0))?)))
            .collect()
    };
    anyhow::ensure!(tables("main")? == tables("encrypted")?, "the encrypted database is not whole");
    c.execute_batch("DETACH DATABASE encrypted")?;
    c.close().map_err(|(_, e)| e)?;
    std::fs::File::open(&new)?.sync_all()?;
    std::fs::rename(&new, path)?;
    Ok(())
}

impl Store {
    /// The whole file is encrypted with the key, by SQLCipher.
    pub fn open(path: &str, key: &DatabaseKey) -> anyhow::Result<Self> {
        encrypt(path, key)?;
        let c = Connection::open(path)?;
        c.pragma_update(None, "key", key.pragma())?;
        let read = c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0));
        anyhow::ensure!(read.is_ok(), "the database does not open with this key");
        Ok(Self::prepare(c)?)
    }

    #[cfg(test)]
    pub fn in_memory() -> Self {
        Self::prepare(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn prepare(c: Connection) -> rusqlite::Result<Self> {
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS names (
                 name TEXT PRIMARY KEY,
                 owner TEXT NOT NULL,
                 region TEXT NOT NULL,
                 used INTEGER NOT NULL,
                 freed INTEGER
             ) STRICT;
             CREATE INDEX IF NOT EXISTS names_owner ON names (owner);
             CREATE TABLE IF NOT EXISTS ports (
                 port INTEGER PRIMARY KEY,
                 name TEXT NOT NULL
             ) STRICT;
             CREATE INDEX IF NOT EXISTS ports_name ON ports (name);
             CREATE TABLE IF NOT EXISTS holders (
                 name TEXT PRIMARY KEY,
                 device TEXT NOT NULL,
                 server TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS accounts (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 username TEXT NOT NULL UNIQUE,
                 password TEXT NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS devices (
                 device TEXT PRIMARY KEY,
                 account INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
                 label TEXT NOT NULL,
                 added INTEGER NOT NULL
             ) STRICT;
             CREATE INDEX IF NOT EXISTS devices_account ON devices (account);
             CREATE TABLE IF NOT EXISTS codes (
                 account INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
                 digest BLOB NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS approvals (
                 device TEXT PRIMARY KEY,
                 account INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
                 id TEXT NOT NULL,
                 number TEXT NOT NULL,
                 label TEXT NOT NULL,
                 password TEXT NOT NULL,
                 asked INTEGER NOT NULL
             ) STRICT;",
        )?;
        // Accounts are older than Discord in them. Without a password it is ''.
        let known: i64 =
            c.query_row("SELECT count(*) FROM pragma_table_info('accounts') WHERE name = 'discord'", [], |r| r.get(0))?;
        if known == 0 {
            c.execute_batch(
                "BEGIN;
                 ALTER TABLE accounts ADD COLUMN discord TEXT;
                 ALTER TABLE accounts ADD COLUMN discord_name TEXT;
                 COMMIT;",
            )?;
        }
        c.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS accounts_discord ON accounts (discord);")?;
        c.execute_batch(crate::guests::TABLES)?;
        Ok(Self(c))
    }

    /// The names this PC may use. Asking counts as using them.
    pub fn of(&self, device: &str, now: u64) -> Done<Vec<(String, String)>> {
        let owner = owner(&self.0, device)?;
        self.0.execute("UPDATE names SET used = ?2 WHERE owner = ?1 AND freed IS NULL", params![owner, now as i64])?;
        let mut q = self.0.prepare("SELECT name, region FROM names WHERE owner = ?1 AND freed IS NULL ORDER BY name")?;
        let rows = q.query_map([owner], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn claim(&mut self, device: &str, name: &str, region: &str, instead_of: Option<&str>, now: u64) -> Done {
        names::check(name).map_err(Problem::Name)?;
        let t = self.0.transaction()?;
        let me = owner(&t, device)?;
        // A server that only changes its name keeps its ports
        let mut kept: Vec<u16> = Vec::new();
        if let Some(old) = instead_of.filter(|o| *o != name) {
            kept = ports_of(&t, old)?;
            free(&t, &me, old, now)?;
        }
        let holder: Option<(String, i64, Option<i64>)> = t
            .query_row("SELECT owner, used, freed FROM names WHERE name = ?1", [name], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((other, used, freed)) = holder {
            let unused = if other.starts_with("a:") { UNUSED_ACCOUNT } else { UNUSED };
            let waiting = freed.map_or(now < used as u64 + unused, |f| now < f as u64 + HOLD);
            if other != me && waiting {
                return Err(Problem::Taken);
            }
            if other != me {
                t.execute("DELETE FROM ports WHERE name = ?1", [name])?;
                t.execute("DELETE FROM holders WHERE name = ?1", [name])?;
            }
        }
        t.execute(
            "INSERT OR REPLACE INTO names (name, owner, region, used, freed) VALUES (?1, ?2, ?3, ?4, NULL)",
            params![name, me, region, now as i64],
        )?;
        if count(&t, &me)? > limit(&me) {
            return Err(Problem::Limit); // the transaction is undone
        }
        let room = ports::PER_NAME.saturating_sub(ports_of(&t, name)?.len());
        for port in kept.into_iter().take(room) {
            t.execute("INSERT INTO ports VALUES (?1, ?2)", params![port, name])?;
        }
        Ok(t.commit()?)
    }

    pub fn release(&mut self, device: &str, name: &str, now: u64) -> Done {
        free(&self.0, &owner(&self.0, device)?, name, now)
    }

    pub fn limit_of(&self, device: &str) -> Done<usize> {
        Ok(limit(&owner(&self.0, device)?))
    }

    /// The names a device gives to its servers, all of them. One that another
    /// device has stays there, unless it is the one being taken.
    pub fn hold(&mut self, device: &str, label: &str, have: &[(String, String)], take: Option<&str>) -> Done {
        let t = self.0.transaction()?;
        t.execute("UPDATE devices SET label = ?2 WHERE device = ?1 AND label <> ?2", [device, label])?;
        let busy: std::collections::HashSet<String> =
            Self::holders_in(&t, device)?.into_iter().filter(|h| h.device != device).map(|h| h.name).collect();
        t.execute("DELETE FROM holders WHERE device = ?1", [device])?;
        for (name, server) in have {
            if busy.contains(name) && take != Some(name) {
                continue;
            }
            match mine(&t, device, name) {
                Ok(()) => {}
                Err(Problem::NotYours) => continue,
                Err(e) => return Err(e),
            }
            t.execute("INSERT OR REPLACE INTO holders VALUES (?1, ?2, ?3)", [name, device, server])?;
        }
        Ok(t.commit()?)
    }

    /// Who has each of the names this device may use.
    pub fn holders(&self, device: &str) -> Done<Vec<Holder>> {
        Self::holders_in(&self.0, device)
    }

    fn holders_in(c: &Connection, device: &str) -> Done<Vec<Holder>> {
        // One that left the account has nothing any more
        let mut q = c.prepare(
            "SELECT h.name, h.device, coalesce(d.label, ''), h.server
             FROM holders h JOIN names n ON n.name = h.name LEFT JOIN devices d ON d.device = h.device
             WHERE n.owner = ?1 AND n.freed IS NULL AND n.owner = coalesce('a:' || d.account, 'd:' || h.device)",
        )?;
        let rows = q.query_map([owner(c, device)?], |r| {
            Ok(Holder { name: r.get(0)?, device: r.get(1)?, label: r.get(2)?, server: r.get(3)? })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The ports of the names this PC may use.
    pub fn ports(&self, device: &str) -> Done<Vec<ports::Port>> {
        let mut q = self.0.prepare(
            "SELECT port, name FROM ports JOIN names USING (name) WHERE owner = ?1 AND freed IS NULL ORDER BY port",
        )?;
        let rows = q.query_map([owner(&self.0, device)?], |r| Ok(ports::Port { port: r.get(0)?, name: r.get(1)? }))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// A port for one of this PC's names, among those nobody has.
    pub fn add_port(&mut self, device: &str, name: &str, random: u64, now: u64) -> Done<u16> {
        let t = self.0.transaction()?;
        mine(&t, device, name)?;
        if ports_of(&t, name)?.len() >= ports::PER_NAME {
            return Err(Problem::Ports);
        }
        // Those of names nobody uses any more
        t.execute(
            "DELETE FROM ports WHERE name NOT IN (SELECT name FROM names WHERE freed IS NULL
             AND used + CASE WHEN owner LIKE 'a:%' THEN ?1 ELSE ?2 END > ?3)",
            params![UNUSED_ACCOUNT as i64, UNUSED as i64, now as i64],
        )?;
        let used: std::collections::HashSet<u16> =
            t.prepare("SELECT port FROM ports")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let free: Vec<u16> = ports::RANGE.filter(|p| !used.contains(p)).collect();
        // Not the next one: a port just given back may still have visitors
        let port = *free.get(random as usize % free.len().max(1)).ok_or(Problem::NoPorts)?;
        t.execute("INSERT INTO ports VALUES (?1, ?2)", params![port, name])?;
        t.commit()?;
        Ok(port)
    }

    pub fn remove_port(&mut self, device: &str, port: u16) -> Done {
        let n = self.0.execute(
            "DELETE FROM ports WHERE port = ?1 AND name IN (SELECT name FROM names WHERE owner = ?2 AND freed IS NULL)",
            params![port, owner(&self.0, device)?],
        )?;
        if n == 0 { Err(Problem::NotYours) } else { Ok(()) }
    }

    pub fn account(&self, device: &str, now: u64) -> Done<Option<Account>> {
        let Some(id) = account_of(&self.0, device)? else { return Ok(None) };
        let (username, discord, has_password) = self.0.query_row(
            "SELECT username, discord_name, password <> '' FROM accounts WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let codes = self.0.query_row("SELECT count(*) FROM codes WHERE account = ?1", [id], |r| r.get(0))?;
        let mut q = self.0.prepare("SELECT device, label, added FROM devices WHERE account = ?1 ORDER BY added")?;
        let devices = q
            .query_map([id], |r| Ok(Device { id: r.get(0)?, label: r.get(1)?, added: r.get::<_, i64>(2)? as u64 }))?
            .collect::<Result<_, _>>()?;
        let mut q = self.0.prepare("SELECT id, label, number FROM approvals WHERE account = ?1 AND asked > ?2")?;
        let since = still_valid(now);
        let waiting = q
            .query_map(params![id, since], |r| Ok(Waiting { id: r.get(0)?, label: r.get(1)?, number: r.get(2)? }))?
            .collect::<Result<_, _>>()?;
        Ok(Some(Account { username, devices, codes, discord, has_password, waiting }))
    }

    pub fn password_of(&self, username: &str) -> Done<Option<String>> {
        Ok(self.0.query_row("SELECT password FROM accounts WHERE username = ?1", [username], |r| r.get(0)).optional()?)
    }

    /// The same password, kept in a way that is harder to guess.
    pub fn rehash(&self, username: &str, old: &str, new: &str) -> Done {
        self.0.execute("UPDATE accounts SET password = ?3 WHERE username = ?1 AND password = ?2", [username, old, new])?;
        Ok(())
    }

    fn id_of(t: &Connection, username: &str) -> Done<i64> {
        t.query_row("SELECT id FROM accounts WHERE username = ?1", [username], |r| r.get(0))
            .optional()?
            .ok_or(Problem::NoAccount)
    }

    pub fn register(&mut self, device: &str, label: &str, username: &str, hash: &str, codes: &[Vec<u8>], now: u64) -> Done {
        let t = self.0.transaction()?;
        let new = t.execute("INSERT OR IGNORE INTO accounts (username, password) VALUES (?1, ?2)", [username, hash])?;
        if new == 0 {
            return Err(Problem::User);
        }
        let id = t.last_insert_rowid();
        link(&t, id, device, label, now)?;
        put_codes(&t, id, codes)?;
        Ok(t.commit()?)
    }

    /// A new account that is entered with Discord, with no password for now.
    pub fn register_with_discord(&mut self, device: &str, label: &str, username: &str, person: (&str, &str), codes: &[Vec<u8>], now: u64) -> Done {
        let t = self.0.transaction()?;
        let new = t.execute(
            "INSERT INTO accounts (username, password, discord, discord_name) VALUES (?1, '', ?2, ?3) ON CONFLICT (username) DO NOTHING",
            params![username, person.0, person.1],
        )?;
        if new == 0 {
            return Err(Problem::User);
        }
        let id = t.last_insert_rowid();
        link(&t, id, device, label, now)?;
        put_codes(&t, id, codes)?;
        Ok(t.commit()?)
    }

    /// The account of a Discord, by its username.
    pub fn username_of_discord(&self, id: &str) -> Done<Option<String>> {
        Ok(self.0.query_row("SELECT username FROM accounts WHERE discord = ?1", [id], |r| r.get(0)).optional()?)
    }

    /// The Discord of this PC's account.
    pub fn discord_of(&self, device: &str) -> Done<Option<String>> {
        let id = account_of(&self.0, device)?.ok_or(Problem::NoAccount)?;
        Ok(self.0.query_row("SELECT discord FROM accounts WHERE id = ?1", [id], |r| r.get(0))?)
    }

    /// Who the account of a device is on Discord, and how they are called there.
    pub fn person_of(&self, device: &str) -> Done<(String, String)> {
        let id = account_of(&self.0, device)?.ok_or(Problem::NoDiscord)?;
        let found = self.0.query_row("SELECT discord, discord_name FROM accounts WHERE id = ?1", [id], |r| {
            Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?))
        })?;
        found.0.map(|person| (person, found.1.unwrap_or_default())).ok_or(Problem::NoDiscord)
    }

    pub fn link_discord(&mut self, device: &str, discord: &str, name: &str) -> Done {
        let t = self.0.transaction()?;
        let id = account_of(&t, device)?.ok_or(Problem::NoAccount)?;
        let other: i64 = t.query_row(
            "SELECT count(*) FROM accounts WHERE (discord = ?2 AND id <> ?1) OR (id = ?1 AND discord IS NOT NULL AND discord <> ?2)",
            params![id, discord],
            |r| r.get(0),
        )?;
        if other > 0 {
            return Err(Problem::Discord);
        }
        t.execute("UPDATE accounts SET discord = ?2, discord_name = ?3 WHERE id = ?1", params![id, discord, name])?;
        Ok(t.commit()?)
    }

    pub fn unlink_discord(&mut self, device: &str) -> Done {
        let id = account_of(&self.0, device)?.ok_or(Problem::NoAccount)?;
        let n = self.0.execute(
            "UPDATE accounts SET discord = NULL, discord_name = NULL WHERE id = ?1 AND password <> ''",
            [id],
        )?;
        if n == 0 { Err(Problem::OnlyDiscord) } else { Ok(()) }
    }

    /// After the password or the Discord has been checked.
    pub fn login(&mut self, device: &str, label: &str, username: &str, now: u64) -> Done {
        let t = self.0.transaction()?;
        link(&t, Self::id_of(&t, username)?, device, label, now)?;
        Ok(t.commit()?)
    }

    /// Spends a code: new password, and every other device and the Discord are
    /// out, in case somebody else had got in.
    pub fn recover(&mut self, device: &str, label: &str, username: &str, code: &[u8], hash: &str, now: u64) -> Done {
        let t = self.0.transaction()?;
        let id = Self::id_of(&t, username)?;
        if t.execute("DELETE FROM codes WHERE account = ?1 AND digest = ?2", params![id, code])? == 0 {
            return Err(Problem::NoAccount);
        }
        t.execute("DELETE FROM devices WHERE account = ?1 AND device <> ?2", params![id, device])?;
        t.execute("DELETE FROM approvals WHERE account = ?1", [id])?;
        t.execute("UPDATE accounts SET password = ?2, discord = NULL, discord_name = NULL WHERE id = ?1", params![id, hash])?;
        link(&t, id, device, label, now)?;
        Ok(t.commit()?)
    }

    pub fn set_password(&mut self, device: &str, hash: &str) -> Done {
        let id = account_of(&self.0, device)?.ok_or(Problem::NoAccount)?;
        self.0.execute("UPDATE accounts SET password = ?2 WHERE id = ?1", params![id, hash])?;
        Ok(())
    }

    pub fn set_codes(&mut self, device: &str, codes: &[Vec<u8>]) -> Done {
        let t = self.0.transaction()?;
        let id = account_of(&t, device)?.ok_or(Problem::NoAccount)?;
        put_codes(&t, id, codes)?;
        Ok(t.commit()?)
    }

    #[allow(clippy::too_many_arguments)]
    /// Asks the account's other devices to let this one in with a new password.
    /// Says nothing when the account does not exist.
    pub fn ask(&mut self, device: &str, label: &str, username: &str, hash: &str, id: &str, number: &str, now: u64) -> Done {
        let t = self.0.transaction()?;
        t.execute("DELETE FROM approvals WHERE asked <= ?1", [still_valid(now)])?;
        if account_of(&t, device)?.is_some() {
            return Err(Problem::Linked);
        }
        let account = match Self::id_of(&t, username) {
            Ok(a) => a,
            Err(Problem::NoAccount) => return Ok(()),
            Err(e) => return Err(e),
        };
        let waiting: i64 = t.query_row(
            "SELECT count(*) FROM approvals WHERE account = ?1 AND device <> ?2",
            params![account, device],
            |r| r.get(0),
        )?;
        if waiting >= 3 {
            return Err(Problem::Busy);
        }
        t.execute(
            "INSERT OR REPLACE INTO approvals VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![device, account, id, number, label, hash, now as i64],
        )?;
        Ok(t.commit()?)
    }

    pub fn decide(&mut self, device: &str, id: &str, yes: bool, now: u64) -> Done {
        let t = self.0.transaction()?;
        let account = account_of(&t, device)?.ok_or(Problem::NoAccount)?;
        let (new, label, hash): (String, String, String) = t
            .query_row(
                "SELECT device, label, password FROM approvals WHERE id = ?1 AND account = ?2 AND asked > ?3",
                params![id, account, still_valid(now)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or(Problem::NotYours)?;
        t.execute("DELETE FROM approvals WHERE id = ?1", [id])?;
        if yes {
            link(&t, account, &new, &label, now)?;
            t.execute("UPDATE accounts SET password = ?2 WHERE id = ?1", params![account, hash])?;
        }
        Ok(t.commit()?)
    }

    /// Takes a device out of the account. The names stay in the account.
    pub fn unlink(&mut self, device: &str, which: &str) -> Done {
        let id = account_of(&self.0, device)?.ok_or(Problem::NoAccount)?;
        let n = self.0.execute("DELETE FROM devices WHERE account = ?1 AND device = ?2", params![id, which])?;
        if n == 0 {
            return Err(Problem::NotYours);
        }
        self.0.execute("DELETE FROM invitations WHERE device = ?1", [which])?;
        self.0.execute("DELETE FROM links WHERE device = ?1", [which])?;
        Ok(())
    }

    pub fn delete(&mut self, device: &str, now: u64) -> Done {
        let t = self.0.transaction()?;
        let id = account_of(&t, device)?.ok_or(Problem::NoAccount)?;
        t.execute("UPDATE names SET freed = ?2 WHERE owner = ?1 AND freed IS NULL", params![format!("a:{id}"), now as i64])?;
        t.execute("DELETE FROM invitations WHERE device IN (SELECT device FROM devices WHERE account = ?1)", [id])?;
        t.execute("DELETE FROM links WHERE device IN (SELECT device FROM devices WHERE account = ?1)", [id])?;
        t.execute("DELETE FROM accounts WHERE id = ?1", [id])?;
        Ok(t.commit()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mine(s: &Store, d: &str) -> Vec<String> {
        s.of(d, HOLD).unwrap().into_iter().map(|n| n.0).collect()
    }

    #[test]
    fn ports_follow_their_name() {
        let mut s = Store::in_memory();
        let of = |s: &Store, d: &str| s.ports(d).unwrap().into_iter().map(|p| p.port).collect::<Vec<_>>();
        s.claim("a", "uno", "mia", None, 0).unwrap();
        s.claim("b", "dos", "mia", None, 0).unwrap();
        assert!(matches!(s.add_port("b", "uno", 0, 1), Err(Problem::NotYours)));
        // The same luck never gives the same port twice
        let all: Vec<u16> = (0..3).map(|_| s.add_port("a", "uno", 5, 1).unwrap()).collect();
        assert_eq!(of(&s, "a").len(), 3);
        assert!(all.iter().all(|p| ports::RANGE.contains(p)));
        assert!(matches!(s.add_port("a", "uno", 5, 1), Err(Problem::Ports)));
        assert!(matches!(s.remove_port("b", all[0]), Err(Problem::NotYours)));
        s.remove_port("a", all[0]).unwrap();
        // With another name it is still the same server
        s.claim("a", "otro", "mia", Some("uno"), 2).unwrap();
        assert_eq!(of(&s, "a"), all[1..].iter().copied().collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>());
        s.release("a", "otro", 3).unwrap();
        assert!(of(&s, "a").is_empty());
        // Whoever takes a name that was abandoned does not get its ports
        s.add_port("b", "dos", 0, 1).unwrap();
        s.claim("a", "dos", "mia", None, UNUSED + 1).unwrap();
        assert!(of(&s, "a").is_empty() && of(&s, "b").is_empty());
    }

    #[test]
    fn a_name_is_on_one_device_at_a_time() {
        let mut s = Store::in_memory();
        let have = |all: &[(&str, &str)]| all.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
        let on = |s: &Store, d: &str| {
            let mut all: Vec<_> = s.holders(d).unwrap().into_iter().map(|h| (h.name, h.device, h.label, h.server)).collect();
            all.sort();
            all
        };
        let row = |n: &str, d: &str, l: &str, v: &str| (n.to_string(), d.to_string(), l.to_string(), v.to_string());
        s.claim("pc", "uno", "mia", None, 0).unwrap();
        s.hold("pc", "macOS", &have(&[("uno", "Survival"), ("ajeno", "x")]), None).unwrap();
        assert_eq!(on(&s, "pc"), [row("uno", "pc", "", "Survival")]);
        s.register("pc", "macOS", "ana", "h", &[], 1).unwrap();
        s.login("phone", "Linux", "ana", 1).unwrap();
        s.claim("phone", "dos", "mia", None, 1).unwrap();
        // Saying it again is not taking it
        s.hold("phone", "Android", &have(&[("uno", "Leaf"), ("dos", "Leaf")]), None).unwrap();
        let first = [row("dos", "phone", "Android", "Leaf"), row("uno", "pc", "macOS", "Survival")];
        assert_eq!(on(&s, "phone"), first);
        assert_eq!(on(&s, "pc"), first);
        s.hold("phone", "Android", &have(&[("uno", "Leaf")]), Some("uno")).unwrap();
        assert_eq!(on(&s, "pc"), [row("uno", "phone", "Android", "Leaf")]);
        // And the one that lost it cannot bring it back by itself
        s.hold("pc", "macOS", &have(&[("uno", "Survival")]), None).unwrap();
        assert_eq!(on(&s, "pc"), [row("uno", "phone", "Android", "Leaf")]);
        // Nobody else sees them
        s.login("other", "Windows", "ana", 1).unwrap();
        s.unlink("pc", "other").unwrap();
        assert!(on(&s, "other").is_empty());
        // Out of the account, it holds nothing
        s.unlink("pc", "phone").unwrap();
        assert!(on(&s, "pc").is_empty());
        s.hold("pc", "macOS", &have(&[("uno", "Survival")]), None).unwrap();
        assert_eq!(on(&s, "pc"), [row("uno", "pc", "macOS", "Survival")]);
        s.release("pc", "uno", 2).unwrap();
        assert!(on(&s, "pc").is_empty());
    }

    #[test]
    fn an_account_has_more_names() {
        let mut s = Store::in_memory();
        for n in ["uno", "dos", "tres"] {
            s.claim("a", n, "mia", None, 0).unwrap();
        }
        assert!(matches!(s.claim("a", "cuatro", "mia", None, 0), Err(Problem::Limit)));
        assert_eq!(s.limit_of("a").unwrap(), 3);
        s.register("a", "PC", "ana", "h", &[], 1).unwrap();
        for n in ["cuatro", "cinco", "seis"] {
            s.claim("a", n, "mia", None, 1).unwrap();
        }
        assert!(matches!(s.claim("a", "siete", "mia", None, 1), Err(Problem::Limit)));
        assert_eq!(s.limit_of("a").unwrap(), 6);
    }

    #[test]
    fn full_and_abandoned_ports() {
        let mut s = Store::in_memory();
        s.claim("a", "uno", "mia", None, 0).unwrap();
        s.claim("b", "dos", "mia", None, UNUSED).unwrap();
        for p in ports::RANGE {
            s.0.execute("INSERT INTO ports VALUES (?1, 'uno')", [p]).unwrap();
        }
        assert!(matches!(s.add_port("b", "dos", 9, 1), Err(Problem::NoPorts)));
        assert_eq!(s.add_port("b", "dos", 9, UNUSED + 1).unwrap(), 27009);
    }

    #[test]
    fn three_names_each_and_freed_ones_wait_for_their_owner() {
        let mut s = Store::in_memory();
        for n in ["uno", "dos", "tres"] {
            s.claim("a", n, "mia", None, 0).unwrap();
        }
        assert!(matches!(s.claim("a", "cuatro", "mia", None, 0), Err(Problem::Limit)));
        s.claim("b", "cuatro", "mia", None, 0).unwrap(); // the refused claim left nothing behind
        s.claim("a", "cinco", "mia", Some("uno"), 0).unwrap();
        assert!(matches!(s.claim("b", "uno", "mia", None, HOLD - 1), Err(Problem::Taken)));
        s.claim("b", "uno", "mia", None, HOLD).unwrap();
        assert!(matches!(s.release("a", "uno", 0), Err(Problem::NotYours)));
        // A failed change keeps the old name
        assert!(matches!(s.claim("a", "uno", "mia", Some("dos"), HOLD), Err(Problem::Taken)));
        assert_eq!(mine(&s, "a"), ["cinco", "dos", "tres"]);
        s.claim("b", "dos", "mia", None, HOLD + UNUSED).unwrap();
    }

    #[test]
    fn an_account_keeps_the_names_across_devices() {
        let mut s = Store::in_memory();
        s.claim("old", "casa", "mia", None, 0).unwrap();
        s.register("old", "PC", "ana", "h1", &[vec![1], vec![2]], 0).unwrap();
        assert!(matches!(s.register("x", "PC", "ana", "h", &[], 0), Err(Problem::User)));
        assert!(matches!(s.register("old", "PC", "eva", "h", &[], 0), Err(Problem::Linked)));
        assert!(s.password_of("eva").unwrap().is_none(), "a refused register leaves nothing");

        s.claim("new", "otra", "mia", None, 0).unwrap();
        s.login("new", "PC", "ana", 0).unwrap();
        assert_eq!((mine(&s, "new"), mine(&s, "old")), (vec!["casa".to_string(), "otra".into()], vec!["casa".into(), "otra".into()]));

        for n in ["a1x", "a2x"] {
            s.claim("new", n, "mia", None, 0).unwrap();
        }
        for n in ["r1x", "r2x", "r3x"] {
            s.claim("full", n, "mia", None, 0).unwrap();
        }
        assert!(matches!(s.login("full", "PC", "ana", 0), Err(Problem::Merge)));

        // A lost PC goes, its names stay
        s.unlink("new", "old").unwrap();
        assert!(mine(&s, "old").is_empty());
        assert!(matches!(s.unlink("old", "new"), Err(Problem::NoAccount)));

        s.delete("new", 0).unwrap();
        assert!(s.account("new", 0).unwrap().is_none() && mine(&s, "new").is_empty());
        assert!(matches!(s.claim("b", "casa", "mia", None, HOLD - 1), Err(Problem::Taken)));
    }

    #[test]
    fn a_code_works_once_and_puts_the_others_out() {
        let mut s = Store::in_memory();
        s.register("thief", "PC", "ana", "h1", &[vec![1], vec![2]], 0).unwrap();
        assert!(matches!(s.recover("me", "PC", "ana", &[9], "h2", 0), Err(Problem::NoAccount)));
        s.recover("me", "PC", "ana", &[1], "h2", 0).unwrap();
        assert!(s.account("thief", 0).unwrap().is_none());
        assert_eq!(s.account("me", 0).unwrap().unwrap().codes, 1);
        assert_eq!(s.password_of("ana").unwrap().unwrap(), "h2");
        assert!(matches!(s.recover("thief", "PC", "ana", &[1], "h3", 0), Err(Problem::NoAccount)));
    }

    #[test]
    fn a_discord_is_in_one_account_and_leaves_with_a_recovery() {
        let mut s = Store::in_memory();
        s.register("pc", "PC", "ana", "h1", &[vec![1]], 0).unwrap();
        s.register("other", "PC", "eva", "", &[], 0).unwrap();
        s.link_discord("pc", "11", "Ana").unwrap();
        s.link_discord("pc", "11", "Ana2").unwrap();
        assert!(matches!(s.link_discord("other", "11", "x"), Err(Problem::Discord)));
        assert!(matches!(s.link_discord("pc", "22", "x"), Err(Problem::Discord)));
        s.link_discord("other", "22", "Eva").unwrap();
        assert!(matches!(s.unlink_discord("other"), Err(Problem::OnlyDiscord)));
        assert_eq!(s.username_of_discord("11").unwrap().as_deref(), Some("ana"));
        let a = s.account("pc", 0).unwrap().unwrap();
        assert_eq!((a.discord.as_deref(), a.has_password), (Some("Ana2"), true));
        assert!(!s.account("other", 0).unwrap().unwrap().has_password);
        s.recover("pc", "PC", "ana", &[1], "h2", 0).unwrap();
        assert!(s.username_of_discord("11").unwrap().is_none());
        s.link_discord("pc", "11", "Ana").unwrap();
        s.unlink_discord("pc").unwrap();
        assert!(s.discord_of("pc").unwrap().is_none());
    }

    #[test]
    fn a_plain_database_from_before_is_encrypted_with_all_it_had() {
        let dir = std::env::temp_dir().join(format!("fogat-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("names.db");
        let path = file.to_str().unwrap();
        let key = DatabaseKey::from_text(&DatabaseKey::generate().unwrap()).unwrap();
        let c = Connection::open(path).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password TEXT NOT NULL) STRICT;
             INSERT INTO accounts (username, password) VALUES ('ana-the-first', 'h1'), ('gone', 'h2');
             DELETE FROM accounts WHERE username = 'gone';",
        )
        .unwrap();
        drop(c);
        // One that was cut in half
        std::fs::write(dir.join("names.db.encrypted"), "half").unwrap();
        for _ in 0..2 {
            let mut s = Store::open(path, &key).unwrap();
            assert_eq!(s.password_of("ana-the-first").unwrap().as_deref(), Some("h1"));
            s.login("pc", "PC", "ana-the-first", 0).unwrap();
            s.link_discord("pc", "11", "Ana").unwrap();
        }
        let mut s = Store::open(path, &key).unwrap();
        s.register("new", "PC", "eva", "h", &[], 0).unwrap();
        // The number of a deleted account is never used again: names are kept by it
        assert_eq!(account_of(&s.0, "new").unwrap(), Some(3));
        for f in std::fs::read_dir(&dir).unwrap() {
            let bytes = std::fs::read(f.unwrap().path()).unwrap();
            assert!(!bytes.starts_with(b"SQLite format 3"));
            assert!(!bytes.windows(13).any(|w| w == b"ana-the-first"));
        }
        drop(s);
        let other = DatabaseKey::from_text(&DatabaseKey::generate().unwrap()).unwrap();
        assert!(Store::open(path, &other).is_err());
        assert!(Store::open(path, &key).is_ok(), "a wrong key breaks nothing");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_rehash_never_undoes_a_new_password() {
        let mut s = Store::in_memory();
        s.register("pc", "PC", "ana", "old", &[], 0).unwrap();
        s.rehash("ana", "old", "stronger").unwrap();
        s.set_password("pc", "changed").unwrap();
        s.rehash("ana", "old", "stronger").unwrap();
        assert_eq!(s.password_of("ana").unwrap().as_deref(), Some("changed"));
    }

    #[test]
    fn only_the_accounts_own_devices_let_a_new_one_in() {
        let mut s = Store::in_memory();
        s.register("pc", "PC", "ana", "h1", &[], 0).unwrap();
        s.register("other", "PC", "eva", "h1", &[], 0).unwrap();
        s.ask("new", "Mac", "ana", "h2", "id1", "42", 0).unwrap();
        s.ask("new2", "Mac", "nadie", "h2", "id2", "42", 0).unwrap(); // no hint that it does not exist
        assert_eq!(s.account("pc", 1).unwrap().unwrap().waiting[0].number, "42");
        assert!(matches!(s.decide("other", "id1", true, 1), Err(Problem::NotYours)));
        assert!(matches!(s.decide("new", "id1", true, 1), Err(Problem::NoAccount)));
        assert!(matches!(s.decide("pc", "id1", true, APPROVAL), Err(Problem::NotYours)), "too late");
        s.decide("pc", "id1", true, 1).unwrap();
        assert_eq!(s.account("new", 1).unwrap().unwrap().devices.len(), 2);
        assert_eq!(s.password_of("ana").unwrap().unwrap(), "h2");
        s.ask("bad", "Mac", "ana", "h3", "id3", "10", 1).unwrap();
        s.decide("pc", "id3", false, 2).unwrap();
        assert!(s.account("bad", 2).unwrap().is_none());
        assert_eq!(s.password_of("ana").unwrap().unwrap(), "h2");
    }
}
