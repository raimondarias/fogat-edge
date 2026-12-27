//! Passwords, recovery codes and how often they may be tried.
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

pub const CODES: usize = 8;
/// No 0/O, 1/I/L or U: they are copied by hand.
const LETTERS: &[u8; 32] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ*#";

/// What each guess costs: 64 MiB of memory, gone over three times. It is over
/// three times the memory that OWASP asks for.
const MEMORY_KIB: u32 = 64 * 1024;
const ROUNDS: u32 = 3;

fn argon() -> Option<Argon2<'static>> {
    Some(Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(MEMORY_KIB, ROUNDS, 1, None).ok()?))
}

pub fn hash(password: &str) -> Option<String> {
    let salt = SaltString::generate(&mut OsRng);
    argon()?.hash_password(password.as_bytes(), &salt).ok().map(|h| h.to_string())
}

/// Whether it was made when each guess cost less.
pub fn is_weaker(hash: &str) -> bool {
    let cost = |h: &PasswordHash| Some((h.params.get_decimal("m")?, h.params.get_decimal("t")?));
    PasswordHash::new(hash).ok().and_then(|h| cost(&h)).is_some_and(|(m, t)| m < MEMORY_KIB || t < ROUNDS)
}

/// The key of the database, which is not kept next to it.
pub struct DatabaseKey([u8; 32]);

impl DatabaseKey {
    pub fn generate() -> Option<String> {
        Some(B64.encode(random(32)?))
    }

    pub fn from_text(text: &str) -> Option<Self> {
        B64.decode(text.trim()).ok()?.try_into().ok().map(Self)
    }

    /// As SQLCipher takes a key that is already random.
    pub fn pragma(&self) -> String {
        let hex: String = self.0.iter().map(|b| format!("{b:02x}")).collect();
        format!("x'{hex}'")
    }
}

/// Who an address counts as: one person usually owns a whole /64 in IPv6.
pub fn neighbour(address: &str) -> String {
    match address.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(v)) => {
            let s = v.segments();
            Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).to_string()
        }
        Ok(v4) => v4.to_string(),
        Err(_) => "unknown".into(),
    }
}

pub fn matches(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

pub fn acceptable(username: &str, password: &str) -> bool {
    let p = password.to_lowercase();
    let mut letters: Vec<char> = p.chars().collect();
    letters.sort_unstable();
    letters.dedup();
    const COMMON: [&str; 8] =
        ["password", "contraseña", "1234567890", "qwertyuiop", "minecraft1", "0123456789", "123456789a", "xerohost"];
    (10..=128).contains(&password.chars().count())
        && letters.len() >= 5
        && !p.contains(username)
        && !COMMON.iter().any(|c| p.starts_with(c) && p.len() < c.len() + 4)
}

pub fn random(bytes: usize) -> Option<Vec<u8>> {
    let mut b = vec![0; bytes];
    SystemRandom::new().fill(&mut b).ok()?;
    Some(b)
}

/// "ABCD-EFGH-JKMN-PQRS", some 78 bits.
pub fn code() -> Option<String> {
    let mut out = String::new();
    while out.len() < 19 {
        for b in random(32)? {
            let c = LETTERS[usize::from(b & 31)];
            if c.is_ascii_alphanumeric() && out.len() < 19 {
                if out.len() % 5 == 4 {
                    out.push('-');
                }
                if out.len() < 19 {
                    out.push(char::from(c));
                }
            }
        }
    }
    Some(out)
}

/// Codes are long and random, so a plain digest is enough to store them.
pub fn code_digest(code: &str) -> Vec<u8> {
    let plain: String = code.chars().filter(char::is_ascii_alphanumeric).collect();
    digest(&SHA256, plain.to_ascii_uppercase().as_bytes()).as_ref().to_vec()
}

/// Counts tries in windows of time. It lives in memory: no address is stored.
#[derive(Default)]
pub struct Meter(HashMap<String, Tries>);

struct Tries {
    /// When its window ends.
    until: u64,
    count: u32,
}

/// Different counts kept at once.
const MOST: usize = 300_000;

impl Meter {
    pub fn allow(&mut self, what: &str, who: &str, most: u32, seconds: u64, now: u64) -> bool {
        let key = format!("{what}|{who}");
        if self.0.len() >= MOST && !self.0.contains_key(&key) {
            self.0.retain(|_, v| v.until > now);
            // Never forgets the counts in use: filling this up would give
            // whoever guesses passwords all their tries back
            if self.0.len() >= MOST {
                return false;
            }
        }
        let until = (now / seconds + 1) * seconds;
        let v = self.0.entry(key).or_insert(Tries { until, count: 0 });
        if v.until <= now {
            *v = Tries { until, count: 0 };
        }
        v.count = v.count.saturating_add(1);
        v.count <= most
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_different_and_forgiving_to_type() {
        let (a, b) = (code().unwrap(), code().unwrap());
        assert_ne!(a, b);
        assert_eq!((a.len(), a.matches('-').count()), (19, 3), "{a}");
        assert_eq!(code_digest(&a), code_digest(&format!(" {} ", a.to_lowercase().replace('-', " "))));
    }

    #[test]
    fn weak_passwords_are_refused() {
        for bad in ["corta", "aaaaaaaaaaaaaa", "password12", "mi-usuario-123", "12345678901"] {
            assert!(!acceptable("mi-usuario", bad), "{bad}");
        }
        assert!(acceptable("mi-usuario", "tres gatos verdes"));
    }

    #[test]
    fn tries_run_out_and_come_back() {
        let mut m = Meter::default();
        assert!(m.allow("a", "x", 2, 10, 0) && m.allow("a", "x", 2, 10, 1));
        assert!(!m.allow("a", "x", 2, 10, 9) && m.allow("b", "x", 2, 10, 9) && m.allow("a", "x", 2, 10, 10));
    }

    #[test]
    fn filling_the_meter_gives_no_tries_back() {
        let mut m = Meter::default();
        assert!(m.allow("user", "ana", 1, 100, 0) && !m.allow("user", "ana", 1, 100, 1));
        for i in 0..MOST {
            m.allow("x", &i.to_string(), 1, 10, 1);
        }
        assert!(!m.allow("user", "ana", 1, 100, 2) && !m.allow("x", "one more", 1, 10, 2));
        assert!(m.allow("x", "one more", 1, 10, 10), "the old ones made room");
        assert!(!m.allow("user", "ana", 1, 100, 11));
    }

    #[test]
    fn a_whole_ipv6_network_is_one_neighbour() {
        assert_eq!(neighbour("2001:db8:1:2::1"), neighbour("2001:db8:1:2:ffff::9"));
        assert_ne!(neighbour("2001:db8:1:2::1"), neighbour("2001:db8:1:3::1"));
        assert_eq!(neighbour("::ffff:203.0.113.7"), "203.0.113.7");
        assert_eq!(neighbour("what"), "unknown");
    }

    #[test]
    fn hashes_are_argon2id_and_the_old_ones_still_open() {
        let old = Argon2::default().hash_password(b"tres gatos verdes", &SaltString::generate(&mut OsRng)).unwrap().to_string();
        assert!(matches("tres gatos verdes", &old) && is_weaker(&old));
        let new = hash("tres gatos verdes").unwrap();
        assert!(new.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"), "{new}");
        assert!(matches("tres gatos verdes", &new) && !matches("otra cosa", &new) && !is_weaker(&new) && !is_weaker(""));
    }
}
