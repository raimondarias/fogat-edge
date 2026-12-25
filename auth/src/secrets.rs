//! Passwords, recovery codes and how often they may be tried.
use argon2::password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use ring::digest::{digest, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;

pub const CODES: usize = 8;
/// No 0/O, 1/I/L or U: they are copied by hand.
const LETTERS: &[u8; 32] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ*#";

/// Argon2id with the library's settings, which follow OWASP's advice.
pub fn hash(password: &str) -> Option<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt).ok().map(|h| h.to_string())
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
pub struct Meter(HashMap<String, (u64, u32)>);

impl Meter {
    pub fn allow(&mut self, what: &str, who: &str, most: u32, seconds: u64, now: u64) -> bool {
        let window = now / seconds;
        if self.0.len() > 100_000 {
            self.0.clear();
        }
        let v = self.0.entry(format!("{what}|{who}")).or_default();
        if v.0 != window {
            *v = (window, 0);
        }
        v.1 = v.1.saturating_add(1);
        v.1 <= most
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
}
