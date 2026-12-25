//! Reads the host name out of Java's first packet.
pub enum Handshake {
    Incomplete,
    NotMinecraft,
    Host(String),
}

fn varint(b: &[u8], at: &mut usize) -> Option<Option<u32>> {
    let mut v = 0u32;
    for i in 0..5 {
        let Some(&x) = b.get(*at) else { return Some(None) };
        *at += 1;
        v |= ((x & 0x7f) as u32) << (7 * i);
        if x & 0x80 == 0 {
            return Some(Some(v));
        }
    }
    None
}

pub fn handshake(b: &[u8]) -> Handshake {
    let mut at = 0;
    macro_rules! num {
        () => {
            match varint(b, &mut at) {
                Some(Some(v)) => v as usize,
                Some(None) => return Handshake::Incomplete,
                None => return Handshake::NotMinecraft,
            }
        };
    }
    let len = num!();
    if !(5..=1100).contains(&len) {
        return Handshake::NotMinecraft;
    }
    if num!() != 0 {
        return Handshake::NotMinecraft;
    }
    let _protocol = num!();
    let n = num!();
    if n == 0 || n > 1024 {
        return Handshake::NotMinecraft;
    }
    let Some(host) = b.get(at..at + n) else { return Handshake::Incomplete };
    match std::str::from_utf8(host) {
        // Forge adds "\0FML..." after the name
        Ok(h) => Handshake::Host(clean(h.split('\0').next().unwrap_or(""))),
        Err(_) => Handshake::NotMinecraft,
    }
}

/// "Name.Xero.LOL.:19132" -> "name.xero.lol"
pub fn clean(host: &str) -> String {
    let host = host.rsplit_once(':').filter(|h| h.1.bytes().all(|c| c.is_ascii_digit())).map_or(host, |h| h.0);
    host.trim_end_matches('.').to_ascii_lowercase()
}
