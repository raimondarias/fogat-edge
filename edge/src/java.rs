//! The first packets of a Java player: which server they want, and what to say
//! when it is not there.
pub enum First {
    Incomplete,
    NotMinecraft,
    /// The host name, and whether the player only wants the server list entry.
    Player { host: String, status: bool, length: usize },
}

fn number(b: &[u8], at: &mut usize) -> Result<Option<usize>, ()> {
    let mut v = 0u32;
    for i in 0..5 {
        let Some(&x) = b.get(*at) else { return Ok(None) };
        *at += 1;
        v |= u32::from(x & 0x7f) << (7 * i);
        if x & 0x80 == 0 {
            return Ok(Some(v as usize));
        }
    }
    Err(())
}

pub fn first(b: &[u8]) -> First {
    parse(b).unwrap_or(First::NotMinecraft)
}

fn parse(b: &[u8]) -> Result<First, ()> {
    let mut at = 0;
    macro_rules! num {
        () => {
            match number(b, &mut at)? {
                Some(v) => v,
                None => return Ok(First::Incomplete),
            }
        };
    }
    let length = num!();
    // Forge and proxies add data after the name; 1100 leaves room for it
    if !(6..=1100).contains(&length) {
        return Err(());
    }
    let end = at + length;
    if num!() != 0 {
        return Err(());
    }
    let _version = num!();
    let n = num!();
    if n == 0 || n > 1024 {
        return Err(());
    }
    let Some(host) = b.get(at..at + n) else { return Ok(First::Incomplete) };
    let host = std::str::from_utf8(host).map_err(|_| ())?;
    at += n + 2;
    let next = num!();
    if at != end {
        return Err(());
    }
    let status = match next {
        1 => true,
        2 | 3 => false,
        _ => return Err(()),
    };
    Ok(First::Player { host: host.split('\0').next().unwrap_or("").to_string(), status, length: end })
}

fn put(out: &mut Vec<u8>, mut v: usize) {
    while v > 127 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Shown in the server list, or on the screen of whoever tries to join.
pub fn farewell(status: bool, text: &str) -> Vec<u8> {
    let json = if status {
        serde_json::json!({
            "version": { "name": "Fogat", "protocol": -1 },
            "players": { "max": 0, "online": 0 },
            "description": { "text": text, "color": "gold" },
        })
    } else {
        serde_json::json!({ "text": text })
    }
    .to_string();
    let mut packet = vec![0];
    put(&mut packet, json.len());
    packet.extend(json.as_bytes());
    let mut out = Vec::new();
    put(&mut out, packet.len());
    out.extend(packet);
    out
}

#[cfg(test)]
pub(crate) fn hello(host: &str, next: u8) -> Vec<u8> {
    let mut p = vec![0];
    put(&mut p, 775);
    put(&mut p, host.len());
    p.extend(host.as_bytes());
    p.extend([0x63, 0xdd, next]);
    let mut out = Vec::new();
    put(&mut out, p.len());
    out.extend(p);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_players_even_in_pieces() {
        let p = hello("mine.xero.lol\0FML3\0", 2);
        for n in 0..p.len() {
            assert!(matches!(first(&p[..n]), First::Incomplete), "{n}");
        }
        let First::Player { host, status, length } = first(&p) else { panic!() };
        assert_eq!((host.as_str(), status, length), ("mine.xero.lol", false, p.len()));
    }

    #[test]
    fn refuses_what_is_not_minecraft() {
        for bad in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", b"\xff\xff\xff\xff\xff\xff", b"SSH-2.0-x\r\n"] {
            assert!(matches!(first(bad), First::NotMinecraft), "{bad:?}");
        }
    }
}
