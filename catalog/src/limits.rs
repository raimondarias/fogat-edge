//! How often a request may come from each address and each computer. It lives
//! in memory: no address is stored. The meter is copied from auth.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

/// Counts tries in windows of time.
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
            // whoever insists too much all their tries back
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tries_run_out_and_come_back() {
        let mut m = Meter::default();
        assert!(m.allow("a", "x", 2, 10, 0) && m.allow("a", "x", 2, 10, 1));
        assert!(!m.allow("a", "x", 2, 10, 9) && m.allow("b", "x", 2, 10, 9) && m.allow("a", "x", 2, 10, 10));
    }

    #[test]
    fn a_whole_ipv6_network_is_one_neighbour() {
        assert_eq!(neighbour("2001:db8:1:2::1"), neighbour("2001:db8:1:2:ffff::9"));
        assert_ne!(neighbour("2001:db8:1:2::1"), neighbour("2001:db8:1:3::1"));
        assert_eq!(neighbour("::ffff:203.0.113.7"), "203.0.113.7");
        assert_eq!(neighbour("what"), "unknown");
    }
}
