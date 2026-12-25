//! How much one address may ask for.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One person usually owns a whole /64 in IPv6.
fn group(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => {
            let s = v.segments();
            IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

struct Seen {
    since: Instant,
    count: u32,
    open: u32,
}

pub struct Limiter {
    seen: Mutex<HashMap<IpAddr, Seen>>,
    window: Duration,
    per_window: u32,
    at_once: u32,
}

pub struct Permit {
    from: IpAddr,
    limiter: Arc<Limiter>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(s) = lock(&self.limiter.seen).get_mut(&self.from) {
            s.open = s.open.saturating_sub(1);
        }
    }
}

impl Limiter {
    pub fn new(window: Duration, per_window: u32, at_once: u32) -> Arc<Self> {
        Arc::new(Self { seen: Default::default(), window, per_window, at_once })
    }

    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Permit> {
        let from = group(ip);
        let mut all = lock(&self.seen);
        let s = all.entry(from).or_insert(Seen { since: Instant::now(), count: 0, open: 0 });
        if s.since.elapsed() > self.window {
            (s.since, s.count) = (Instant::now(), 0);
        }
        s.count = s.count.saturating_add(1);
        if s.count > self.per_window || s.open >= self.at_once {
            return None;
        }
        s.open += 1;
        Some(Permit { from, limiter: Arc::clone(self) })
    }

    pub fn sweep(&self) {
        lock(&self.seen).retain(|_, s| s.open > 0 || s.since.elapsed() <= self.window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_the_insistent_and_lets_them_back() {
        let l = Limiter::new(Duration::from_millis(40), 3, 2);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let (a, _b) = (l.enter(ip).unwrap(), l.enter(ip).unwrap());
        assert!(l.enter(ip).is_none(), "two at once");
        drop(a);
        assert!(l.enter(ip).is_none(), "too many in the window");
        assert!(l.enter("203.0.113.8".parse().unwrap()).is_some());
        std::thread::sleep(Duration::from_millis(60));
        assert!(l.enter(ip).is_some());
        assert_eq!(group("2001:db8::1".parse().unwrap()), group("2001:db8::ffff".parse().unwrap()));
    }
}
