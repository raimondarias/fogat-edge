//! Plays the part of a PC with Fogat, with a key that lasts as long as the program.
//! pc <auth url> <root.der> <name> <java port> <bedrock port> [blocked ip]
//! INVITE=<json> is what it answers to whoever opens its address.
//! PICTURE=<file> is every picture of that invitation.
//! MAP=<port> shares a map and OWN=<port> opens a port of its own for that one,
//! which is given back when a line arrives on the input.
use fogat_tunnel::xero::{Forward, Target, XeroTunnel};
use fogat_tunnel::{KeyStore, TunnelError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Memory(Mutex<Option<String>>);
impl KeyStore for Memory {
    fn load(&self) -> Result<Option<String>, TunnelError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, key: &str) -> Result<(), TunnelError> {
        *self.0.lock().unwrap() = Some(key.into());
        Ok(())
    }
    fn clear(&self) -> Result<(), TunnelError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let root = (a[1] != "-").then(|| std::fs::read(&a[1]).unwrap());
    let t = XeroTunnel::new(&a[0], Arc::new(Memory::default()), root);
    if let Ok(text) = std::env::var("INVITE") {
        t.invite_with(move |_| serde_json::from_str(&text).ok());
    }
    if let Ok(file) = std::env::var("PICTURE") {
        t.pictures_with(move |_, _| std::fs::read(&file).ok());
    }
    for bad in ["ab", "admin", "a space"] {
        println!("{bad:?}: {}", t.claim(bad, "mia", None).await.unwrap_err());
    }
    let name = match t.claim(&a[2], "mia", None).await {
        Ok(n) => n,
        Err(e) => return println!("{}: {e}", a[2]),
    };
    let blocked = a.get(5).map(|i| i.parse().unwrap()).into_iter().collect();
    let target = Target { java: a[3].parse().ok(), bedrock: a[4].parse().ok(), blocked, ..Target::default() };
    let mut target = target;
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u16>().ok());
    target.map = env("MAP");
    if let Some(local) = env("OWN") {
        let public = t.add_port(&name).await.unwrap();
        println!("port {public}");
        target.ports.push(Forward { public, local, tcp: true, udp: true });
    }
    t.serve(&name, target.clone()).await.unwrap();
    let (line, mut asked) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        let mut text = String::new();
        if std::io::stdin().read_line(&mut text).is_ok_and(|n| n > 0) {
            let _ = line.blocking_send(());
        }
    });
    let (mut was, mut why) = (false, None);
    loop {
        if asked.try_recv().is_ok() {
            for f in std::mem::take(&mut target.ports) {
                t.remove_port(f.public).await.unwrap();
            }
            t.serve(&name, target.clone()).await.unwrap();
            println!("given back");
        }
        if t.last_error() != why {
            why = t.last_error();
            println!("error {why:?}");
        }
        let on = t.is_online(&name);
        if on != was {
            println!("{name} online={on} {:?}", t.last_error());
            was = on;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
