//! Plays the part of a PC with Fogat, with a key that lasts as long as the program.
//! pc <auth url> <root.der> <name> <java port> <bedrock port> [blocked ip]
use fogat_tunnel::xero::{Target, XeroTunnel};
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
    for bad in ["ab", "admin", "con espacio"] {
        println!("{bad:?}: {}", t.claim(bad, "mia", None).await.unwrap_err());
    }
    let name = match t.claim(&a[2], "mia", None).await {
        Ok(n) => n,
        Err(e) => return println!("{}: {e}", a[2]),
    };
    let blocked = a.get(5).map(|i| i.parse().unwrap()).into_iter().collect();
    let target = Target { java: a[3].parse().ok(), bedrock: a[4].parse().ok(), blocked };
    t.serve(&name, target).await.unwrap();
    let mut was = false;
    loop {
        let on = t.is_online(&name);
        if on != was {
            println!("{name} online={on} {:?}", t.last_error());
            was = on;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
