//! Two devices of one account that want the same address, against a service on
//! this machine: holders <auth url>
use fogat_tunnel::xero::{AccountRequest, XeroTunnel};
use fogat_tunnel::{KeyStore, TunnelError};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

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

fn have(all: &[(&str, &str)]) -> BTreeMap<String, String> {
    all.iter().map(|(n, s)| (n.to_string(), s.to_string())).collect()
}

#[tokio::main]
async fn main() {
    let url = std::env::args().nth(1).expect("the address of the service");
    let device = || XeroTunnel::new(&url, Arc::new(Memory::default()), None);
    let (pc, phone) = (device(), device());
    let words = || ("ana-holders".to_string(), "tres gatos verdes".to_string());
    for name in ["holder-one", "holder-two", "holder-three"] {
        pc.claim(name, "mia", None).await.unwrap();
    }
    assert_eq!(pc.overview().await.unwrap().limit, 3);
    println!("full without an account: {}", pc.claim("holder-four", "mia", None).await.unwrap_err());
    let (username, password) = words();
    pc.account(AccountRequest::Register { username, password }).await.unwrap();
    assert_eq!(pc.overview().await.unwrap().limit, 6);
    assert!(pc.hold(&have(&[("holder-one", "Survival")]), None).await.unwrap().is_empty());
    let (username, password) = words();
    phone.account(AccountRequest::Login { username, password }).await.unwrap();
    let seen = phone.overview().await.unwrap().names;
    let holder = seen.iter().find(|n| n.name == "holder-one").unwrap().holder.clone().unwrap();
    assert!(!holder.here && holder.server == "Survival");
    assert!(phone.held_away("holder-one") && !phone.held_away("holder-two"));
    let mine = have(&[("holder-one", "Leaf")]);
    assert_eq!(phone.hold(&mine, None).await.unwrap(), ["holder-one"], "not taken by saying it");
    assert!(phone.hold(&mine, Some("holder-one")).await.unwrap().is_empty());
    assert_eq!(pc.hold(&have(&[("holder-one", "Survival")]), None).await.unwrap(), ["holder-one"]);
    for name in ["holder-four", "holder-five", "holder-six"] {
        phone.claim(name, "mia", None).await.unwrap();
    }
    println!("full with an account: {}", pc.claim("holder-seven", "mia", None).await.unwrap_err());
    println!("ok");
}
