//! bclient <edge ip:port> <host> <http|https> <count> [ca.pem] : joins like the game and talks to the real Geyser
use bytes::Bytes;
use nethernet_tokio::{ConnectionConfig, NetherClient, signaling::http::HttpSignaling};
use std::time::{Duration, Instant};

fn varint(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 { out.push(b); return }
        out.push(b | 0x80);
    }
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let edge: std::net::SocketAddr = a[0].parse().unwrap();
    let count: usize = a[3].parse().unwrap();
    let mut jobs = Vec::new();
    for i in 0..count {
        let a = a.clone();
        jobs.push(tokio::spawn(async move {
            let _ = HttpSignaling::new("0".into()); // sets up TLS
            let mut http = reqwest::Client::builder().resolve(&a[1], edge).timeout(Duration::from_secs(12));
            if let Some(ca) = a.get(4) {
                http = http.tls_certs_only([reqwest::Certificate::from_pem(&std::fs::read(ca).unwrap()).unwrap()]);
            }
            let s = HttpSignaling::with_client(format!("{}", 7000 + i), http.build().unwrap());
            let url = format!("{}://{}:{}", a[2], a[1], edge.port());
            // Mojang's own server says nothing here
            let (name, protocol) = s.server_data(&url).await.map(|i| (i.server_name.to_string(), i.protocol_version)).unwrap_or(("(no status)".into(), 0));
            let start = Instant::now();
            // the client library checks the signed identity; any operator key is accepted, as on first use
            let config = ConnectionConfig { attempts: 1, server_trust: Some(nethernet::identity::TokenTrust::Any), ..Default::default() };
            let mut c = NetherClient::connect_with(s, url, config).await.map_err(|e| format!("join: {e}"))?;
            let joined = start.elapsed();
            // RequestNetworkSettings (193) with the server's own protocol number
            let mut p = Vec::new();
            varint(193, &mut p);
            p.extend(protocol.to_be_bytes());
            let mut batch = Vec::new();
            varint(p.len() as u32, &mut batch);
            batch.extend(p);
            let start = Instant::now();
            c.send(Bytes::from(batch)).await.map_err(|e| format!("send: {e}"))?;
            let r = tokio::time::timeout(Duration::from_secs(8), c.recv()).await.map_err(|_| "no reply".to_string())?.map_err(|e| e.to_string())?;
            let r = r.ok_or("closed")?;
            let took = start.elapsed();
            let peer = c.remote_addr().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            Ok::<_, String>(format!("name={} peer={peer:?} joined={joined:?} reply={took:?} {:02x?}", name, &r[..r.len().min(12)]))
        }));
    }
    let mut bad = 0;
    for j in jobs {
        match j.await.unwrap() { Ok(x) => println!("OK {x}"), Err(e) => { bad += 1; println!("FAIL {e}") } }
    }
    println!("{} of {count} worked", count - bad);
}
