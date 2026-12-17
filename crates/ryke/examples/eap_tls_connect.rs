//! EAP-TLS IKEv2 client for a strongSwan server (`rightauth=eap-tls`, `eap_identity=%identity`):
//! connects, prints the assigned tunnel config, and pings through the tunnel
//! with userspace ESP (no TUN device, no root).
//!
//! ```text
//! cargo run --example eap_tls_connect -- \
//!     --server vpn.example.com --ca ca.crt --cert user.crt --key user.key \
//!     --identity alice@example.com [--ping 10.0.0.1] [--count 4] [--tls13] [--stay 60] \
//!     [--rekey-child-after 3000] [--rekey-ike-after 27000] [--mobike [--update-address-every 30]]
//! ```
//!
//! `--rekey-child-after` / `--rekey-ike-after` (seconds) set when the client
//! rekeys the CHILD SA / IKE SA by itself (defaults 50 min / 7 h 30 min); shorten
//! them together with `--stay` to watch a rekey happen. While staying, the
//! example pings every 5 s (if there is a target) and prints SPI changes.
//!
//! `--cert`/`--key` are PEM (a PKCS#12 converts with
//! `openssl pkcs12 -in u.p12 -clcerts -nokeys -out user.crt` and
//! `openssl pkcs12 -in u.p12 -nocerts -nodes -out user.key`).

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ryke::ikev2::eap_tls::client_config;
use ryke::rustls::pki_types::pem::PemObject;
use ryke::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use ryke::{
    aes256_sha256_modp2048_offer, ConnectOptions, EapTlsConfig, Identification, OsEntropy, Received, TlsVersions,
};

struct Args {
    server: String,
    server_name: Option<String>,
    ca: String,
    cert: String,
    key: String,
    identity: String,
    ping: Option<Ipv4Addr>,
    count: u32,
    tls13: bool,
    stay: u64,
    no_force_natt: bool,
    rekey_child_after: Option<u64>,
    rekey_ike_after: Option<u64>,
    mobike: bool,
    update_address_every: Option<u64>,
}

fn usage() -> ! {
    eprintln!(
        "usage: eap_tls_connect --server HOST[:PORT] --ca CA.pem --cert CERT.pem --key KEY.pem --identity UPN\n\
         \t[--server-name FQDN] [--ping IPv4] [--count N] [--tls13] [--stay SECONDS] [--no-force-natt]\n\
         \t[--rekey-child-after SECONDS] [--rekey-ike-after SECONDS] [--mobike [--update-address-every SECONDS]]"
    );
    std::process::exit(2)
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1);
    let (mut server, mut server_name, mut ca, mut cert, mut key, mut identity) = (None, None, None, None, None, None);
    let (mut ping, mut count, mut tls13, mut stay, mut no_force_natt) = (None, 4u32, false, 0u64, false);
    let (mut rekey_child_after, mut rekey_ike_after) = (None, None);
    let (mut mobike, mut update_address_every) = (false, None);
    while let Some(a) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--server" => server = Some(val()),
            "--server-name" => server_name = Some(val()),
            "--ca" => ca = Some(val()),
            "--cert" => cert = Some(val()),
            "--key" => key = Some(val()),
            "--identity" => identity = Some(val()),
            "--ping" => ping = Some(val().parse().unwrap_or_else(|_| usage())),
            "--count" => count = val().parse().unwrap_or_else(|_| usage()),
            "--stay" => stay = val().parse().unwrap_or_else(|_| usage()),
            "--mobike" => mobike = true,
            "--update-address-every" => update_address_every = Some(val().parse().unwrap_or_else(|_| usage())),
            "--rekey-child-after" => rekey_child_after = Some(val().parse().unwrap_or_else(|_| usage())),
            "--rekey-ike-after" => rekey_ike_after = Some(val().parse().unwrap_or_else(|_| usage())),
            "--tls13" => tls13 = true,
            "--no-force-natt" => no_force_natt = true,
            _ => usage(),
        }
    }
    Args {
        server: server.unwrap_or_else(|| usage()),
        server_name,
        ca: ca.unwrap_or_else(|| usage()),
        cert: cert.unwrap_or_else(|| usage()),
        key: key.unwrap_or_else(|| usage()),
        identity: identity.unwrap_or_else(|| usage()),
        ping,
        count,
        tls13,
        stay,
        no_force_natt,
        rekey_child_after,
        rekey_ike_after,
        mobike,
        update_address_every,
    }
}

fn load_certs(path: &str) -> Result<Vec<Vec<u8>>, String> {
    let certs: Vec<Vec<u8>> = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("{path}: {e}"))?
        .map(|c| c.map(|c| c.to_vec()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{path}: {e}"))?;
    if certs.is_empty() {
        // Maybe DER.
        return Ok(vec![std::fs::read(path).map_err(|e| format!("{path}: {e}"))?]);
    }
    Ok(certs)
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in data.chunks(2) {
        sum += (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    let payload = b"ryke-eap-tls-ping";
    let total = 20 + 8 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&seq.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let ck = checksum(&p[..20]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p[20] = 8;
    p[24..26].copy_from_slice(&id.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p[28..].copy_from_slice(payload);
    let ick = checksum(&p[20..]);
    p[22..24].copy_from_slice(&ick.to_be_bytes());
    p
}

fn run() -> Result<(), String> {
    let a = parse_args();
    let server: SocketAddr = {
        let s = if a.server.contains(':') { a.server.clone() } else { format!("{}:500", a.server) };
        s.to_socket_addrs()
            .map_err(|e| format!("resolve {s}: {e}"))?
            .find(|x| x.is_ipv4())
            .ok_or_else(|| format!("{s}: no IPv4 address"))?
    };
    let host = a.server.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or(a.server.clone());
    let server_name = a.server_name.clone().unwrap_or(host);

    let cas = load_certs(&a.ca)?;
    let chain = load_certs(&a.cert)?;
    let key = PrivateKeyDer::from_pem_file(&a.key).map_err(|e| format!("{}: {e}", a.key))?;
    let versions = if a.tls13 { TlsVersions::Tls12And13 } else { TlsVersions::Tls12 };
    let tls = client_config(&cas, chain, key, versions).map_err(|e| format!("TLS config: {e}"))?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    // IDi = our LAN IPv4, like the Windows client.
    let local_ip = {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
        s.connect(server).map_err(|e| e.to_string())?;
        match s.local_addr().map_err(|e| e.to_string())?.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => Ipv4Addr::UNSPECIFIED,
        }
    };
    let cfg = EapTlsConfig {
        id: Identification { id_type: 1, data: local_ip.octets().to_vec() },
        eap_identity: a.identity.as_bytes().to_vec(),
        cas: cas.clone(),
        server_name: server_name.clone(),
        now_unix: now,
        tls,
    };
    let opts = ConnectOptions {
        server,
        offer: aes256_sha256_modp2048_offer(),
        force_natt: !a.no_force_natt,
        timeout: Duration::from_secs(3),
        attempts: 4,
        rekey_child_after: a.rekey_child_after.map_or(ryke::DEFAULT_REKEY_CHILD_AFTER, Duration::from_secs),
        rekey_ike_after: a.rekey_ike_after.map_or(ryke::DEFAULT_REKEY_IKE_AFTER, Duration::from_secs),
    };

    let mut entropy = OsEntropy::new().map_err(|e| e.to_string())?;
    eprintln!("connecting to {server} ({server_name}) as {} …", a.identity);
    let t0 = Instant::now();
    let features = ryke::ConnectFeatures::default().mobike(a.mobike);
    let mut s = ryke::ikev2::eap_tls_client::connect_with_features(&mut entropy, &opts, cfg, &features)
        .map_err(|e| format!("connect failed: {e}"))?;
    if a.mobike {
        println!("  MOBIKE:       {}", if s.mobike { "in use" } else { "not accepted by the server" });
    }
    println!("ESTABLISHED in {} ms", t0.elapsed().as_millis());
    println!("  NAT-T:        {} (peer {})", s.natt, s.peer);
    println!("  IKE SPIs:     {:016x}_i {:016x}_r", s.sa.spi_i, s.sa.spi_r);
    println!("  ESP SPIs:     in {:08x} / out {:08x}", s.local_spi, s.peer_spi);
    println!("  virtual IP:   {:?}", s.tunnel.assigned_ipv4);
    println!("  DNS:          {:?}", s.tunnel.dns);
    println!("  remote TS:    {:?}", s.tunnel.remote_ts);

    let vip = s.tunnel.assigned_ipv4.ok_or("server assigned no virtual IP")?;
    let target = a.ping.or_else(|| s.tunnel.dns.first().copied());
    let mut ok = true;
    if let Some(dst) = target {
        let id = (std::process::id() & 0xffff) as u16;
        let mut replies = 0;
        for seq in 1..=a.count as u16 {
            let sent = Instant::now();
            s.send(&icmp_echo(vip, dst, id, seq), 4).map_err(|e| e.to_string())?;
            let deadline = sent + Duration::from_secs(2);
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    println!("  ping {dst} seq={seq}: timeout");
                    break;
                }
                s.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
                match s.recv(&mut entropy) {
                    Ok(Received::Packet(p, _)) if p.len() >= 28 && p[9] == 1 && p[20] == 0 && p[26..28] == seq.to_be_bytes() => {
                        println!("  ping {dst} seq={seq}: reply in {:.1} ms (via ESP)", sent.elapsed().as_secs_f64() * 1000.0);
                        replies += 1;
                        break;
                    }
                    Ok(Received::Closed(why)) => return Err(format!("session closed: {why}")),
                    Ok(_) => continue,
                    Err(e) if e.0.contains("timed out") || e.0.contains("Resource temporarily") || e.0.contains("would block") => continue,
                    Err(e) => eprintln!("  recv: {e}"),
                }
            }
        }
        println!("  {replies}/{} replies", a.count);
        ok = replies > 0;
    }

    // Optionally stay up: keep calling recv (it answers DPD and runs the rekeys when
    // they are due), ping every 5 s, and report SPI changes (= a rekey happened).
    let until = Instant::now() + Duration::from_secs(a.stay);
    let (mut ike_spis, mut esp_spis) = ((s.sa.spi_i, s.sa.spi_r), (s.local_spi, s.peer_spi));
    let (mut next_ping, mut seq) = (Instant::now() + Duration::from_secs(5), 100u16);
    let id = (std::process::id() & 0xffff) as u16;
    let mut stay_replies = (0, 0);
    let mut next_move = a.update_address_every.map(|e| Instant::now() + Duration::from_secs(e));
    while Instant::now() < until {
        // Simulate a change of network: move to a new socket (new source port) and
        // tell the server with UPDATE_SA_ADDRESSES.
        if let (Some(at), Some(every)) = (next_move, a.update_address_every) {
            if Instant::now() >= at {
                s.update_address(&mut entropy).map_err(|e| format!("update_address: {e}"))?;
                println!("  [{:>4}s] moved to a new socket (MOBIKE UPDATE_SA_ADDRESSES answered)", t0.elapsed().as_secs());
                next_move = Some(Instant::now() + Duration::from_secs(every));
            }
        }
        s.keepalive(Duration::from_secs(20)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(1))).map_err(|e| e.to_string())?;
        match s.recv(&mut entropy) {
            Ok(Received::Closed(why)) => return Err(format!("session closed: {why}")),
            Ok(Received::Packet(p, _)) if p.len() >= 28 && p[9] == 1 && p[20] == 0 && p[26..28] == seq.to_be_bytes() => {
                stay_replies.1 += 1;
                println!("  [{:>4}s] ping seq={seq}: reply (via ESP, SPI out {:08x})", t0.elapsed().as_secs(), s.peer_spi);
            }
            Ok(_) => {}
            Err(e) => eprintln!("  recv: {e}"),
        }
        if (s.sa.spi_i, s.sa.spi_r) != ike_spis {
            println!(
                "  [{:>4}s] IKE SA rekeyed: {:016x}_i/{:016x}_r -> {:016x}_i/{:016x}_r",
                t0.elapsed().as_secs(), ike_spis.0, ike_spis.1, s.sa.spi_i, s.sa.spi_r
            );
            ike_spis = (s.sa.spi_i, s.sa.spi_r);
        }
        if (s.local_spi, s.peer_spi) != esp_spis {
            println!(
                "  [{:>4}s] CHILD SA rekeyed: ESP in {:08x}/out {:08x} -> in {:08x}/out {:08x}",
                t0.elapsed().as_secs(), esp_spis.0, esp_spis.1, s.local_spi, s.peer_spi
            );
            esp_spis = (s.local_spi, s.peer_spi);
        }
        if let (Some(dst), true) = (target, Instant::now() >= next_ping && until.saturating_duration_since(Instant::now()) > Duration::from_secs(3)) {
            seq += 1;
            stay_replies.0 += 1;
            s.send(&icmp_echo(vip, dst, id, seq), 4).map_err(|e| e.to_string())?;
            next_ping = Instant::now() + Duration::from_secs(5);
        }
    }
    if a.stay > 0 && target.is_some() {
        println!("  while staying: {}/{} pings answered", stay_replies.1, stay_replies.0);
    }
    s.close(&mut entropy).map_err(|e| e.to_string())?;
    println!("closed (IKE SA delete sent)");
    if ok { Ok(()) } else { Err("no ping replies through the tunnel".into()) }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
