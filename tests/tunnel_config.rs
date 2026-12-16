//! R2: the Server hands out a tunnel configuration (virtual IPv4, DNS, TSr)
//! and the Client surfaces it via `connect_with_config`.

use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::time::Duration;

use ryke::{
    AuthConfig, Client, Identification, LocalAuth, PeerAuth, SeedEntropy, Server,
    ServerEvent, ServerTunnelConfig, TunnelConfig,
};
use ryke_eval::pki::{Ca, Leaf, HOUR, T0};

const NOW: u64 = T0 + HOUR;

fn issue(ca: &Ca, dns: &str) -> Leaf {
    ca.issue(dns, T0 - HOUR, T0 + 24 * HOUR)
}

fn auth_for(leaf: &Leaf, ca: &Ca, expected_dns: Option<String>) -> AuthConfig {
    AuthConfig {
        id: Identification::fqdn(&leaf.dns_name),
        local: LocalAuth::Cert { key: leaf.signing_key(), chain: leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns, now_unix: NOW },
    }
}

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

type ServerResults = (
    Result<ServerEvent, ryke::DriverError>,
    Result<ServerEvent, ryke::DriverError>,
);

/// Spawns a server (optionally configured), runs `connect_with_config` and
/// returns the client's TunnelConfig plus the server's two events.
fn run(server_cfg: Option<ServerTunnelConfig>) -> (TunnelConfig, ServerResults) {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = issue(&ca, "gw.example");
    let client_leaf = issue(&ca, "client.example");
    let server_auth = auth_for(&server_leaf, &ca, None);
    let client_auth = auth_for(&client_leaf, &ca, Some(server_leaf.dns_name.clone()));

    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x1234), server_auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    if let Some(cfg) = server_cfg {
        server.set_tunnel_config(cfg);
    }
    let addr = server.local_addr().unwrap();

    let (tx, rx) = mpsc::channel::<ServerResults>();
    let handle = std::thread::spawn(move || {
        let e1 = server.handle_one();
        let e2 = server.handle_one();
        tx.send((e1, e2)).unwrap();
    });

    let mut client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x5678)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (_sa, _peer_id, _child, tunnel) = client
        .connect_with_config(addr, &client_auth, 0x1000_0001)
        .expect("connect_with_config must succeed");

    let results = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    handle.join().unwrap();
    (tunnel, results)
}

#[test]
fn configured_server_delivers_assigned_ip_dns_and_ts() {
    let remote_ts = vec![
        (ip(10, 0, 0, 0), ip(10, 255, 255, 255)),
        (ip(192, 168, 100, 0), ip(192, 168, 100, 255)),
    ];
    let cfg = ServerTunnelConfig {
        assign_ipv4: Some(ip(10, 8, 0, 5)),
        dns: vec![ip(10, 0, 0, 53), ip(10, 0, 0, 54)],
        remote_ts: remote_ts.clone(),
    };
    let (tunnel, (e1, e2)) = run(Some(cfg));

    assert_eq!(tunnel.assigned_ipv4, Some(ip(10, 8, 0, 5)));
    assert_eq!(tunnel.dns, vec![ip(10, 0, 0, 53), ip(10, 0, 0, 54)]);
    assert_eq!(tunnel.remote_ts, remote_ts);
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(matches!(e2, Ok(ServerEvent::Established { .. })), "got {e2:?}");
}

#[test]
fn default_server_gives_no_ip_no_dns_and_full_ts() {
    let (tunnel, (e1, e2)) = run(None);

    assert_eq!(tunnel.assigned_ipv4, None);
    assert!(tunnel.dns.is_empty(), "dns must be empty, got {:?}", tunnel.dns);
    assert_eq!(tunnel.remote_ts, vec![(ip(0, 0, 0, 0), ip(255, 255, 255, 255))]);
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(matches!(e2, Ok(ServerEvent::Established { .. })), "got {e2:?}");
}

#[test]
fn legacy_connect_still_returns_four_elements() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = issue(&ca, "gw.example");
    let client_leaf = issue(&ca, "client.example");
    let server_auth = auth_for(&server_leaf, &ca, None);
    let client_auth = auth_for(&client_leaf, &ca, Some(server_leaf.dns_name.clone()));

    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x1234), server_auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<ServerResults>();
    let handle = std::thread::spawn(move || {
        let e1 = server.handle_one();
        let e2 = server.handle_one();
        tx.send((e1, e2)).unwrap();
    });

    let mut client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x5678)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // Destructuring a 4-tuple pins the legacy return arity.
    let (_sa, _peer_id, _child, _extra) = client
        .connect(addr, &client_auth, 0x1000_0001)
        .expect("legacy connect must succeed");

    let (e1, e2) = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    handle.join().unwrap();
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(matches!(e2, Ok(ServerEvent::Established { .. })), "got {e2:?}");
}
