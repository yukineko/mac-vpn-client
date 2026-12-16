//! R3: certificate rotation. needs_rotation threshold and make-before-break
//! switch-over to a new IKE SA / ChildSa with a new leaf, over loopback UDP.

use std::sync::mpsc;
use std::time::Duration;

use ryke::{
    AuthConfig, ChildSa, Client, Identification, LocalAuth, PeerAuth, SeedEntropy, Server,
    ServerEvent,
};
use ryke_eval::pki::{Ca, Leaf, HOUR, T0};
use ryke_eval::rotation::{needs_rotation, rotate};

const MIN: u64 = 60;

#[test]
fn needs_rotation_threshold() {
    let not_after = T0 + 4 * HOUR;
    assert!(!needs_rotation(not_after, T0 + 3 * HOUR + 29 * MIN));
    assert!(needs_rotation(not_after, T0 + 3 * HOUR + 30 * MIN));
    assert!(needs_rotation(not_after, T0 + 4 * HOUR));
    assert!(needs_rotation(not_after, T0 + 5 * HOUR));
}

fn server_auth(leaf: &Leaf, ca: &Ca, now: u64) -> AuthConfig {
    AuthConfig {
        id: Identification::fqdn(&leaf.dns_name),
        local: LocalAuth::Cert { key: leaf.signing_key(), chain: leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns: None, now_unix: now },
    }
}

fn client_auth(leaf: &Leaf, ca: &Ca, server_dns: &str, now: u64) -> AuthConfig {
    AuthConfig {
        id: Identification::fqdn(&leaf.dns_name),
        local: LocalAuth::Cert { key: leaf.signing_key(), chain: leaf.chain() },
        peer: PeerAuth::Cert {
            cas: vec![ca.cert_der.clone()],
            expected_dns: Some(server_dns.to_string()),
            now_unix: now,
        },
    }
}

/// Spawns a thread doing IKE_SA_INIT + IKE_AUTH; returns the address and a receiver
/// yielding (Established spi_i, spi_r, peer_id, server ChildSa, server).
type Done = (u64, u64, Identification, ChildSa, Server<SeedEntropy>);

fn spawn_server(auth: AuthConfig, seed: u64) -> (std::net::SocketAddr, mpsc::Receiver<Done>) {
    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(seed), auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<Done>();
    std::thread::spawn(move || {
        let e1 = server.handle_one().unwrap();
        assert!(matches!(e1, ServerEvent::SaInit { .. }), "got {e1:?}");
        let e2 = server.handle_one().unwrap();
        match e2 {
            ServerEvent::Established { spi_i, spi_r, peer_id } => {
                let child = server.take_child(spi_i, spi_r).expect("server CHILD SA");
                tx.send((spi_i, spi_r, peer_id, child, server)).unwrap();
            }
            other => panic!("expected Established, got {other:?}"),
        }
    });
    (addr, rx)
}

fn pkt(tag: &[u8]) -> Vec<u8> {
    // Minimal IPv4 header + payload; seal/open do not parse it.
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    let total = (20 + tag.len()) as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&[10, 0, 0, 2]);
    p[16..20].copy_from_slice(&[10, 0, 0, 1]);
    p.extend_from_slice(tag);
    p
}

fn roundtrip(client: &mut ChildSa, server: &mut ChildSa, tag: &[u8]) {
    let up = pkt(&[b"up-", tag].concat());
    let sealed = client.outbound.seal(&up, 4).expect("client seal");
    let (got, _) = server.inbound.open(&sealed).expect("server open");
    assert_eq!(got, up);

    let down = pkt(&[b"down-", tag].concat());
    let sealed = server.outbound.seal(&down, 4).expect("server seal");
    let (got, _) = client.inbound.open(&sealed).expect("client open");
    assert_eq!(got, down);
}

#[test]
fn rotation_switches_to_new_child_sa_and_keeps_old() {
    let ca = Ca::generate("rotation-ca", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = ca.issue("gw.test", T0 - HOUR, T0 + 24 * HOUR);
    let old_leaf = ca.issue("old.client.test", T0, T0 + 4 * HOUR);
    let new_leaf = ca.issue("new.client.test", T0 + 3 * HOUR, T0 + 7 * HOUR);

    // Old connection: Server now = T0+1h, Client now = T0+1h.
    let (old_addr, old_rx) = spawn_server(server_auth(&server_leaf, &ca, T0 + HOUR), 0x1111);
    let mut old_client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x2222)).unwrap();
    old_client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (_sa, _id, mut old_client_child, _assigned) = old_client
        .connect(old_addr, &client_auth(&old_leaf, &ca, "gw.test", T0 + HOUR), 0x0bad_cafe)
        .unwrap();
    let (old_spi_i, old_spi_r, old_peer, mut old_server_child, _old_server) =
        old_rx.recv_timeout(Duration::from_secs(10)).expect("old server result");
    assert_eq!(old_peer, Identification::fqdn("old.client.test"));

    // Rotation: a new Server (now = T0+3h30m) is bound; the old one is kept.
    let rot_now = T0 + 3 * HOUR + 30 * MIN;
    let (new_addr, new_rx) = spawn_server(server_auth(&server_leaf, &ca, rot_now), 0x3333);
    let (mut new_client_child, server_id) = rotate(
        new_addr,
        &client_auth(&new_leaf, &ca, "gw.test", rot_now),
        0x0bad_cb00,
        Duration::from_secs(5),
    )
    .expect("rotate");
    assert_eq!(server_id, Identification::fqdn("gw.test"));

    let (new_spi_i, new_spi_r, new_peer, mut new_server_child, _new_server) =
        new_rx.recv_timeout(Duration::from_secs(10)).expect("new server result");

    // Established peer_id is the new leaf's name, not the old one.
    assert_eq!(new_peer, Identification::fqdn(&new_leaf.dns_name));
    assert_ne!(new_peer, Identification::fqdn(&old_leaf.dns_name));

    // New SPI pair differs from the old one.
    assert_ne!((new_spi_i, new_spi_r), (old_spi_i, old_spi_r));

    // New ChildSa round-trips both ways.
    roundtrip(&mut new_client_child, &mut new_server_child, b"new");

    // Old ChildSa still round-trips (rotate did not tear it down).
    roundtrip(&mut old_client_child, &mut old_server_child, b"old");

    // Old client outbound -> new server inbound must fail.
    let sealed = old_client_child.outbound.seal(&pkt(b"cross"), 4).unwrap();
    assert!(new_server_child.inbound.open(&sealed).is_err());
    // New client outbound -> old server inbound must fail too.
    let sealed = new_client_child.outbound.seal(&pkt(b"cross2"), 4).unwrap();
    assert!(old_server_child.inbound.open(&sealed).is_err());
}
