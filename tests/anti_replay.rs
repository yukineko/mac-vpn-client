//! R1: RFC 4303 §3.4.3 anti-replay sliding window (width 64) on the ESP receive
//! side, using ChildSas obtained from a real certificate-authenticated IKEv2
//! handshake over loopback UDP.

use std::collections::HashMap;
use std::time::Duration;

use ryke::{
    AuthConfig, ChildSa, Client, Identification, LocalAuth, PeerAuth, SeedEntropy, Server,
    ServerEvent,
};
use ryke_eval::pki::{Ca, HOUR, T0};

/// Number of packets sealed per test (more than 64 + margin).
const COUNT: usize = 72;
/// The sequence number accepted first to move the window ("N").
const N: u32 = 70;

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in hdr.chunks(2) {
        let lo = if c.len() == 2 { c[1] } else { 0 };
        sum += u32::from(u16::from_be_bytes([c[0], lo]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmp_echo_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
    icmp.extend_from_slice(payload);
    let c = ipv4_checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());

    let total = (20 + icmp.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[4..6].copy_from_slice(&0xabcdu16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 1;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let c = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

/// Full cert handshake over loopback UDP; returns (client ChildSa, server ChildSa).
fn handshake() -> (ChildSa, ChildSa) {
    let ca = Ca::generate("R1 Test CA", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = ca.issue("vpn.r1.example", T0 - HOUR, T0 + 24 * HOUR);
    let client_leaf = ca.issue("client.r1.example", T0 - HOUR, T0 + 24 * HOUR);
    let now = T0 + HOUR;

    let server_auth = AuthConfig {
        id: Identification::fqdn(&server_leaf.dns_name),
        local: LocalAuth::Cert { key: server_leaf.signing_key(), chain: server_leaf.chain() },
        peer: PeerAuth::Cert {
            cas: vec![ca.cert_der.clone()],
            expected_dns: Some(client_leaf.dns_name.clone()),
            now_unix: now,
        },
    };
    let client_auth = AuthConfig {
        id: Identification::fqdn(&client_leaf.dns_name),
        local: LocalAuth::Cert { key: client_leaf.signing_key(), chain: client_leaf.chain() },
        peer: PeerAuth::Cert {
            cas: vec![ca.cert_der.clone()],
            expected_dns: Some(server_leaf.dns_name.clone()),
            now_unix: now,
        },
    };

    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x3333), server_auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let server_addr = server.local_addr().unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let e1 = server.handle_one().unwrap();
        let e2 = server.handle_one().unwrap();
        let _ = tx.send((e1, e2, server));
    });

    let mut client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x4444)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (_sa, _server_id, client_child, _assigned) =
        client.connect(server_addr, &client_auth, 0x0bad_cafe).unwrap();

    let (e1, e2, mut server) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(matches!(e1, ServerEvent::SaInit { .. }));
    let (spi_i, spi_r) = match e2 {
        ServerEvent::Established { spi_i, spi_r, .. } => (spi_i, spi_r),
        other => panic!("expected Established, got {other:?}"),
    };
    let server_child = server.take_child(spi_i, spi_r).expect("server CHILD SA");
    (client_child, server_child)
}

fn plaintext(i: usize) -> Vec<u8> {
    icmp_echo_packet([10, 0, 0, 2], [10, 0, 0, 1], format!("anti-replay-{i:04}").as_bytes())
}

/// ESP sequence number from the header (bytes 4..8, big endian).
fn seq_of(sealed: &[u8]) -> u32 {
    u32::from_be_bytes(sealed[4..8].try_into().unwrap())
}

struct Fixture {
    server: ChildSa,
    /// sequence number -> (sealed packet, plaintext)
    pkts: HashMap<u32, (Vec<u8>, Vec<u8>)>,
}

impl Fixture {
    fn new() -> Self {
        let (mut client, server) = handshake();
        let mut pkts = HashMap::new();
        for i in 0..COUNT {
            let pt = plaintext(i);
            let sealed = client.outbound.seal(&pt, 4).unwrap();
            let prev = pkts.insert(seq_of(&sealed), (sealed, pt));
            assert!(prev.is_none(), "sequence numbers must be unique");
        }
        for s in 1..=N + 1 {
            assert!(pkts.contains_key(&s), "expected consecutive sequence number {s}");
        }
        Fixture { server, pkts }
    }

    fn sealed(&self, seq: u32) -> &Vec<u8> {
        &self.pkts[&seq].0
    }

    fn open_ok(&self, seq: u32) {
        let (sealed, pt) = &self.pkts[&seq];
        let (got, nh) = self
            .server
            .inbound
            .open(sealed)
            .unwrap_or_else(|e| panic!("seq {seq} must be accepted: {e:?}"));
        assert_eq!(&got, pt, "plaintext of seq {seq} must match");
        assert_eq!(nh, 4);
    }

    fn open_err(&self, seq: u32, why: &str) {
        assert!(self.server.inbound.open(self.sealed(seq)).is_err(), "seq {seq} must be rejected: {why}");
    }
}

#[test]
fn duplicate_packet_is_rejected_second_time() {
    let f = Fixture::new();
    f.open_ok(1);
    f.open_err(1, "exact replay");
    // still rejected, and unrelated packets still work
    f.open_err(1, "replay again");
    f.open_ok(2);
    f.open_err(2, "exact replay");
}

#[test]
fn window_boundary_after_n() {
    let f = Fixture::new();
    f.open_ok(N);
    f.open_ok(N - 63); // oldest slot inside the window
    f.open_err(N - 64, "64 or more behind the highest sequence");
    f.open_err(1, "far outside the window");
    f.open_err(N - 63, "N-63 already received");
}

#[test]
fn out_of_order_within_window_is_accepted() {
    let f = Fixture::new();
    for s in [5, 3, 4, 2, 1] {
        f.open_ok(s);
    }
    f.open_ok(40);
    for s in [39, 20, 38, 37, 25, 9] {
        // 9 is within 63 of 40
        f.open_ok(s);
    }
    f.open_err(40, "replay of highest");
    f.open_err(20, "replay inside window");
    f.open_ok(N); // jumps the window forward
    f.open_ok(N - 1);
    f.open_ok(N - 29); // 41: inside the window and not opened before (40 was)
    f.open_err(N - 1, "replay inside window");
}

#[test]
fn newer_sequence_advances_window() {
    let f = Fixture::new();
    f.open_ok(N);
    f.open_ok(N + 1);
    f.open_ok(N + 2);
    // window moved: N+2-63 is the oldest acceptable, N+2-64 is not
    f.open_ok(N + 2 - 63);
    f.open_err(N + 2 - 64, "fell off the window after advance");
    f.open_err(N + 1, "replay");
}

#[test]
fn tampered_icv_is_rejected_and_not_recorded() {
    let f = Fixture::new();
    f.open_ok(1);
    let seq = 2;
    let mut bad = f.sealed(seq).clone();
    *bad.last_mut().unwrap() ^= 0x01; // last byte of the ICV
    assert!(f.server.inbound.open(&bad).is_err(), "tampered ICV must be rejected");
    assert!(f.server.inbound.open(&bad).is_err(), "tampered packet stays rejected");
    // the genuine packet with the same sequence number is then accepted
    f.open_ok(seq);
    f.open_err(seq, "now it is a replay");

    // same for a high sequence number: a forged packet must not advance the window
    let mut bad = f.sealed(N).clone();
    *bad.last_mut().unwrap() ^= 0x01;
    assert!(f.server.inbound.open(&bad).is_err());
    // if the forgery had advanced the window, seq 3 (>= 64 behind N) would now fail
    f.open_ok(3);
    f.open_ok(N);
}
