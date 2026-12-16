//! R3: ESP seal/open round trip with ChildSas obtained from a real
//! certificate-authenticated IKEv2 handshake (no keys made by the test).

use std::time::Duration;

use ryke::{
    AuthConfig, ChildSa, Client, Identification, LocalAuth, PeerAuth, SeedEntropy, Server,
    ServerEvent,
};
use ryke_eval::pki::{Ca, HOUR, T0};

/// ESP header (SPI + seq) 8 bytes + explicit IV 8 bytes precede the ciphertext.
const ESP_HDR_IV: usize = 16;

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in hdr.chunks(2) {
        let lo = if c.len() == 2 { c[1] } else { 0 }; // RFC 1071: pad odd tail with zero
        sum += u32::from(u16::from_be_bytes([c[0], lo]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Hand-built IPv4 + ICMP echo request packet.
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
    ip[9] = 1; // ICMP
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let c = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

/// Full cert handshake over loopback UDP; returns (client ChildSa, server ChildSa).
fn handshake() -> (ChildSa, ChildSa) {
    let ca = Ca::generate("R3 Test CA", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = ca.issue("vpn.r3.example", T0 - HOUR, T0 + 24 * HOUR);
    let client_leaf = ca.issue("client.r3.example", T0 - HOUR, T0 + 24 * HOUR);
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

    let handle = std::thread::spawn(move || {
        let e1 = server.handle_one().unwrap();
        let e2 = server.handle_one().unwrap();
        (e1, e2, server)
    });

    let mut client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x4444)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (_sa, _server_id, client_child, _assigned) =
        client.connect(server_addr, &client_auth, 0x0bad_cafe).unwrap();

    let (e1, e2, mut server) = handle.join().unwrap();
    assert!(matches!(e1, ServerEvent::SaInit { .. }));
    let (spi_i, spi_r) = match e2 {
        ServerEvent::Established { spi_i, spi_r, .. } => (spi_i, spi_r),
        other => panic!("expected Established, got {other:?}"),
    };
    let server_child = server.take_child(spi_i, spi_r).expect("server CHILD SA");
    (client_child, server_child)
}

#[test]
fn ipv4_roundtrip_both_directions() {
    let (mut client_child, mut server_child) = handshake();

    let pkt = icmp_echo_packet([10, 0, 0, 2], [10, 0, 0, 1], b"hello-ryke-eval-r3");
    assert!(pkt.len() >= 20);

    // client -> server
    let sealed = client_child.outbound.seal(&pkt, 4).unwrap();
    assert_ne!(&sealed[ESP_HDR_IV..], &pkt[..], "payload must not be in the clear");
    let (got, nh) = server_child.inbound.open(&sealed).unwrap();
    assert_eq!(got, pkt);
    assert_eq!(nh, 4);

    // server -> client
    let reply = icmp_echo_packet([10, 0, 0, 1], [10, 0, 0, 2], b"reply-payload-0123456789");
    let sealed_r = server_child.outbound.seal(&reply, 4).unwrap();
    let (got_r, nh_r) = client_child.inbound.open(&sealed_r).unwrap();
    assert_eq!(got_r, reply);
    assert_eq!(nh_r, 4);

    // a second packet in the same direction also works (sequence advances)
    let sealed2 = client_child.outbound.seal(&pkt, 4).unwrap();
    assert_ne!(sealed, sealed2);
    let (got2, nh2) = server_child.inbound.open(&sealed2).unwrap();
    assert_eq!(got2, pkt);
    assert_eq!(nh2, 4);
}

#[test]
fn flipped_ciphertext_byte_is_rejected() {
    let (mut client_child, server_child) = handshake();

    let pkt = icmp_echo_packet([10, 0, 0, 2], [10, 0, 0, 1], b"tamper-me");
    let sealed = client_child.outbound.seal(&pkt, 4).unwrap();
    assert!(sealed.len() > ESP_HDR_IV);
    // sanity: untouched packet opens
    assert_eq!(server_child.inbound.open(&sealed).unwrap().0, pkt);

    // Every single byte of the ciphertext + ICV region, flipped one at a time.
    for i in ESP_HDR_IV..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 0x01;
        assert!(
            server_child.inbound.open(&bad).is_err(),
            "flipping byte {i} of {} must make open fail",
            sealed.len()
        );
    }

    // Explicitly the last (ICV) byte and the first ciphertext byte.
    let mut bad = sealed.clone();
    *bad.last_mut().unwrap() ^= 0xff;
    assert!(server_child.inbound.open(&bad).is_err());
    let mut bad = sealed.clone();
    bad[ESP_HDR_IV] ^= 0xff;
    assert!(server_child.inbound.open(&bad).is_err());
}
