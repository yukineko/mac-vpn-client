//! R1: `ryke_vpn_connect` against a forked loopback `Server`; ESP over the
//! same UDP socket (send / recv / timeout / buffer-too-small / free).
//! The extern "C" functions are called directly through `ryke_eval::ffi`.

use std::ffi::{c_void, CString};
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use ryke::{
    AuthConfig, Identification, LocalAuth, PeerAuth, SeedEntropy, Server, ServerEvent,
    ServerTunnelConfig, Tunnel,
};
use ryke_eval::ffi::{
    ryke_vpn_connect, ryke_vpn_free, ryke_vpn_recv, ryke_vpn_send, RykeConnectParams,
    RykeSession, RykeTunnelInfo, RYKE_ERR_BUFFER, RYKE_ERR_TIMEOUT, RYKE_MAX_DNS,
    RYKE_MAX_ROUTES, RYKE_OK,
};
use ryke_eval::pki::{Ca, Leaf, HOUR, T0};

const NOW: u64 = T0 + HOUR;
const NEXT_HEADER_IPV4: u8 = 4;

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

/// Signing callback: `ctx` is a `*const P256SigningKey`; signs the digest (prehash)
/// and writes the DER signature.
unsafe extern "C-unwind" fn sign_cb(
    ctx: *mut c_void,
    digest: *const u8,
    sig_out: *mut u8,
    sig_cap: usize,
    sig_len: *mut usize,
) -> i32 {
    let key = &*(ctx as *const P256SigningKey);
    let digest = std::slice::from_raw_parts(digest, 32);
    let sig: Signature = match key.sign_prehash(digest) {
        Ok(s) => s,
        Err(_) => return 1,
    };
    let der = sig.to_der();
    let bytes = der.as_bytes();
    if bytes.len() > sig_cap {
        return 1;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), sig_out, bytes.len());
    *sig_len = bytes.len();
    0
}

/// Owns a session pointer; freed on drop unless already freed.
struct Session(*mut RykeSession);

impl Session {
    fn free(mut self) {
        unsafe { ryke_vpn_free(self.0) };
        self.0 = ptr::null_mut();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { ryke_vpn_free(self.0) };
        }
    }
}

struct Fixture {
    session: Session,
    info: RykeTunnelInfo,
    tunnel: Tunnel,
}

type ServerOut = (Option<ServerEvent>, Option<ServerEvent>, Option<Tunnel>);

/// Runs a Server on a thread with `cfg`, connects through the FFI, and returns
/// the session, the reported tunnel info and the Server-side Tunnel.
fn connect(cfg: ServerTunnelConfig) -> Fixture {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf: Leaf = ca.issue("gw.example", T0 - HOUR, T0 + 24 * HOUR);
    let server_auth = AuthConfig {
        id: Identification::fqdn(&server_leaf.dns_name),
        local: LocalAuth::Cert { key: server_leaf.signing_key(), chain: server_leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns: None, now_unix: NOW },
    };

    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x1234), server_auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    server.set_tunnel_config(cfg);
    let addr = server.local_addr().unwrap();

    let (tx, rx) = mpsc::channel::<ServerOut>();
    let handle = std::thread::spawn(move || {
        let e1 = server.handle_one();
        let e2 = server.handle_one();
        let mut tunnel = None;
        if let Ok(ServerEvent::Established { spi_i, spi_r, .. }) = &e2 {
            let child = server.take_child(*spi_i, *spi_r).expect("child sa");
            let peer = server.peer_addr(*spi_i, *spi_r).expect("peer addr");
            let transport = server.into_transport();
            let mut t = Tunnel::new(child, transport, peer);
            t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            tunnel = Some(t);
        }
        tx.send((e1.ok(), e2.ok(), tunnel)).unwrap();
    });

    // Client side: software key, leaf issued for its public key.
    let key = P256SigningKey::from_slice(&[0x31; 32]).expect("valid scalar");
    let leaf_der = ca.issue_for_public_key(
        "client.example",
        T0 - HOUR,
        T0 + 24 * HOUR,
        &P256VerifyingKey::from(&key),
    );
    let server_c = CString::new(addr.to_string()).unwrap();
    let client_id = CString::new("client.example").unwrap();
    let server_id = CString::new("gw.example").unwrap();
    let params = RykeConnectParams {
        server: server_c.as_ptr(),
        client_id_dns: client_id.as_ptr(),
        client_chain_der: leaf_der.as_ptr(),
        client_chain_len: leaf_der.len(),
        ca_der: ca.cert_der.as_ptr(),
        ca_len: ca.cert_der.len(),
        server_id_dns: server_id.as_ptr(),
        sign: Some(sign_cb),
        sign_ctx: &key as *const P256SigningKey as *mut c_void,
        now_unix: NOW,
        timeout_ms: 5000,
    };
    let mut session: *mut RykeSession = ptr::null_mut();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect(&params, &mut session, &mut info) };
    assert_eq!(rc, RYKE_OK, "ryke_vpn_connect");
    assert!(!session.is_null(), "session must be non-null on success");
    let session = Session(session);

    let (e1, e2, tunnel) = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    handle.join().unwrap();
    assert!(matches!(e1, Some(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(matches!(e2, Some(ServerEvent::Established { .. })), "got {e2:?}");
    Fixture { session, info, tunnel: tunnel.expect("server tunnel") }
}

fn standard_cfg() -> ServerTunnelConfig {
    ServerTunnelConfig {
        assign_ipv4: Some(ip(10, 8, 0, 5)),
        dns: vec![ip(10, 0, 0, 53), ip(10, 0, 0, 54)],
        remote_ts: vec![
            (ip(10, 0, 0, 0), ip(10, 255, 255, 255)),
            (ip(192, 168, 100, 0), ip(192, 168, 100, 255)),
        ],
    }
}

/// A recognisable IPv4-looking packet (version/IHL 0x45, then a counter pattern).
fn packet(len: usize) -> Vec<u8> {
    let mut p: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
    p[0] = 0x45;
    p
}

#[test]
fn connect_reports_configured_tunnel_info() {
    let f = connect(standard_cfg());
    let info = f.info;

    assert_eq!(info.has_ipv4, 1);
    assert_eq!(info.ipv4, [10, 8, 0, 5]);
    assert_eq!(info.dns_count, 2);
    assert_eq!(info.dns[0], [10, 0, 0, 53]);
    assert_eq!(info.dns[1], [10, 0, 0, 54]);
    assert_eq!(info.route_count, 2);
    assert_eq!(info.routes[0].start, [10, 0, 0, 0]);
    assert_eq!(info.routes[0].end, [10, 255, 255, 255]);
    assert_eq!(info.routes[1].start, [192, 168, 100, 0]);
    assert_eq!(info.routes[1].end, [192, 168, 100, 255]);
    assert_eq!(info.dns_truncated, 0);
    assert_eq!(info.routes_truncated, 0);
    f.session.free();
}

#[test]
fn send_reaches_server_tunnel_with_next_header_4() {
    let mut f = connect(standard_cfg());
    let pkt = packet(64);

    let rc = unsafe { ryke_vpn_send(f.session.0, pkt.as_ptr(), pkt.len()) };
    assert_eq!(rc, RYKE_OK, "ryke_vpn_send");

    let (inner, nh) = f.tunnel.recv().expect("server tunnel recv");
    assert_eq!(inner, pkt);
    assert_eq!(nh, NEXT_HEADER_IPV4);
    f.session.free();
}

#[test]
fn server_packet_is_received_by_ryke_vpn_recv() {
    let mut f = connect(standard_cfg());
    let pkt = packet(100);
    f.tunnel.send(&pkt, NEXT_HEADER_IPV4).expect("server tunnel send");

    let mut buf = vec![0u8; 2048];
    let mut out_len = 0usize;
    let rc = unsafe { ryke_vpn_recv(f.session.0, buf.as_mut_ptr(), buf.len(), &mut out_len, 5000) };
    assert_eq!(rc, RYKE_OK, "ryke_vpn_recv");
    assert_eq!(out_len, pkt.len());
    assert_eq!(&buf[..out_len], &pkt[..]);
    f.session.free();
}

#[test]
fn recv_times_out_when_server_is_silent() {
    const N_MS: u32 = 200;
    // Upper bound chosen by this test: generous scheduling slack over N.
    const UPPER: Duration = Duration::from_millis(N_MS as u64 + 1500);

    let f = connect(standard_cfg());
    let mut buf = vec![0u8; 2048];
    let mut out_len = 0usize;
    let start = Instant::now();
    let rc = unsafe { ryke_vpn_recv(f.session.0, buf.as_mut_ptr(), buf.len(), &mut out_len, N_MS) };
    let elapsed = start.elapsed();

    assert_eq!(rc, RYKE_ERR_TIMEOUT);
    assert!(elapsed >= Duration::from_millis(N_MS as u64), "returned early: {elapsed:?}");
    assert!(elapsed <= UPPER, "took too long: {elapsed:?}");
    f.session.free();
}

#[test]
fn small_cap_reports_required_length_then_same_packet_with_enough_cap() {
    let mut f = connect(standard_cfg());
    let pkt = packet(120);
    f.tunnel.send(&pkt, NEXT_HEADER_IPV4).expect("server tunnel send");

    let mut small = vec![0u8; pkt.len() - 1];
    let mut out_len = 0usize;
    let rc = unsafe { ryke_vpn_recv(f.session.0, small.as_mut_ptr(), small.len(), &mut out_len, 5000) };
    assert_eq!(rc, RYKE_ERR_BUFFER);
    assert_eq!(out_len, pkt.len());

    let mut big = vec![0u8; out_len];
    let mut out_len2 = 0usize;
    let rc = unsafe { ryke_vpn_recv(f.session.0, big.as_mut_ptr(), big.len(), &mut out_len2, 5000) };
    assert_eq!(rc, RYKE_OK);
    assert_eq!(out_len2, pkt.len());
    assert_eq!(&big[..out_len2], &pkt[..]);
    f.session.free();
}

#[test]
fn oversized_dns_and_routes_are_truncated_in_configured_order() {
    let dns: Vec<Ipv4Addr> = (1..=5).map(|i| ip(10, 0, 0, 50 + i)).collect();
    let routes: Vec<(Ipv4Addr, Ipv4Addr)> =
        (1..=17).map(|i| (ip(10, i, 0, 0), ip(10, i, 0, 255))).collect();
    let cfg = ServerTunnelConfig {
        assign_ipv4: Some(ip(10, 8, 0, 5)),
        dns: dns.clone(),
        remote_ts: routes.clone(),
    };
    let f = connect(cfg);
    let info = f.info;

    assert_eq!(info.dns_count as usize, RYKE_MAX_DNS);
    assert_eq!(info.route_count as usize, RYKE_MAX_ROUTES);
    assert_eq!(info.dns_truncated, 1);
    assert_eq!(info.routes_truncated, 1);
    for i in 0..RYKE_MAX_DNS {
        assert_eq!(info.dns[i], dns[i].octets(), "dns[{i}]");
    }
    for i in 0..RYKE_MAX_ROUTES {
        assert_eq!(info.routes[i].start, routes[i].0.octets(), "route[{i}].start");
        assert_eq!(info.routes[i].end, routes[i].1.octets(), "route[{i}].end");
    }
    f.session.free();
}
