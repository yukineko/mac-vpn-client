//! EAP-TLS over the C ABI, end to end on loopback: `ryke_vpn_connect_eap_tls`
//! against an in-test IKEv2 responder that behaves like strongSwan with
//! `leftauth=pubkey`, `rightauth=eap-tls`, `eap_identity=%identity`,
//! `ike/esp=aes256-sha256-modp2048!`, then an ICMP echo through the ESP tunnel,
//! then `ryke_vpn_disconnect`.
//!
//! The responder is our own reading of the RFCs, so this proves the C ABI and the
//! stack fit together — not interoperability with strongSwan itself.

use std::ffi::{c_char, c_void, CString};
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ryke::ikev2::eap::EapPacket;
use ryke::ikev2::eap_tls::{parse_method_data, EAP_TYPE_TLS};
use ryke::ikev2::eap_tls_auth::esp_offer_cbc;
use ryke::ikev2::fragment::build_fragments;
use ryke::ikev2::payload::{notify_type, Notify};
use ryke::ikev2::message::{encode_payload_chain, first_payload_type, payloads};
use ryke::rustls;
use ryke::rustls::pki_types::pem::PemObject;
use ryke::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use ryke::{
    build_encrypted, initiator_signed_octets, open_encrypted, psk_auth, responder_respond, responder_signed_octets,
    Authentication, ChildSa, CompletedSaInit, Configuration, ExchangeType, Flags, Identification, IkeHeader,
    LocalSecret, PayloadType, Role, SecurityAssociation, SeedEntropy, SigningKey, TrafficSelector, TrafficSelectors,
};
use ryke_eval::ffi::*;

#[path = "ffi_eap_tls/post_auth.rs"]
mod post_auth;
use post_auth::{Script, ServerLog};

const SERVER_NAME: &str = "vpn.test.local";
const UPN: &str = "alice@test.local";
const VIP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 10);
const DNS: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/crates/ryke/tests/fixtures/eap_tls/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn fixture_path(name: &str) -> String {
    format!("{}/crates/ryke/tests/fixtures/eap_tls/{name}", env!("CARGO_MANIFEST_DIR"))
}

// ------------------------------------------------------------------ responder

type Payloads = Vec<(PayloadType, Vec<u8>)>;

fn decrypt(sa: &CompletedSaInit, msg: &[u8]) -> (u32, Payloads) {
    let hdr = IkeHeader::parse(msg).unwrap();
    let (first, inner) = open_encrypted(msg, sa.peer_sk()).unwrap();
    let ps = payloads(first, &inner).map(|p| p.unwrap()).map(|p| (p.payload_type, p.data.to_vec())).collect();
    (hdr.message_id, ps)
}

fn find(ps: &Payloads, t: PayloadType) -> Option<&[u8]> {
    ps.iter().find(|(x, _)| *x == t).map(|(_, d)| d.as_slice())
}

fn resp_header(sa: &CompletedSaInit, exchange: ExchangeType, mid: u32) -> IkeHeader {
    IkeHeader {
        initiator_spi: sa.spi_i,
        responder_spi: sa.spi_r,
        next_payload: PayloadType::NoNext,
        major_version: 2,
        minor_version: 0,
        exchange_type: exchange,
        flags: Flags { initiator: false, version: false, response: true },
        message_id: mid,
        length: 0,
    }
}

fn reply(sa: &CompletedSaInit, exchange: ExchangeType, mid: u32, inner: &Payloads) -> Vec<u8> {
    let header = resp_header(sa, exchange, mid);
    build_encrypted(header, first_payload_type(inner), &encode_payload_chain(inner), sa.our_sk(), &[9u8; 8]).unwrap()
}

/// How the responder splits its IKE_AUTH responses into SKF fragments (RFC 7383).
#[derive(Clone, Copy)]
struct Frag {
    /// Plaintext bytes per fragment.
    size: usize,
    /// Lose fragment #2 of the first transmission of the first response, so the
    /// client has to retransmit its request to complete the message.
    drop_once: bool,
}

/// Remembers the last response so a retransmitted request gets the whole set again.
#[derive(Default)]
struct Sent {
    last: Option<(u32, Vec<Vec<u8>>)>,
    dropped: bool,
}

fn send_reply(sock: &UdpSocket, client: std::net::SocketAddr, sa: &CompletedSaInit, mid: u32, inner: &Payloads, frag: Option<Frag>, sent: &mut Sent) {
    let Some(f) = frag else {
        sock.send_to(&reply(sa, ExchangeType::IkeAuth, mid, inner), client).unwrap();
        return;
    };
    let header = resp_header(sa, ExchangeType::IkeAuth, mid);
    let msgs = build_fragments(&header, first_payload_type(inner), &encode_payload_chain(inner), sa.our_sk(), 1000 * mid as u64, f.size).unwrap();
    assert!(mid != 1 || msgs.len() > 1, "the cert-carrying first response must really be fragmented");
    // First transmission: reverse order, one duplicate, optionally one lost.
    let mut order: Vec<usize> = (0..msgs.len()).rev().collect();
    order.insert(1, order[0]);
    for i in order {
        if f.drop_once && !sent.dropped && mid == 1 && i == 1 {
            sent.dropped = true;
            continue;
        }
        sock.send_to(&msgs[i], client).unwrap();
    }
    sent.last = Some((mid, msgs));
}

fn sa_init_offers_fragmentation(request: &[u8]) -> bool {
    let h = IkeHeader::parse(request).unwrap();
    payloads(h.next_payload, &request[IkeHeader::LEN..]).any(|p| {
        let p = p.unwrap();
        p.payload_type == PayloadType::Notify
            && Notify::parse(p.data).map(|n| n.notify_type == notify_type::IKEV2_FRAGMENTATION_SUPPORTED).unwrap_or(false)
    })
}

fn eap(code: u8, id: u8, data: Vec<u8>) -> (PayloadType, Vec<u8>) {
    (PayloadType::Eap, EapPacket { code, identifier: id, data }.to_bytes())
}

/// EAP-TLS method data with optional fragmentation flags.
fn tls_data(flags: u8, total: Option<usize>, data: &[u8]) -> Vec<u8> {
    let mut d = vec![EAP_TYPE_TLS];
    match total {
        Some(n) => {
            d.push(flags | 0x80);
            d.extend_from_slice(&(n as u32).to_be_bytes());
        }
        None => d.push(flags),
    }
    d.extend_from_slice(data);
    d
}

fn tls_server() -> rustls::ServerConnection {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(fixture("ca.der"))).unwrap();
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from_pem_file(fixture_path("server.pk8.pem")).unwrap());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![CertificateDer::from(fixture("server.der"))], key)
        .unwrap();
    rustls::ServerConnection::new(Arc::new(cfg)).unwrap()
}

fn icmp_checksum(d: &[u8]) -> u16 {
    let mut s = 0u32;
    for c in d.chunks(2) {
        s += (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Run one connection: SA_INIT, EAP-TLS IKE_AUTH, then echo ICMP until the
/// client deletes the IKE SA. Returns whether the delete arrived.
fn serve(sock: UdpSocket, expected_upn: &'static str, frag: Option<Frag>, script: Script, log: &Mutex<ServerLog>) -> bool {
    let mut buf = vec![0u8; 65535];
    let (n, client) = sock.recv_from(&mut buf).unwrap();
    let local = LocalSecret::generate(&mut SeedEntropy::new(7), 32);
    let (resp, sa) = responder_respond(&buf[..n], &local).unwrap();
    assert!(sa.suite.integ_id.is_some(), "client must negotiate AES-CBC + HMAC");
    assert!(sa_init_offers_fragmentation(&buf[..n]), "IKE_SA_INIT must carry N(IKEV2_FRAGMENTATION_SUPPORTED)");
    sock.send_to(&resp, client).unwrap();

    let rsa_key = {
        use rsa::pkcs8::DecodePrivateKey;
        let pem = String::from_utf8(fixture("server.pk8.pem")).unwrap();
        rsa::RsaPrivateKey::from_pkcs8_pem(&pem).unwrap()
    };
    let signer = SigningKey::RsaSha256(Box::new(rsa_key));
    let idr = Identification::fqdn(SERVER_NAME).to_bytes();
    let mut idi = Vec::new();
    let mut peer_spi = 0u32;
    let our_spi = 0x0bad_cafe_u32;
    let mut tls = tls_server();
    let (mut tx, mut tx_off, mut rx) = (Vec::<u8>::new(), 0usize, Vec::<u8>::new());
    let mut sent = Sent::default();
    let mut eap_id = 1u8;
    let mut msk = [0u8; 64];

    // IKE_AUTH exchange.
    loop {
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        let (mid, ps) = decrypt(&sa, &buf[..n]);
        if let Some((m, msgs)) = &sent.last {
            if *m == mid {
                for f in msgs {
                    sock.send_to(f, client).unwrap();
                }
                continue;
            }
        }
        let out: Payloads = if let Some(i) = find(&ps, PayloadType::IdInitiator) {
            idi = i.to_vec();
            log.lock().unwrap().client_offered_mobike =
                post_auth::notify_data(&ps, ryke::notify_type::MOBIKE_SUPPORTED).is_some();
            let sai2 = SecurityAssociation::parse(find(&ps, PayloadType::SecurityAssociation).unwrap()).unwrap();
            peer_spi = u32::from_be_bytes(sai2.proposals[0].spi[..4].try_into().unwrap());
            assert!(find(&ps, PayloadType::Configuration).is_some(), "client must request a virtual IP");
            assert!(find(&ps, PayloadType::Authentication).is_none(), "EAP: no AUTH in the first message");
            let octets = responder_signed_octets(&sa.resp_message, &sa.ni, &sa.keys.sk_pr, &idr);
            let auth = Authentication { method: 14, data: signer.sign_auth_data(&octets).unwrap() };
            vec![
                (PayloadType::IdResponder, idr.clone()),
                (PayloadType::Certificate, ryke::Certificate::x509(fixture("server.der")).to_bytes()),
                (PayloadType::Authentication, auth.to_bytes()),
                eap(1, eap_id, vec![1]),
            ]
        } else if let Some(e) = find(&ps, PayloadType::Eap) {
            let pkt = EapPacket::parse(e).unwrap();
            assert_eq!(pkt.code, 2);
            eap_id += 1;
            match pkt.data[0] {
                1 => {
                    if &pkt.data[1..] != expected_upn.as_bytes() {
                        vec![eap(4, eap_id, vec![])] // EAP-Failure
                    } else {
                        vec![eap(1, eap_id, tls_data(0x20, None, &[]))] // EAP-TLS Start
                    }
                }
                EAP_TYPE_TLS => {
                    let (f, _, data) = parse_method_data(&pkt.data).unwrap();
                    let next = if tx_off > 0 {
                        None // the peer ACKed our fragment: send the next one
                    } else {
                        rx.extend_from_slice(data);
                        if f & 0x40 != 0 {
                            Some(tls_data(0, None, &[])) // ACK
                        } else {
                            let mut cur: &[u8] = &std::mem::take(&mut rx);
                            while !cur.is_empty() {
                                tls.read_tls(&mut cur).unwrap();
                                tls.process_new_packets().expect("TLS server rejected the client");
                            }
                            while tls.wants_write() {
                                tls.write_tls(&mut tx).unwrap();
                            }
                            None
                        }
                    };
                    match next {
                        Some(ack) => vec![eap(1, eap_id, ack)],
                        None if tx.is_empty() => {
                            assert!(!tls.is_handshaking());
                            msk = tls
                                .export_keying_material([0u8; 128], b"client EAP encryption", None)
                                .unwrap()[..64]
                                .try_into()
                                .unwrap();
                            vec![eap(3, eap_id, vec![])] // EAP-Success
                        }
                        None => {
                            let n = (tx.len() - tx_off).min(400);
                            let first = tx_off == 0;
                            let chunk = tx[tx_off..tx_off + n].to_vec();
                            tx_off += n;
                            let more = tx_off < tx.len();
                            let d = tls_data(if more { 0x40 } else { 0 }, (first && more).then_some(tx.len()), &chunk);
                            if !more {
                                tx.clear();
                                tx_off = 0;
                            }
                            vec![eap(1, eap_id, d)]
                        }
                    }
                }
                t => panic!("unexpected EAP type {t}"),
            }
        } else if let Some(a) = find(&ps, PayloadType::Authentication) {
            let got = Authentication::parse(a).unwrap();
            let want = psk_auth(&msk, &initiator_signed_octets(&sa.init_message, &sa.nr, &sa.keys.sk_pi, &idi));
            assert_eq!((got.method, got.data), (2, want), "client MSK AUTH");
            let auth = Authentication {
                method: 2,
                data: psk_auth(&msk, &responder_signed_octets(&sa.resp_message, &sa.ni, &sa.keys.sk_pr, &idr)),
            };
            let mut out = vec![
                (PayloadType::Authentication, auth.to_bytes()),
                (PayloadType::Configuration, Configuration::reply_ipv4(VIP, None, Some(DNS)).to_bytes()),
                (PayloadType::SecurityAssociation, esp_offer_cbc(our_spi).to_bytes()),
                (PayloadType::TrafficSelectorInitiator, TrafficSelectors { selectors: vec![TrafficSelector::ipv4_host(VIP)] }.to_bytes()),
                (PayloadType::TrafficSelectorResponder, TrafficSelectors { selectors: vec![TrafficSelector::ipv4_any()] }.to_bytes()),
            ];
            if log.lock().unwrap().client_offered_mobike {
                out.push((PayloadType::Notify, ryke::Notify::status(ryke::notify_type::MOBIKE_SUPPORTED, vec![]).to_bytes()));
            }
            send_reply(&sock, client, &sa, mid, &out, frag, &mut sent);
            break;
        } else {
            panic!("unexpected IKE_AUTH request");
        };
        if out.iter().any(|(t, d)| *t == PayloadType::Eap && d[0] == 4) {
            send_reply(&sock, client, &sa, mid, &out, frag, &mut sent);
            return false;
        }
        send_reply(&sock, client, &sa, mid, &out, frag, &mut sent);
    }

    // ESP echo, INFORMATIONAL, CREATE_CHILD_SA; stops at the client's IKE SA delete.
    post_auth::run(&sock, client, sa, our_spi, peer_spi, script, log)
}

// ------------------------------------------------------------------ client side

fn echo_request() -> Vec<u8> {
    let mut p = vec![0u8; 36];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&36u16.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&VIP.octets());
    p[16..20].copy_from_slice(&DNS.octets());
    let c = icmp_checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20] = 8;
    p[26..28].copy_from_slice(&7u16.to_be_bytes());
    p[28..].copy_from_slice(b"ryke-ffi");
    let c = icmp_checksum(&p[20..]);
    p[22..24].copy_from_slice(&c.to_be_bytes());
    p
}

unsafe extern "C-unwind" fn soft_sign(
    ctx: *mut c_void,
    digest: *const u8,
    sig_out: *mut u8,
    cap: usize,
    sig_len: *mut usize,
) -> i32 {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let key = &*(ctx as *const p256::ecdsa::SigningKey);
    let d = std::slice::from_raw_parts(digest, 32);
    let sig: p256::ecdsa::Signature = key.sign_prehash(d).unwrap();
    let der = sig.to_der();
    if der.as_bytes().len() > cap {
        return 1;
    }
    ptr::copy_nonoverlapping(der.as_bytes().as_ptr(), sig_out, der.as_bytes().len());
    *sig_len = der.as_bytes().len();
    0
}

struct Owned {
    _strings: Vec<CString>,
    _bufs: Vec<Vec<u8>>,
    params: RykeEapTlsParams,
}

fn params(server: String, upn: &str, key: Option<Vec<u8>>, chain: Vec<u8>, sign_ctx: *mut c_void) -> Owned {
    let server = CString::new(server).unwrap();
    let name = CString::new(SERVER_NAME).unwrap();
    let upn = CString::new(upn).unwrap();
    let ca = fixture("ca.der");
    let key_buf = key.unwrap_or_default();
    let p = RykeEapTlsParams {
        server: server.as_ptr(),
        server_name: name.as_ptr(),
        eap_identity: upn.as_ptr(),
        ca_der: ca.as_ptr(),
        ca_len: ca.len(),
        client_chain_der: chain.as_ptr(),
        client_chain_len: chain.len(),
        client_key_der: if key_buf.is_empty() { ptr::null() } else { key_buf.as_ptr() },
        client_key_len: key_buf.len(),
        sign: if key_buf.is_empty() { Some(soft_sign) } else { None },
        sign_ctx,
        now_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        timeout_ms: 2000,
        attempts: 2,
        flags: RYKE_EAP_NO_FORCE_NATT,
        rekey_child_after_s: 0,
        rekey_ike_after_s: 0,
    };
    Owned { _strings: vec![server, name, upn], _bufs: vec![ca, chain, key_buf], params: p }
}

fn last_error() -> String {
    let mut b = vec![0 as c_char; 512];
    unsafe { ryke_vpn_last_error(b.as_mut_ptr(), b.len()) };
    unsafe { std::ffi::CStr::from_ptr(b.as_ptr()) }.to_string_lossy().into_owned()
}

fn run_tunnel(owned: &Owned) {
    let mut s: *mut RykeSession = ptr::null_mut();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect_eap_tls(&owned.params, &mut s, &mut info) };
    assert_eq!(rc, RYKE_OK, "connect: {}", last_error());
    assert!(!s.is_null());
    assert_eq!((info.has_ipv4, info.ipv4), (1, VIP.octets()));
    assert_eq!((info.dns_count, info.dns[0]), (1, DNS.octets()));

    let ping = echo_request();
    assert_eq!(unsafe { ryke_vpn_send(s, ping.as_ptr(), ping.len()) }, RYKE_OK);
    let mut buf = [0u8; 2048];
    let mut len = 0usize;
    let rc = unsafe { ryke_vpn_recv(s, buf.as_mut_ptr(), buf.len(), &mut len, 3000) };
    assert_eq!(rc, RYKE_OK, "recv: {}", last_error());
    let reply = &buf[..len];
    assert_eq!(reply[20], 0, "ICMP echo reply");
    assert_eq!(reply[16..20], VIP.octets());
    assert_eq!(&reply[28..], b"ryke-ffi");
    assert_eq!(unsafe { ryke_vpn_disconnect(s) }, RYKE_OK);
}

fn spawn_server(upn: &'static str) -> (String, thread::JoinHandle<bool>) {
    spawn_server_frag(upn, None)
}

fn spawn_server_frag(upn: &'static str, frag: Option<Frag>) -> (String, thread::JoinHandle<bool>) {
    let (addr, h, _log) = spawn_server_script(upn, frag, Script::Normal);
    (addr, h)
}

fn spawn_server_script(
    upn: &'static str,
    frag: Option<Frag>,
    script: Script,
) -> (String, thread::JoinHandle<bool>, Arc<Mutex<ServerLog>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let addr = sock.local_addr().unwrap().to_string();
    let log = Arc::new(Mutex::new(ServerLog::default()));
    let l2 = log.clone();
    (addr, thread::spawn(move || serve(sock, upn, frag, script, &l2)), log)
}

/// 期待: RSA の PKCS#8 鍵で EAP-TLS 接続し、仮想 IP / DNS を受け取り、ESP 越しの ping に応答があり、切断で IKE SA の削除がサーバーに届く
#[test]
fn eap_tls_with_pkcs8_key_connects_pings_and_disconnects() {
    let (addr, server) = spawn_server(UPN);
    let key = PrivatePkcs8KeyDer::from_pem_file(fixture_path("client.pk8.pem")).unwrap();
    let owned = params(addr, UPN, Some(key.secret_pkcs8_der().to_vec()), fixture("client.der"), ptr::null_mut());
    run_tunnel(&owned);
    assert!(server.join().unwrap(), "server saw the IKE SA delete");
}

/// 期待: サーバーが IKE_AUTH の各応答 (EAP の往復すべてと最後の AUTH 応答) を SKF (CBC) に分割し、順不同・重複で送っても接続できる
#[test]
fn eap_tls_connects_when_server_fragments_every_ike_auth_response() {
    let (addr, server) = spawn_server_frag(UPN, Some(Frag { size: 150, drop_once: false }));
    let key = PrivatePkcs8KeyDer::from_pem_file(fixture_path("client.pk8.pem")).unwrap();
    let owned = params(addr, UPN, Some(key.secret_pkcs8_der().to_vec()), fixture("client.der"), ptr::null_mut());
    run_tunnel(&owned);
    assert!(server.join().unwrap(), "server saw the IKE SA delete");
}

/// 期待: 断片が 1 つ欠けても、クライアントが要求を再送し、サーバーが全断片を再送すれば接続できる
#[test]
fn eap_tls_recovers_a_lost_fragment_by_retransmitting_the_request() {
    let (addr, server) = spawn_server_frag(UPN, Some(Frag { size: 150, drop_once: true }));
    let key = PrivatePkcs8KeyDer::from_pem_file(fixture_path("client.pk8.pem")).unwrap();
    let owned = params(addr, UPN, Some(key.secret_pkcs8_der().to_vec()), fixture("client.der"), ptr::null_mut());
    run_tunnel(&owned);
    assert!(server.join().unwrap(), "server saw the IKE SA delete");
}

/// 期待: 署名コールバック (P-256、Secure Enclave 相当) でも同じく接続・ping・切断できる
#[test]
fn eap_tls_with_sign_callback_connects() {
    use p256::pkcs8::DecodePrivateKey;
    let (addr, server) = spawn_server(UPN);
    let pem = String::from_utf8(fixture("client_ec.pk8.pem")).unwrap();
    let key = Box::new(p256::ecdsa::SigningKey::from_pkcs8_pem(&pem).unwrap());
    let ctx = Box::into_raw(key) as *mut c_void;
    let owned = params(addr, UPN, None, fixture("client_ec.der"), ctx);
    run_tunnel(&owned);
    unsafe { drop(Box::from_raw(ctx as *mut p256::ecdsa::SigningKey)) };
    assert!(server.join().unwrap());
}

/// 期待: サーバーが EAP-Failure を返すと RYKE_ERR_IKE になり、ryke_vpn_last_error に理由が入る
#[test]
fn eap_failure_is_reported_with_text() {
    let (addr, server) = spawn_server("someone-else@test.local");
    let key = PrivatePkcs8KeyDer::from_pem_file(fixture_path("client.pk8.pem")).unwrap();
    let owned = params(addr, UPN, Some(key.secret_pkcs8_der().to_vec()), fixture("client.der"), ptr::null_mut());
    let mut s: *mut RykeSession = ptr::null_mut();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect_eap_tls(&owned.params, &mut s, &mut info) };
    assert_eq!(rc, RYKE_ERR_IKE);
    assert!(s.is_null());
    assert!(last_error().contains("EAP-Failure"), "{}", last_error());
    let _ = server.join();
}

/// 期待: 鍵もコールバックも無いと RYKE_ERR_ARG
#[test]
fn missing_key_and_callback_is_arg_error() {
    let mut owned = params("127.0.0.1:500".into(), UPN, None, fixture("client.der"), ptr::null_mut());
    owned.params.sign = None;
    let mut s: *mut RykeSession = ptr::null_mut();
    let mut info = RykeTunnelInfo::default();
    assert_eq!(unsafe { ryke_vpn_connect_eap_tls(&owned.params, &mut s, &mut info) }, RYKE_ERR_ARG);
    let _ = std::io::stderr().flush();
}

// ------------------------------------------------------------------ rekey

/// Connect with the PKCS#8 test key; `rekey` sets (child, ike) rekey seconds.
fn connect_with(addr: String, rekey: (u32, u32)) -> (*mut RykeSession, Owned) {
    let key = PrivatePkcs8KeyDer::from_pem_file(fixture_path("client.pk8.pem")).unwrap();
    let mut owned = params(addr, UPN, Some(key.secret_pkcs8_der().to_vec()), fixture("client.der"), ptr::null_mut());
    owned.params.rekey_child_after_s = rekey.0;
    owned.params.rekey_ike_after_s = rekey.1;
    let mut s: *mut RykeSession = ptr::null_mut();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect_eap_tls(&owned.params, &mut s, &mut info) };
    assert_eq!(rc, RYKE_OK, "connect: {}", last_error());
    (s, owned)
}

/// Send one echo request and wait for its reply, collecting any other packet that
/// arrives first (they are returned too).
fn ping(s: *mut RykeSession) -> Vec<Vec<u8>> {
    let req = echo_request();
    assert_eq!(unsafe { ryke_vpn_send(s, req.as_ptr(), req.len()) }, RYKE_OK);
    let mut others = Vec::new();
    for _ in 0..20 {
        let p = recv_one(s, 1000).unwrap_or_else(|rc| panic!("recv rc={rc}: {}", last_error()));
        if p.len() > 28 && &p[28..] == b"ryke-ffi" && p[20] == 0 {
            return others;
        }
        others.push(p);
    }
    panic!("no echo reply");
}

fn recv_one(s: *mut RykeSession, timeout_ms: u32) -> Result<Vec<u8>, i32> {
    let mut buf = [0u8; 2048];
    let mut len = 0usize;
    let rc = unsafe { ryke_vpn_recv(s, buf.as_mut_ptr(), buf.len(), &mut len, timeout_ms) };
    if rc == RYKE_OK {
        Ok(buf[..len].to_vec())
    } else {
        Err(rc)
    }
}

/// Keep calling `ryke_vpn_recv` for `secs`, as a real caller's receive loop does.
/// Returns the packets received and the error that ended the loop, if any.
fn pump(s: *mut RykeSession, secs: f64) -> (Vec<Vec<u8>>, Option<i32>) {
    let end = std::time::Instant::now() + Duration::from_secs_f64(secs);
    let mut got = Vec::new();
    while std::time::Instant::now() < end {
        match recv_one(s, 200) {
            Ok(p) => got.push(p),
            Err(RYKE_ERR_TIMEOUT) => {}
            Err(rc) => return (got, Some(rc)),
        }
    }
    (got, None)
}

fn payloads_of(pkts: &[Vec<u8>]) -> Vec<&[u8]> {
    pkts.iter().map(|p| &p[28..]).collect()
}

/// 期待: CHILD SA の鍵更新時刻が来たら、呼び出し側が ryke_vpn_recv を回しているだけで鍵更新が走る
/// (新 SPI で REKEY_SA + 合意済み TS を送る)。鍵更新中に届いた旧 SA・新 SA 両方の ESP を受け取れ、
/// 旧 CHILD SA の DELETE が送られ、鍵更新後の ping が新 SA で通る
#[test]
fn child_sa_is_rekeyed_automatically_inside_recv() {
    let (addr, server, log) = spawn_server_script(UPN, None, Script::Normal);
    let (s, _owned) = connect_with(addr, (2, 0));
    assert!(ping(s).is_empty());
    let (got, err) = pump(s, 3.0);
    assert_eq!(err, None, "{}", last_error());
    assert_eq!(payloads_of(&got), vec![&b"push-old"[..], &b"push-new"[..]], "ESP on the old and on the new SA, in order");
    // After the rekey the tunnel still works.
    assert!(ping(s).is_empty());
    assert_eq!(unsafe { ryke_vpn_disconnect(s) }, RYKE_OK);
    assert!(server.join().unwrap(), "server saw the IKE SA delete");
    let l = log.lock().unwrap().clone();
    assert_eq!((l.child_rekeys, l.ike_rekeys), (1, 0), "{l:?}");
    // The replaced CHILD SA (the client's first inbound SPI) was deleted.
    assert_eq!(l.child_delete_spis, vec![l.client_spis[0]], "{l:?}");
    // The last ping went over the new SA, not the first.
    assert_ne!(l.esp_spis.first(), l.esp_spis.last(), "{l:?}");
}

/// 期待: IKE SA の鍵更新時刻が来たら recv の中で鍵更新が走る (新 SPI・MODP-2048 の KE・新鍵)。
/// 旧 IKE SA は旧鍵で DELETE され、新 IKE SA では Message ID が 0 から始まりサーバーの DPD に新鍵で答え、
/// 子 SA (ESP) は付け替わらずそのまま通り、切断の DELETE は新 IKE SA で届く
#[test]
fn ike_sa_is_rekeyed_automatically_inside_recv() {
    let (addr, server, log) = spawn_server_script(UPN, None, Script::Normal);
    let (s, _owned) = connect_with(addr, (0, 2));
    let esp_before = ping(s);
    assert!(esp_before.is_empty());
    let (_, err) = pump(s, 2.8);
    assert_eq!(err, None, "{}", last_error());
    assert!(ping(s).is_empty(), "ESP keeps working across the IKE rekey");
    assert_eq!(unsafe { ryke_vpn_disconnect(s) }, RYKE_OK);
    assert!(server.join().unwrap(), "server saw the delete of the NEW IKE SA");
    let l = log.lock().unwrap().clone();
    assert_eq!(l.ike_rekeys, 1, "{l:?}");
    assert_eq!(l.child_rekeys, 0);
    assert_eq!(l.ike_deletes.len(), 2, "old IKE SA deleted, then the new one on disconnect: {l:?}");
    assert_ne!(l.ike_deletes[0], l.ike_deletes[1]);
    assert_eq!(l.dpd_answered, 1, "the client answered a DPD under the new IKE SA's keys");
    assert_eq!(l.esp_spis.first(), l.esp_spis.last(), "the CHILD SA was inherited unchanged: {l:?}");
}

/// 期待: 両方が近い時刻に来ても (CHILD 1 秒・IKE 3 秒)、IKE 鍵更新の後の CHILD 鍵更新が新 IKE SA の SK_d で行われ成功する
#[test]
fn child_rekey_after_ike_rekey_uses_the_new_ike_sa_keys() {
    let (addr, server, log) = spawn_server_script(UPN, None, Script::Normal);
    let (s, _owned) = connect_with(addr, (1, 3));
    let (_, err) = pump(s, 4.8);
    assert_eq!(err, None, "{}", last_error());
    let _ = ping(s);
    assert_eq!(unsafe { ryke_vpn_disconnect(s) }, RYKE_OK);
    assert!(server.join().unwrap());
    let l = log.lock().unwrap().clone();
    assert_eq!(l.ike_rekeys, 1, "{l:?}");
    assert!(l.child_rekeys_after_ike_rekey >= 1, "a CHILD rekey ran after the IKE rekey: {l:?}");
    assert!(l.child_rekeys >= 3, "{l:?}");
}

/// 期待: 鍵更新をサーバーに拒否されたら (NO_PROPOSAL_CHOSEN)、recv が RYKE_ERR_CLOSED を返し、理由が
/// 「rekey failed」と通知名付きで last_error に出る
#[test]
fn rejected_rekey_is_reported_as_closed_with_a_reason() {
    let (addr, _server, _log) = spawn_server_script(UPN, None, Script::RejectChildRekey);
    let (s, _owned) = connect_with(addr, (1, 0));
    let (_, err) = pump(s, 3.0);
    assert_eq!(err, Some(RYKE_ERR_CLOSED));
    let e = last_error();
    assert!(e.contains("rekey failed") && e.contains("NO_PROPOSAL_CHOSEN"), "{e}");
    unsafe { ryke_vpn_free(s) };
}

/// 前提: サーバーが最初の CREATE_CHILD_SA を 1 回の交換分 (timeout 2 秒 × 2 回) まるごと取りこぼす
/// 期待: 鍵更新は切断にならず、少し後に同じ Message ID の要求を送り直して成功する (サーバーは Message ID
///       の連続性を検査している)。その後も新しい SA で通信できる
#[test]
fn child_rekey_with_no_response_is_retried_with_the_same_request() {
    let (addr, _server, log) = spawn_server_script(UPN, None, Script::DropCreateChildSa(2));
    let (s, _owned) = connect_with(addr, (1, 0));
    ping(s); // over the SA from IKE_AUTH
    let (_, err) = pump(s, 12.0);
    assert_eq!(err, None, "rekey must not close the session: {}", last_error());
    // The tunnel still works, over the new SA.
    ping(s);
    let l = log.lock().unwrap().clone();
    assert_eq!(l.dropped_create_child, 2, "{l:?}");
    assert!(l.child_rekeys >= 1, "{l:?}");
    // The last ping went over a rekeyed SA, not the one from IKE_AUTH.
    assert_ne!(l.esp_spis.first(), l.esp_spis.last(), "{l:?}");
    unsafe { ryke_vpn_free(s) };
}

/// 前提: サーバーが CREATE_CHILD_SA に一切答えない
/// 期待: 決まった回数だけ送り直したあと、RYKE_ERR_CLOSED と「rekey failed」「no response」で終わる
#[test]
fn child_rekey_that_never_gets_a_response_closes_after_the_retries() {
    let (addr, _server, log) = spawn_server_script(UPN, None, Script::DropCreateChildSa(u32::MAX));
    let (s, _owned) = connect_with(addr, (1, 0));
    let (_, err) = pump(s, 40.0);
    assert_eq!(err, Some(RYKE_ERR_CLOSED));
    let e = last_error();
    assert!(e.contains("rekey failed") && e.contains("no response"), "{e}");
    // 1 + 3 retries, each one exchange of 2 attempts.
    assert_eq!(log.lock().unwrap().dropped_create_child, 8);
    unsafe { ryke_vpn_free(s) };
}

fn connect_flags(addr: String, flags: u32) -> (*mut RykeSession, Owned) {
    let key = PrivatePkcs8KeyDer::from_pem_file(fixture_path("client.pk8.pem")).unwrap();
    let mut owned = params(addr, UPN, Some(key.secret_pkcs8_der().to_vec()), fixture("client.der"), ptr::null_mut());
    owned.params.flags |= flags;
    let mut s: *mut RykeSession = ptr::null_mut();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect_eap_tls(&owned.params, &mut s, &mut info) };
    assert_eq!(rc, RYKE_OK, "connect: {}", last_error());
    (s, owned)
}

/// 前提: RYKE_EAP_MOBIKE で接続し、サーバーが MOBIKE_SUPPORTED で応じる
/// 期待: ryke_vpn_update_address で新しいソケット (別の送信元ポート) に移り、UPDATE_SA_ADDRESSES
///       (NAT 検出・COOKIE2 付き) がサーバーに届いて COOKIE2 が返る。その後も同じ SA のまま通信できる
#[test]
fn mobike_update_address_moves_the_session_to_a_new_socket() {
    let (addr, server, log) = spawn_server_script(UPN, None, Script::Normal);
    let (s, _owned) = connect_flags(addr, RYKE_EAP_MOBIKE);
    assert!(ping(s).is_empty());
    assert_eq!(unsafe { ryke_vpn_update_address(s) }, RYKE_OK, "{}", last_error());
    assert!(ping(s).is_empty(), "tunnel works after the move");
    assert_eq!(unsafe { ryke_vpn_disconnect(s) }, RYKE_OK);
    assert!(server.join().unwrap(), "server saw the IKE SA delete from the new address");
    let l = log.lock().unwrap().clone();
    assert!(l.client_offered_mobike, "{l:?}");
    assert_eq!(l.mobike_updates.len(), 1, "{l:?}");
    // Same CHILD SA (no rekey), the update came from a new source port.
    assert_eq!(l.child_rekeys, 0, "{l:?}");
    assert_ne!(Some(l.mobike_updates[0]), l.first_client, "{l:?}");
}

/// 前提: RYKE_EAP_MOBIKE なしで接続する (既定)
/// 期待: IKE_AUTH に MOBIKE_SUPPORTED を入れない (既存の動作のまま)。ryke_vpn_update_address は
///       RYKE_ERR_IKE で断り、セッションはそのまま使える
#[test]
fn without_the_mobike_flag_nothing_changes_and_update_address_is_refused() {
    let (addr, _server, log) = spawn_server_script(UPN, None, Script::Normal);
    let (s, _owned) = connect_flags(addr, 0);
    assert!(!log.lock().unwrap().client_offered_mobike);
    assert_eq!(unsafe { ryke_vpn_update_address(s) }, RYKE_ERR_IKE);
    assert!(last_error().contains("MOBIKE"), "{}", last_error());
    assert!(ping(s).is_empty());
    assert!(log.lock().unwrap().mobike_updates.is_empty());
    unsafe { ryke_vpn_free(s) };
}

/// 期待: サーバーが IKE SA を DELETE したら、recv が RYKE_ERR_CLOSED を返し、理由に「IKE SA」と経過時間が出る
#[test]
fn server_deleting_the_ike_sa_is_reported_with_its_reason() {
    let (addr, _server, _log) = spawn_server_script(UPN, None, Script::DeleteIkeAfterFirstPing);
    let (s, _owned) = connect_with(addr, (0, 0));
    let req = echo_request();
    assert_eq!(unsafe { ryke_vpn_send(s, req.as_ptr(), req.len()) }, RYKE_OK);
    let (_, err) = pump(s, 3.0);
    assert_eq!(err, Some(RYKE_ERR_CLOSED));
    let e = last_error();
    assert!(e.contains("deleted the IKE SA") && e.contains("no traffic from the server for"), "{e}");
    unsafe { ryke_vpn_free(s) };
}

/// 期待: サーバーが CHILD SA だけを DELETE したら、理由が「CHILD SA」と区別されて出る
#[test]
fn server_deleting_only_the_child_sa_is_reported_as_such() {
    let (addr, _server, _log) = spawn_server_script(UPN, None, Script::DeleteChildAfterFirstPing);
    let (s, _owned) = connect_with(addr, (0, 0));
    let req = echo_request();
    assert_eq!(unsafe { ryke_vpn_send(s, req.as_ptr(), req.len()) }, RYKE_OK);
    let (_, err) = pump(s, 3.0);
    assert_eq!(err, Some(RYKE_ERR_CLOSED));
    let e = last_error();
    assert!(e.contains("deleted the CHILD SA"), "{e}");
    unsafe { ryke_vpn_free(s) };
}
