//! R2: FFI error handling. Bad arguments, signer failure, SAN mismatch and
//! panics map to status codes without taking the process down; free(NULL),
//! needs_rotation and build_csr behave as specified.

use std::ffi::{c_char, c_void, CString};
use std::net::SocketAddr;
use std::ptr;
use std::sync::mpsc;
use std::time::Duration;

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use ryke::{AuthConfig, Identification, LocalAuth, PeerAuth, SeedEntropy, Server, ServerEvent};
use ryke_eval::ffi::*;
use ryke_eval::pki::{Ca, HOUR, T0};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::request::{CertReq, ExtensionReq};

const NOW: u64 = T0 + HOUR;
const SERVER_DNS: &str = "gw.example";
const CLIENT_DNS: &str = "client.example";
const CN: &str = "device-01.example.test";
const SAN: &str = "device-01.example.test";

fn sentinel() -> *mut RykeSession {
    0x1usize as *mut RykeSession
}

/// Software signer used as the callback. ctx is `*const SigningKey`.
unsafe extern "C-unwind" fn soft_sign(
    ctx: *mut c_void,
    digest: *const u8,
    sig_out: *mut u8,
    sig_cap: usize,
    sig_len: *mut usize,
) -> i32 {
    let key = &*(ctx as *const SigningKey);
    let d: [u8; 32] = std::slice::from_raw_parts(digest, 32).try_into().unwrap();
    let sig: Signature = match key.sign_prehash(&d) {
        Ok(s) => s,
        Err(_) => return 1,
    };
    let der = sig.to_der();
    let b = der.as_bytes();
    if b.len() > sig_cap {
        return 2;
    }
    ptr::copy_nonoverlapping(b.as_ptr(), sig_out, b.len());
    *sig_len = b.len();
    0
}

unsafe extern "C-unwind" fn failing_sign(
    _ctx: *mut c_void,
    _digest: *const u8,
    _sig_out: *mut u8,
    _sig_cap: usize,
    _sig_len: *mut usize,
) -> i32 {
    7
}

unsafe extern "C-unwind" fn panicking_sign(
    _ctx: *mut c_void,
    _digest: *const u8,
    _sig_out: *mut u8,
    _sig_cap: usize,
    _sig_len: *mut usize,
) -> i32 {
    panic!("test signer panics on purpose");
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).expect("valid scalar")
}

/// Owns everything a RykeConnectParams points to.
struct Fixture {
    server: CString,
    client_id: CString,
    server_id: Option<CString>,
    chain: Vec<u8>,
    ca: Vec<u8>,
    key: Box<SigningKey>,
    sign: RykeSignFn,
    now: u64,
}

impl Fixture {
    fn new(ca: &Ca, addr: &str, sign: RykeSignFn) -> Fixture {
        let k = key(0x31);
        let leaf = ca.issue_for_public_key(
            CLIENT_DNS,
            T0 - HOUR,
            T0 + 24 * HOUR,
            &VerifyingKey::from(&k),
        );
        Fixture {
            server: CString::new(addr).unwrap(),
            client_id: CString::new(CLIENT_DNS).unwrap(),
            server_id: Some(CString::new(SERVER_DNS).unwrap()),
            chain: leaf,
            ca: ca.cert_der.clone(),
            key: Box::new(k),
            sign,
            now: NOW,
        }
    }

    fn params(&self) -> RykeConnectParams {
        RykeConnectParams {
            server: self.server.as_ptr(),
            client_id_dns: self.client_id.as_ptr(),
            client_chain_der: self.chain.as_ptr(),
            client_chain_len: self.chain.len(),
            ca_der: self.ca.as_ptr(),
            ca_len: self.ca.len(),
            server_id_dns: self.server_id.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
            sign: self.sign,
            sign_ctx: &*self.key as *const SigningKey as *mut c_void,
            now_unix: NOW.max(self.now),
            timeout_ms: 5000,
        }
    }
}

/// Calls connect with a sentinel in *out_session and asserts the outcome.
fn connect_expect(p: &RykeConnectParams, expect: &[i32]) -> i32 {
    let mut out: *mut RykeSession = sentinel();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect(p, &mut out, &mut info) };
    assert!(expect.contains(&rc), "rc = {rc}, expected one of {expect:?}");
    assert!(out.is_null(), "*out_session must be NULL after failure");
    rc
}

fn server_auth(ca: &Ca) -> AuthConfig {
    let leaf = ca.issue(SERVER_DNS, T0 - HOUR, T0 + 24 * HOUR);
    AuthConfig {
        id: Identification::fqdn(&leaf.dns_name),
        local: LocalAuth::Cert { key: leaf.signing_key(), chain: leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns: None, now_unix: NOW },
    }
}

type Events = (Result<ServerEvent, ryke::DriverError>, Result<ServerEvent, ryke::DriverError>);

/// Starts a Server answering up to two datagrams (SA_INIT, then IKE_AUTH).
fn start_server(ca: &Ca) -> (SocketAddr, mpsc::Receiver<Events>, std::thread::JoinHandle<()>) {
    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x1234), server_auth(ca)).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<Events>();
    let h = std::thread::spawn(move || {
        let e1 = server.handle_one();
        let e2 = server.handle_one();
        let _ = tx.send((e1, e2));
    });
    (addr, rx, h)
}

fn finish_server(rx: mpsc::Receiver<Events>, h: std::thread::JoinHandle<()>) {
    let _ = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    h.join().unwrap();
}

// ---------------------------------------------------------------- ARG cases

#[test]
fn null_params_returns_arg_and_nulls_out_session() {
    let mut out: *mut RykeSession = sentinel();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect(ptr::null(), &mut out, &mut info) };
    assert_eq!(rc, RYKE_ERR_ARG);
    assert!(out.is_null());
}

#[test]
fn null_out_session_returns_arg() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    let p = fx.params();
    let mut info = RykeTunnelInfo::default();
    let rc = unsafe { ryke_vpn_connect(&p, ptr::null_mut(), &mut info) };
    assert_eq!(rc, RYKE_ERR_ARG);
}

#[test]
fn invalid_server_strings_return_arg() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    for bad in ["not-an-address", "999.1.1.1:500", "127.0.0.1", "127.0.0.1:notaport", ""] {
        let mut fx2 = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
        fx2.server = CString::new(bad).unwrap();
        connect_expect(&fx2.params(), &[RYKE_ERR_ARG]);
    }
    // Non-UTF-8 bytes in the server string.
    let raw: [u8; 4] = [0xff, 0xfe, 0xfd, 0];
    let mut p = fx.params();
    p.server = raw.as_ptr() as *const c_char;
    connect_expect(&p, &[RYKE_ERR_ARG]);
    // NULL server pointer.
    let mut p = fx.params();
    p.server = ptr::null();
    connect_expect(&p, &[RYKE_ERR_ARG]);
}

#[test]
fn broken_client_chain_returns_arg() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let mut fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    fx.chain = vec![0x01, 0x02, 0x03, 0x04];
    connect_expect(&fx.params(), &[RYKE_ERR_ARG]);

    // Truncated real certificate.
    let mut fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    fx.chain.truncate(fx.chain.len() / 2);
    connect_expect(&fx.params(), &[RYKE_ERR_ARG]);

    // NULL pointer.
    let fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    let mut p = fx.params();
    p.client_chain_der = ptr::null();
    connect_expect(&p, &[RYKE_ERR_ARG]);
}

#[test]
fn broken_ca_returns_arg() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let mut fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    fx.ca = vec![0xde, 0xad, 0xbe, 0xef, 0x00];
    connect_expect(&fx.params(), &[RYKE_ERR_ARG]);

    let mut fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    fx.ca.truncate(fx.ca.len() / 2);
    connect_expect(&fx.params(), &[RYKE_ERR_ARG]);

    let fx = Fixture::new(&ca, "127.0.0.1:1", Some(soft_sign));
    let mut p = fx.params();
    p.ca_der = ptr::null();
    connect_expect(&p, &[RYKE_ERR_ARG]);
}

// ------------------------------------------------------ SIGNER / IKE / PANIC

#[test]
fn failing_signer_callback_returns_signer_error() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let (addr, rx, h) = start_server(&ca);
    let fx = Fixture::new(&ca, &addr.to_string(), Some(failing_sign));
    connect_expect(&fx.params(), &[RYKE_ERR_SIGNER]);
    finish_server(rx, h);
}

#[test]
fn server_san_mismatch_returns_ike_error() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let (addr, rx, h) = start_server(&ca);
    let mut fx = Fixture::new(&ca, &addr.to_string(), Some(soft_sign));
    fx.server_id = Some(CString::new("other.example").unwrap());
    connect_expect(&fx.params(), &[RYKE_ERR_IKE]);
    finish_server(rx, h);
}

#[test]
fn panicking_signer_in_connect_does_not_abort() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let (addr, rx, h) = start_server(&ca);
    let fx = Fixture::new(&ca, &addr.to_string(), Some(panicking_sign));
    connect_expect(&fx.params(), &[RYKE_ERR_PANIC, RYKE_ERR_SIGNER]);
    finish_server(rx, h);
}

// ------------------------------------------------------------- free / rotate

#[test]
fn free_null_is_a_noop() {
    unsafe { ryke_vpn_free(ptr::null_mut()) };
}

#[test]
fn needs_rotation_boundary() {
    let not_after = T0 + 4 * HOUR;
    assert_eq!(ryke_vpn_needs_rotation(not_after, T0 + 3 * HOUR + 29 * 60), 0);
    assert_eq!(ryke_vpn_needs_rotation(not_after, T0 + 3 * HOUR + 30 * 60), 1);
    assert_eq!(ryke_vpn_needs_rotation(not_after, T0 + 3 * HOUR + 29 * 60 + 59), 0);
    assert_eq!(ryke_vpn_needs_rotation(not_after, T0 + 3 * HOUR + 30 * 60 + 1), 1);
    assert_eq!(ryke_vpn_needs_rotation(not_after, T0), 0);
    assert_eq!(ryke_vpn_needs_rotation(not_after, not_after + 1), 1);
}

// ----------------------------------------------------------------- build_csr

fn sec1(vk: &VerifyingKey) -> Vec<u8> {
    vk.to_encoded_point(false).as_bytes().to_vec()
}

/// Parses `der_bytes` as a CertReq and checks CN, SAN, SPKI and signature,
/// independently of any ryke_eval helper.
fn check_csr(der_bytes: &[u8], vk: &VerifyingKey) {
    let csr = CertReq::from_der(der_bytes).expect("CSR DER parses as CertReq");
    assert_eq!(csr.algorithm.oid.to_string(), "1.2.840.10045.4.3.2");

    let cn_oid: ObjectIdentifier = "2.5.4.3".parse().unwrap();
    let mut cns = Vec::new();
    for rdn in csr.info.subject.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == cn_oid {
                cns.push(String::from_utf8(atv.value.value().to_vec()).expect("CN is utf8"));
            }
        }
    }
    assert_eq!(cns, vec![CN.to_string()]);

    let ext_req_oid: ObjectIdentifier = "1.2.840.113549.1.9.14".parse().unwrap();
    let mut dns = Vec::new();
    let mut found = false;
    for attr in csr.info.attributes.iter() {
        if attr.oid != ext_req_oid {
            continue;
        }
        found = true;
        for val in attr.values.iter() {
            let req: ExtensionReq = val.decode_as().expect("ExtensionReq decodes");
            for ext in req.0.iter() {
                if ext.extn_id.to_string() == "2.5.29.17" {
                    let san = SubjectAltName::from_der(ext.extn_value.as_bytes()).expect("SAN decodes");
                    for gn in san.0.iter() {
                        if let GeneralName::DnsName(n) = gn {
                            dns.push(n.to_string());
                        }
                    }
                }
            }
        }
    }
    assert!(found, "extensionRequest attribute present");
    assert_eq!(dns, vec![SAN.to_string()]);

    let spki_vk = VerifyingKey::from_sec1_bytes(csr.info.public_key.subject_public_key.raw_bytes())
        .expect("SPKI holds a P-256 point");
    assert_eq!(&spki_vk, vk);

    let info_der = csr.info.to_der().expect("info encodes");
    let sig = Signature::from_der(csr.signature.raw_bytes()).expect("signature is X9.62 DER");
    spki_vk.verify(&info_der, &sig).expect("CSR signature verifies");

    let mut bad = info_der.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(spki_vk.verify(&bad, &sig).is_err());
}

#[test]
fn build_csr_small_cap_reports_required_length_then_succeeds() {
    let k = key(0x07);
    let vk = *k.verifying_key();
    let pubkey = sec1(&vk);
    let cn = CString::new(CN).unwrap();
    let san = CString::new(SAN).unwrap();
    let ctx = &k as *const SigningKey as *mut c_void;

    // cap = 0 (with a valid out pointer)
    let mut scratch = [0u8; 4];
    let mut need: usize = 0;
    let rc = unsafe {
        ryke_vpn_build_csr(
            Some(soft_sign),
            ctx,
            pubkey.as_ptr(),
            pubkey.len(),
            cn.as_ptr(),
            san.as_ptr(),
            scratch.as_mut_ptr(),
            0,
            &mut need,
        )
    };
    assert_eq!(rc, RYKE_ERR_BUFFER);
    assert!(need > 0);

    // cap = need - 1
    let mut buf = vec![0u8; need];
    let mut need2: usize = 0;
    let rc = unsafe {
        ryke_vpn_build_csr(
            Some(soft_sign),
            ctx,
            pubkey.as_ptr(),
            pubkey.len(),
            cn.as_ptr(),
            san.as_ptr(),
            buf.as_mut_ptr(),
            need - 1,
            &mut need2,
        )
    };
    assert_eq!(rc, RYKE_ERR_BUFFER);
    assert_eq!(need2, need);

    // cap = need
    let mut len: usize = 0;
    let rc = unsafe {
        ryke_vpn_build_csr(
            Some(soft_sign),
            ctx,
            pubkey.as_ptr(),
            pubkey.len(),
            cn.as_ptr(),
            san.as_ptr(),
            buf.as_mut_ptr(),
            need,
            &mut len,
        )
    };
    assert_eq!(rc, RYKE_OK);
    assert_eq!(len, need);
    check_csr(&buf[..len], &vk);

    // Larger cap: out_len is the actual length.
    let mut big = vec![0u8; need + 100];
    let mut len2: usize = 0;
    let rc = unsafe {
        ryke_vpn_build_csr(
            Some(soft_sign),
            ctx,
            pubkey.as_ptr(),
            pubkey.len(),
            cn.as_ptr(),
            san.as_ptr(),
            big.as_mut_ptr(),
            big.len(),
            &mut len2,
        )
    };
    assert_eq!(rc, RYKE_OK);
    check_csr(&big[..len2], &vk);
}

#[test]
fn build_csr_with_failing_signer_returns_signer_error() {
    let k = key(0x08);
    let pubkey = sec1(k.verifying_key());
    let cn = CString::new(CN).unwrap();
    let san = CString::new(SAN).unwrap();
    let mut buf = vec![0u8; 1024];
    let mut len: usize = 0;
    let rc = unsafe {
        ryke_vpn_build_csr(
            Some(failing_sign),
            ptr::null_mut(),
            pubkey.as_ptr(),
            pubkey.len(),
            cn.as_ptr(),
            san.as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    assert_eq!(rc, RYKE_ERR_SIGNER);
}

#[test]
fn panicking_signer_in_build_csr_does_not_abort() {
    let k = key(0x09);
    let pubkey = sec1(k.verifying_key());
    let cn = CString::new(CN).unwrap();
    let san = CString::new(SAN).unwrap();
    let mut buf = vec![0u8; 1024];
    let mut len: usize = 0;
    let rc = unsafe {
        ryke_vpn_build_csr(
            Some(panicking_sign),
            ptr::null_mut(),
            pubkey.as_ptr(),
            pubkey.len(),
            cn.as_ptr(),
            san.as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    assert!(rc == RYKE_ERR_PANIC || rc == RYKE_ERR_SIGNER, "rc = {rc}");
    // Reaching this assert proves the process survived.
    assert_ne!(rc, RYKE_OK);
}
