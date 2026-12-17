//! C ABI over the ryke IKEv2/ESP client (see `include/ryke_vpn.h`, the source of truth).
//!
//! Every exported function is wrapped in `catch_unwind` and reports a panic as
//! `RYKE_ERR_PANIC`. A session is not internally synchronised: callers must
//! serialise access to one `RykeSession`.

#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_char, c_void, CStr};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use der::Decode;
use p256::ecdsa::VerifyingKey;
use ryke::{
    AuthConfig, Client, DriverError, Entropy, ExternalSigner, Identification, IkeError, LocalAuth,
    OsEntropy, PeerAuth, Received, SigningKey, Tunnel,
};
use x509_cert::Certificate;

pub const RYKE_OK: i32 = 0;
pub const RYKE_ERR_ARG: i32 = -1;
pub const RYKE_ERR_IKE: i32 = -2;
pub const RYKE_ERR_SIGNER: i32 = -3;
pub const RYKE_ERR_BUFFER: i32 = -4;
pub const RYKE_ERR_TIMEOUT: i32 = -5;
pub const RYKE_ERR_PANIC: i32 = -6;
pub const RYKE_ERR_CLOSED: i32 = -7;

/// `RykeEapTlsParams::flags`: also offer TLS 1.3 (default: TLS 1.2 only).
pub const RYKE_EAP_TLS13: u32 = 1;
/// `RykeEapTlsParams::flags`: do not force UDP encapsulation (NAT-T) when no NAT
/// is detected. ESP then shares the IKE socket on port 500 (test setups only).
pub const RYKE_EAP_NO_FORCE_NATT: u32 = 2;
/// `RykeEapTlsParams::flags`: offer MOBIKE (RFC 4555), so that
/// [`ryke_vpn_update_address`] can keep the session after a local address change.
pub const RYKE_EAP_MOBIKE: u32 = 4;

pub const RYKE_MAX_DNS: usize = 4;
pub const RYKE_MAX_ROUTES: usize = 16;

/// ESP next header for an inner IPv4 packet.
const NEXT_HEADER_IPV4: u8 = 4;
/// Capacity offered to the signing callback (a P-256 DER signature is <= 72 bytes).
const SIG_CAP: usize = 128;

pub type RykeSignFn = Option<
    unsafe extern "C-unwind" fn(
        ctx: *mut c_void,
        digest: *const u8,
        sig_out: *mut u8,
        sig_cap: usize,
        sig_len: *mut usize,
    ) -> i32,
>;

#[repr(C)]
pub struct RykeConnectParams {
    pub server: *const c_char,
    pub client_id_dns: *const c_char,
    pub client_chain_der: *const u8,
    pub client_chain_len: usize,
    pub ca_der: *const u8,
    pub ca_len: usize,
    pub server_id_dns: *const c_char,
    pub sign: RykeSignFn,
    pub sign_ctx: *mut c_void,
    pub now_unix: u64,
    pub timeout_ms: u32,
}

/// Parameters for [`ryke_vpn_connect_eap_tls`] (IKEv2 with EAP-TLS client auth).
#[repr(C)]
pub struct RykeEapTlsParams {
    /// "host:port" or "ip:port" of the IKE server (port 500).
    pub server: *const c_char,
    /// DNS name the server's IKE and TLS certificates must carry.
    pub server_name: *const c_char,
    /// EAP identity (UPN); the server matches it against the client cert CN/SAN.
    pub eap_identity: *const c_char,
    /// Trusted CA certificate(s), DER (several may be concatenated).
    pub ca_der: *const u8,
    pub ca_len: usize,
    /// Client certificate chain, DER, leaf first (several may be concatenated).
    pub client_chain_der: *const u8,
    pub client_chain_len: usize,
    /// Client private key as PKCS#8 DER (RSA or EC). NULL: use `sign` instead.
    pub client_key_der: *const u8,
    pub client_key_len: usize,
    /// ECDSA P-256 signing callback (e.g. Secure Enclave), used when
    /// `client_key_der` is NULL. Same contract as for `ryke_vpn_connect`.
    pub sign: RykeSignFn,
    pub sign_ctx: *mut c_void,
    /// Current time (Unix seconds) for the server certificate validity check.
    pub now_unix: u64,
    /// Per-attempt response timeout (0: 3000 ms) and attempts per request (0: 4).
    pub timeout_ms: u32,
    pub attempts: u32,
    /// `RYKE_EAP_*` bits.
    pub flags: u32,
    /// Seconds after which the client rekeys the CHILD SA / the IKE SA by itself
    /// (0: the library default, 50 min / 7 h 30 min).
    pub rekey_child_after_s: u32,
    pub rekey_ike_after_s: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct RykeRoute {
    pub start: [u8; 4],
    pub end: [u8; 4],
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct RykeTunnelInfo {
    pub has_ipv4: u8,
    pub ipv4: [u8; 4],
    pub dns_truncated: u8,
    pub routes_truncated: u8,
    pub dns_count: u32,
    pub dns: [[u8; 4]; RYKE_MAX_DNS],
    pub route_count: u32,
    pub routes: [RykeRoute; RYKE_MAX_ROUTES],
}

/// Opaque to C. The real state lives in [`Session`]; a `*mut RykeSession` is a
/// `*mut Session` in disguise.
pub enum RykeSession {}

enum Link {
    /// Certificate-authenticated session (`ryke_vpn_connect`).
    Cert(Tunnel),
    /// EAP-TLS session (`ryke_vpn_connect_eap_tls`).
    Eap { s: ryke::EapTlsSession, entropy: OsEntropy },
}

struct Session {
    link: Link,
    /// Packet that did not fit the caller's buffer, returned first by the next recv.
    pending: Option<Vec<u8>>,
}

// ---------------------------------------------------------------- helpers

fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

fn map_driver_err(e: &DriverError) -> i32 {
    match e {
        DriverError::Io(io) if is_timeout(io) => RYKE_ERR_TIMEOUT,
        _ => RYKE_ERR_IKE,
    }
}

/// Wraps the C signing callback. `failed` records a non-zero return so the
/// resulting error can be told apart from other IKE errors.
struct CallbackSigner {
    f: unsafe extern "C-unwind" fn(*mut c_void, *const u8, *mut u8, usize, *mut usize) -> i32,
    ctx: *mut c_void,
    failed: Arc<AtomicBool>,
}

// The caller guarantees the callback and its context are usable from the thread
// that calls into the session (header: one thread at a time).
unsafe impl Send for CallbackSigner {}
unsafe impl Sync for CallbackSigner {}

impl ExternalSigner for CallbackSigner {
    fn sign_digest_p256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, IkeError> {
        let mut out = [0u8; SIG_CAP];
        let mut len: usize = 0;
        let rc = unsafe { (self.f)(self.ctx, digest.as_ptr(), out.as_mut_ptr(), SIG_CAP, &mut len) };
        if rc != 0 || len == 0 || len > SIG_CAP {
            self.failed.store(true, Ordering::SeqCst);
            return Err(IkeError::Crypto("ryke-ffi: signing callback failed"));
        }
        Ok(out[..len].to_vec())
    }
}

unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        CStr::from_ptr(p).to_str().ok()
    }
}

unsafe fn bytes<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if p.is_null() || len == 0 {
        None
    } else {
        Some(slice::from_raw_parts(p, len))
    }
}

fn fill_info(cfg: &ryke::TunnelConfig, info: &mut RykeTunnelInfo) {
    *info = RykeTunnelInfo::default();
    if let Some(ip) = cfg.assigned_ipv4 {
        info.has_ipv4 = 1;
        info.ipv4 = ip.octets();
    }
    for (i, d) in cfg.dns.iter().take(RYKE_MAX_DNS).enumerate() {
        info.dns[i] = d.octets();
        info.dns_count += 1;
    }
    info.dns_truncated = (cfg.dns.len() > RYKE_MAX_DNS) as u8;
    for (i, (s, e)) in cfg.remote_ts.iter().take(RYKE_MAX_ROUTES).enumerate() {
        info.routes[i] = RykeRoute { start: s.octets(), end: e.octets() };
        info.route_count += 1;
    }
    info.routes_truncated = (cfg.remote_ts.len() > RYKE_MAX_ROUTES) as u8;
}

// ---------------------------------------------------------------- connect

unsafe fn connect_inner(
    params: *const RykeConnectParams,
    out_session: *mut *mut RykeSession,
    out_info: *mut RykeTunnelInfo,
) -> i32 {
    if params.is_null() || out_info.is_null() {
        return RYKE_ERR_ARG;
    }
    let p = &*params;
    let (Some(server), Some(client_id), Some(sign)) =
        (cstr(p.server), cstr(p.client_id_dns), p.sign)
    else {
        return RYKE_ERR_ARG;
    };
    let server_id = if p.server_id_dns.is_null() {
        None
    } else {
        match cstr(p.server_id_dns) {
            Some(s) => Some(s.to_string()),
            None => return RYKE_ERR_ARG,
        }
    };
    let Ok(server_addr) = server.parse::<SocketAddr>() else {
        return RYKE_ERR_ARG;
    };
    let (Some(chain), Some(ca)) = (bytes(p.client_chain_der, p.client_chain_len), bytes(p.ca_der, p.ca_len))
    else {
        return RYKE_ERR_ARG;
    };
    if Certificate::from_der(chain).is_err() || Certificate::from_der(ca).is_err() {
        return RYKE_ERR_ARG;
    }

    let failed = Arc::new(AtomicBool::new(false));
    let signer = CallbackSigner { f: sign, ctx: p.sign_ctx, failed: failed.clone() };
    let cfg = AuthConfig {
        id: Identification::fqdn(client_id),
        local: LocalAuth::Cert {
            key: SigningKey::External(Arc::new(signer)),
            chain: vec![chain.to_vec()],
        },
        peer: PeerAuth::Cert {
            cas: vec![ca.to_vec()],
            expected_dns: server_id,
            now_unix: p.now_unix,
        },
    };

    let result = (|| -> Result<(Tunnel, ryke::TunnelConfig), DriverError> {
        let bind = if server_addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let mut entropy = OsEntropy::new()?;
        let child_spi = entropy.next_u64() as u32;
        let mut client = Client::bind(bind, entropy)?;
        client.set_read_timeout(Some(Duration::from_millis(p.timeout_ms.max(1) as u64)))?;
        let (_sa, _peer, child, tunnel_cfg) = client.connect_with_config(server_addr, &cfg, child_spi)?;
        let tunnel = Tunnel::new(child, client.into_transport(), server_addr);
        Ok((tunnel, tunnel_cfg))
    })();

    match result {
        Ok((tunnel, tcfg)) => {
            fill_info(&tcfg, &mut *out_info);
            let s = Box::new(Session { link: Link::Cert(tunnel), pending: None });
            *out_session = Box::into_raw(s) as *mut RykeSession;
            RYKE_OK
        }
        Err(e) => {
            if failed.load(Ordering::SeqCst) {
                RYKE_ERR_SIGNER
            } else {
                map_driver_err(&e)
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_connect(
    params: *const RykeConnectParams,
    out_session: *mut *mut RykeSession,
    out_info: *mut RykeTunnelInfo,
) -> i32 {
    if !out_session.is_null() {
        *out_session = ptr::null_mut();
    }
    if out_session.is_null() {
        return RYKE_ERR_ARG;
    }
    catch_unwind(AssertUnwindSafe(|| connect_inner(params, out_session, out_info)))
        .unwrap_or(RYKE_ERR_PANIC)
}

// ---------------------------------------------------------------- EAP-TLS connect

/// NAT keepalive interval on an EAP-TLS session (RFC 3948 suggests 20 s).
const KEEPALIVE: Duration = Duration::from_secs(20);

thread_local! {
    static LAST_ERROR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Record `msg` as this thread's last error text and return `rc`.
fn fail(rc: i32, msg: &str) -> i32 {
    LAST_ERROR.with(|e| *e.borrow_mut() = msg.to_string());
    rc
}

/// Copy this thread's last error text (UTF-8, NUL-terminated, truncated to
/// `cap`) into `buf`. Returns the full text length (without NUL). Set by
/// `ryke_vpn_connect_eap_tls` and by failures on EAP-TLS sessions.
#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_last_error(buf: *mut c_char, cap: usize) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        LAST_ERROR.with(|e| {
            let e = e.borrow();
            if !buf.is_null() && cap > 0 {
                let n = e.len().min(cap - 1);
                ptr::copy_nonoverlapping(e.as_ptr(), buf as *mut u8, n);
                *buf.add(n) = 0;
            }
            e.len()
        })
    }))
    .unwrap_or(0)
}

/// Split concatenated DER certificates. `None` if any is malformed.
fn split_der_certs(mut der: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    use der::{Decode as _, Reader as _};
    while !der.is_empty() {
        let mut r = der::SliceReader::new(der).ok()?;
        Certificate::decode(&mut r).ok()?;
        let len = u32::from(r.position()) as usize;
        out.push(der[..len].to_vec());
        der = &der[len..];
    }
    (!out.is_empty()).then_some(out)
}

/// `secs` seconds, or `default` when `secs` is 0.
fn secs_or(secs: u32, default: Duration) -> Duration {
    if secs == 0 {
        default
    } else {
        Duration::from_secs(secs as u64)
    }
}

unsafe fn connect_eap_tls_inner(
    params: *const RykeEapTlsParams,
    out_session: *mut *mut RykeSession,
    out_info: *mut RykeTunnelInfo,
) -> i32 {
    use ryke::ikev2::eap_tls::{client_config, client_config_with_signer};
    use ryke::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use ryke::{aes256_sha256_modp2048_offer, ConnectOptions, EapTlsConfig, TlsVersions};

    if params.is_null() || out_info.is_null() {
        return fail(RYKE_ERR_ARG, "params/out_info is NULL");
    }
    let p = &*params;
    let (Some(server), Some(server_name), Some(identity)) = (cstr(p.server), cstr(p.server_name), cstr(p.eap_identity))
    else {
        return fail(RYKE_ERR_ARG, "server, server_name and eap_identity are required (UTF-8)");
    };
    let Some(server_addr) = server.to_socket_addrs().ok().and_then(|mut a| a.find(|x| x.is_ipv4())) else {
        return fail(RYKE_ERR_ARG, "server must be host:port with an IPv4 address");
    };
    let Some(cas) = bytes(p.ca_der, p.ca_len).and_then(split_der_certs) else {
        return fail(RYKE_ERR_ARG, "ca_der is missing or not DER certificates");
    };
    let Some(chain) = bytes(p.client_chain_der, p.client_chain_len).and_then(split_der_certs) else {
        return fail(RYKE_ERR_ARG, "client_chain_der is missing or not DER certificates");
    };
    let versions = if p.flags & RYKE_EAP_TLS13 != 0 { TlsVersions::Tls12And13 } else { TlsVersions::Tls12 };

    let failed = Arc::new(AtomicBool::new(false));
    let tls = match (bytes(p.client_key_der, p.client_key_len), p.sign) {
        (Some(key), _) => {
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));
            client_config(&cas, chain, key, versions)
        }
        (None, Some(sign)) => {
            let signer = CallbackSigner { f: sign, ctx: p.sign_ctx, failed: failed.clone() };
            client_config_with_signer(&cas, chain, Arc::new(signer), versions)
        }
        (None, None) => return fail(RYKE_ERR_ARG, "give client_key_der or a sign callback"),
    };
    let tls = match tls {
        Ok(t) => t,
        Err(e) => return fail(RYKE_ERR_ARG, &format!("TLS configuration: {e}")),
    };

    let local_ip = match std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect(server_addr)?;
        s.local_addr()
    }) {
        Ok(a) => match a.ip() {
            std::net::IpAddr::V4(v4) => v4,
            _ => std::net::Ipv4Addr::UNSPECIFIED,
        },
        Err(e) => return fail(RYKE_ERR_IKE, &format!("network: {e}")),
    };
    let cfg = EapTlsConfig {
        // IDi = our LAN IPv4 (ID_IPV4_ADDR), as native EAP clients send.
        id: Identification { id_type: 1, data: local_ip.octets().to_vec() },
        eap_identity: identity.as_bytes().to_vec(),
        cas,
        server_name: server_name.to_string(),
        now_unix: p.now_unix,
        tls,
    };
    let opts = ConnectOptions {
        server: server_addr,
        offer: aes256_sha256_modp2048_offer(),
        force_natt: p.flags & RYKE_EAP_NO_FORCE_NATT == 0,
        timeout: Duration::from_millis(if p.timeout_ms == 0 { 3000 } else { p.timeout_ms as u64 }),
        attempts: if p.attempts == 0 { 4 } else { p.attempts },
        rekey_child_after: secs_or(p.rekey_child_after_s, ryke::DEFAULT_REKEY_CHILD_AFTER),
        rekey_ike_after: secs_or(p.rekey_ike_after_s, ryke::DEFAULT_REKEY_IKE_AFTER),
    };
    let mut entropy = match OsEntropy::new() {
        Ok(e) => e,
        Err(e) => return fail(RYKE_ERR_IKE, &format!("entropy: {e}")),
    };
    let features = ryke::ConnectFeatures::default().mobike(p.flags & RYKE_EAP_MOBIKE != 0);
    match ryke::ikev2::eap_tls_client::connect_with_features(&mut entropy, &opts, cfg, &features) {
        Ok(s) => {
            fill_info(&s.tunnel, &mut *out_info);
            let sess = Box::new(Session { link: Link::Eap { s, entropy }, pending: None });
            *out_session = Box::into_raw(sess) as *mut RykeSession;
            fail(RYKE_OK, "")
        }
        Err(e) if failed.load(Ordering::SeqCst) => fail(RYKE_ERR_SIGNER, &e.0),
        Err(e) if e.0.starts_with("no response") => fail(RYKE_ERR_TIMEOUT, &e.0),
        Err(e) => fail(RYKE_ERR_IKE, &e.0),
    }
}

/// Connect with IKEv2 + EAP-TLS (strongSwan `rightauth=eap-tls`). On success the
/// session works with `ryke_vpn_send` / `ryke_vpn_recv` like a certificate one;
/// end it with `ryke_vpn_disconnect`. On failure `ryke_vpn_last_error` says why.
#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_connect_eap_tls(
    params: *const RykeEapTlsParams,
    out_session: *mut *mut RykeSession,
    out_info: *mut RykeTunnelInfo,
) -> i32 {
    if out_session.is_null() {
        return fail(RYKE_ERR_ARG, "out_session is NULL");
    }
    *out_session = ptr::null_mut();
    catch_unwind(AssertUnwindSafe(|| connect_eap_tls_inner(params, out_session, out_info)))
        .unwrap_or_else(|_| fail(RYKE_ERR_PANIC, "panic"))
}

// ---------------------------------------------------------------- data plane

#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_send(s: *mut RykeSession, packet: *const u8, len: usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if s.is_null() {
            return RYKE_ERR_ARG;
        }
        let Some(pkt) = bytes(packet, len) else {
            return RYKE_ERR_ARG;
        };
        let sess = &mut *(s as *mut Session);
        match &mut sess.link {
            Link::Cert(t) => match t.send(pkt, NEXT_HEADER_IPV4) {
                Ok(()) => RYKE_OK,
                Err(e) => map_driver_err(&e),
            },
            Link::Eap { s, .. } => {
                if let Err(e) = s.keepalive(KEEPALIVE) {
                    return fail(RYKE_ERR_IKE, &e.0);
                }
                match s.send(pkt, NEXT_HEADER_IPV4) {
                    Ok(()) => RYKE_OK,
                    Err(e) => fail(RYKE_ERR_IKE, &e.0),
                }
            }
        }
    }))
    .unwrap_or(RYKE_ERR_PANIC)
}

#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_recv(
    s: *mut RykeSession,
    buf: *mut u8,
    cap: usize,
    out_len: *mut usize,
    timeout_ms: u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if s.is_null() || out_len.is_null() || (buf.is_null() && cap > 0) {
            return RYKE_ERR_ARG;
        }
        let sess = &mut *(s as *mut Session);
        let pkt = match sess.pending.take() {
            Some(p) => p,
            None => match &mut sess.link {
                Link::Cert(t) => {
                    if t.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1) as u64))).is_err() {
                        return RYKE_ERR_IKE;
                    }
                    match t.recv() {
                        Ok((p, _nh)) => p,
                        Err(e) => return map_driver_err(&e),
                    }
                }
                Link::Eap { s, entropy } => match eap_recv(s, entropy, timeout_ms) {
                    Ok(p) => p,
                    Err(rc) => return rc,
                },
            },
        };
        *out_len = pkt.len();
        if pkt.len() > cap {
            sess.pending = Some(pkt);
            return RYKE_ERR_BUFFER;
        }
        ptr::copy_nonoverlapping(pkt.as_ptr(), buf, pkt.len());
        RYKE_OK
    }))
    .unwrap_or(RYKE_ERR_PANIC)
}

/// Wait up to `timeout_ms` for an inner packet on an EAP-TLS session, handling
/// IKE housekeeping (DPD replies, NAT keepalives) in between.
fn eap_recv(s: &mut ryke::EapTlsSession, entropy: &mut OsEntropy, timeout_ms: u32) -> Result<Vec<u8>, i32> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1) as u64);
    loop {
        if let Err(e) = s.keepalive(KEEPALIVE) {
            return Err(fail(RYKE_ERR_IKE, &e.0));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(RYKE_ERR_TIMEOUT);
        }
        if s.set_read_timeout(Some(left.min(KEEPALIVE))).is_err() {
            return Err(RYKE_ERR_IKE);
        }
        match s.recv(entropy) {
            Ok(Received::Packet(p, _)) => return Ok(p),
            Ok(Received::Closed(why)) => return Err(fail(RYKE_ERR_CLOSED, &why.to_string())),
            Ok(Received::Control | Received::Timeout) => continue,
            Err(e) => return Err(fail(RYKE_ERR_IKE, &e.0)),
        }
    }
}

/// After the local address changed (EAP-TLS session connected with
/// `RYKE_EAP_MOBIKE` and accepted by the server): move to a new socket and send
/// `UPDATE_SA_ADDRESSES` (RFC 4555). Not usable otherwise (`RYKE_ERR_IKE`). On
/// failure the session should be treated as lost.
#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_update_address(s: *mut RykeSession) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if s.is_null() {
            return RYKE_ERR_ARG;
        }
        let sess = &mut *(s as *mut Session);
        match &mut sess.link {
            Link::Eap { s, entropy } => match s.update_address(entropy) {
                Ok(()) => RYKE_OK,
                Err(e) => fail(RYKE_ERR_IKE, &e.0),
            },
            Link::Cert(_) => fail(RYKE_ERR_ARG, "MOBIKE is only available on EAP-TLS sessions"),
        }
    }))
    .unwrap_or(RYKE_ERR_PANIC)
}

/// End a session: for an EAP-TLS session, send the IKE SA delete to the server
/// (best effort), then free it like [`ryke_vpn_free`]. NULL is a no-op.
#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_disconnect(s: *mut RykeSession) -> i32 {
    if s.is_null() {
        return RYKE_OK;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let sess = Box::from_raw(s as *mut Session);
        match sess.link {
            Link::Eap { s, mut entropy } => match s.close(&mut entropy) {
                Ok(()) => RYKE_OK,
                Err(e) => fail(RYKE_ERR_IKE, &e.0),
            },
            Link::Cert(_) => RYKE_OK,
        }
    }))
    .unwrap_or(RYKE_ERR_PANIC)
}

#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_free(s: *mut RykeSession) {
    if s.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| drop(Box::from_raw(s as *mut Session))));
}

// ---------------------------------------------------------------- rotation / CSR

#[no_mangle]
pub extern "C" fn ryke_vpn_needs_rotation(not_after: u64, now: u64) -> i32 {
    catch_unwind(|| crate::rotation::needs_rotation(not_after, now) as i32).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn ryke_vpn_build_csr(
    sign: RykeSignFn,
    ctx: *mut c_void,
    pub_sec1: *const u8,
    pub_len: usize,
    cn: *const c_char,
    san_dns: *const c_char,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let (Some(sign), Some(cn), Some(san), Some(pubkey)) =
            (sign, cstr(cn), cstr(san_dns), bytes(pub_sec1, pub_len))
        else {
            return RYKE_ERR_ARG;
        };
        if out_len.is_null() || (out.is_null() && cap > 0) {
            return RYKE_ERR_ARG;
        }
        let Ok(vk) = VerifyingKey::from_sec1_bytes(pubkey) else {
            return RYKE_ERR_ARG;
        };
        let failed = Arc::new(AtomicBool::new(false));
        let signer = CallbackSigner { f: sign, ctx, failed: failed.clone() };
        match crate::csr::build_csr(&signer, &vk, cn, san) {
            Ok(der) => {
                *out_len = der.len();
                if der.len() > cap {
                    return RYKE_ERR_BUFFER;
                }
                ptr::copy_nonoverlapping(der.as_ptr(), out, der.len());
                RYKE_OK
            }
            Err(_) if failed.load(Ordering::SeqCst) => RYKE_ERR_SIGNER,
            Err(_) => RYKE_ERR_ARG,
        }
    }))
    .unwrap_or(RYKE_ERR_PANIC)
}

/// Compile-time check: a session can be moved between threads (one at a time).
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<Session>();
};
