//! C ABI over the ryke IKEv2/ESP client (see `include/ryke_vpn.h`, the source of truth).
//!
//! Every exported function is wrapped in `catch_unwind` and reports a panic as
//! `RYKE_ERR_PANIC`. A session is not internally synchronised: callers must
//! serialise access to one `RykeSession`.

#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_char, c_void, CStr};
use std::io;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use der::Decode;
use p256::ecdsa::VerifyingKey;
use ryke::{
    AuthConfig, Client, DriverError, Entropy, ExternalSigner, Identification, IkeError, LocalAuth,
    OsEntropy, PeerAuth, SigningKey, Tunnel,
};
use x509_cert::Certificate;

pub const RYKE_OK: i32 = 0;
pub const RYKE_ERR_ARG: i32 = -1;
pub const RYKE_ERR_IKE: i32 = -2;
pub const RYKE_ERR_SIGNER: i32 = -3;
pub const RYKE_ERR_BUFFER: i32 = -4;
pub const RYKE_ERR_TIMEOUT: i32 = -5;
pub const RYKE_ERR_PANIC: i32 = -6;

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

struct Session {
    tunnel: Tunnel,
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
            let s = Box::new(Session { tunnel, pending: None });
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
        match sess.tunnel.send(pkt, NEXT_HEADER_IPV4) {
            Ok(()) => RYKE_OK,
            Err(e) => map_driver_err(&e),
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
            None => {
                if sess
                    .tunnel
                    .set_read_timeout(Some(Duration::from_millis(timeout_ms.max(1) as u64)))
                    .is_err()
                {
                    return RYKE_ERR_IKE;
                }
                match sess.tunnel.recv() {
                    Ok((p, _nh)) => p,
                    Err(e) => return map_driver_err(&e),
                }
            }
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
