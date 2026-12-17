//! A blocking EAP-TLS IKEv2 client session over UDP with NAT traversal —
//! `IKE_SA_INIT` on :500, then (NAT-T) everything on :4500, plus a userspace
//! ESP data plane and the INFORMATIONAL housekeeping a long-lived client needs
//! (answering DPD, NAT keepalives, deleting the SA on close), and the
//! client-initiated rekeying of the CHILD SA and the IKE SA
//! (see [`crate::ikev2::session_rekey`]).

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::entropy::Entropy;
use crate::error::IkeError;
use crate::esp::ChildSa;
use crate::ikev2::eap_tls_auth::{EapTlsConfig, EapTlsEvent, EapTlsFailure, EapTlsInitiator};
use crate::ikev2::exchange::{initiator_complete, initiator_request_with_notifies, CompletedSaInit, LocalSecret};
use crate::ikev2::fragment::Reassembler;
use crate::ikev2::ike_auth::TunnelConfig;
use crate::ikev2::informational::{build_informational, inner_payloads};
use crate::ikev2::message::{payloads, ExchangeType, IkeHeader, PayloadType};
use crate::ikev2::natt::{self, unwrap_ike_4500, wrap_ike_4500};
use crate::ikev2::payload::{notify_type, protocol_id, Delete, Notify, SecurityAssociation};
use crate::role::Role;

pub(crate) const NONCE_LEN: usize = 32;
const NATT_PORT: u16 = 4500;

/// When the client rekeys the CHILD SA by itself unless told otherwise.
///
/// The server's CHILD SA lifetime is `lifetime=1h` and it does not rekey on its
/// own (`rekey=no`): it deletes the SA when the lifetime is up. 50 minutes
/// leaves 10 minutes (more than the 4 attempts x 3 s retransmission budget
/// many times over) for the rekey to be retried by the caller's reconnect
/// logic before the old SA disappears.
pub const DEFAULT_REKEY_CHILD_AFTER: Duration = Duration::from_secs(50 * 60);

/// When the client rekeys the IKE SA by itself unless told otherwise.
///
/// The server's IKE SA lifetime is `ikelifetime=8h`, again without server-side
/// rekeying. 7 h 30 min leaves 30 minutes of margin.
pub const DEFAULT_REKEY_IKE_AFTER: Duration = Duration::from_secs(7 * 3600 + 30 * 60);

/// A rekey interval as used: zero means the default (as in the C ABI, where 0
/// selects it), since a zero interval would rekey on every `recv`.
pub(crate) fn rekey_interval(d: Duration, default: Duration) -> Duration {
    if d.is_zero() {
        default
    } else {
        d
    }
}

/// `now + d`, saturating far in the future instead of overflowing (a huge
/// interval effectively disables that rekey).
pub(crate) fn after(d: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(d)
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 24 * 3600)))
        .unwrap_or(now)
}

/// Connection options.
pub struct ConnectOptions {
    /// The server's IKE address (port 500).
    pub server: SocketAddr,
    /// The `IKE_SA_INIT` offer (e.g. [`crate::ikev2::eap_tls_auth::aes256_sha256_modp2048_offer`]).
    pub offer: SecurityAssociation,
    /// Always move to UDP 4500 with UDP-encapsulated ESP (strongSwan's
    /// `forceencaps`): we send a deliberately mismatching NAT source hash, so
    /// the server treats us as NAT'd. Needed for a userspace ESP data plane.
    pub force_natt: bool,
    /// Per-attempt response timeout, and the number of attempts per request.
    pub timeout: Duration,
    pub attempts: u32,
    /// How long after the connection (and after each rekey) the client rekeys
    /// the CHILD SA / the IKE SA by itself, inside [`Session::recv`].
    /// See [`DEFAULT_REKEY_CHILD_AFTER`] / [`DEFAULT_REKEY_IKE_AFTER`].
    /// `Duration::ZERO` selects the default; a very large value never rekeys.
    pub rekey_child_after: Duration,
    pub rekey_ike_after: Duration,
}

/// Why a session ended (carried by [`Received::Closed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The server deleted the IKE SA (and with it every CHILD SA). The server
    /// does not say why: IKE SA lifetime expiry, an inactivity timeout and an
    /// administrative close all look the same, so the session age and the time
    /// since the last datagram from the server are reported to tell them apart.
    PeerDeletedIkeSa { session_age: Duration, idle: Duration },
    /// The server deleted our CHILD SA (the IKE SA is still up, but there is
    /// no tunnel any more): CHILD SA lifetime expiry or an inactivity timeout.
    PeerDeletedChildSa { session_age: Duration, idle: Duration },
    /// The client's own CHILD SA or IKE SA rekey failed.
    RekeyFailed(String),
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloseReason::PeerDeletedIkeSa { session_age, idle } => write!(
                f,
                "server deleted the IKE SA after {}s (no traffic from the server for {}s; the server gives no reason: IKE lifetime expiry, inactivity timeout or administrative close)",
                session_age.as_secs(),
                idle.as_secs()
            ),
            CloseReason::PeerDeletedChildSa { session_age, idle } => write!(
                f,
                "server deleted the CHILD SA after {}s (no traffic from the server for {}s; the server gives no reason: CHILD lifetime expiry or inactivity timeout)",
                session_age.as_secs(),
                idle.as_secs()
            ),
            CloseReason::RekeyFailed(why) => write!(f, "rekey failed: {why}"),
        }
    }
}

/// What a call to [`Session::recv`] produced.
#[derive(Debug)]
pub enum Received {
    /// A decrypted inner IP packet and its ESP Next Header.
    Packet(Vec<u8>, u8),
    /// An IKE message was handled internally (DPD answered, …).
    Control,
    /// The server deleted the IKE SA or the CHILD SA, or a rekey failed: the
    /// session is over.
    Closed(CloseReason),
    /// Nothing arrived within the read timeout.
    Timeout,
}

/// An established EAP-TLS session.
pub struct Session {
    pub sa: CompletedSaInit,
    pub child: ChildSa,
    pub tunnel: TunnelConfig,
    /// Our ESP SPI (inbound) and the server's (outbound).
    pub local_spi: u32,
    pub peer_spi: u32,
    /// The address IKE and ESP now go to (server:4500 when NAT-T is in use).
    pub peer: SocketAddr,
    pub natt: bool,
    /// The server announced N(IKEV2_FRAGMENTATION_SUPPORTED) in `IKE_SA_INIT`.
    pub peer_fragmentation: bool,
    /// MOBIKE (RFC 4555) is in use: offered via [`ConnectFeatures::mobike`] and
    /// accepted by the server. Enables [`Session::update_address`].
    pub mobike: bool,
    /// Collects `SKF` fragments of the server's INFORMATIONAL requests.
    pub(crate) reasm: Reassembler,
    pub(crate) socket: UdpSocket,
    /// Next Message ID for requests *we* initiate.
    pub(crate) next_req_id: u32,
    pub(crate) last_keepalive: Instant,
    /// Retransmission policy for the exchanges the session starts itself.
    pub(crate) timeout: Duration,
    pub(crate) attempts: u32,
    /// Rekey intervals and the next due times.
    pub(crate) rekey_child_after: Duration,
    pub(crate) rekey_ike_after: Duration,
    pub(crate) child_rekey_at: Instant,
    pub(crate) ike_rekey_at: Instant,
    /// Inner packets received while a rekey exchange was waiting for its response.
    pub(crate) pending: VecDeque<(Vec<u8>, u8)>,
    /// CHILD SAs replaced by a rekey whose inbound side still accepts packets
    /// until the given time (the peer may still have some in flight).
    pub(crate) retired: Vec<(ChildSa, Instant)>,
    /// A rekey request that got no response, kept to be sent again unchanged
    /// (same Message ID and bytes) — see [`crate::ikev2::session_rekey`].
    pub(crate) pending_rekey: Option<crate::ikev2::session_rekey::PendingRekey>,
    /// The caller's receive timeout (None: block).
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) connected_at: Instant,
    /// When the server last sent us ESP data or an IKE message other than a DELETE.
    pub(crate) last_inbound: Instant,
}

pub(crate) fn io_fail(e: io::Error) -> EapTlsFailure {
    EapTlsFailure(format!("network: {e}"))
}

/// Send `msg` and wait for the IKE response with Message ID `msg_id`,
/// retransmitting the same bytes on timeout (RFC 7296 §2.1).
///
/// Every datagram that is a response with that Message ID goes to `accept`,
/// which returns `Some` once the response is complete — a response may arrive
/// as several `SKF` fragments, in any order and with duplicates (RFC 7383).
/// Collected fragments are kept across retransmissions, so the server's
/// retransmitted fragment set fills in whatever was lost. A datagram `accept`
/// rejects (bad ICV, …) is dropped; the last such error is reported if the
/// exchange times out.
fn exchange<T>(
    sock: &UdpSocket,
    peer: SocketAddr,
    natt: bool,
    msg: &[u8],
    msg_id: u32,
    opts: &ConnectOptions,
    accept: &mut dyn FnMut(&[u8]) -> Result<Option<T>, IkeError>,
) -> Result<T, EapTlsFailure> {
    let mut last_err: Option<IkeError> = None;
    let wire = if natt { wrap_ike_4500(msg) } else { msg.to_vec() };
    let mut buf = vec![0u8; 65535];
    for _ in 0..opts.attempts.max(1) {
        sock.send_to(&wire, peer).map_err(io_fail)?;
        let deadline = Instant::now() + opts.timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left)).map_err(io_fail)?;
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(x) => x,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
                Err(e) => return Err(io_fail(e)),
            };
            if from.ip() != peer.ip() {
                continue;
            }
            let ike = if natt {
                match unwrap_ike_4500(&buf[..n]) {
                    Some(m) => m,
                    None => continue, // ESP or keepalive
                }
            } else {
                &buf[..n]
            };
            let Ok(h) = IkeHeader::parse(ike) else { continue };
            if h.flags.response && h.message_id == msg_id {
                match accept(ike) {
                    Ok(Some(done)) => return Ok(done),
                    Ok(None) => {}
                    Err(e) => last_err = Some(e),
                }
            }
        }
    }
    let why = last_err.map(|e| format!("; last rejected datagram: {e}")).unwrap_or_default();
    Err(EapTlsFailure(format!("no response from {peer} (message ID {msg_id}){why}")))
}

/// Our source address as the server sees it when nothing is in between — the
/// local address of a socket "connected" to the server.
fn local_ip_towards(server: SocketAddr) -> io::Result<IpAddr> {
    let probe = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    probe.connect(server)?;
    Ok(probe.local_addr()?.ip())
}

/// Optional protocol features for [`connect_with_features`], all off by
/// default. Set them with the builder methods, so that adding one later does
/// not break callers.
#[derive(Debug, Clone, Default)]
pub struct ConnectFeatures {
    mobike: bool,
}

impl ConnectFeatures {
    /// Offer MOBIKE (RFC 4555): if the server accepts it,
    /// [`Session::update_address`] keeps the session across a change of our
    /// local address (Wi-Fi ⇔ cellular, wake from sleep) without a new login.
    pub fn mobike(mut self, on: bool) -> Self {
        self.mobike = on;
        self
    }
}

/// Run `IKE_SA_INIT` + EAP-TLS `IKE_AUTH` and return the established session.
/// `cfg.id` is used as IDi as given. Same as [`connect_with_features`] with no
/// optional feature.
pub fn connect(
    entropy: &mut impl Entropy,
    opts: &ConnectOptions,
    cfg: EapTlsConfig,
) -> Result<Session, EapTlsFailure> {
    connect_with_features(entropy, opts, cfg, &ConnectFeatures::default())
}

/// [`connect`] with optional protocol features.
pub fn connect_with_features(
    entropy: &mut impl Entropy,
    opts: &ConnectOptions,
    cfg: EapTlsConfig,
    features: &ConnectFeatures,
) -> Result<Session, EapTlsFailure> {
    let bind = if opts.server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).map_err(io_fail)?;
    let local_port = sock.local_addr().map_err(io_fail)?.port();
    let local_ip = local_ip_towards(opts.server).map_err(io_fail)?;

    // IKE_SA_INIT with NAT detection.
    let local = LocalSecret::generate(entropy, NONCE_LEN);
    let src_hash = if opts.force_natt {
        let mut junk = [0u8; 20];
        entropy.fill(&mut junk);
        Notify::status(notify_type::NAT_DETECTION_SOURCE_IP, junk.to_vec())
    } else {
        natt::source_ip_notify(local.spi, 0, local_ip, local_port)
    };
    let dst_hash = natt::destination_ip_notify(local.spi, 0, opts.server.ip(), opts.server.port());
    let request = initiator_request_with_notifies(&local, &opts.offer, &[src_hash, dst_hash, fragmentation_supported()]);
    let response = exchange(&sock, opts.server, false, &request, 0, opts, &mut |m| Ok(Some(m.to_vec())))?;
    let (resp_natd, resp_cookie_or_err, peer_fragmentation) = sa_init_notifies(&response);
    if let Some(e) = resp_cookie_or_err {
        return Err(EapTlsFailure(format!("IKE_SA_INIT rejected: notify {e}")));
    }
    let sa = initiator_complete(&local, &request, &response)?;

    // Float to :4500 if either side is behind a NAT (or we force it).
    let natt = match resp_natd {
        Some((src, dst)) => {
            opts.force_natt
                || natt::we_are_behind_nat(&dst, sa.spi_i, sa.spi_r, local_ip, local_port)
                || natt::peer_is_behind_nat(&src, sa.spi_i, sa.spi_r, opts.server.ip(), opts.server.port())
        }
        None => false,
    };
    let peer = if natt { SocketAddr::new(opts.server.ip(), NATT_PORT) } else { opts.server };

    // IKE_AUTH with EAP-TLS.
    let mut spi_bytes = [0u8; 4];
    entropy.fill(&mut spi_bytes);
    let local_spi = u32::from_be_bytes(spi_bytes) | 0x0100_0000; // non-zero, outside 1..255
    let mut init = EapTlsInitiator::new(sa, cfg, local_spi)?;
    if features.mobike {
        init.offer_mobike();
    }
    let mut msg = init.start(entropy)?;
    let mut msg_id = 1u32;
    let mut reasm = Reassembler::new();
    let (peer_spi, tunnel) = loop {
        reasm.reset();
        let resp = exchange(&sock, peer, natt, &msg, msg_id, opts, &mut |m| reasm.feed(m, init.sa().peer_sk()))?;
        match init.handle_decrypted(&resp, entropy)? {
            EapTlsEvent::Reply(next) => {
                msg = next;
                msg_id += 1;
            }
            EapTlsEvent::Established { peer_child_spi, tunnel } => break (peer_child_spi, tunnel),
        }
    };
    let mobike = init.peer_supports_mobike();
    let sa = init.sa().clone();
    let child = if sa.suite.integ_id.is_some() {
        ChildSa::derive_cbc_hmac(&sa.keys.sk_d, &sa.ni, &sa.nr, Role::Initiator, local_spi, peer_spi)
    } else {
        ChildSa::derive(&sa.keys.sk_d, &sa.ni, &sa.nr, Role::Initiator, local_spi, peer_spi)
    };
    Ok(Session {
        sa,
        child,
        tunnel,
        local_spi,
        peer_spi,
        peer,
        natt,
        peer_fragmentation,
        mobike,
        reasm: Reassembler::new(),
        socket: sock,
        next_req_id: msg_id + 1,
        last_keepalive: Instant::now(),
        timeout: opts.timeout,
        attempts: opts.attempts,
        rekey_child_after: rekey_interval(opts.rekey_child_after, DEFAULT_REKEY_CHILD_AFTER),
        rekey_ike_after: rekey_interval(opts.rekey_ike_after, DEFAULT_REKEY_IKE_AFTER),
        child_rekey_at: after(rekey_interval(opts.rekey_child_after, DEFAULT_REKEY_CHILD_AFTER)),
        ike_rekey_at: after(rekey_interval(opts.rekey_ike_after, DEFAULT_REKEY_IKE_AFTER)),
        pending: VecDeque::new(),
        retired: Vec::new(),
        pending_rekey: None,
        read_timeout: None,
        connected_at: Instant::now(),
        last_inbound: Instant::now(),
    })
}

/// N(IKEV2_FRAGMENTATION_SUPPORTED) (RFC 7383 §3): tells the server it may
/// split its encrypted messages into SKF fragments. strongSwan only fragments
/// for a peer that sent this.
fn fragmentation_supported() -> Notify {
    Notify::status(notify_type::IKEV2_FRAGMENTATION_SUPPORTED, Vec::new())
}

/// From an `IKE_SA_INIT` response: the NAT detection hashes (source, dest), the
/// first error notify type if any, and whether the server also announced
/// fragmentation support.
fn sa_init_notifies(response: &[u8]) -> (Option<(Vec<u8>, Vec<u8>)>, Option<u16>, bool) {
    let Ok(h) = IkeHeader::parse(response) else { return (None, None, false) };
    let (mut src, mut dst, mut err, mut frag) = (None, None, None, false);
    for p in payloads(h.next_payload, &response[IkeHeader::LEN..]) {
        let Ok(p) = p else { break };
        if p.payload_type != PayloadType::Notify {
            continue;
        }
        let Ok(n) = Notify::parse(p.data) else { continue };
        match n.notify_type {
            notify_type::NAT_DETECTION_SOURCE_IP => src = Some(n.data),
            notify_type::NAT_DETECTION_DESTINATION_IP => dst = Some(n.data),
            notify_type::IKEV2_FRAGMENTATION_SUPPORTED => frag = true,
            t if t < 16384 => err = err.or(Some(t)),
            _ => {}
        }
    }
    (src.zip(dst), err, frag)
}

impl Session {
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// How long [`Session::recv`] waits for a datagram (None: until one
    /// arrives). It never waits past the next rekey time: rekeying happens
    /// inside `recv`, so a call that is due to rekey returns `Timeout` early
    /// and the next call rekeys.
    pub fn set_read_timeout(&mut self, d: Option<Duration>) -> io::Result<()> {
        self.read_timeout = d;
        Ok(())
    }

    /// Encrypt and send one inner IP packet (`next_header` 4 = IPv4).
    pub fn send(&mut self, inner: &[u8], next_header: u8) -> Result<(), EapTlsFailure> {
        let esp = self.child.outbound.seal(inner, next_header)?;
        self.socket.send_to(&esp, self.peer).map_err(io_fail)?;
        Ok(())
    }

    /// Send a NAT keepalive (a single 0xFF byte on :4500, RFC 3948 §2.3) if
    /// `every` has elapsed since the last one.
    pub fn keepalive(&mut self, every: Duration) -> Result<(), EapTlsFailure> {
        if self.natt && self.last_keepalive.elapsed() >= every {
            self.socket.send_to(&[0xFF], self.peer).map_err(io_fail)?;
            self.last_keepalive = Instant::now();
        }
        Ok(())
    }

    /// Receive one datagram: decrypt ESP, or handle an IKE message (answer the
    /// server's DPD / INFORMATIONAL requests). Times out per the read timeout.
    ///
    /// When the CHILD SA or IKE SA rekey time has come, the rekey runs first,
    /// inside this call. ESP that arrives while a rekey exchange waits for its
    /// response is not lost: it is queued and returned by the following calls.
    pub fn recv(&mut self, entropy: &mut impl Entropy) -> Result<Received, EapTlsFailure> {
        if let Some(why) = self.run_due_rekeys(entropy) {
            return Ok(Received::Closed(why));
        }
        if let Some((inner, nh)) = self.pending.pop_front() {
            return Ok(Received::Packet(inner, nh));
        }
        self.apply_read_timeout()?;
        let mut buf = vec![0u8; 65535];
        let (n, from) = match self.socket.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Ok(Received::Timeout)
            }
            Err(e) => return Err(io_fail(e)),
        };
        if from.ip() != self.peer.ip() {
            return Ok(Received::Control);
        }
        let d = &buf[..n];
        if self.natt {
            if d == [0xFF] {
                return Ok(Received::Control);
            }
            if let Some(ike) = unwrap_ike_4500(d) {
                return self.handle_ike(ike, entropy).or(Ok(Received::Control));
            }
        } else if d.len() >= IkeHeader::LEN && d[..8] == self.sa.spi_i.to_be_bytes() {
            return self.handle_ike(d, entropy).or(Ok(Received::Control));
        }
        // Undecryptable / replayed ESP, or ESP on an unknown SPI, is dropped, not fatal.
        Ok(match self.open_esp(d) {
            Some((inner, nh)) => Received::Packet(inner, nh),
            None => Received::Control,
        })
    }

    /// Decrypt an ESP datagram with the current CHILD SA, or with one a rekey
    /// replaced a moment ago (the peer may still have packets in flight on it).
    pub(crate) fn open_esp(&mut self, d: &[u8]) -> Option<(Vec<u8>, u8)> {
        let spi = u32::from_be_bytes(d.get(..4)?.try_into().ok()?);
        let now = Instant::now();
        self.retired.retain(|(_, until)| *until > now);
        let child = if spi == self.child.inbound.spi() {
            &self.child
        } else {
            &self.retired.iter().find(|(c, _)| c.inbound.spi() == spi)?.0
        };
        let opened = child.inbound.open(d).ok()?;
        self.last_inbound = now;
        Some(opened)
    }

    /// Handle one IKE message from the server (a request under the current IKE SA).
    pub(crate) fn handle_ike(&mut self, msg: &[u8], entropy: &mut impl Entropy) -> Result<Received, EapTlsFailure> {
        let h = IkeHeader::parse(msg)?;
        if h.initiator_spi != self.sa.spi_i || h.flags.response {
            return Ok(Received::Control);
        }
        match h.exchange_type {
            ExchangeType::Informational => self.handle_informational(msg, entropy),
            ExchangeType::CreateChildSa => self.refuse_create_child_sa(&h, entropy),
            _ => Ok(Received::Control),
        }
    }

    /// The server's INFORMATIONAL request: DPD (answer it), or a DELETE (the
    /// reason the session is over, see [`CloseReason`]).
    fn handle_informational(&mut self, msg: &[u8], entropy: &mut impl Entropy) -> Result<Received, EapTlsFailure> {
        let h = IkeHeader::parse(msg)?;
        let Some(dec) = self.reasm.feed(msg, self.sa.peer_sk())? else {
            return Ok(Received::Control); // more fragments to come
        };
        let inner = inner_payloads(dec.first, &dec.inner)?;
        let deletes: Vec<Delete> =
            inner.iter().filter(|(t, _)| *t == PayloadType::Delete).filter_map(|(_, d)| Delete::parse(d).ok()).collect();
        let ike_deleted = deletes.iter().any(|d| d.protocol_id == protocol_id::IKE);
        // The ESP SPIs in a DELETE are the sender's inbound SPIs, i.e. our outbound
        // ones. Our current CHILD SA ends the tunnel; one a rekey replaced does not.
        // The answer names our SPI of each SA that was deleted.
        let (mut child_deleted, mut ours) = (false, Vec::new());
        for spi in deletes.iter().filter(|d| d.protocol_id == protocol_id::ESP).flat_map(|d| d.spis.iter().copied()) {
            if spi == self.peer_spi {
                child_deleted = true;
                ours.push(self.local_spi);
            } else if let Some(i) = self.retired.iter().position(|(c, _)| c.outbound.spi() == spi) {
                ours.push(self.retired.remove(i).0.inbound.spi());
            }
        }
        let answer: Vec<(PayloadType, Vec<u8>)> = if ours.is_empty() || ike_deleted {
            Vec::new()
        } else {
            vec![(PayloadType::Delete, Delete::esp(ours).to_bytes())]
        };
        let mut iv = [0u8; 8];
        entropy.fill(&mut iv);
        let resp = build_informational(&self.sa, h.message_id, true, &answer, &iv)?;
        let wire = if self.natt { wrap_ike_4500(&resp) } else { resp };
        self.socket.send_to(&wire, self.peer).map_err(io_fail)?;
        let (session_age, idle) = (self.connected_at.elapsed(), self.last_inbound.elapsed());
        if ike_deleted {
            return Ok(Received::Closed(CloseReason::PeerDeletedIkeSa { session_age, idle }));
        }
        if child_deleted {
            return Ok(Received::Closed(CloseReason::PeerDeletedChildSa { session_age, idle }));
        }
        self.last_inbound = Instant::now();
        Ok(Received::Control)
    }

    /// Answer a server-initiated `CREATE_CHILD_SA` with N(NO_ADDITIONAL_SAS)
    /// (RFC 7296 §1.3): this client only rekeys on its own initiative.
    fn refuse_create_child_sa(&mut self, h: &IkeHeader, entropy: &mut impl Entropy) -> Result<Received, EapTlsFailure> {
        let mut iv = [0u8; 8];
        entropy.fill(&mut iv);
        let no_sas = Notify { protocol_id: 0, spi: Vec::new(), notify_type: notify_type::NO_ADDITIONAL_SAS, data: Vec::new() };
        let resp = crate::ikev2::initiator_rekey::build_create_child_sa_error(&self.sa, h.message_id, &no_sas, &iv)?;
        let wire = if self.natt { wrap_ike_4500(&resp) } else { resp };
        self.socket.send_to(&wire, self.peer).map_err(io_fail)?;
        Ok(Received::Control)
    }

    /// Delete the IKE SA (best effort; does not wait for the response).
    pub fn close(mut self, entropy: &mut impl Entropy) -> Result<(), EapTlsFailure> {
        let mut iv = [0u8; 8];
        entropy.fill(&mut iv);
        let id = self.next_req_id;
        self.next_req_id += 1;
        let msg = build_informational(&self.sa, id, false, &[(PayloadType::Delete, Delete::ike_sa().to_bytes())], &iv)?;
        let wire = if self.natt { wrap_ike_4500(&msg) } else { msg };
        self.socket.send_to(&wire, self.peer).map_err(io_fail)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 期待: 鍵更新間隔 0 は既定値になる (0 のままだと recv のたびに鍵更新が走る)。0 以外はそのまま
    #[test]
    fn zero_rekey_interval_means_the_default() {
        assert_eq!(rekey_interval(Duration::ZERO, DEFAULT_REKEY_CHILD_AFTER), DEFAULT_REKEY_CHILD_AFTER);
        assert_eq!(rekey_interval(Duration::ZERO, DEFAULT_REKEY_IKE_AFTER), DEFAULT_REKEY_IKE_AFTER);
        let d = Duration::from_secs(20);
        assert_eq!(rekey_interval(d, DEFAULT_REKEY_CHILD_AFTER), d);
    }

    /// 期待: 極端に大きい間隔でも panic せず、ずっと先 (= 実質鍵更新しない) の時刻になる
    #[test]
    fn huge_rekey_interval_does_not_overflow() {
        let far = after(Duration::MAX);
        assert!(far > Instant::now() + Duration::from_secs(365 * 24 * 3600));
        let soon = after(Duration::from_secs(5));
        assert!(soon <= Instant::now() + Duration::from_secs(5));
    }
}
