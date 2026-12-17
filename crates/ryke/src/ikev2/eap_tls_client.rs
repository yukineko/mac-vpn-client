//! A blocking EAP-TLS IKEv2 client session over UDP with NAT traversal —
//! `IKE_SA_INIT` on :500, then (NAT-T) everything on :4500, plus a userspace
//! ESP data plane and the INFORMATIONAL housekeeping a long-lived client needs
//! (answering DPD, NAT keepalives, deleting the SA on close).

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
use crate::ikev2::payload::{notify_type, Delete, Notify, SecurityAssociation};
use crate::role::Role;

const NONCE_LEN: usize = 32;
const NATT_PORT: u16 = 4500;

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
}

/// What a call to [`Session::recv`] produced.
#[derive(Debug)]
pub enum Received {
    /// A decrypted inner IP packet and its ESP Next Header.
    Packet(Vec<u8>, u8),
    /// An IKE message was handled internally (DPD answered, …).
    Control,
    /// The server deleted the IKE SA (or the CHILD SA): the session is over.
    Closed,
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
    /// Collects `SKF` fragments of the server's INFORMATIONAL requests.
    reasm: Reassembler,
    socket: UdpSocket,
    /// Next Message ID for requests *we* initiate.
    next_req_id: u32,
    last_keepalive: Instant,
}

fn io_fail(e: io::Error) -> EapTlsFailure {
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

/// Run `IKE_SA_INIT` + EAP-TLS `IKE_AUTH` and return the established session.
/// `cfg.id` is used as IDi as given.
pub fn connect(
    entropy: &mut impl Entropy,
    opts: &ConnectOptions,
    cfg: EapTlsConfig,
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
        reasm: Reassembler::new(),
        socket: sock,
        next_req_id: msg_id + 1,
        last_keepalive: Instant::now(),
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

    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(d)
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
    pub fn recv(&mut self, entropy: &mut impl Entropy) -> Result<Received, EapTlsFailure> {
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
            // Without NAT-T, IKE and (in this userspace data plane) ESP share the
            // socket: an IKE message starts with our IKE SPI, ESP with our ESP SPI.
            return self.handle_ike(d, entropy).or(Ok(Received::Control));
        }
        // Undecryptable / replayed ESP is dropped, not fatal.
        match self.child.inbound.open(d) {
            Ok((inner, nh)) => Ok(Received::Packet(inner, nh)),
            Err(_) => Ok(Received::Control),
        }
    }

    fn handle_ike(&mut self, msg: &[u8], entropy: &mut impl Entropy) -> Result<Received, EapTlsFailure> {
        let h = IkeHeader::parse(msg)?;
        if h.initiator_spi != self.sa.spi_i || h.flags.response || h.exchange_type != ExchangeType::Informational {
            return Ok(Received::Control);
        }
        let Some(dec) = self.reasm.feed(msg, self.sa.peer_sk())? else {
            return Ok(Received::Control); // more fragments to come
        };
        let inner = inner_payloads(dec.first, &dec.inner)?;
        let closed = inner.iter().any(|(t, _)| *t == PayloadType::Delete);
        let mut iv = [0u8; 8];
        entropy.fill(&mut iv);
        let resp = build_informational(&self.sa, h.message_id, true, &[], &iv)?;
        let wire = if self.natt { wrap_ike_4500(&resp) } else { resp };
        self.socket.send_to(&wire, self.peer).map_err(io_fail)?;
        Ok(if closed { Received::Closed } else { Received::Control })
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
