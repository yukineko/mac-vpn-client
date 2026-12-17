//! MOBIKE (RFC 4555) for an established EAP-TLS [`Session`]: after our local
//! address changed, [`Session::update_address`] moves the session to a fresh
//! socket and tells the server with an `UPDATE_SA_ADDRESSES` INFORMATIONAL, so
//! the IKE SA and CHILD SA carry on without a new login.

use std::net::UdpSocket;

use crate::entropy::Entropy;
use crate::ikev2::eap_tls_auth::EapTlsFailure;
use crate::ikev2::eap_tls_client::{io_fail, Session};
use crate::ikev2::informational::{build_informational, inner_payloads};
use crate::ikev2::message::PayloadType;
use crate::ikev2::natt;
use crate::ikev2::payload::{notify_type, Notify};
use crate::ikev2::session_rekey::Abort;

/// COOKIE2 length (RFC 4555 §3.5 allows 8..64 bytes).
const COOKIE2_LEN: usize = 16;

impl Session {
    /// Our local address changed (another network, wake from sleep): move to a
    /// new UDP socket and send `UPDATE_SA_ADDRESSES` from it (RFC 4555 §3.5),
    /// with NAT detection and a COOKIE2 the server must echo (return
    /// routability). The server then sends to our new address.
    ///
    /// Needs [`Session::mobike`]. A rekey request that was waiting to be sent
    /// again goes first, over the new socket. On `Err` the session should be
    /// treated as lost (reconnect).
    pub fn update_address(&mut self, entropy: &mut impl Entropy) -> Result<(), EapTlsFailure> {
        if !self.mobike {
            return Err(EapTlsFailure("MOBIKE is not in use on this session (not offered, or not accepted by the server)".into()));
        }
        let bind = if self.peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        self.socket = UdpSocket::bind(bind).map_err(io_fail)?;
        self.last_keepalive = std::time::Instant::now();

        // One request at a time: a pending rekey request goes first.
        if let Some(why) = self.flush_pending_rekey(entropy) {
            return Err(EapTlsFailure(format!("session ended while moving to the new address: {why}")));
        }

        let sa = self.sa.clone();
        let mut cookie2 = [0u8; COOKIE2_LEN];
        entropy.fill(&mut cookie2);
        // As at connect: a source hash that cannot match, so the server keeps
        // treating us as NAT'd (UDP-encapsulated ESP, which our data plane needs).
        let mut junk = [0u8; 20];
        entropy.fill(&mut junk);
        let inner = [
            Notify::status(notify_type::UPDATE_SA_ADDRESSES, Vec::new()),
            Notify::status(notify_type::NAT_DETECTION_SOURCE_IP, junk.to_vec()),
            natt::destination_ip_notify(sa.spi_i, sa.spi_r, self.peer.ip(), self.peer.port()),
            Notify::status(notify_type::COOKIE2, cookie2.to_vec()),
        ]
        .map(|n| (PayloadType::Notify, n.to_bytes()));
        let mut iv = [0u8; 8];
        entropy.fill(&mut iv);
        let id = self.take_req_id();
        let req = build_informational(&sa, id, false, &inner, &iv)?;
        let resp = match self.exchange(&sa, &req, id, entropy) {
            Ok(r) => r,
            Err(Abort::Closed(why)) => return Err(EapTlsFailure(format!("session ended while moving to the new address: {why}"))),
            Err(Abort::NoResponse(why) | Abort::Failed(why)) => {
                return Err(EapTlsFailure(format!("UPDATE_SA_ADDRESSES: {why}")))
            }
        };
        let mut echoed = false;
        for (t, d) in inner_payloads(resp.first, &resp.inner)? {
            if t != PayloadType::Notify {
                continue;
            }
            let n = Notify::parse(&d)?;
            if n.notify_type < 16384 {
                return Err(EapTlsFailure(format!("server refused UPDATE_SA_ADDRESSES (notify {})", n.notify_type)));
            }
            if n.notify_type == notify_type::COOKIE2 && n.data == cookie2 {
                echoed = true;
            }
        }
        if !echoed {
            return Err(EapTlsFailure("UPDATE_SA_ADDRESSES response did not echo our COOKIE2".into()));
        }
        Ok(())
    }
}
