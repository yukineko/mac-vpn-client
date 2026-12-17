//! Client-initiated rekeying of an established EAP-TLS [`Session`]: when a
//! rekey time has come, [`Session::recv`] runs the `CREATE_CHILD_SA` exchange
//! itself, so callers need no rekey logic of their own.
//!
//! The server does not rekey (`rekey=no`) and deletes its SAs when their
//! lifetime is up, so a long-lived client has to do it before that.
//!
//! CHILD SA rekey: new SA via `CREATE_CHILD_SA`, switch to it, then DELETE the
//! old one. IKE SA rekey: new IKE SA via `CREATE_CHILD_SA`, switch to it (the
//! CHILD SAs are inherited, Message IDs restart at 0), then DELETE the old IKE
//! SA under its own keys. While a rekey waits for a response, the ESP and IKE
//! datagrams that arrive are not dropped (see [`Session::exchange`]).

use std::io;
use std::time::{Duration, Instant};

use crate::entropy::Entropy;
use crate::error::IkeError;
use crate::esp::ChildSa;
use crate::ikev2::eap_tls_auth::EapTlsFailure;
use crate::ikev2::eap_tls_client::{after, io_fail, CloseReason, Received, Session, NONCE_LEN};
use crate::ikev2::exchange::CompletedSaInit;
use crate::ikev2::fragment::{Decrypted, Reassembler};
use crate::ikev2::informational::build_informational;
use crate::ikev2::initiator_rekey::{
    child_rekey_request, finish_ike_rekey, ike_rekey_request, parse_child_rekey_response, pfs_ni,
};
use crate::ikev2::message::{IkeHeader, PayloadType};
use crate::ikev2::natt::{unwrap_ike_4500, wrap_ike_4500};
use crate::ikev2::payload::Delete;
use crate::role::Role;

/// How long the inbound side of a replaced CHILD SA keeps accepting packets
/// after the server has acknowledged its DELETE (reordered or in-flight ESP).
const RETIRED_CHILD_GRACE: Duration = Duration::from_secs(5);

/// How many times a rekey request that got no response is sent again (after
/// the first exchange) before the session is given up.
pub(crate) const MAX_REKEY_RETRIES: u32 = 3;

/// Why a rekey exchange did not complete.
pub(crate) enum Abort {
    /// The server deleted the session while we were waiting.
    Closed(CloseReason),
    /// No (valid) response to any attempt: the request may yet get through.
    NoResponse(String),
    /// The exchange failed (rejected, bad response).
    Failed(String),
}

/// A rekey request that got no response. It is sent again later unchanged —
/// same Message ID, same bytes (RFC 7296 §2.1): the server may have processed
/// it and lost only its answer, in which case it answers the retransmission
/// from its cache, so the secrets that go with the request are kept too.
pub(crate) struct PendingRekey {
    id: u32,
    request: Vec<u8>,
    ni: Vec<u8>,
    dh_private: [u8; 32],
    /// Exchanges sent so far.
    sent: u32,
    kind: PendingKind,
}

enum PendingKind {
    Child { new_local: u32 },
    Ike { new_spi_i: u64 },
}

impl Abort {
    fn text(self) -> Option<String> {
        match self {
            Abort::Closed(_) => None,
            Abort::NoResponse(why) | Abort::Failed(why) => Some(why),
        }
    }
}

impl From<EapTlsFailure> for Abort {
    fn from(e: EapTlsFailure) -> Self {
        Abort::Failed(e.0)
    }
}

impl From<IkeError> for Abort {
    fn from(e: IkeError) -> Self {
        Abort::Failed(e.to_string())
    }
}

impl Session {
    /// Run the CHILD SA / IKE SA rekey whose time has come. `Some` means the
    /// session is over (the reason says why).
    pub(crate) fn run_due_rekeys(&mut self, entropy: &mut impl Entropy) -> Option<CloseReason> {
        // One request at a time (window size 1): while a request waits to be sent
        // again, the other kind of rekey waits too.
        if !self.pending_is(|k| matches!(k, PendingKind::Ike { .. })) && Instant::now() >= self.child_rekey_at {
            let r = self.rekey_child(entropy);
            if let Some(why) = self.settle(r, "CHILD SA", |s, at| s.child_rekey_at = at) {
                return Some(why);
            }
        }
        if !self.pending_is(|k| matches!(k, PendingKind::Child { .. })) && Instant::now() >= self.ike_rekey_at {
            let r = self.rekey_ike(entropy);
            if let Some(why) = self.settle(r, "IKE SA", |s, at| s.ike_rekey_at = at) {
                return Some(why);
            }
        }
        None
    }

    fn pending_is(&self, f: impl Fn(&PendingKind) -> bool) -> bool {
        self.pending_rekey.as_ref().is_some_and(|p| f(&p.kind))
    }

    /// Send a rekey request that waits to be sent again now, instead of at its
    /// scheduled time (e.g. right after moving to a new address). `Some` means
    /// the session is over.
    pub(crate) fn flush_pending_rekey(&mut self, entropy: &mut impl Entropy) -> Option<CloseReason> {
        let now = Instant::now();
        if self.pending_is(|k| matches!(k, PendingKind::Child { .. })) {
            self.child_rekey_at = now;
        } else if self.pending_is(|k| matches!(k, PendingKind::Ike { .. })) {
            self.ike_rekey_at = now;
        } else {
            return None;
        }
        self.run_due_rekeys(entropy)
    }

    /// After a rekey attempt: on no response, schedule the unchanged request to
    /// be sent again (up to [`MAX_REKEY_RETRIES`] times); otherwise the session
    /// is over if the attempt failed.
    fn settle(
        &mut self,
        r: Result<(), Abort>,
        what: &str,
        reschedule: impl FnOnce(&mut Self, Instant),
    ) -> Option<CloseReason> {
        match r {
            Ok(()) => None,
            Err(Abort::NoResponse(why)) => match &self.pending_rekey {
                Some(p) if p.sent <= MAX_REKEY_RETRIES => {
                    // Wait as long as one exchange takes before trying again.
                    let wait = self.timeout * self.attempts.max(1);
                    reschedule(self, after(wait));
                    None
                }
                _ => {
                    let sent = self.pending_rekey.take().map_or(1, |p| p.sent);
                    Some(CloseReason::RekeyFailed(format!("{what}: {why} (request sent {sent} times)")))
                }
            },
            Err(Abort::Closed(r)) => {
                self.pending_rekey = None;
                Some(r)
            }
            Err(a) => {
                self.pending_rekey = None;
                Some(CloseReason::RekeyFailed(format!("{what}: {}", a.text().unwrap_or_default())))
            }
        }
    }

    /// Send the CREATE_CHILD_SA request kept in `pending_rekey` (one exchange).
    /// No response leaves it pending; anything else takes it out.
    fn send_pending(&mut self, entropy: &mut impl Entropy) -> Result<Decrypted, Abort> {
        let sa = self.sa.clone();
        let (id, request) = {
            let p = self.pending_rekey.as_mut().expect("a pending rekey request");
            p.sent += 1;
            (p.id, p.request.clone())
        };
        self.exchange(&sa, &request, id, entropy)
    }

    /// Set the socket's read timeout to the caller's, shortened so that a wait
    /// never runs past the next rekey time.
    pub(crate) fn apply_read_timeout(&self) -> Result<(), EapTlsFailure> {
        let until_rekey = self.child_rekey_at.min(self.ike_rekey_at).saturating_duration_since(Instant::now());
        let wait = self.read_timeout.map_or(until_rekey, |t| t.min(until_rekey));
        // A zero timeout means "no timeout" to the socket; 1 ms is the shortest poll.
        self.socket.set_read_timeout(Some(wait.max(Duration::from_millis(1)))).map_err(io_fail)
    }

    pub(crate) fn take_req_id(&mut self) -> u32 {
        let id = self.next_req_id;
        self.next_req_id += 1;
        id
    }

    /// A random SPI that is non-zero, outside 1..255 and not `not`.
    fn fresh_spi(entropy: &mut impl Entropy, not: u32) -> u32 {
        loop {
            let mut b = [0u8; 4];
            entropy.fill(&mut b);
            let spi = u32::from_be_bytes(b) | 0x0100_0000;
            if spi != not {
                return spi;
            }
        }
    }

    /// Rekey the CHILD SA and delete the old one.
    pub(crate) fn rekey_child(&mut self, entropy: &mut impl Entropy) -> Result<(), Abort> {
        if self.tunnel.child_tsi.is_empty() || self.tunnel.child_tsr.is_empty() {
            return Err(Abort::Failed("IKE_AUTH agreed no traffic selectors to rekey with".into()));
        }
        let sa = self.sa.clone();
        let old_local = self.local_spi;
        let (tsi, tsr) = (self.tunnel.child_tsi.clone(), self.tunnel.child_tsr.clone());
        let mut iv = [0u8; 8];
        if self.pending_rekey.is_none() {
            let new_local = Self::fresh_spi(entropy, self.local_spi);
            let mut ni = vec![0u8; NONCE_LEN];
            entropy.fill(&mut ni);
            let dh_private = entropy.next_array32();
            entropy.fill(&mut iv);
            let id = self.take_req_id();
            let request = child_rekey_request(&sa, id, old_local, new_local, &ni, &dh_private, &tsi, &tsr, &iv)?;
            self.pending_rekey =
                Some(PendingRekey { id, request, ni, dh_private, sent: 0, kind: PendingKind::Child { new_local } });
        }
        let resp = self.send_pending(entropy)?;
        let Some(PendingRekey { ni, dh_private, kind: PendingKind::Child { new_local }, .. }) = self.pending_rekey.take()
        else {
            return Err(Abort::Failed("pending rekey is not a CHILD SA rekey".into()));
        };
        let got = parse_child_rekey_response(&sa, &dh_private, resp.first, &resp.inner, &tsi, &tsr)?;
        let seed_ni = pfs_ni(&got.shared, &ni);

        let new_child = if sa.suite.integ_id.is_some() {
            ChildSa::derive_cbc_hmac(&sa.keys.sk_d, &seed_ni, &got.nr, Role::Initiator, new_local, got.peer_spi)
        } else {
            ChildSa::derive(&sa.keys.sk_d, &seed_ni, &got.nr, Role::Initiator, new_local, got.peer_spi)
        };
        // Switch outbound traffic now; keep accepting the old SA's inbound while we
        // delete it and for a moment afterwards.
        let old_child = std::mem::replace(&mut self.child, new_child);
        self.local_spi = new_local;
        self.peer_spi = got.peer_spi;
        self.retired.push((old_child, after(self.timeout * self.attempts.max(1) + RETIRED_CHILD_GRACE)));
        self.child_rekey_at = after(self.rekey_child_after);

        entropy.fill(&mut iv);
        let del_id = self.take_req_id();
        let del = build_informational(&sa, del_id, false, &[(PayloadType::Delete, Delete::esp(vec![old_local]).to_bytes())], &iv)?;
        match self.exchange(&sa, &del, del_id, entropy) {
            Ok(_) => {}
            Err(Abort::Closed(r)) => return Err(Abort::Closed(r)),
            // The new SA is up; an old one the server never deleted just expires.
            Err(Abort::Failed(_) | Abort::NoResponse(_)) => {}
        }
        if let Some(r) = self.retired.iter_mut().find(|(c, _)| c.inbound.spi() == old_local) {
            r.1 = after(RETIRED_CHILD_GRACE);
        }
        Ok(())
    }

    /// Rekey the IKE SA and delete the old one.
    pub(crate) fn rekey_ike(&mut self, entropy: &mut impl Entropy) -> Result<(), Abort> {
        let old = self.sa.clone();
        let mut iv = [0u8; 8];
        if self.pending_rekey.is_none() {
            let mut new_spi_i = entropy.next_u64();
            if new_spi_i == 0 {
                new_spi_i = 1;
            }
            let dh_private = entropy.next_array32();
            let mut ni = vec![0u8; NONCE_LEN];
            entropy.fill(&mut ni);
            entropy.fill(&mut iv);
            let id = self.take_req_id();
            let request = ike_rekey_request(&old, id, new_spi_i, &dh_private, &ni, &iv)?;
            self.pending_rekey =
                Some(PendingRekey { id, request, ni, dh_private, sent: 0, kind: PendingKind::Ike { new_spi_i } });
        }
        let resp = self.send_pending(entropy)?;
        let Some(PendingRekey { ni, dh_private, kind: PendingKind::Ike { new_spi_i }, .. }) = self.pending_rekey.take()
        else {
            return Err(Abort::Failed("pending rekey is not an IKE SA rekey".into()));
        };
        let new_sa = finish_ike_rekey(&old, new_spi_i, &dh_private, &ni, resp.first, &resp.inner)?;

        // The new IKE SA takes over (its Message IDs start at 0; the CHILD SAs are
        // inherited unchanged); the old one is deleted under its own keys and IDs.
        let old_next_id = self.next_req_id;
        self.sa = new_sa;
        self.next_req_id = 0;
        self.reasm = Reassembler::new();
        self.ike_rekey_at = after(self.rekey_ike_after);

        entropy.fill(&mut iv);
        let del = build_informational(&old, old_next_id, false, &[(PayloadType::Delete, Delete::ike_sa().to_bytes())], &iv)?;
        match self.exchange(&old, &del, old_next_id, entropy) {
            Ok(_) | Err(Abort::Failed(_) | Abort::NoResponse(_)) => Ok(()), // the new IKE SA is up either way
            Err(Abort::Closed(r)) => Err(Abort::Closed(r)),
        }
    }

    /// Send `msg` (Message ID `msg_id`, protected by `exch_sa`) and wait for its
    /// response, retransmitting on timeout.
    ///
    /// Datagrams that arrive meanwhile are not lost: ESP goes through
    /// [`Session::open_esp`] and is queued for `recv`; the server's own IKE
    /// requests (DPD, DELETE) are handled as usual under the current IKE SA.
    /// `exch_sa` differs from the current IKE SA only while the old IKE SA is
    /// being deleted.
    pub(crate) fn exchange(
        &mut self,
        exch_sa: &CompletedSaInit,
        msg: &[u8],
        msg_id: u32,
        entropy: &mut impl Entropy,
    ) -> Result<Decrypted, Abort> {
        let wire = if self.natt { wrap_ike_4500(msg) } else { msg.to_vec() };
        let mut reasm = Reassembler::new();
        let mut buf = vec![0u8; 65535];
        let mut last_err: Option<IkeError> = None;
        let attempts = self.attempts.max(1);
        for _ in 0..attempts {
            self.socket.send_to(&wire, self.peer).map_err(|e| Abort::Failed(io_fail(e).0))?;
            let deadline = Instant::now() + self.timeout;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                self.socket.set_read_timeout(Some(left)).map_err(|e| Abort::Failed(io_fail(e).0))?;
                let (n, from) = match self.socket.recv_from(&mut buf) {
                    Ok(x) => x,
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => break,
                    Err(e) => return Err(Abort::Failed(io_fail(e).0)),
                };
                if from.ip() != self.peer.ip() {
                    continue;
                }
                let d = &buf[..n];
                let ike = if self.natt {
                    if d == [0xFF] {
                        continue;
                    }
                    unwrap_ike_4500(d)
                } else if d.len() >= IkeHeader::LEN
                    && (d[..8] == self.sa.spi_i.to_be_bytes() || d[..8] == exch_sa.spi_i.to_be_bytes())
                {
                    Some(d)
                } else {
                    None
                };
                let Some(ike) = ike else {
                    if let Some(p) = self.open_esp(d) {
                        self.pending.push_back(p);
                    }
                    continue;
                };
                let Ok(h) = IkeHeader::parse(ike) else { continue };
                if h.flags.response {
                    if h.initiator_spi == exch_sa.spi_i && h.message_id == msg_id {
                        match reasm.feed(ike, exch_sa.peer_sk()) {
                            Ok(Some(done)) => return Ok(done),
                            Ok(None) => {}
                            Err(e) => last_err = Some(e),
                        }
                    }
                } else if let Ok(Received::Closed(why)) = self.handle_ike(ike, entropy) {
                    return Err(Abort::Closed(why));
                }
            }
        }
        Err(Abort::NoResponse(match last_err {
            Some(e) => format!("no valid response after {attempts} attempts (last error: {e})"),
            None => format!("no response after {attempts} attempts of {}s", self.timeout.as_secs_f32()),
        }))
    }
}
