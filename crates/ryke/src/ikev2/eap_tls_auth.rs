//! `IKE_AUTH` with EAP-TLS client authentication (RFC 7296 §2.16 + RFC 5216) —
//! the initiator (client) role, profiled for a strongSwan responder configured
//! as `leftauth=pubkey` / `rightauth=eap-tls` / `eap_identity=%identity`.
//!
//! ```text
//! I → SK{ IDi, SAi2, TSi, TSr, CP(CFG_REQUEST) }        (no AUTH: "I'll use EAP")
//! R → SK{ IDr, CERT, AUTH(signature), EAP-Req/Identity }
//! I → SK{ EAP-Resp/Identity(UPN) }
//! R → SK{ EAP-Req/TLS Start }
//!     … EAP-TLS handshake (fragmented, ACKed) …
//! R → SK{ EAP-Success }
//! I → SK{ AUTH(MSK) }
//! R → SK{ AUTH(MSK), CP(CFG_REPLY), SAr2, TSi, TSr }     (CHILD SA established)
//! ```
//!
//! The server is authenticated twice: by its IKE signature (cert chain to the
//! trusted CA, dNSName match) *before* any EAP data is sent, and again inside
//! TLS. The final AUTH payloads bind the IKE SA to the EAP-TLS MSK.

use std::net::Ipv4Addr;
use std::sync::Arc;

use rustls::ClientConfig;

use crate::entropy::Entropy;
use crate::error::IkeError;
use crate::ikev2::auth::{initiator_signed_octets, psk_auth, responder_signed_octets};
use crate::ikev2::eap::{code, eap_type, EapPacket};
use crate::ikev2::eap_tls::{EapTlsPeer, EAP_TYPE_TLS};
use crate::ikev2::exchange::CompletedSaInit;
use crate::ikev2::ike_auth::{esp_offer, esp_spi_from_sa, TunnelConfig};
use crate::ikev2::message::{encode_payload_chain, first_payload_type, payloads, ExchangeType, Flags, IkeHeader, PayloadType};
use crate::ikev2::payload::{
    auth_method, config_attr, protocol_id, transform_id, transform_type, Authentication, CertRequest, Certificate,
    ConfigAttr, Configuration, Identification, Notify, Proposal, SecurityAssociation, TrafficSelector, TrafficSelectors,
    Transform,
};
use crate::ikev2::fragment::Decrypted;
use crate::ikev2::sk::{build_encrypted, open_encrypted};

/// Everything the EAP-TLS initiator needs besides the completed `IKE_SA_INIT`.
pub struct EapTlsConfig {
    /// Our IKE identity (IDi). strongSwan's `rightid=%any` accepts anything; a
    /// Windows client sends its LAN IPv4 address.
    pub id: Identification,
    /// The EAP identity (the UPN). strongSwan checks it against the client
    /// certificate's CN / SAN.
    pub eap_identity: Vec<u8>,
    /// Trusted CA certificates (DER) for the server's IKE certificate.
    pub cas: Vec<Vec<u8>>,
    /// The server's dNSName: must be in its IKE and TLS certificates' SAN.
    pub server_name: String,
    /// Current time (Unix seconds) for the IKE certificate validity check.
    pub now_unix: u64,
    /// TLS configuration (trust anchors + our client cert/key), see
    /// [`crate::ikev2::eap_tls::client_config`].
    pub tls: Arc<ClientConfig>,
}

/// The ESP proposal matching the IKE suite: AES-CBC-256 + HMAC-SHA2-256-128
/// when the IKE SA uses CBC (strongSwan `esp=aes256-sha256`), else AES-GCM.
pub fn esp_offer_for(sa: &CompletedSaInit, spi: u32) -> SecurityAssociation {
    if sa.suite.integ_id.is_some() {
        esp_offer_cbc(spi)
    } else {
        esp_offer(spi)
    }
}

/// ESP proposal: AES-CBC-256, HMAC-SHA2-256-128, no ESN.
pub fn esp_offer_cbc(spi: u32) -> SecurityAssociation {
    SecurityAssociation {
        proposals: vec![Proposal {
            num: 1,
            protocol_id: protocol_id::ESP,
            spi: spi.to_be_bytes().to_vec(),
            transforms: vec![
                Transform { transform_type: transform_type::ENCR, transform_id: transform_id::AES_CBC, key_length: Some(256) },
                Transform { transform_type: transform_type::INTEG, transform_id: transform_id::AUTH_HMAC_SHA2_256_128, key_length: None },
                Transform { transform_type: transform_type::ESN, transform_id: transform_id::ESN_NONE, key_length: None },
            ],
        }],
    }
}

/// Outcome of feeding one responder message to [`EapTlsInitiator::handle`].
#[derive(Debug)]
pub enum EapTlsEvent {
    /// Send this message and wait for the next response.
    Reply(Vec<u8>),
    /// The IKE SA and CHILD SA are up.
    Established { peer_child_spi: u32, tunnel: TunnelConfig },
}

/// Why the exchange failed (kept as text so callers can log it as-is).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapTlsFailure(pub String);

impl std::fmt::Display for EapTlsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for EapTlsFailure {}

impl From<IkeError> for EapTlsFailure {
    fn from(e: IkeError) -> Self {
        EapTlsFailure(format!("{e}"))
    }
}

fn fail<T>(msg: impl Into<String>) -> Result<T, EapTlsFailure> {
    Err(EapTlsFailure(msg.into()))
}

type Payloads = Vec<(PayloadType, Vec<u8>)>;

fn find(ps: &Payloads, want: PayloadType) -> Option<&[u8]> {
    ps.iter().find(|(t, _)| *t == want).map(|(_, d)| d.as_slice())
}

fn full_tunnel_ts() -> Vec<u8> {
    TrafficSelectors { selectors: vec![TrafficSelector::ipv4_any()] }.to_bytes()
}

/// Human name of an IKEv2 error notify, for diagnostics.
pub(crate) fn notify_name(t: u16) -> &'static str {
    match t {
        1 => "UNSUPPORTED_CRITICAL_PAYLOAD",
        4 => "INVALID_IKE_SPI",
        7 => "INVALID_SYNTAX",
        9 => "INVALID_MESSAGE_ID",
        14 => "NO_PROPOSAL_CHOSEN",
        17 => "INVALID_KE_PAYLOAD",
        24 => "AUTHENTICATION_FAILED",
        34 => "SINGLE_PAIR_REQUIRED",
        35 => "NO_ADDITIONAL_SAS",
        43 => "TEMPORARY_FAILURE",
        44 => "CHILD_SA_NOT_FOUND",
        36 => "INTERNAL_ADDRESS_FAILURE",
        37 => "FAILED_CP_REQUIRED",
        38 => "TS_UNACCEPTABLE",
        _ => "error notify",
    }
}

/// The EAP-TLS initiator state machine.
pub struct EapTlsInitiator {
    sa: CompletedSaInit,
    cfg: EapTlsConfig,
    child_spi: u32,
    idi: Vec<u8>,
    idr: Option<Vec<u8>>,
    tls: EapTlsPeer,
    msk: Option<[u8; 64]>,
    /// Offer MOBIKE (RFC 4555) in the first `IKE_AUTH` request.
    offer_mobike: bool,
    /// The server answered with N(MOBIKE_SUPPORTED).
    peer_mobike: bool,
}

impl EapTlsInitiator {
    pub fn new(sa: CompletedSaInit, cfg: EapTlsConfig, child_spi: u32) -> Result<Self, EapTlsFailure> {
        let tls = EapTlsPeer::new(cfg.tls.clone(), &cfg.server_name)?;
        let idi = cfg.id.to_bytes();
        Ok(EapTlsInitiator {
            sa,
            cfg,
            child_spi,
            idi,
            idr: None,
            tls,
            msk: None,
            offer_mobike: false,
            peer_mobike: false,
        })
    }

    /// Offer MOBIKE: [`Self::start`] then carries N(MOBIKE_SUPPORTED).
    pub fn offer_mobike(&mut self) {
        self.offer_mobike = true;
    }

    /// Whether the server answered our MOBIKE offer with N(MOBIKE_SUPPORTED).
    pub fn peer_supports_mobike(&self) -> bool {
        self.offer_mobike && self.peer_mobike
    }

    pub fn sa(&self) -> &CompletedSaInit {
        &self.sa
    }

    /// The negotiated EAP-TLS TLS version, once the handshake has begun.
    pub fn tls_version(&self) -> Option<rustls::ProtocolVersion> {
        self.tls.tls_version()
    }

    fn header(&self, msg_id: u32) -> IkeHeader {
        IkeHeader {
            initiator_spi: self.sa.spi_i,
            responder_spi: self.sa.spi_r,
            next_payload: PayloadType::NoNext,
            major_version: 2,
            minor_version: 0,
            exchange_type: ExchangeType::IkeAuth,
            flags: Flags { initiator: true, version: false, response: false },
            message_id: msg_id,
            length: 0,
        }
    }

    fn seal(&self, msg_id: u32, inner: &Payloads, entropy: &mut impl Entropy) -> Result<Vec<u8>, EapTlsFailure> {
        let mut iv = [0u8; 8];
        entropy.fill(&mut iv);
        Ok(build_encrypted(self.header(msg_id), first_payload_type(inner), &encode_payload_chain(inner), self.sa.our_sk(), &iv)?)
    }

    /// First message (Message ID 1): `SK{ IDi, SAi2, TSi, TSr, CP, CERTREQ }`.
    pub fn start(&self, entropy: &mut impl Entropy) -> Result<Vec<u8>, EapTlsFailure> {
        let cp = Configuration {
            cfg_type: crate::ikev2::payload::cfg_type::REQUEST,
            attrs: vec![
                ConfigAttr { attr_type: config_attr::INTERNAL_IP4_ADDRESS, value: Vec::new() },
                ConfigAttr { attr_type: config_attr::INTERNAL_IP4_DNS, value: Vec::new() },
            ],
        };
        let hashes = self.cfg.cas.iter().filter_map(|ca| crate::ikev2::sign::ca_key_hash(ca).ok()).collect();
        let mut inner: Payloads = vec![
            (PayloadType::IdInitiator, self.idi.clone()),
            (PayloadType::CertRequest, CertRequest::x509(hashes).to_bytes()),
            (PayloadType::Configuration, cp.to_bytes()),
            (PayloadType::SecurityAssociation, esp_offer_for(&self.sa, self.child_spi).to_bytes()),
            (PayloadType::TrafficSelectorInitiator, full_tunnel_ts()),
            (PayloadType::TrafficSelectorResponder, full_tunnel_ts()),
        ];
        if self.offer_mobike {
            inner.push((PayloadType::Notify, crate::ikev2::mobike::mobike_supported().to_bytes()));
        }
        self.seal(1, &inner, entropy)
    }

    /// Verify the responder's signature AUTH (its first response).
    fn verify_server(&self, ps: &Payloads, idr: &[u8]) -> Result<(), EapTlsFailure> {
        let auth = Authentication::parse(find(ps, PayloadType::Authentication).unwrap_or(&[]))?;
        if auth.method != auth_method::DIGITAL_SIGNATURE {
            return fail(format!("server AUTH method {} unsupported (need 14, RFC 7427)", auth.method));
        }
        let certs: Vec<Vec<u8>> = ps
            .iter()
            .filter(|(t, _)| *t == PayloadType::Certificate)
            .filter_map(|(_, d)| Certificate::parse(d).ok().map(|c| c.data))
            .collect();
        let Some(leaf) = certs.first() else { return fail("server sent no CERT") };
        let octets = responder_signed_octets(&self.sa.resp_message, &self.sa.ni, &self.sa.keys.sk_pr, idr);
        crate::ikev2::sign::verify_cert_auth_detailed(
            leaf,
            &certs[1..],
            &self.cfg.cas,
            Some(&self.cfg.server_name),
            self.cfg.now_unix,
            &auth.data,
            &octets,
        )
        .map_err(|e| EapTlsFailure(format!("server IKE certificate/AUTH rejected: {e}")))
    }

    /// Feed one responder `IKE_AUTH` message.
    pub fn handle(&mut self, message: &[u8], entropy: &mut impl Entropy) -> Result<EapTlsEvent, EapTlsFailure> {
        let hdr = IkeHeader::parse(message)?;
        if !hdr.flags.response || hdr.exchange_type != ExchangeType::IkeAuth {
            return fail("unexpected message (not an IKE_AUTH response)");
        }
        let (first, inner) = open_encrypted(message, self.sa.peer_sk())?;
        self.handle_decrypted(&Decrypted { header: hdr, first, inner }, entropy)
    }

    /// Feed one responder `IKE_AUTH` message that has already been decrypted —
    /// e.g. reassembled from `SKF` fragments by [`crate::ikev2::fragment::Reassembler`].
    pub fn handle_decrypted(&mut self, msg: &Decrypted, entropy: &mut impl Entropy) -> Result<EapTlsEvent, EapTlsFailure> {
        let hdr = msg.header;
        if !hdr.flags.response || hdr.exchange_type != ExchangeType::IkeAuth {
            return fail("unexpected message (not an IKE_AUTH response)");
        }
        let (first, inner) = (msg.first, &msg.inner);
        let mut ps: Payloads = Vec::new();
        for p in payloads(first, inner) {
            let p = p?;
            ps.push((p.payload_type, p.data.to_vec()));
        }
        for (t, d) in &ps {
            if *t == PayloadType::Notify {
                if let Ok(n) = Notify::parse(d) {
                    if n.notify_type < 16384 {
                        return fail(format!("server returned {} ({})", notify_name(n.notify_type), n.notify_type));
                    }
                    if n.notify_type == crate::ikev2::payload::notify_type::MOBIKE_SUPPORTED {
                        self.peer_mobike = true;
                    }
                }
            }
        }
        let next_id = hdr.message_id + 1;

        // The first response authenticates the server; nothing EAP is answered
        // before that succeeds.
        if self.idr.is_none() {
            let Some(idr) = find(&ps, PayloadType::IdResponder).map(<[u8]>::to_vec) else {
                return fail("first IKE_AUTH response has no IDr");
            };
            if find(&ps, PayloadType::Authentication).is_none() {
                return fail("first IKE_AUTH response has no AUTH");
            }
            self.verify_server(&ps, &idr)?;
            self.idr = Some(idr);
        }

        if let Some(eap_bytes) = find(&ps, PayloadType::Eap) {
            let pkt = EapPacket::parse(eap_bytes)?;
            match pkt.code {
                code::REQUEST => {
                    let data = match pkt.eap_type() {
                        Some(eap_type::IDENTITY) => {
                            let mut d = vec![eap_type::IDENTITY];
                            d.extend_from_slice(&self.cfg.eap_identity);
                            d
                        }
                        Some(EAP_TYPE_TLS) => self.tls.handle_request(&pkt.data)?,
                        // Any other method: Legacy Nak asking for EAP-TLS.
                        Some(_) => vec![eap_type::NAK, EAP_TYPE_TLS],
                        None => return fail("empty EAP request"),
                    };
                    let resp = EapPacket { code: code::RESPONSE, identifier: pkt.identifier, data };
                    return Ok(EapTlsEvent::Reply(self.seal(next_id, &vec![(PayloadType::Eap, resp.to_bytes())], entropy)?));
                }
                code::SUCCESS => {
                    if !self.tls.is_complete() {
                        return fail("EAP-Success before the TLS handshake completed");
                    }
                    let msk = self.tls.msk()?;
                    self.msk = Some(msk);
                    let octets = initiator_signed_octets(&self.sa.init_message, &self.sa.nr, &self.sa.keys.sk_pi, &self.idi);
                    let auth = Authentication { method: auth_method::SHARED_KEY, data: psk_auth(&msk, &octets) };
                    return Ok(EapTlsEvent::Reply(self.seal(next_id, &vec![(PayloadType::Authentication, auth.to_bytes())], entropy)?));
                }
                code::FAILURE => return fail("server sent EAP-Failure (client certificate or EAP identity rejected)"),
                c => return fail(format!("unexpected EAP code {c}")),
            }
        }

        // No EAP: the final response. Key-confirm the MSK-keyed AUTH.
        let Some(msk) = self.msk else { return fail("IKE_AUTH response without EAP before EAP-Success") };
        let Some(auth_bytes) = find(&ps, PayloadType::Authentication) else {
            return fail("final IKE_AUTH response has no AUTH");
        };
        let got = Authentication::parse(auth_bytes)?;
        let idr = self.idr.as_deref().unwrap_or(&[]);
        let expect = psk_auth(&msk, &responder_signed_octets(&self.sa.resp_message, &self.sa.ni, &self.sa.keys.sk_pr, idr));
        let ok = got.method == auth_method::SHARED_KEY
            && got.data.len() == expect.len()
            && got.data.iter().zip(&expect).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
        if !ok {
            return fail("server's MSK AUTH did not verify");
        }
        let Some(sa2) = find(&ps, PayloadType::SecurityAssociation) else {
            return fail("final IKE_AUTH response has no SAr2 (no CHILD SA)");
        };
        let Some(peer_child_spi) = esp_spi_from_sa(sa2) else { return fail("SAr2 has no 4-byte ESP SPI") };
        let chosen = SecurityAssociation::parse(sa2)?;
        let want_cbc = self.sa.suite.integ_id.is_some();
        let encr = chosen
            .proposals
            .first()
            .and_then(|p| p.transforms.iter().find(|t| t.transform_type == transform_type::ENCR))
            .map(|t| t.transform_id);
        let expected = if want_cbc { transform_id::AES_CBC } else { transform_id::AES_GCM_16 };
        if encr != Some(expected) {
            return fail(format!("server chose ESP ENCR {encr:?}, expected {expected}"));
        }
        Ok(EapTlsEvent::Established { peer_child_spi, tunnel: tunnel_config(&ps) })
    }
}

fn tunnel_config(ps: &Payloads) -> TunnelConfig {
    let mut t = TunnelConfig::default();
    if let Some(cp) = find(ps, PayloadType::Configuration).and_then(|d| Configuration::parse(d).ok()) {
        t.assigned_ipv4 = cp.assigned_ipv4();
        t.dns = cp
            .attrs
            .iter()
            .filter(|a| a.attr_type == config_attr::INTERNAL_IP4_DNS && a.value.len() == 4)
            .map(|a| Ipv4Addr::new(a.value[0], a.value[1], a.value[2], a.value[3]))
            .collect();
    }
    if let Some(ts) = find(ps, PayloadType::TrafficSelectorInitiator).and_then(|d| TrafficSelectors::parse(d).ok()) {
        t.child_tsi = ts.selectors;
    }
    if let Some(ts) = find(ps, PayloadType::TrafficSelectorResponder).and_then(|d| TrafficSelectors::parse(d).ok()) {
        t.child_tsr = ts.selectors.clone();
        t.remote_ts = ts
            .selectors
            .iter()
            .filter(|s| s.start_addr.len() == 4 && s.end_addr.len() == 4)
            .map(|s| {
                let (a, b) = (&s.start_addr, &s.end_addr);
                (Ipv4Addr::new(a[0], a[1], a[2], a[3]), Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            })
            .collect();
    }
    t
}

/// The IKE `IKE_SA_INIT` offer matching strongSwan `ike=aes256-sha256-modp2048!`:
/// AES-CBC-256, PRF-HMAC-SHA2-256, HMAC-SHA2-256-128, MODP-2048 (group 14).
pub fn aes256_sha256_modp2048_offer() -> SecurityAssociation {
    SecurityAssociation {
        proposals: vec![Proposal {
            num: 1,
            protocol_id: protocol_id::IKE,
            spi: Vec::new(),
            transforms: vec![
                Transform { transform_type: transform_type::ENCR, transform_id: transform_id::AES_CBC, key_length: Some(256) },
                Transform { transform_type: transform_type::PRF, transform_id: transform_id::PRF_HMAC_SHA2_256, key_length: None },
                Transform { transform_type: transform_type::INTEG, transform_id: transform_id::AUTH_HMAC_SHA2_256_128, key_length: None },
                Transform { transform_type: transform_type::DH, transform_id: transform_id::MODP_2048, key_length: None },
            ],
        }],
    }
}
