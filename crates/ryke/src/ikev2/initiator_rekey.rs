//! The initiator's side of `CREATE_CHILD_SA` rekeying (RFC 7296 §1.3.2, §1.3.3,
//! §2.8), for either IKE suite (AES-GCM, or AES-CBC + HMAC-SHA2-256-128).
//!
//! CHILD SA rekey, with PFS in the IKE suite's DH group (a server configured
//! `esp=aes256-sha256-modp2048!` accepts no ESP proposal without that group and
//! answers NO_PROPOSAL_CHOSEN):
//!
//! ```text
//! Initiator → SK { N(REKEY_SA, SPI of the SA being rekeyed), SA(+DH), Ni, KEi, TSi, TSr }
//! Responder → SK { SA(+DH), Nr, KEr, TSi, TSr }
//! KEYMAT = prf+(SK_d, g^ir(new) | Ni | Nr)
//! ```
//!
//! IKE SA rekey:
//!
//! ```text
//! Initiator → SK { SA(new SPIi), Ni, KEi }
//! Responder → SK { SA(new SPIr), Nr, KEr }
//! SKEYSEED = prf(SK_d(old), g^ir(new) | Ni | Nr)
//! ```
//!
//! These are message builders and parsers only; [`crate::ikev2::eap_tls_client::Session`]
//! drives the exchanges (see [`crate::ikev2::session_rekey`]). The responder's
//! half for AES-GCM is in [`crate::ikev2::rekey`] / [`crate::ikev2::ike_rekey`].

use crate::crypto::{self, DhGroup};
use crate::error::IkeError;
use crate::ikev2::eap_tls_auth::{esp_offer_for, notify_name, EapTlsFailure};
use crate::ikev2::exchange::CompletedSaInit;
use crate::ikev2::message::{encode_payload_chain, first_payload_type, payloads, ExchangeType, Flags, IkeHeader, PayloadType};
use crate::ikev2::negotiate;
use crate::ikev2::payload::{
    notify_type, protocol_id, transform_type, KeyExchange, Notify, SecurityAssociation, TrafficSelector,
    TrafficSelectors, Transform,
};
use crate::ikev2::sk::build_encrypted;
use crate::role::Role;

fn fail<T>(msg: impl Into<String>) -> Result<T, EapTlsFailure> {
    Err(EapTlsFailure(msg.into()))
}

/// The header of a `CREATE_CHILD_SA` message on `sa`.
pub(crate) fn create_child_sa_header(sa: &CompletedSaInit, message_id: u32, is_response: bool) -> IkeHeader {
    IkeHeader {
        initiator_spi: sa.spi_i,
        responder_spi: sa.spi_r,
        next_payload: PayloadType::NoNext,
        major_version: 2,
        minor_version: 0,
        exchange_type: ExchangeType::CreateChildSa,
        flags: Flags { initiator: sa.role == Role::Initiator, version: false, response: is_response },
        message_id,
        length: 0,
    }
}

fn seal(sa: &CompletedSaInit, message_id: u32, inner: &[(PayloadType, Vec<u8>)], iv: &[u8; 8]) -> Result<Vec<u8>, IkeError> {
    let header = create_child_sa_header(sa, message_id, false);
    build_encrypted(header, first_payload_type(inner), &encode_payload_chain(inner), sa.our_sk(), iv)
}

/// A `CREATE_CHILD_SA` *response* carrying only the error Notify `n`.
pub(crate) fn build_create_child_sa_error(
    sa: &CompletedSaInit,
    message_id: u32,
    n: &Notify,
    iv: &[u8; 8],
) -> Result<Vec<u8>, IkeError> {
    let inner = vec![(PayloadType::Notify, n.to_bytes())];
    let header = create_child_sa_header(sa, message_id, true);
    build_encrypted(header, first_payload_type(&inner), &encode_payload_chain(&inner), sa.our_sk(), iv)
}

/// The `ni` argument for [`crate::esp::ChildSa::derive_cbc_hmac`] /
/// [`crate::esp::ChildSa::derive`] on a PFS rekey: those compute
/// `prf+(SK_d, ni | nr)` while RFC 7296 §2.17 wants `g^ir | Ni | Nr`, so the
/// shared secret is prepended to `Ni`.
pub fn pfs_ni(shared: &[u8], ni: &[u8]) -> Vec<u8> {
    let mut v = shared.to_vec();
    v.extend_from_slice(ni);
    v
}

/// A CHILD SA rekey request. `rekeyed_spi` is the SPI of the SA being rekeyed as
/// *we* receive on it (our inbound SPI), `new_spi` our inbound SPI of the new
/// SA, `ni` a fresh nonce. `tsi` / `tsr` are the Traffic Selectors `IKE_AUTH`
/// agreed on.
pub fn child_rekey_request(
    sa: &CompletedSaInit,
    message_id: u32,
    rekeyed_spi: u32,
    new_spi: u32,
    ni: &[u8],
    dh_private: &[u8; 32],
    tsi: &[TrafficSelector],
    tsr: &[TrafficSelector],
    iv: &[u8; 8],
) -> Result<Vec<u8>, IkeError> {
    let group = DhGroup::from_transform_id(sa.suite.dh_id).ok_or(IkeError::NoProposalChosen)?;
    let mut offer = esp_offer_for(sa, new_spi);
    offer.proposals[0].transforms.push(Transform {
        transform_type: transform_type::DH,
        transform_id: sa.suite.dh_id,
        key_length: None,
    });
    let ke = KeyExchange { dh_group: sa.suite.dh_id, data: group.public(dh_private) };
    let rekey = Notify {
        protocol_id: protocol_id::ESP,
        spi: rekeyed_spi.to_be_bytes().to_vec(),
        notify_type: notify_type::REKEY_SA,
        data: Vec::new(),
    };
    let inner = vec![
        (PayloadType::Notify, rekey.to_bytes()),
        (PayloadType::SecurityAssociation, offer.to_bytes()),
        (PayloadType::Nonce, ni.to_vec()),
        (PayloadType::KeyExchange, ke.to_bytes()),
        (PayloadType::TrafficSelectorInitiator, TrafficSelectors { selectors: tsi.to_vec() }.to_bytes()),
        (PayloadType::TrafficSelectorResponder, TrafficSelectors { selectors: tsr.to_vec() }.to_bytes()),
    ];
    seal(sa, message_id, &inner, iv)
}

/// What the responder's CHILD SA rekey response gave us.
#[derive(Debug, PartialEq, Eq)]
pub struct ChildRekeyResponse {
    /// The responder's inbound SPI of the new SA (our outbound SPI).
    pub peer_spi: u32,
    pub nr: Vec<u8>,
    /// The PFS shared secret g^ir.
    pub shared: Vec<u8>,
}

/// An error Notify in a response, as text (`NO_PROPOSAL_CHOSEN (14)`).
fn error_notify_text(n: &Notify) -> String {
    format!("{} ({})", notify_name(n.notify_type), n.notify_type)
}

/// Read a decrypted CHILD SA rekey response. An error Notify, a missing
/// payload, or Traffic Selectors other than the ones we proposed make it an
/// error (the reason is in the text).
pub fn parse_child_rekey_response(
    ike: &CompletedSaInit,
    dh_private: &[u8; 32],
    first: PayloadType,
    inner: &[u8],
    tsi: &[TrafficSelector],
    tsr: &[TrafficSelector],
) -> Result<ChildRekeyResponse, EapTlsFailure> {
    let (mut sa, mut nr, mut ke, mut got_tsi, mut got_tsr) = (None, None, None, None, None);
    for p in payloads(first, inner) {
        let p = p?;
        match p.payload_type {
            PayloadType::Notify => {
                let n = Notify::parse(p.data)?;
                if n.notify_type < 16384 {
                    return fail(format!("server rejected the CHILD SA rekey: {}", error_notify_text(&n)));
                }
            }
            PayloadType::SecurityAssociation => sa = Some(SecurityAssociation::parse(p.data)?),
            PayloadType::Nonce => nr = Some(p.data.to_vec()),
            PayloadType::KeyExchange => ke = Some(KeyExchange::parse(p.data)?),
            PayloadType::TrafficSelectorInitiator => got_tsi = Some(TrafficSelectors::parse(p.data)?.selectors),
            PayloadType::TrafficSelectorResponder => got_tsr = Some(TrafficSelectors::parse(p.data)?.selectors),
            _ => {}
        }
    }
    let (Some(sa), Some(nr), Some(ke)) = (sa, nr, ke) else {
        return fail("CHILD SA rekey response lacks SA, Nonce or KE");
    };
    if ke.dh_group != ike.suite.dh_id {
        return Err(IkeError::DhGroupMismatch { expected: ike.suite.dh_id, got: ke.dh_group }.into());
    }
    let group = DhGroup::from_transform_id(ike.suite.dh_id).ok_or(IkeError::NoProposalChosen)?;
    let shared = group.shared(dh_private, &ke.data)?;
    let Some(proposal) = sa.proposals.first() else {
        return fail("CHILD SA rekey response has no proposal");
    };
    if proposal.protocol_id != protocol_id::ESP || proposal.spi.len() != 4 {
        return fail("CHILD SA rekey response does not carry a 4-byte ESP SPI");
    }
    if got_tsi.as_deref() != Some(tsi) || got_tsr.as_deref() != Some(tsr) {
        return fail("server changed the traffic selectors in the CHILD SA rekey");
    }
    Ok(ChildRekeyResponse { peer_spi: u32::from_be_bytes(proposal.spi[..4].try_into().unwrap()), nr, shared })
}

/// An IKE SA rekey request proposing the current suite, our new IKE SPI
/// `new_spi_i`, nonce `ni` and the public value of `dh_private`.
pub fn ike_rekey_request(
    sa: &CompletedSaInit,
    message_id: u32,
    new_spi_i: u64,
    dh_private: &[u8; 32],
    ni: &[u8],
    iv: &[u8; 8],
) -> Result<Vec<u8>, IkeError> {
    let group = DhGroup::from_transform_id(sa.suite.dh_id).ok_or(IkeError::NoProposalChosen)?;
    let mut prop = sa.suite.to_proposal();
    prop.protocol_id = protocol_id::IKE;
    prop.spi = new_spi_i.to_be_bytes().to_vec();
    let ke = KeyExchange { dh_group: sa.suite.dh_id, data: group.public(dh_private) };
    let inner = vec![
        (PayloadType::SecurityAssociation, SecurityAssociation { proposals: vec![prop] }.to_bytes()),
        (PayloadType::Nonce, ni.to_vec()),
        (PayloadType::KeyExchange, ke.to_bytes()),
    ];
    seal(sa, message_id, &inner, iv)
}

/// Read a decrypted IKE SA rekey response and derive the new IKE SA:
/// `SKEYSEED = prf(SK_d(old), g^ir | Ni | Nr)`. The suite must be the old one.
pub fn finish_ike_rekey(
    old: &CompletedSaInit,
    new_spi_i: u64,
    dh_private: &[u8; 32],
    ni: &[u8],
    first: PayloadType,
    inner: &[u8],
) -> Result<CompletedSaInit, EapTlsFailure> {
    let (mut sa, mut nr, mut ke) = (None, None, None);
    for p in payloads(first, inner) {
        let p = p?;
        match p.payload_type {
            PayloadType::Notify => {
                let n = Notify::parse(p.data)?;
                if n.notify_type < 16384 {
                    return fail(format!("server rejected the IKE SA rekey: {}", error_notify_text(&n)));
                }
            }
            PayloadType::SecurityAssociation => sa = Some(SecurityAssociation::parse(p.data)?),
            PayloadType::Nonce => nr = Some(p.data.to_vec()),
            PayloadType::KeyExchange => ke = Some(KeyExchange::parse(p.data)?),
            _ => {}
        }
    }
    let (Some(sa), Some(nr), Some(ke)) = (sa, nr, ke) else {
        return fail("IKE SA rekey response lacks SA, Nonce or KE");
    };
    let Some(proposal) = sa.proposals.first() else {
        return fail("IKE SA rekey response has no proposal");
    };
    if proposal.protocol_id != protocol_id::IKE || proposal.spi.len() != 8 {
        return fail("IKE SA rekey response does not carry an 8-byte IKE SPI");
    }
    let new_spi_r = u64::from_be_bytes(proposal.spi[..8].try_into().unwrap());
    let Some(suite) = negotiate::select(&sa) else {
        return fail("IKE SA rekey response selects a suite we do not support");
    };
    let same = |a: &negotiate::ChosenSuite, b: &negotiate::ChosenSuite| {
        (a.encr_id, a.encr_key_bits, a.prf_id, a.integ_id, a.dh_id) == (b.encr_id, b.encr_key_bits, b.prf_id, b.integ_id, b.dh_id)
    };
    if !same(&suite, &old.suite) {
        return fail("server changed the IKE suite in the IKE SA rekey");
    }
    let group = DhGroup::from_transform_id(old.suite.dh_id).ok_or(IkeError::NoProposalChosen)?;
    if ke.dh_group != old.suite.dh_id {
        return Err(IkeError::DhGroupMismatch { expected: old.suite.dh_id, got: ke.dh_group }.into());
    }
    let shared = group.shared(dh_private, &ke.data)?;
    let keys = crypto::derive_rekey_session_keys(&old.keys.sk_d, &shared, ni, &nr, new_spi_i, new_spi_r, old.suite.key_lengths());
    Ok(CompletedSaInit {
        role: Role::Initiator,
        spi_i: new_spi_i,
        spi_r: new_spi_r,
        suite: old.suite.clone(),
        keys,
        ni: ni.to_vec(),
        nr,
        // Not an IKE_SA_INIT, and AUTH is not re-run for a rekeyed IKE SA.
        init_message: Vec::new(),
        resp_message: Vec::new(),
        peer_signature_hashes: old.peer_signature_hashes.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikev2::eap_tls_auth::aes256_sha256_modp2048_offer;
    use crate::ikev2::exchange::{initiator_complete, initiator_request, responder_respond, LocalSecret};
    use crate::ikev2::sk::open_encrypted;

    /// An initiator / responder pair that negotiated AES-CBC + HMAC-SHA2 + MODP-2048.
    fn sa_pair() -> (CompletedSaInit, CompletedSaInit) {
        let init = LocalSecret { dh_private: [7u8; 32], nonce: vec![0x11; 32], spi: 0xA1 };
        let resp = LocalSecret { dh_private: [9u8; 32], nonce: vec![0x22; 32], spi: 0xB2 };
        let request = initiator_request(&init, &aes256_sha256_modp2048_offer());
        let (response, resp_done) = responder_respond(&request, &resp).unwrap();
        let init_done = initiator_complete(&init, &request, &response).unwrap();
        assert!(init_done.suite.integ_id.is_some() && init_done.suite.dh_id == 14);
        (init_done, resp_done)
    }

    fn host(a: [u8; 4]) -> TrafficSelector {
        TrafficSelector::ipv4_host(std::net::Ipv4Addr::from(a))
    }

    fn open_payloads(sa_peer: &CompletedSaInit, msg: &[u8]) -> Vec<(PayloadType, Vec<u8>)> {
        let (first, inner) = open_encrypted(msg, sa_peer.peer_sk()).unwrap();
        payloads(first, &inner).map(|p| p.unwrap()).map(|p| (p.payload_type, p.data.to_vec())).collect()
    }

    fn find(ps: &[(PayloadType, Vec<u8>)], t: PayloadType) -> &[u8] {
        &ps.iter().find(|(x, _)| *x == t).unwrap().1
    }

    #[test]
    fn child_request_carries_rekey_notify_cbc_offer_and_agreed_ts() {
        let (i, r) = sa_pair();
        let tsi = vec![host([10, 0, 0, 5])];
        let tsr = vec![TrafficSelector::ipv4_any()];
        let msg = child_rekey_request(&i, 3, 0x1111, 0x2222, &[0xAB; 32], &DH_I, &tsi, &tsr, &[1u8; 8]).unwrap();
        let h = IkeHeader::parse(&msg).unwrap();
        assert_eq!((h.exchange_type, h.message_id, h.flags.initiator, h.flags.response), (ExchangeType::CreateChildSa, 3, true, false));
        let ps = open_payloads(&r, &msg);
        let n = Notify::parse(find(&ps, PayloadType::Notify)).unwrap();
        assert_eq!((n.notify_type, n.protocol_id, n.spi), (notify_type::REKEY_SA, protocol_id::ESP, 0x1111u32.to_be_bytes().to_vec()));
        let sa = SecurityAssociation::parse(find(&ps, PayloadType::SecurityAssociation)).unwrap();
        assert_eq!(sa.proposals[0].spi, 0x2222u32.to_be_bytes());
        let mut want = esp_offer_for(&i, 0).proposals[0].transforms.clone();
        want.push(Transform { transform_type: transform_type::DH, transform_id: 14, key_length: None });
        assert_eq!(sa.proposals[0].transforms, want, "ESP proposal with the PFS group");
        assert_eq!(find(&ps, PayloadType::Nonce), &[0xAB; 32]);
        let ke = KeyExchange::parse(find(&ps, PayloadType::KeyExchange)).unwrap();
        assert_eq!((ke.dh_group, ke.data.len()), (14, 256));
        assert_eq!(TrafficSelectors::parse(find(&ps, PayloadType::TrafficSelectorInitiator)).unwrap().selectors, tsi);
        assert_eq!(TrafficSelectors::parse(find(&ps, PayloadType::TrafficSelectorResponder)).unwrap().selectors, tsr);
    }

    const DH_I: [u8; 32] = [6u8; 32];
    const DH_R: [u8; 32] = [8u8; 32];

    fn child_response(extra: Vec<(PayloadType, Vec<u8>)>, tsi: &[TrafficSelector], tsr: &[TrafficSelector]) -> (PayloadType, Vec<u8>) {
        let mut inner = extra;
        inner.push((PayloadType::SecurityAssociation, esp_offer_for(&sa_pair().0, 0x7777).to_bytes()));
        inner.push((PayloadType::Nonce, vec![0xCD; 32]));
        inner.push((PayloadType::KeyExchange, KeyExchange { dh_group: 14, data: DhGroup::Modp2048.public(&DH_R) }.to_bytes()));
        inner.push((PayloadType::TrafficSelectorInitiator, TrafficSelectors { selectors: tsi.to_vec() }.to_bytes()));
        inner.push((PayloadType::TrafficSelectorResponder, TrafficSelectors { selectors: tsr.to_vec() }.to_bytes()));
        (first_payload_type(&inner), encode_payload_chain(&inner))
    }

    #[test]
    fn child_response_gives_peer_spi_and_nonce() {
        let (tsi, tsr) = (vec![host([10, 0, 0, 5])], vec![TrafficSelector::ipv4_any()]);
        let (first, inner) = child_response(vec![], &tsi, &tsr);
        let r = parse_child_rekey_response(&sa_pair().0, &DH_I, first, &inner, &tsi, &tsr).unwrap();
        let g_ir = DhGroup::Modp2048.shared(&DH_I, &DhGroup::Modp2048.public(&DH_R)).unwrap();
        assert_eq!(r, ChildRekeyResponse { peer_spi: 0x7777, nr: vec![0xCD; 32], shared: g_ir });
    }

    #[test]
    fn child_response_error_notify_is_named() {
        let (tsi, tsr) = (vec![host([10, 0, 0, 5])], vec![TrafficSelector::ipv4_any()]);
        let n = Notify { protocol_id: 0, spi: vec![], notify_type: notify_type::NO_PROPOSAL_CHOSEN, data: vec![] };
        let inner = vec![(PayloadType::Notify, n.to_bytes())];
        let e = parse_child_rekey_response(&sa_pair().0, &DH_I, first_payload_type(&inner), &encode_payload_chain(&inner), &tsi, &tsr).unwrap_err();
        assert!(e.0.contains("NO_PROPOSAL_CHOSEN") && e.0.contains("CHILD SA rekey"), "{}", e.0);
    }

    #[test]
    fn child_response_with_changed_ts_is_refused() {
        let (tsi, tsr) = (vec![host([10, 0, 0, 5])], vec![TrafficSelector::ipv4_any()]);
        let (first, inner) = child_response(vec![], &[host([10, 0, 0, 6])], &tsr);
        let e = parse_child_rekey_response(&sa_pair().0, &DH_I, first, &inner, &tsi, &tsr).unwrap_err();
        assert!(e.0.contains("traffic selectors"), "{}", e.0);
    }

    #[test]
    fn ike_request_proposes_new_spi_and_modp2048_ke() {
        let (i, r) = sa_pair();
        let msg = ike_rekey_request(&i, 5, 0xAAAA_0000_0000_0001, &[3u8; 32], &[0xEE; 32], &[2u8; 8]).unwrap();
        let ps = open_payloads(&r, &msg);
        let sa = SecurityAssociation::parse(find(&ps, PayloadType::SecurityAssociation)).unwrap();
        assert_eq!(sa.proposals[0].protocol_id, protocol_id::IKE);
        assert_eq!(sa.proposals[0].spi, 0xAAAA_0000_0000_0001u64.to_be_bytes());
        assert_eq!(negotiate::select(&sa).unwrap().dh_id, 14);
        let ke = KeyExchange::parse(find(&ps, PayloadType::KeyExchange)).unwrap();
        assert_eq!((ke.dh_group, ke.data.len()), (14, 256));
        assert!(!ps.iter().any(|(t, _)| *t == PayloadType::TrafficSelectorInitiator));
    }

    /// The responder's derivation, written independently of `finish_ike_rekey`.
    #[test]
    fn ike_response_derives_the_keys_both_sides_agree_on() {
        let (i, r) = sa_pair();
        let (dh_i, ni) = ([3u8; 32], vec![0xEE; 32]);
        let req = ike_rekey_request(&i, 5, 0xAAAA, &dh_i, &ni, &[2u8; 8]).unwrap();
        let ps = open_payloads(&r, &req);
        let ke_i = KeyExchange::parse(find(&ps, PayloadType::KeyExchange)).unwrap();
        let group = DhGroup::Modp2048;
        let (dh_r, nr, spi_r) = ([4u8; 32], vec![0xFF; 32], 0xBBBBu64);
        let shared = group.shared(&dh_r, &ke_i.data).unwrap();
        let want = crypto::derive_rekey_session_keys(&r.keys.sk_d, &shared, &ni, &nr, 0xAAAA, spi_r, r.suite.key_lengths());
        let mut prop = r.suite.to_proposal();
        prop.protocol_id = protocol_id::IKE;
        prop.spi = spi_r.to_be_bytes().to_vec();
        let inner = vec![
            (PayloadType::SecurityAssociation, SecurityAssociation { proposals: vec![prop] }.to_bytes()),
            (PayloadType::Nonce, nr.clone()),
            (PayloadType::KeyExchange, KeyExchange { dh_group: 14, data: group.public(&dh_r) }.to_bytes()),
        ];
        let new = finish_ike_rekey(&i, 0xAAAA, &dh_i, &ni, first_payload_type(&inner), &encode_payload_chain(&inner)).unwrap();
        assert_eq!(new.keys, want);
        assert_eq!((new.spi_i, new.spi_r, new.role), (0xAAAA, spi_r, Role::Initiator));
        assert_ne!(new.keys, i.keys);
    }

    #[test]
    fn ike_response_error_notify_is_named() {
        let (i, _) = sa_pair();
        let n = Notify { protocol_id: 0, spi: vec![], notify_type: notify_type::INVALID_KE_PAYLOAD, data: vec![0, 14] };
        let inner = vec![(PayloadType::Notify, n.to_bytes())];
        let e = finish_ike_rekey(&i, 1, &[3u8; 32], &[0; 32], first_payload_type(&inner), &encode_payload_chain(&inner)).unwrap_err();
        assert!(e.0.contains("INVALID_KE_PAYLOAD") && e.0.contains("IKE SA rekey"), "{}", e.0);
    }
}
