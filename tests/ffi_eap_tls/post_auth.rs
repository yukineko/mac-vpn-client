//! The test responder after `IKE_AUTH`: ESP echo, INFORMATIONAL (DPD / DELETE)
//! and the responder side of `CREATE_CHILD_SA` for AES-CBC + HMAC-SHA2-256-128
//! (CHILD SA rekey and IKE SA rekey, RFC 7296 §1.3.2 / §1.3.3 / §2.8).

use super::*;

use ryke::crypto::derive_rekey_session_keys;
use ryke::ikev2::negotiate;
use ryke::{notify_type, Delete, DhGroup, KeyExchange, Notify};

/// What the responder does besides answering.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Script {
    Normal,
    /// Answer a CHILD SA rekey with N(NO_PROPOSAL_CHOSEN).
    RejectChildRekey,
    /// After the first echo, delete the whole IKE SA.
    DeleteIkeAfterFirstPing,
    /// After the first echo, delete the CHILD SA.
    DeleteChildAfterFirstPing,
    /// Ignore the first N `CREATE_CHILD_SA` requests (lost on the way), then
    /// answer normally.
    DropCreateChildSa(u32),
}

/// What the responder observed, for the test to assert on.
#[derive(Default, Debug, Clone)]
pub struct ServerLog {
    pub child_rekeys: u32,
    /// The client's first IKE_AUTH request carried N(MOBIKE_SUPPORTED).
    pub client_offered_mobike: bool,
    /// UPDATE_SA_ADDRESSES requests answered, with the source each came from.
    pub mobike_updates: Vec<SocketAddr>,
    /// The client's address during IKE_AUTH.
    pub first_client: Option<SocketAddr>,
    /// `CREATE_CHILD_SA` datagrams ignored by [`Script::DropCreateChildSa`].
    pub dropped_create_child: u32,
    pub ike_rekeys: u32,
    /// ESP SPIs the client asked to delete, in order.
    pub child_delete_spis: Vec<u32>,
    /// `spi_i` of each IKE SA the client deleted, in order.
    pub ike_deletes: Vec<u64>,
    /// SPI of every ESP datagram the client sent us.
    pub esp_spis: Vec<u32>,
    /// DPD requests we sent that the client answered.
    pub dpd_answered: u32,
    /// The client's inbound SPI of each CHILD SA it has had: the first, then one per rekey.
    pub client_spis: Vec<u32>,
    /// CHILD SA rekeys that ran after an IKE SA rekey (so under the new IKE SA's SK_d).
    pub child_rekeys_after_ike_rekey: u32,
}

/// An inner IPv4 ICMP packet `src` -> `dst`.
pub fn icmp_packet(src: Ipv4Addr, dst: Ipv4Addr, icmp_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 28 + payload.len()];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let c = icmp_checksum(&p[..20]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20] = icmp_type;
    p[28..].copy_from_slice(payload);
    let c = icmp_checksum(&p[20..]);
    p[22..24].copy_from_slice(&c.to_be_bytes());
    p
}

fn parse_ts(ps: &Payloads, t: PayloadType) -> Vec<TrafficSelector> {
    TrafficSelectors::parse(find(ps, t).expect("TS payload")).unwrap().selectors
}

/// A request *from the responder* (we are the server here).
fn request(sa: &CompletedSaInit, mid: u32, inner: &Payloads) -> Vec<u8> {
    let header = IkeHeader {
        initiator_spi: sa.spi_i,
        responder_spi: sa.spi_r,
        next_payload: PayloadType::NoNext,
        major_version: 2,
        minor_version: 0,
        exchange_type: ExchangeType::Informational,
        flags: Flags { initiator: false, version: false, response: false },
        message_id: mid,
        length: 0,
    };
    build_encrypted(header, first_payload_type(inner), &encode_payload_chain(inner), sa.our_sk(), &[5u8; 8]).unwrap()
}

/// The data of the first notify of type `t`, if any.
pub fn notify_data(ps: &Payloads, t: u16) -> Option<Vec<u8>> {
    ps.iter()
        .filter(|(pt, _)| *pt == PayloadType::Notify)
        .filter_map(|(_, d)| Notify::parse(d).ok())
        .find(|n| n.notify_type == t)
        .map(|n| n.data)
}

fn error_notify(t: u16) -> Payloads {
    vec![(PayloadType::Notify, Notify { protocol_id: 0, spi: vec![], notify_type: t, data: vec![] }.to_bytes())]
}

/// Process the CHILD SA rekey `ps` (sent under `s`). Returns the response
/// payloads, the new CHILD SA and the client's new inbound SPI.
fn child_rekey(s: &CompletedSaInit, ps: &Payloads, count: u32, client_old_spi: u32) -> (Payloads, ChildSa, u32) {
    let n = Notify::parse(find(ps, PayloadType::Notify).expect("N(REKEY_SA)")).unwrap();
    assert_eq!(n.notify_type, ryke::notify_type::REKEY_SA);
    assert_eq!(n.protocol_id, 3, "REKEY_SA names an ESP SA");
    assert_eq!(n.spi, client_old_spi.to_be_bytes(), "REKEY_SA carries the SPI of the SA being rekeyed");
    let sa = SecurityAssociation::parse(find(ps, PayloadType::SecurityAssociation).unwrap()).unwrap();
    let want = esp_offer_cbc(0);
    let mut want_t = want.proposals[0].transforms.clone();
    want_t.push(ryke::Transform { transform_type: 4, transform_id: 14, key_length: None });
    assert_eq!(sa.proposals[0].transforms, want_t, "ESP proposal = AES-CBC-256 + HMAC-SHA2-256-128 + PFS group MODP-2048");
    let ke = KeyExchange::parse(find(ps, PayloadType::KeyExchange).expect("KEi (PFS)")).unwrap();
    assert_eq!(ke.dh_group, 14);
    let client_new = u32::from_be_bytes(sa.proposals[0].spi[..4].try_into().unwrap());
    assert_ne!(client_new, client_old_spi);
    let ni = find(ps, PayloadType::Nonce).unwrap().to_vec();
    // The TS agreed in IKE_AUTH, not "everything".
    let tsi = parse_ts(ps, PayloadType::TrafficSelectorInitiator);
    let tsr = parse_ts(ps, PayloadType::TrafficSelectorResponder);
    assert_eq!(tsi, vec![TrafficSelector::ipv4_host(VIP)], "TSi = the address assigned in IKE_AUTH");
    assert_eq!(tsr, vec![TrafficSelector::ipv4_any()], "TSr = what IKE_AUTH agreed");

    let server_new = 0x0bad_0000 + count;
    let nr = vec![0x50 + count as u8; 32];
    // PFS: KEYMAT = prf+(SK_d, g^ir | Ni | Nr)
    let private = [0x40 + count as u8; 32];
    let shared = DhGroup::Modp2048.shared(&private, &ke.data).unwrap();
    let seed_ni = [shared.as_slice(), ni.as_slice()].concat();
    let child = ChildSa::derive_cbc_hmac(&s.keys.sk_d, &seed_ni, &nr, Role::Responder, server_new, client_new);
    let mut offer = esp_offer_cbc(server_new);
    offer.proposals[0].transforms.push(ryke::Transform { transform_type: 4, transform_id: 14, key_length: None });
    let out = vec![
        (PayloadType::SecurityAssociation, offer.to_bytes()),
        (PayloadType::Nonce, nr),
        (PayloadType::KeyExchange, KeyExchange { dh_group: 14, data: DhGroup::Modp2048.public(&private) }.to_bytes()),
        (PayloadType::TrafficSelectorInitiator, TrafficSelectors { selectors: tsi }.to_bytes()),
        (PayloadType::TrafficSelectorResponder, TrafficSelectors { selectors: tsr }.to_bytes()),
    ];
    (out, child, client_new)
}

/// Process the IKE SA rekey `ps` (sent under `old`). Returns the response and the new IKE SA.
fn ike_rekey(old: &CompletedSaInit, ps: &Payloads, count: u32) -> (Payloads, CompletedSaInit) {
    let sa = SecurityAssociation::parse(find(ps, PayloadType::SecurityAssociation).unwrap()).unwrap();
    assert_eq!(sa.proposals[0].protocol_id, 1, "IKE proposal");
    let spi_i = u64::from_be_bytes(sa.proposals[0].spi[..8].try_into().unwrap());
    let ni = find(ps, PayloadType::Nonce).unwrap().to_vec();
    let ke = KeyExchange::parse(find(ps, PayloadType::KeyExchange).expect("KEi")).unwrap();
    assert!(find(ps, PayloadType::TrafficSelectorInitiator).is_none(), "an IKE SA rekey has no TS");
    let suite = negotiate::select(&sa).expect("the client offers a suite we know");
    assert_eq!(suite.dh_id, 14, "MODP-2048");
    assert!(suite.integ_id.is_some(), "AES-CBC + HMAC");
    let group = DhGroup::from_transform_id(suite.dh_id).unwrap();
    assert_eq!(ke.dh_group, 14);
    let private = [0x70 + count as u8; 32];
    let shared = group.shared(&private, &ke.data).unwrap();
    let nr = vec![0x60 + count as u8; 32];
    let new_spi_r = 0x7000_0000_0000_0000 + count as u64;
    let keys = derive_rekey_session_keys(&old.keys.sk_d, &shared, &ni, &nr, spi_i, new_spi_r, suite.key_lengths());
    let mut prop = suite.to_proposal();
    prop.protocol_id = 1;
    prop.spi = new_spi_r.to_be_bytes().to_vec();
    let out = vec![
        (PayloadType::SecurityAssociation, SecurityAssociation { proposals: vec![prop] }.to_bytes()),
        (PayloadType::Nonce, nr.clone()),
        (PayloadType::KeyExchange, KeyExchange { dh_group: 14, data: group.public(&private) }.to_bytes()),
    ];
    let new_sa = CompletedSaInit {
        role: Role::Responder,
        spi_i,
        spi_r: new_spi_r,
        suite,
        keys,
        ni,
        nr,
        init_message: Vec::new(),
        resp_message: Vec::new(),
        peer_signature_hashes: Vec::new(),
    };
    (out, new_sa)
}

/// Make an echo reply out of the echo request `ip`.
fn echo_reply(mut ip: Vec<u8>) -> Vec<u8> {
    let (src, dst) = (ip[12..16].to_vec(), ip[16..20].to_vec());
    ip[12..16].copy_from_slice(&dst);
    ip[16..20].copy_from_slice(&src);
    ip[10..12].fill(0);
    let c = icmp_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip[20] = 0;
    ip[22..24].fill(0);
    let c = icmp_checksum(&ip[20..]);
    ip[22..24].copy_from_slice(&c.to_be_bytes());
    ip
}

/// Serve the established session until the client deletes the (current) IKE SA
/// (returns true) or goes quiet / the script ends it (false).
pub fn run(
    sock: &UdpSocket,
    mut client: SocketAddr,
    first_sa: CompletedSaInit,
    our_spi: u32,
    peer_spi: u32,
    script: Script,
    log: &Mutex<ServerLog>,
) -> bool {
    let mut buf = vec![0u8; 65535];
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    log.lock().unwrap().client_spis.push(peer_spi);
    log.lock().unwrap().first_client = Some(client);
    let mut sa = first_sa;
    let mut old_sa: Option<CompletedSaInit> = None;
    let mut child = ChildSa::derive_cbc_hmac(&sa.keys.sk_d, &sa.ni, &sa.nr, Role::Responder, our_spi, peer_spi);
    // After a CHILD rekey: the replaced SA (its inbound is still accepted until the
    // client deletes it) and the SPI the client used on it.
    let mut old_child: Option<(ChildSa, u32)> = None;
    let mut client_spi = peer_spi;
    let (mut child_count, mut ike_count) = (0u32, 0u32);
    // The client's request Message IDs are consecutive per IKE SA; a rekeyed IKE SA restarts at 0.
    let (mut next_mid, mut old_next_mid): (Option<u32>, Option<u32>) = (None, None);
    let mut server_mid = 0u32;
    let mut pings = 0u32;

    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { return false };
        let d = buf[..n].to_vec();
        let spi8 = u64::from_be_bytes(d[..8].try_into().unwrap());
        let under_old = old_sa.as_ref().is_some_and(|o| spi8 == o.spi_i);
        if spi8 != sa.spi_i && !under_old {
            // ESP.
            let spi = u32::from_be_bytes(d[..4].try_into().unwrap());
            log.lock().unwrap().esp_spis.push(spi);
            let from_old = old_child.as_ref().is_some_and(|(c, _)| c.inbound.spi() == spi);
            let (ip, nh) = if from_old {
                old_child.as_ref().unwrap().0.inbound.open(&d).expect("ESP from client on the replaced SA")
            } else {
                assert_eq!(spi, child.inbound.spi(), "ESP on an unknown SPI");
                child.inbound.open(&d).expect("ESP from client")
            };
            assert_eq!(nh, 4);
            assert_eq!(ip[9], 1, "ICMP");
            assert_eq!(ip[12..16], VIP.octets(), "source = assigned virtual IP");
            let reply_ip = echo_reply(ip);
            let out = if from_old {
                old_child.as_mut().unwrap().0.outbound.seal(&reply_ip, 4)
            } else {
                child.outbound.seal(&reply_ip, 4)
            };
            sock.send_to(&out.unwrap(), client).unwrap();
            pings += 1;
            if pings == 1 && script == Script::DeleteIkeAfterFirstPing {
                let msg = request(&sa, server_mid, &vec![(PayloadType::Delete, Delete::ike_sa().to_bytes())]);
                sock.send_to(&msg, client).unwrap();
                return false;
            }
            if pings == 1 && script == Script::DeleteChildAfterFirstPing {
                let del = Delete::esp(vec![child.inbound.spi()]).to_bytes();
                sock.send_to(&request(&sa, server_mid, &vec![(PayloadType::Delete, del)]), client).unwrap();
                return false;
            }
            continue;
        }

        let s = if under_old { old_sa.clone().unwrap() } else { sa.clone() };
        let h = IkeHeader::parse(&d).unwrap();
        if let Script::DropCreateChildSa(n) = script {
            if h.exchange_type == ExchangeType::CreateChildSa && !h.flags.response {
                let mut l = log.lock().unwrap();
                if l.dropped_create_child < n {
                    l.dropped_create_child += 1;
                    continue;
                }
            }
        }
        if h.flags.response {
            // The client's answer to a request of ours (DPD under the current SA).
            assert!(!under_old);
            assert_eq!(h.message_id, server_mid, "response to our request");
            decrypt(&s, &d);
            server_mid += 1;
            log.lock().unwrap().dpd_answered += 1;
            continue;
        }
        let (mid, ps) = decrypt(&s, &d);
        let slot = if under_old { &mut old_next_mid } else { &mut next_mid };
        if let Some(want) = *slot {
            assert_eq!(mid, want, "client request Message ID");
        }
        *slot = Some(mid + 1);

        match h.exchange_type {
            ExchangeType::Informational => {
                if notify_data(&ps, notify_type::UPDATE_SA_ADDRESSES).is_some() {
                    // MOBIKE (RFC 4555 §3.5): the client moved; answer at the new
                    // address, echoing COOKIE2, and send there from now on.
                    assert!(notify_data(&ps, notify_type::NAT_DETECTION_SOURCE_IP).is_some(), "NAT_DETECTION_SOURCE_IP");
                    assert!(notify_data(&ps, notify_type::NAT_DETECTION_DESTINATION_IP).is_some(), "NAT_DETECTION_DESTINATION_IP");
                    let cookie2 = notify_data(&ps, notify_type::COOKIE2).expect("COOKIE2");
                    client = from;
                    log.lock().unwrap().mobike_updates.push(from);
                    let echo = vec![(PayloadType::Notify, Notify::status(notify_type::COOKIE2, cookie2).to_bytes())];
                    sock.send_to(&reply(&s, ExchangeType::Informational, mid, &echo), client).unwrap();
                    continue;
                }
                let Some(del) = find(&ps, PayloadType::Delete) else {
                    sock.send_to(&reply(&s, ExchangeType::Informational, mid, &vec![]), client).unwrap();
                    continue;
                };
                let del = Delete::parse(del).unwrap();
                if del.protocol_id == 1 {
                    log.lock().unwrap().ike_deletes.push(s.spi_i);
                    sock.send_to(&reply(&s, ExchangeType::Informational, mid, &vec![]), client).unwrap();
                    if !under_old {
                        return true;
                    }
                    old_sa = None;
                    // Prove the client now answers under the NEW IKE SA's keys.
                    sock.send_to(&request(&sa, server_mid, &vec![]), client).unwrap();
                } else {
                    log.lock().unwrap().child_delete_spis.extend(del.spis.iter().copied());
                    // The Delete of the replaced CHILD SA: answer with ours and stop accepting it.
                    let ours = match &old_child {
                        Some((c, spi)) if del.spis == [*spi] => c.inbound.spi(),
                        _ => panic!("the client deleted an SPI that is not the replaced CHILD SA: {:x?}", del.spis),
                    };
                    let out = vec![(PayloadType::Delete, Delete::esp(vec![ours]).to_bytes())];
                    sock.send_to(&reply(&s, ExchangeType::Informational, mid, &out), client).unwrap();
                    old_child = None;
                }
            }
            ExchangeType::CreateChildSa => {
                assert!(!under_old, "no rekey on a replaced IKE SA");
                // Both carry a KE; only a CHILD SA rekey carries Traffic Selectors.
                if find(&ps, PayloadType::TrafficSelectorInitiator).is_none() {
                    ike_count += 1;
                    let (out, new_sa) = ike_rekey(&s, &ps, ike_count);
                    sock.send_to(&reply(&s, ExchangeType::CreateChildSa, mid, &out), client).unwrap();
                    log.lock().unwrap().ike_rekeys += 1;
                    old_sa = Some(std::mem::replace(&mut sa, new_sa));
                    old_next_mid = next_mid;
                    next_mid = Some(0); // the new IKE SA starts at Message ID 0
                    server_mid = 0;
                } else if script == Script::RejectChildRekey {
                    sock.send_to(&reply(&s, ExchangeType::CreateChildSa, mid, &error_notify(14)), client).unwrap();
                } else {
                    child_count += 1;
                    let (out, mut new_child, client_new) = child_rekey(&s, &ps, child_count, client_spi);
                    sock.send_to(&reply(&s, ExchangeType::CreateChildSa, mid, &out), client).unwrap();
                    {
                        let mut l = log.lock().unwrap();
                        l.child_rekeys += 1;
                        l.client_spis.push(client_new);
                        if ike_count > 0 {
                            l.child_rekeys_after_ike_rekey += 1;
                        }
                    }
                    // Packets in flight on both SAs while the client finishes the rekey.
                    let push_old = icmp_packet(DNS, VIP, 8, b"push-old");
                    let push_new = icmp_packet(DNS, VIP, 8, b"push-new");
                    sock.send_to(&child.outbound.seal(&push_old, 4).unwrap(), client).unwrap();
                    sock.send_to(&new_child.outbound.seal(&push_new, 4).unwrap(), client).unwrap();
                    old_child = Some((std::mem::replace(&mut child, new_child), client_spi));
                    client_spi = client_new;
                }
            }
            t => panic!("unexpected exchange {t:?}"),
        }
    }
}
