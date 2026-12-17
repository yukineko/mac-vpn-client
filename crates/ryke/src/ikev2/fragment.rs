//! IKE message fragmentation (RFC 7383) for AES-GCM and AES-CBC + HMAC-SHA2.
//!
//! A too-large encrypted message is sent as several IKE messages, each carrying
//! one **SKF** (Encrypted and Authenticated Fragment) payload instead of `SK`.
//! Each fragment is independently protected: the first fragment records the
//! Next Payload of the reassembled inner payloads; the rest carry 0.
//!
//! - GCM:  `FragNum(2) | Total(2) | IV(8) | ciphertext | ICV(16)`; the header
//!   (IKE header, SKF generic header, FragNum, Total) is the AAD.
//! - CBC:  `FragNum(2) | Total(2) | IV(16) | ciphertext (padded) | ICV(16)`; the
//!   ICV is HMAC-SHA2-256-128 over everything from the IKE header through the
//!   end of the ciphertext, so FragNum/Total are authenticated (RFC 7383 §2.5).
//!
//! [`Reassembler`] collects fragments (any order, duplicates tolerated),
//! verifying each one on arrival, and yields the decrypted inner payloads once
//! the set is complete. It also passes a plain `SK` message straight through.

use std::collections::BTreeMap;

use crate::error::IkeError;
use crate::ikev2::message::{IkeHeader, PayloadType};
use crate::ikev2::sk::{
    cbc_decrypt, cbc_encrypt, cbc_iv, ct_eq, gcm_open, gcm_seal, hmac_icv, open_encrypted, SkKey, CBC_BLOCK,
    HMAC_ICV_LEN,
};

const GCM_IV_LEN: usize = 8;
const GCM_ICV_LEN: usize = 16;
const SKF_EXTRA: usize = 4; // Fragment Number (2) + Total Fragments (2)
const GCM_MIN_BODY: usize = SKF_EXTRA + GCM_IV_LEN + GCM_ICV_LEN;
const CBC_MIN_BODY: usize = SKF_EXTRA + CBC_BLOCK + CBC_BLOCK + HMAC_ICV_LEN;

/// Upper bound on Total Fragments we are willing to buffer (memory guard).
pub const MAX_FRAGMENTS: u16 = 256;

/// Split a full inner-payload byte string into `total` SKF-payload IKE messages.
///
/// `header` supplies the SPIs / exchange type / message id (its `next_payload`
/// and `length` are set per fragment). `first_inner` is the type of the first
/// inner payload (recorded only in fragment #1). `iv_base` seeds a unique 8-byte
/// IV per fragment (the caller ensures global uniqueness under the key; for CBC
/// it is the seed of the 16-byte IV, as for `SK`).
/// `content_per_fragment` is the max plaintext bytes per fragment.
pub fn build_fragments(
    header: &IkeHeader,
    first_inner: PayloadType,
    inner: &[u8],
    key: SkKey<'_>,
    iv_base: u64,
    content_per_fragment: usize,
) -> Result<Vec<Vec<u8>>, IkeError> {
    if content_per_fragment == 0 {
        return Err(IkeError::Crypto("fragment content size must be > 0"));
    }
    let chunks: Vec<&[u8]> = if inner.is_empty() {
        vec![&[][..]]
    } else {
        inner.chunks(content_per_fragment).collect()
    };
    let total = chunks.len() as u16;

    let mut out = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.iter().enumerate() {
        let frag_num = (i + 1) as u16;
        let iv8 = iv_base.wrapping_add(frag_num as u64).to_be_bytes();

        // plaintext = chunk ‖ padding ‖ pad_length (GCM: no padding; CBC: block-aligned)
        let pad = match key {
            SkKey::Gcm(_) => 0,
            SkKey::CbcHmac { .. } => (CBC_BLOCK - (chunk.len() + 1) % CBC_BLOCK) % CBC_BLOCK,
        };
        let mut plaintext = chunk.to_vec();
        plaintext.extend(std::iter::repeat(0u8).take(pad));
        plaintext.push(pad as u8);

        // Everything after the SKF generic header + FragNum + Total.
        let tail_len = match key {
            SkKey::Gcm(_) => GCM_IV_LEN + plaintext.len() + GCM_ICV_LEN,
            SkKey::CbcHmac { .. } => CBC_BLOCK + plaintext.len() + HMAC_ICV_LEN,
        };
        let skf_payload_len = 4 + SKF_EXTRA + tail_len;
        let total_len = IkeHeader::LEN + skf_payload_len;

        let mut hdr = *header;
        hdr.next_payload = PayloadType::EncryptedFragment;
        hdr.length = total_len as u32;

        let mut msg = Vec::with_capacity(total_len);
        msg.extend_from_slice(&hdr.to_bytes());
        msg.push(if frag_num == 1 { first_inner.to_u8() } else { 0 });
        msg.push(0); // critical + reserved
        msg.extend_from_slice(&(skf_payload_len as u16).to_be_bytes());
        msg.extend_from_slice(&frag_num.to_be_bytes());
        msg.extend_from_slice(&total.to_be_bytes());

        match key {
            SkKey::Gcm(sk_e) => {
                // AAD = everything so far (IKE header ‖ SKF generic header ‖ FragNum ‖ Total).
                let ct_and_tag = gcm_seal(sk_e, &iv8, &msg, &plaintext)?;
                msg.extend_from_slice(&iv8);
                msg.extend_from_slice(&ct_and_tag);
            }
            SkKey::CbcHmac { enc, integ } => {
                let iv = cbc_iv(enc, &iv8)?;
                let ct = cbc_encrypt(enc, &iv, &plaintext)?;
                msg.extend_from_slice(&iv);
                msg.extend_from_slice(&ct);
                let icv = hmac_icv(integ, &msg);
                msg.extend_from_slice(&icv);
            }
        }
        out.push(msg);
    }
    Ok(out)
}

struct Fragment {
    header: IkeHeader,
    frag_num: u16,
    total: u16,
    next_payload: u8,
    content: Vec<u8>,
}

fn strip_padding(plaintext: Vec<u8>) -> Result<Vec<u8>, IkeError> {
    let pad_len = *plaintext.last().ok_or(IkeError::Crypto("empty fragment"))? as usize;
    if pad_len + 1 > plaintext.len() {
        return Err(IkeError::Crypto("pad length exceeds fragment"));
    }
    Ok(plaintext[..plaintext.len() - 1 - pad_len].to_vec())
}

/// Verify (ICV / tag) and decrypt one SKF message.
fn open_fragment(message: &[u8], key: SkKey<'_>) -> Result<Fragment, IkeError> {
    let header = IkeHeader::parse(message)?;
    if header.next_payload != PayloadType::EncryptedFragment {
        return Err(IkeError::MissingPayload("SKF"));
    }
    let body = &message[IkeHeader::LEN..];
    let min_body = match key {
        SkKey::Gcm(_) => GCM_MIN_BODY,
        SkKey::CbcHmac { .. } => CBC_MIN_BODY,
    };
    if body.len() < 4 + min_body {
        return Err(IkeError::Truncated { need: 4 + min_body, have: body.len() });
    }
    let next_payload = body[0];
    let skf_payload_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if skf_payload_len < 4 + min_body || skf_payload_len > body.len() {
        return Err(IkeError::BadLength { declared: skf_payload_len, available: body.len() });
    }
    let frag_num = u16::from_be_bytes([body[4], body[5]]);
    let total = u16::from_be_bytes([body[6], body[7]]);

    let plaintext = match key {
        SkKey::Gcm(sk_e) => {
            let iv: [u8; GCM_IV_LEN] = body[8..16].try_into().unwrap();
            let aad = &message[..IkeHeader::LEN + 4 + SKF_EXTRA];
            gcm_open(sk_e, &iv, aad, &body[16..skf_payload_len])?
        }
        SkKey::CbcHmac { enc, integ } => {
            let end = IkeHeader::LEN + skf_payload_len;
            let (authed, icv) = message[..end].split_at(end - HMAC_ICV_LEN);
            if !ct_eq(&hmac_icv(integ, authed), icv) {
                return Err(IkeError::BadIntegrity);
            }
            let iv_start = IkeHeader::LEN + 4 + SKF_EXTRA;
            cbc_decrypt(enc, &authed[iv_start..iv_start + CBC_BLOCK], &authed[iv_start + CBC_BLOCK..])?
        }
    };
    Ok(Fragment { header, frag_num, total, next_payload, content: strip_padding(plaintext)? })
}

/// Concatenate a complete, validated set of fragments (sorted by number).
fn join(frags: &[Fragment]) -> (PayloadType, Vec<u8>) {
    let first = PayloadType::from_u8(frags[0].next_payload);
    let mut inner = Vec::new();
    for f in frags {
        inner.extend_from_slice(&f.content);
    }
    (first, inner)
}

/// Reassemble a complete set of SKF messages (any order, each exactly once)
/// into `(first inner payload type, inner payload chain)`. Every fragment's
/// authentication must verify.
pub fn reassemble(messages: &[Vec<u8>], key: SkKey<'_>) -> Result<(PayloadType, Vec<u8>), IkeError> {
    let mut frags: Vec<Fragment> =
        messages.iter().map(|m| open_fragment(m, key)).collect::<Result<_, _>>()?;
    if frags.is_empty() {
        return Err(IkeError::Crypto("no fragments"));
    }
    let total = frags[0].total;
    if total == 0 || frags.iter().any(|f| f.total != total) {
        return Err(IkeError::Crypto("inconsistent Total Fragments"));
    }
    if frags.len() != total as usize {
        return Err(IkeError::Crypto("wrong number of fragments"));
    }
    frags.sort_by_key(|f| f.frag_num);
    for (i, f) in frags.iter().enumerate() {
        if f.frag_num != (i + 1) as u16 {
            return Err(IkeError::Crypto("duplicate or missing fragment number"));
        }
    }
    Ok(join(&frags))
}

/// A decrypted encrypted-message: the IKE header and the inner payload chain.
#[derive(Debug, Clone)]
pub struct Decrypted {
    pub header: IkeHeader,
    pub first: PayloadType,
    pub inner: Vec<u8>,
}

/// Incremental receiver for one peer message that may arrive as `SK` or as a
/// set of `SKF` fragments. Feed every datagram with the same Message ID; the
/// result is `Some` once the message is complete. A fragment that fails
/// authentication is an `Err` and is not stored. A fragment with a different
/// Message ID restarts collection (RFC 7383 §2.6.1).
#[derive(Default)]
pub struct Reassembler {
    message_id: Option<u32>,
    total: u16,
    parts: BTreeMap<u16, Fragment>,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget any partially collected message.
    pub fn reset(&mut self) {
        self.message_id = None;
        self.total = 0;
        self.parts.clear();
    }

    /// How many distinct fragments are held (for diagnostics).
    pub fn held(&self) -> usize {
        self.parts.len()
    }

    pub fn feed(&mut self, message: &[u8], key: SkKey<'_>) -> Result<Option<Decrypted>, IkeError> {
        let header = IkeHeader::parse(message)?;
        if header.next_payload != PayloadType::EncryptedFragment {
            let (first, inner) = open_encrypted(message, key)?;
            return Ok(Some(Decrypted { header, first, inner }));
        }
        let frag = open_fragment(message, key)?;
        if frag.total == 0 || frag.total > MAX_FRAGMENTS || frag.frag_num == 0 || frag.frag_num > frag.total {
            return Err(IkeError::Crypto("invalid fragment number / total"));
        }
        if self.message_id != Some(header.message_id) {
            self.reset();
            self.message_id = Some(header.message_id);
        }
        if self.total == 0 {
            self.total = frag.total;
        } else if self.total != frag.total {
            return Err(IkeError::Crypto("inconsistent Total Fragments"));
        }
        self.parts.entry(frag.frag_num).or_insert(frag);
        if self.parts.len() < self.total as usize {
            return Ok(None);
        }
        let frags: Vec<Fragment> = std::mem::take(&mut self.parts).into_values().collect();
        let header = frags[0].header;
        let (first, inner) = join(&frags);
        self.reset();
        Ok(Some(Decrypted { header, first, inner }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ikev2::message::{ExchangeType, Flags};

    fn header() -> IkeHeader {
        IkeHeader {
            initiator_spi: 0x1111_2222_3333_4444,
            responder_spi: 0x5555_6666_7777_8888,
            next_payload: PayloadType::NoNext,
            major_version: 2,
            minor_version: 0,
            exchange_type: ExchangeType::IkeAuth,
            flags: Flags { initiator: true, version: false, response: false },
            message_id: 1,
            length: 0,
        }
    }

    #[test]
    fn fragment_and_reassemble_roundtrip_any_order() {
        let sk_e = [0x33u8; 36];
        let inner: Vec<u8> = (0..=200u8).collect(); // 201 bytes
        let frags = build_fragments(&header(), PayloadType::IdInitiator, &inner, SkKey::Gcm(&sk_e), 1000, 30).unwrap();
        assert_eq!(frags.len(), 7); // ceil(201/30)

        for f in &frags {
            assert_eq!(IkeHeader::parse(f).unwrap().next_payload, PayloadType::EncryptedFragment);
        }

        // Reassemble from a shuffled order.
        let mut shuffled = frags.clone();
        shuffled.reverse();
        let (first, out) = reassemble(&shuffled, SkKey::Gcm(&sk_e)).unwrap();
        assert_eq!(first, PayloadType::IdInitiator);
        assert_eq!(out, inner);
    }

    #[test]
    fn single_fragment_when_it_fits() {
        let sk_e = [1u8; 36];
        let inner = vec![9u8; 10];
        let frags = build_fragments(&header(), PayloadType::Nonce, &inner, SkKey::Gcm(&sk_e), 5, 1000).unwrap();
        assert_eq!(frags.len(), 1);
        let (first, out) = reassemble(&frags, SkKey::Gcm(&sk_e)).unwrap();
        assert_eq!(first, PayloadType::Nonce);
        assert_eq!(out, inner);
    }

    #[test]
    fn missing_fragment_is_rejected() {
        let sk_e = [2u8; 36];
        let inner = vec![7u8; 100];
        let mut frags = build_fragments(&header(), PayloadType::IdInitiator, &inner, SkKey::Gcm(&sk_e), 1, 30).unwrap();
        frags.pop(); // drop the last fragment
        assert!(reassemble(&frags, SkKey::Gcm(&sk_e)).is_err());
    }

    #[test]
    fn tampered_fragment_fails_authentication() {
        let sk_e = [4u8; 36];
        let inner = vec![3u8; 80];
        let mut frags = build_fragments(&header(), PayloadType::IdInitiator, &inner, SkKey::Gcm(&sk_e), 1, 30).unwrap();
        let last = frags[0].len() - 1;
        frags[0][last] ^= 1; // corrupt a tag byte in the first fragment
        assert_eq!(reassemble(&frags, SkKey::Gcm(&sk_e)).unwrap_err(), IkeError::BadIntegrity);
    }

    fn cbc_keys() -> ([u8; 32], [u8; 32]) {
        ([0x11u8; 32], [0x22u8; 32])
    }

    #[test]
    fn cbc_fragment_roundtrip_any_order() {
        let (enc, integ) = cbc_keys();
        let key = SkKey::CbcHmac { enc: &enc, integ: &integ };
        let inner: Vec<u8> = (0..=250u8).collect();
        let mut frags = build_fragments(&header(), PayloadType::IdInitiator, &inner, key, 500, 40).unwrap();
        assert_eq!(frags.len(), 7); // ceil(251/40)
        for f in &frags {
            assert_eq!(IkeHeader::parse(f).unwrap().next_payload, PayloadType::EncryptedFragment);
            assert_eq!(IkeHeader::parse(f).unwrap().length as usize, f.len());
        }
        frags.reverse();
        let (first, out) = reassemble(&frags, key).unwrap();
        assert_eq!(first, PayloadType::IdInitiator);
        assert_eq!(out, inner);
    }

    /// RFC 7383 section 2.5 wire shape: FragNum(2) | Total(2) | IV(16) | ciphertext | ICV(16).
    #[test]
    fn cbc_fragment_wire_layout() {
        let (enc, integ) = cbc_keys();
        let key = SkKey::CbcHmac { enc: &enc, integ: &integ };
        let frags = build_fragments(&header(), PayloadType::Nonce, &[1u8; 10], key, 1, 100).unwrap();
        let f = &frags[0];
        let body = &f[IkeHeader::LEN..];
        assert_eq!(u16::from_be_bytes([body[4], body[5]]), 1);
        assert_eq!(u16::from_be_bytes([body[6], body[7]]), 1);
        // 10 data bytes + pad-length byte, padded to one block.
        assert_eq!(body.len(), 4 + 4 + 16 + 16 + 16);
    }

    #[test]
    fn cbc_tampered_fragment_header_fails_icv() {
        let (enc, integ) = cbc_keys();
        let key = SkKey::CbcHmac { enc: &enc, integ: &integ };
        let mut frags = build_fragments(&header(), PayloadType::Nonce, &[7u8; 90], key, 1, 30).unwrap();
        frags[1][IkeHeader::LEN + 5] ^= 1; // Fragment Number is covered by the ICV
        assert_eq!(reassemble(&frags, key).unwrap_err(), IkeError::BadIntegrity);
        let mut frags = build_fragments(&header(), PayloadType::Nonce, &[7u8; 90], key, 1, 30).unwrap();
        let last = frags[0].len() - 1;
        frags[0][last] ^= 1;
        assert_eq!(reassemble(&frags, key).unwrap_err(), IkeError::BadIntegrity);
    }

    #[test]
    fn cbc_missing_fragment_is_rejected() {
        let (enc, integ) = cbc_keys();
        let key = SkKey::CbcHmac { enc: &enc, integ: &integ };
        let mut frags = build_fragments(&header(), PayloadType::Nonce, &[7u8; 90], key, 1, 30).unwrap();
        frags.pop();
        assert!(reassemble(&frags, key).is_err());
    }

    #[test]
    fn reassembler_collects_out_of_order_with_duplicates() {
        let (enc, integ) = cbc_keys();
        let key = SkKey::CbcHmac { enc: &enc, integ: &integ };
        let inner: Vec<u8> = (0..=200u8).collect();
        let frags = build_fragments(&header(), PayloadType::IdInitiator, &inner, key, 9, 50).unwrap();
        assert_eq!(frags.len(), 5);
        let mut r = Reassembler::new();
        for i in [3usize, 3, 0, 4, 0, 1] {
            assert!(r.feed(&frags[i], key).unwrap().is_none(), "incomplete after {i}");
        }
        let d = r.feed(&frags[2], key).unwrap().expect("complete");
        assert_eq!(d.first, PayloadType::IdInitiator);
        assert_eq!(d.inner, inner);
        assert_eq!(d.header.message_id, 1);
    }

    #[test]
    fn reassembler_passes_plain_sk_through_and_works_for_gcm() {
        let sk_e = [0x33u8; 36];
        let key = SkKey::Gcm(&sk_e);
        let mut r = Reassembler::new();
        let plain = crate::ikev2::sk::build_encrypted(header(), PayloadType::Nonce, &[1, 2, 3], key, &[5u8; 8]).unwrap();
        let d = r.feed(&plain, key).unwrap().unwrap();
        assert_eq!((d.first, d.inner), (PayloadType::Nonce, vec![1, 2, 3]));
        let frags = build_fragments(&header(), PayloadType::Nonce, &[4u8; 100], key, 1, 30).unwrap();
        let mut done = None;
        for f in frags.iter().rev() {
            done = r.feed(f, key).unwrap();
        }
        assert_eq!(done.unwrap().inner, vec![4u8; 100]);
    }

    #[test]
    fn reassembler_drops_bad_fragment_without_poisoning_state() {
        let (enc, integ) = cbc_keys();
        let key = SkKey::CbcHmac { enc: &enc, integ: &integ };
        let frags = build_fragments(&header(), PayloadType::Nonce, &[7u8; 90], key, 1, 30).unwrap();
        let mut r = Reassembler::new();
        let mut bad = frags[0].clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(r.feed(&bad, key).unwrap_err(), IkeError::BadIntegrity);
        let mut out = None;
        for f in &frags {
            out = r.feed(f, key).unwrap();
        }
        assert_eq!(out.unwrap().inner, vec![7u8; 90]);
    }

    #[test]
    fn reassembler_restarts_on_new_message_id() {
        let (enc, integ) = cbc_keys();
        let key = SkKey::CbcHmac { enc: &enc, integ: &integ };
        let mut h2 = header();
        h2.message_id = 2;
        let a = build_fragments(&header(), PayloadType::Nonce, &[1u8; 90], key, 1, 30).unwrap();
        let b = build_fragments(&h2, PayloadType::Nonce, &[2u8; 90], key, 50, 30).unwrap();
        let mut r = Reassembler::new();
        assert!(r.feed(&a[0], key).unwrap().is_none());
        let mut out = None;
        for f in &b {
            out = r.feed(f, key).unwrap();
        }
        assert_eq!(out.unwrap().inner, vec![2u8; 90]);
    }
}
