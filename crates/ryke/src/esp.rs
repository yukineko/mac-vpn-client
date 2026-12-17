//! Userspace ESP (RFC 4303) in tunnel mode with AES-256-GCM (RFC 4106).
//!
//! `ryke` encrypts and decrypts the tunneled IP packets itself — it does not use
//! the OS kernel's IPsec stack. An ESP packet on the wire:
//!
//! ```text
//! SPI(4) | SeqNum(4) | IV(8) | ciphertext | ICV(16)
//! ```
//!
//! where the ciphertext covers `{ inner IP packet | padding | pad length | next
//! header }` and the AEAD associated data is `SPI | SeqNum`. The GCM nonce is
//! `salt(4) ‖ IV(8)`; the salt comes from the CHILD-SA key material (the last 4
//! bytes of the 36-byte AES-GCM key), and the IV is the packet's sequence number
//! (unique per key, as GCM requires).

use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::crypto::derive_child_keys;
use crate::error::IkeError;
use crate::role::Role;

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 4;
const IV_LEN: usize = 8;
const ICV_LEN: usize = 16;
const ESP_HEADER_LEN: usize = 8; // SPI + SeqNum

/// Next Header values for tunnel-mode inner packets.
pub mod next_header {
    pub const IPV4: u8 = 4;
    pub const IPV6: u8 = 41;
}

/// One direction of an ESP security association: AES-256-GCM, tunnel mode,
/// non-ESN. Holds the SPI to stamp on outbound packets, the key + salt, and the
/// outbound sequence counter.
pub struct EspSa {
    spi: u32,
    key: [u8; KEY_LEN],
    salt: [u8; SALT_LEN],
    seq: u32,
    /// Receive-side anti-replay window (RFC 4303 §3.4.3).
    replay: Mutex<ReplayWindow>,
    /// `Some` for AES-256-CBC + HMAC-SHA2-256-128 (RFC 3602 / RFC 4868); then
    /// `key`/`salt` are unused.
    cbc: Option<CbcHmacKeys>,
}

struct CbcHmacKeys {
    enc: [u8; 32],
    integ: [u8; 32],
}

const CBC_BLOCK: usize = 16;

/// 64-wide sliding window: `top` is the highest accepted sequence, bit i of
/// `bitmap` marks `top - i` as received.
#[derive(Default)]
struct ReplayWindow {
    top: u32,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, seq: u32) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.top {
            return true;
        }
        let diff = self.top - seq;
        diff < 64 && self.bitmap & (1u64 << diff) == 0
    }

    fn record(&mut self, seq: u32) {
        if seq > self.top {
            let shift = seq - self.top;
            self.bitmap = if shift >= 64 { 0 } else { self.bitmap << shift };
            self.bitmap |= 1;
            self.top = seq;
        } else {
            self.bitmap |= 1u64 << (self.top - seq);
        }
    }
}

impl EspSa {
    /// `key_material` is 36 bytes: a 32-byte AES-256 key + a 4-byte salt, as
    /// produced by [`crate::derive_child_keys`] for AES-GCM.
    pub fn new(spi: u32, key_material: &[u8]) -> Result<Self, IkeError> {
        if key_material.len() != KEY_LEN + SALT_LEN {
            return Err(IkeError::Crypto("ESP key material must be 36 bytes (32-byte key + 4-byte salt)"));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&key_material[..KEY_LEN]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&key_material[KEY_LEN..]);
        Ok(EspSa { spi, key, salt, seq: 0, replay: Mutex::new(ReplayWindow::default()), cbc: None })
    }

    /// AES-256-CBC + HMAC-SHA2-256-128 (the suite strongSwan's
    /// `esp=aes256-sha256` selects): a 32-byte encryption key and a 32-byte
    /// integrity key, as produced by [`crate::derive_child_keys`].
    pub fn new_cbc_hmac(spi: u32, enc: &[u8], integ: &[u8]) -> Result<Self, IkeError> {
        let (Ok(enc), Ok(integ)) = (<[u8; 32]>::try_from(enc), <[u8; 32]>::try_from(integ)) else {
            return Err(IkeError::Crypto("ESP CBC/HMAC keys must be 32 bytes each"));
        };
        Ok(EspSa {
            spi,
            key: [0u8; KEY_LEN],
            salt: [0u8; SALT_LEN],
            seq: 0,
            replay: Mutex::new(ReplayWindow::default()),
            cbc: Some(CbcHmacKeys { enc, integ }),
        })
    }

    fn cbc_icv(integ: &[u8], data: &[u8]) -> [u8; ICV_LEN] {
        use hmac::{Hmac, Mac};
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(integ).expect("any key length");
        mac.update(data);
        let mut out = [0u8; ICV_LEN];
        out.copy_from_slice(&mac.finalize().into_bytes()[..ICV_LEN]);
        out
    }

    fn seal_cbc(&mut self, inner: &[u8], next_header: u8) -> Result<Vec<u8>, IkeError> {
        let k = self.cbc.as_ref().expect("cbc keys");
        self.seq = self.seq.checked_add(1).ok_or(IkeError::Crypto("ESP sequence number exhausted; rekey required"))?;
        let seq = self.seq;
        // IV = AES_K(SPI | seq | 0^8): unpredictable without the key, unique per packet.
        let iv: [u8; CBC_BLOCK] = {
            use aes::cipher::{BlockEncrypt, KeyInit as _};
            let c = aes::Aes256::new_from_slice(&k.enc).expect("32-byte key");
            let mut b = aes::Block::default();
            b[..4].copy_from_slice(&self.spi.to_be_bytes());
            b[4..8].copy_from_slice(&seq.to_be_bytes());
            c.encrypt_block(&mut b);
            b.into()
        };
        let unpadded = inner.len() + 2;
        let pad = (CBC_BLOCK - unpadded % CBC_BLOCK) % CBC_BLOCK;
        let mut plaintext = Vec::with_capacity(unpadded + pad);
        plaintext.extend_from_slice(inner);
        for i in 0..pad {
            plaintext.push((i + 1) as u8);
        }
        plaintext.push(pad as u8);
        plaintext.push(next_header);
        let ct = crate::ikev2::sk::cbc_encrypt(&k.enc, &iv, &plaintext)?;
        let mut out = Vec::with_capacity(ESP_HEADER_LEN + CBC_BLOCK + ct.len() + ICV_LEN);
        out.extend_from_slice(&self.spi.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        let icv = Self::cbc_icv(&k.integ, &out);
        out.extend_from_slice(&icv);
        Ok(out)
    }

    fn open_cbc(&self, packet: &[u8]) -> Result<(Vec<u8>, u8), IkeError> {
        let k = self.cbc.as_ref().expect("cbc keys");
        let min = ESP_HEADER_LEN + CBC_BLOCK + CBC_BLOCK + ICV_LEN;
        if packet.len() < min {
            return Err(IkeError::Truncated { need: min, have: packet.len() });
        }
        let spi = u32::from_be_bytes(packet[0..4].try_into().unwrap());
        if spi != self.spi {
            return Err(IkeError::Crypto("ESP SPI does not match this SA"));
        }
        let seq = u32::from_be_bytes(packet[4..8].try_into().unwrap());
        if !self.replay.lock().unwrap_or_else(|e| e.into_inner()).check(seq) {
            return Err(IkeError::Crypto("ESP replayed or out-of-window sequence number"));
        }
        let (authed, icv) = packet.split_at(packet.len() - ICV_LEN);
        let want = Self::cbc_icv(&k.integ, authed);
        if want.iter().zip(icv).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
            return Err(IkeError::BadIntegrity);
        }
        let iv = &authed[ESP_HEADER_LEN..ESP_HEADER_LEN + CBC_BLOCK];
        let plaintext = crate::ikev2::sk::cbc_decrypt(&k.enc, iv, &authed[ESP_HEADER_LEN + CBC_BLOCK..])?;
        {
            let mut w = self.replay.lock().unwrap_or_else(|e| e.into_inner());
            if !w.check(seq) {
                return Err(IkeError::Crypto("ESP replayed or out-of-window sequence number"));
            }
            w.record(seq);
        }
        let next_header = plaintext[plaintext.len() - 1];
        let pad_len = plaintext[plaintext.len() - 2] as usize;
        if plaintext.len() < 2 + pad_len {
            return Err(IkeError::Crypto("ESP pad length exceeds plaintext"));
        }
        Ok((plaintext[..plaintext.len() - 2 - pad_len].to_vec(), next_header))
    }

    pub fn spi(&self) -> u32 {
        self.spi
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key).expect("32-byte AES key")
    }

    fn nonce(&self, iv: &[u8; IV_LEN]) -> [u8; SALT_LEN + IV_LEN] {
        let mut nonce = [0u8; SALT_LEN + IV_LEN];
        nonce[..SALT_LEN].copy_from_slice(&self.salt);
        nonce[SALT_LEN..].copy_from_slice(iv);
        nonce
    }

    /// Encrypt an inner IP packet into an ESP packet (tunnel mode). Advances the
    /// sequence number, which must never repeat under one key.
    pub fn seal(&mut self, inner: &[u8], next_header: u8) -> Result<Vec<u8>, IkeError> {
        if self.cbc.is_some() {
            return self.seal_cbc(inner, next_header);
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(IkeError::Crypto("ESP sequence number exhausted; rekey required"))?;
        let seq = self.seq;
        let iv = (seq as u64).to_be_bytes();

        // plaintext = inner | padding | pad_len | next_header, padded so that
        // (inner + padding + 2) is a multiple of 4 (RFC 4303 §2.4).
        let unpadded = inner.len() + 2;
        let pad = (4 - (unpadded % 4)) % 4;
        let mut plaintext = Vec::with_capacity(inner.len() + pad + 2);
        plaintext.extend_from_slice(inner);
        for i in 0..pad {
            plaintext.push((i + 1) as u8); // ESP padding is 1, 2, 3, …
        }
        plaintext.push(pad as u8);
        plaintext.push(next_header);

        let mut aad = [0u8; ESP_HEADER_LEN];
        aad[..4].copy_from_slice(&self.spi.to_be_bytes());
        aad[4..].copy_from_slice(&seq.to_be_bytes());

        let ct_and_tag = self
            .cipher()
            .encrypt(Nonce::from_slice(&self.nonce(&iv)), Payload { msg: &plaintext, aad: &aad })
            .map_err(|_| IkeError::Crypto("ESP encryption failed"))?;

        let mut out = Vec::with_capacity(ESP_HEADER_LEN + IV_LEN + ct_and_tag.len());
        out.extend_from_slice(&self.spi.to_be_bytes());
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct_and_tag);
        Ok(out)
    }

    /// Decrypt an ESP packet, returning the inner IP packet and its Next Header.
    /// The packet's SPI must match this SA.
    pub fn open(&self, packet: &[u8]) -> Result<(Vec<u8>, u8), IkeError> {
        if self.cbc.is_some() {
            return self.open_cbc(packet);
        }
        let min = ESP_HEADER_LEN + IV_LEN + ICV_LEN;
        if packet.len() < min {
            return Err(IkeError::Truncated { need: min, have: packet.len() });
        }
        let spi = u32::from_be_bytes(packet[0..4].try_into().unwrap());
        if spi != self.spi {
            return Err(IkeError::Crypto("ESP SPI does not match this SA"));
        }
        let seq = u32::from_be_bytes(packet[4..8].try_into().unwrap());
        if !self.replay.lock().unwrap_or_else(|e| e.into_inner()).check(seq) {
            return Err(IkeError::Crypto("ESP replayed or out-of-window sequence number"));
        }
        let iv: [u8; IV_LEN] = packet[8..16].try_into().unwrap();
        let ct_and_tag = &packet[16..];

        let mut aad = [0u8; ESP_HEADER_LEN];
        aad.copy_from_slice(&packet[0..ESP_HEADER_LEN]); // SPI | SeqNum

        let plaintext = self
            .cipher()
            .decrypt(Nonce::from_slice(&self.nonce(&iv)), Payload { msg: ct_and_tag, aad: &aad })
            .map_err(|_| IkeError::BadIntegrity)?;

        // ICV verified: record the sequence number (re-check under the lock).
        {
            let mut w = self.replay.lock().unwrap_or_else(|e| e.into_inner());
            if !w.check(seq) {
                return Err(IkeError::Crypto("ESP replayed or out-of-window sequence number"));
            }
            w.record(seq);
        }

        // Trailer: [ … | padding(pad_len) | pad_len | next_header ].
        if plaintext.len() < 2 {
            return Err(IkeError::Crypto("ESP plaintext shorter than its trailer"));
        }
        let next_header = plaintext[plaintext.len() - 1];
        let pad_len = plaintext[plaintext.len() - 2] as usize;
        if plaintext.len() < 2 + pad_len {
            return Err(IkeError::Crypto("ESP pad length exceeds plaintext"));
        }
        let inner = plaintext[..plaintext.len() - 2 - pad_len].to_vec();
        Ok((inner, next_header))
    }
}

/// Both ESP directions for one endpoint of a CHILD SA (AES-GCM-256).
pub struct ChildSa {
    /// SA we encrypt outbound traffic on (stamped with the peer's SPI).
    pub outbound: EspSa,
    /// SA we decrypt inbound traffic on (our own SPI).
    pub inbound: EspSa,
}

impl ChildSa {
    /// Derive both ESP SAs from the IKE SA's `SK_d`, the two nonces, our role,
    /// and the two ESP SPIs (`local_spi` is the SPI we chose in our SA payload;
    /// `peer_spi` is the SPI the peer chose). RFC 7296 §2.17: `encr_i` is the
    /// initiator's outbound key, `encr_r` the responder's; a packet carries the
    /// SPI of the SA that *receives* it.
    pub fn derive(sk_d: &[u8], ni: &[u8], nr: &[u8], role: Role, local_spi: u32, peer_spi: u32) -> ChildSa {
        // AES-GCM-256: 36-byte key material per direction, no separate integ key.
        let keys = derive_child_keys(sk_d, ni, nr, KEY_LEN + SALT_LEN, 0);
        let esp = |spi: u32, material: &[u8]| EspSa::new(spi, material).expect("36-byte child key");
        match role {
            Role::Initiator => ChildSa {
                outbound: esp(peer_spi, &keys.encr_i),
                inbound: esp(local_spi, &keys.encr_r),
            },
            Role::Responder => ChildSa {
                outbound: esp(peer_spi, &keys.encr_r),
                inbound: esp(local_spi, &keys.encr_i),
            },
        }
    }
}

impl ChildSa {
    /// Like [`ChildSa::derive`] for AES-256-CBC + HMAC-SHA2-256-128
    /// (32-byte encryption + 32-byte integrity key per direction).
    pub fn derive_cbc_hmac(sk_d: &[u8], ni: &[u8], nr: &[u8], role: Role, local_spi: u32, peer_spi: u32) -> ChildSa {
        let k = derive_child_keys(sk_d, ni, nr, 32, 32);
        let esp = |spi: u32, e: &[u8], i: &[u8]| EspSa::new_cbc_hmac(spi, e, i).expect("32-byte keys");
        match role {
            Role::Initiator => ChildSa {
                outbound: esp(peer_spi, &k.encr_i, &k.integ_i),
                inbound: esp(local_spi, &k.encr_r, &k.integ_r),
            },
            Role::Responder => ChildSa {
                outbound: esp(peer_spi, &k.encr_r, &k.integ_r),
                inbound: esp(local_spi, &k.encr_i, &k.integ_i),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let km = [0x42u8; 36];
        let mut tx = EspSa::new(0xCAFE_BABE, &km).unwrap();
        let rx = EspSa::new(0xCAFE_BABE, &km).unwrap();

        let inner = b"a pretend inner IP packet with some length".to_vec();
        let packet = tx.seal(&inner, next_header::IPV4).unwrap();
        assert_eq!(&packet[0..4], &0xCAFE_BABEu32.to_be_bytes()); // SPI on the wire

        let (out, nh) = rx.open(&packet).unwrap();
        assert_eq!(out, inner);
        assert_eq!(nh, next_header::IPV4);
    }

    #[test]
    fn various_lengths_roundtrip_with_correct_padding() {
        let km = [9u8; 36];
        for len in 0..40 {
            let mut tx = EspSa::new(1, &km).unwrap();
            let rx = EspSa::new(1, &km).unwrap();
            let inner: Vec<u8> = (0..len as u8).collect();
            let packet = tx.seal(&inner, next_header::IPV6).unwrap();
            // ciphertext (after SPI|Seq|IV, before the 16-byte tag) is 4-aligned.
            let ct_len = packet.len() - ESP_HEADER_LEN - IV_LEN - ICV_LEN;
            assert_eq!(ct_len % 4, 0, "len {len}");
            let (out, nh) = rx.open(&packet).unwrap();
            assert_eq!(out, inner);
            assert_eq!(nh, next_header::IPV6);
        }
    }

    #[test]
    fn sequence_increments_and_nonces_differ() {
        let mut tx = EspSa::new(1, &[1u8; 36]).unwrap();
        let p1 = tx.seal(b"x", 4).unwrap();
        let p2 = tx.seal(b"x", 4).unwrap();
        assert_ne!(&p1[4..8], &p2[4..8]); // sequence number advanced
        assert_ne!(p1, p2); // distinct ciphertext (distinct nonce)
    }

    #[test]
    fn wrong_spi_is_rejected() {
        let mut tx = EspSa::new(10, &[2u8; 36]).unwrap();
        let rx = EspSa::new(11, &[2u8; 36]).unwrap();
        let packet = tx.seal(b"hello", 4).unwrap();
        assert!(matches!(rx.open(&packet), Err(IkeError::Crypto(_))));
    }

    #[test]
    fn tampering_and_wrong_key_are_rejected() {
        let mut tx = EspSa::new(5, &[3u8; 36]).unwrap();
        let rx = EspSa::new(5, &[3u8; 36]).unwrap();
        let mut packet = tx.seal(b"hello world", 4).unwrap();
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert_eq!(rx.open(&packet).unwrap_err(), IkeError::BadIntegrity);

        let mut tx2 = EspSa::new(5, &[7u8; 36]).unwrap();
        let rx2 = EspSa::new(5, &[8u8; 36]).unwrap();
        let good = tx2.seal(b"y", 4).unwrap();
        assert_eq!(rx2.open(&good).unwrap_err(), IkeError::BadIntegrity);
    }

    #[test]
    fn cbc_hmac_seal_open_roundtrip_and_replay() {
        let (e, i) = ([1u8; 32], [2u8; 32]);
        let mut tx = EspSa::new_cbc_hmac(7, &e, &i).unwrap();
        let rx = EspSa::new_cbc_hmac(7, &e, &i).unwrap();
        for len in 0..40usize {
            let inner: Vec<u8> = (0..len as u8).collect();
            let p = tx.seal(&inner, next_header::IPV4).unwrap();
            assert_eq!((p.len() - ESP_HEADER_LEN - CBC_BLOCK - ICV_LEN) % CBC_BLOCK, 0);
            let (out, nh) = rx.open(&p).unwrap();
            assert_eq!((out, nh), (inner, next_header::IPV4));
            assert!(rx.open(&p).is_err(), "replay rejected");
        }
        let mut p = tx.seal(b"x", 4).unwrap();
        p[20] ^= 1;
        assert_eq!(rx.open(&p).unwrap_err(), IkeError::BadIntegrity);
    }

    #[test]
    fn cbc_child_sa_directions_pair_up() {
        let sk_d = [5u8; 32];
        let (ni, nr) = ([1u8; 32], [2u8; 32]);
        let mut a = ChildSa::derive_cbc_hmac(&sk_d, &ni, &nr, Role::Initiator, 0x11, 0x22);
        let mut b = ChildSa::derive_cbc_hmac(&sk_d, &ni, &nr, Role::Responder, 0x22, 0x11);
        let p = a.outbound.seal(b"hello", 4).unwrap();
        assert_eq!(b.inbound.open(&p).unwrap().0, b"hello");
        let q = b.outbound.seal(b"world", 4).unwrap();
        assert_eq!(a.inbound.open(&q).unwrap().0, b"world");
    }
}
