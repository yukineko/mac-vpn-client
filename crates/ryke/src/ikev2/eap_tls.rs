//! EAP-TLS (RFC 5216; TLS 1.3 per RFC 9190) — the peer (client) side, with
//! rustls as the TLS engine.
//!
//! EAP-TLS carries a TLS handshake inside EAP Request/Response packets of Type
//! 13. Each packet's method data is:
//!
//! ```text
//! Type(13) | Flags(L M S R R R R R) | [TLS Message Length (4), if L] | TLS data
//! ```
//!
//! - `S` (Start) opens the method (server → peer, no data).
//! - `M` (More fragments): the receiver answers each such fragment with an
//!   empty EAP-TLS packet (an ACK) and the sender continues.
//! - `L` (Length included): the first fragment carries the total length.
//!
//! When the handshake completes, both sides derive the MSK from TLS (RFC 5216
//! §2.3 / RFC 9190 §2.3); IKEv2 then keys its final AUTH payloads off it
//! (RFC 7296 §2.16).

use std::io::Read;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, RootCertStore};

use crate::error::IkeError;

/// EAP method Type for EAP-TLS.
pub const EAP_TYPE_TLS: u8 = 13;

/// EAP-TLS flags (RFC 5216 §3.1).
pub mod flags {
    pub const LENGTH: u8 = 0x80;
    pub const MORE: u8 = 0x40;
    pub const START: u8 = 0x20;
}

/// Default TLS payload bytes per EAP-TLS fragment. Keeps each IKE message well
/// under a 1280-byte path MTU (strongSwan's own default is 1024).
pub const DEFAULT_FRAGMENT_SIZE: usize = 1000;

/// Hard cap on a reassembled TLS message (defends the reassembly buffer).
const MAX_TLS_MESSAGE: usize = 64 * 1024;

/// Which TLS versions the peer offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersions {
    /// TLS 1.2 only (the classic RFC 5216 profile; what Windows 10 speaks).
    Tls12,
    /// TLS 1.2 and 1.3 (the server picks).
    Tls12And13,
}

/// Build the rustls client configuration for EAP-TLS: trust exactly the given
/// CA certificates (DER), present `chain` (leaf first) with `key`, and never
/// resume sessions (EAP-TLS here is always a full handshake).
pub fn client_config(
    cas: &[Vec<u8>],
    chain: Vec<Vec<u8>>,
    key: PrivateKeyDer<'static>,
    versions: TlsVersions,
) -> Result<Arc<ClientConfig>, IkeError> {
    let mut roots = RootCertStore::empty();
    for ca in cas {
        roots.add(CertificateDer::from(ca.clone())).map_err(|_| IkeError::Crypto("bad CA certificate"))?;
    }
    // ring's provider lacks post-quantum KX; strongSwan's EAP-TLS offers none either.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let vers: &[&'static rustls::SupportedProtocolVersion] = match versions {
        TlsVersions::Tls12 => &[&rustls::version::TLS12],
        TlsVersions::Tls12And13 => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let chain = chain.into_iter().map(CertificateDer::from).collect();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(vers)
        .map_err(|_| IkeError::Crypto("TLS version set unsupported"))?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|_| IkeError::Crypto("client certificate/key rejected by TLS"))?;
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_sni = true;
    Ok(Arc::new(cfg))
}

/// Like [`client_config`], but the client key lives outside the process (e.g. a
/// Secure Enclave key): TLS client signatures are made by `signer` as ECDSA
/// P-256 over SHA-256 (`ecdsa_secp256r1_sha256`). `chain[0]` must carry the
/// signer's public key.
pub fn client_config_with_signer(
    cas: &[Vec<u8>],
    chain: Vec<Vec<u8>>,
    signer: Arc<dyn crate::ikev2::sign::ExternalSigner>,
    versions: TlsVersions,
) -> Result<Arc<ClientConfig>, IkeError> {
    let mut roots = RootCertStore::empty();
    for ca in cas {
        roots.add(CertificateDer::from(ca.clone())).map_err(|_| IkeError::Crypto("bad CA certificate"))?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let vers: &[&'static rustls::SupportedProtocolVersion] = match versions {
        TlsVersions::Tls12 => &[&rustls::version::TLS12],
        TlsVersions::Tls12And13 => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let chain: Vec<CertificateDer<'static>> = chain.into_iter().map(CertificateDer::from).collect();
    let key = Arc::new(ExternalTlsKey(signer));
    let certified = Arc::new(rustls::sign::CertifiedKey::new(chain, key));
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(vers)
        .map_err(|_| IkeError::Crypto("TLS version set unsupported"))?
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(FixedClientCert(certified)));
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct FixedClientCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for FixedClientCert {
    fn resolve(&self, _hints: &[&[u8]], _schemes: &[rustls::SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

struct ExternalTlsKey(Arc<dyn crate::ikev2::sign::ExternalSigner>);

impl std::fmt::Debug for ExternalTlsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExternalTlsKey(ECDSA P-256)")
    }
}

impl rustls::sign::SigningKey for ExternalTlsKey {
    fn choose_scheme(&self, offered: &[rustls::SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(ExternalTlsSigner(self.0.clone())) as Box<dyn rustls::sign::Signer>)
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

struct ExternalTlsSigner(Arc<dyn crate::ikev2::sign::ExternalSigner>);

impl std::fmt::Debug for ExternalTlsSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExternalTlsSigner")
    }
}

impl rustls::sign::Signer for ExternalTlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        use sha2::Digest;
        let digest: [u8; 32] = sha2::Sha256::digest(message).into();
        self.0
            .sign_digest_p256(&digest)
            .map_err(|_| rustls::Error::General("external signer failed".into()))
    }
    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// Encode EAP-TLS method data (`Type | Flags | [Length] | data`).
fn method_data(flag_bits: u8, total_len: Option<usize>, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + data.len());
    out.push(EAP_TYPE_TLS);
    match total_len {
        Some(n) => {
            out.push(flag_bits | flags::LENGTH);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
        None => out.push(flag_bits),
    }
    out.extend_from_slice(data);
    out
}

/// Parse EAP-TLS method data (starting at the Type byte) into
/// `(flags, total length if L, TLS data)`.
pub fn parse_method_data(data: &[u8]) -> Result<(u8, Option<usize>, &[u8]), IkeError> {
    if data.len() < 2 || data[0] != EAP_TYPE_TLS {
        return Err(IkeError::Crypto("not an EAP-TLS packet"));
    }
    let f = data[1];
    if f & flags::LENGTH != 0 {
        if data.len() < 6 {
            return Err(IkeError::Truncated { need: 6, have: data.len() });
        }
        let n = u32::from_be_bytes([data[2], data[3], data[4], data[5]]) as usize;
        Ok((f, Some(n), &data[6..]))
    } else {
        Ok((f, None, &data[2..]))
    }
}

/// The EAP-TLS peer state machine. Feed it the method data of every
/// EAP-Request/TLS; it returns the method data of the EAP-Response.
pub struct EapTlsPeer {
    conn: ClientConnection,
    /// Reassembly of the server's current (possibly fragmented) TLS message.
    rx: Vec<u8>,
    rx_total: Option<usize>,
    /// Our outgoing TLS bytes, sent in fragments; `tx_off` = bytes already sent.
    tx: Vec<u8>,
    tx_off: usize,
    fragment_size: usize,
    started: bool,
}

impl EapTlsPeer {
    /// `server_name` is the DNS name the server's TLS certificate must carry.
    pub fn new(config: Arc<ClientConfig>, server_name: &str) -> Result<Self, IkeError> {
        let name = ServerName::try_from(server_name.to_string()).map_err(|_| IkeError::Crypto("invalid TLS server name"))?;
        let conn = ClientConnection::new(config, name).map_err(|_| IkeError::Crypto("TLS client setup failed"))?;
        Ok(EapTlsPeer {
            conn,
            rx: Vec::new(),
            rx_total: None,
            tx: Vec::new(),
            tx_off: 0,
            fragment_size: DEFAULT_FRAGMENT_SIZE,
            started: false,
        })
    }

    pub fn set_fragment_size(&mut self, n: usize) {
        self.fragment_size = n.max(64);
    }

    /// The empty EAP-TLS response: an ACK of a fragment, or "nothing to send".
    fn ack() -> Vec<u8> {
        method_data(0, None, &[])
    }

    /// The next fragment of our pending outgoing TLS data.
    fn next_fragment(&mut self) -> Vec<u8> {
        let remaining = self.tx.len() - self.tx_off;
        let first = self.tx_off == 0;
        let n = remaining.min(self.fragment_size);
        let chunk = self.tx[self.tx_off..self.tx_off + n].to_vec();
        self.tx_off += n;
        let more = self.tx_off < self.tx.len();
        let total = (first && more).then_some(self.tx.len());
        let out = method_data(if more { flags::MORE } else { 0 }, total, &chunk);
        if !more {
            self.tx.clear();
            self.tx_off = 0;
        }
        out
    }

    /// Process one EAP-Request/TLS (method data from the Type byte on) and
    /// return the EAP-Response/TLS method data to send back.
    pub fn handle_request(&mut self, data: &[u8]) -> Result<Vec<u8>, IkeError> {
        let (f, total, tls) = parse_method_data(data)?;

        // Mid-way through sending a fragmented message: the server must be
        // ACKing (empty request); answer with our next fragment.
        if self.tx_off > 0 {
            if !tls.is_empty() {
                return Err(IkeError::Crypto("EAP-TLS server sent data instead of a fragment ACK"));
            }
            return Ok(self.next_fragment());
        }

        if f & flags::START != 0 {
            if self.started {
                return Err(IkeError::Crypto("EAP-TLS Start repeated"));
            }
            self.started = true;
        } else {
            if !self.started {
                return Err(IkeError::Crypto("EAP-TLS data before Start"));
            }
            if self.rx.is_empty() {
                self.rx_total = total;
            }
            if self.rx.len() + tls.len() > MAX_TLS_MESSAGE {
                return Err(IkeError::Crypto("EAP-TLS message too large"));
            }
            self.rx.extend_from_slice(tls);
            if f & flags::MORE != 0 {
                return Ok(Self::ack());
            }
            if let Some(n) = self.rx_total {
                if n != self.rx.len() {
                    return Err(IkeError::Crypto("EAP-TLS reassembled length mismatch"));
                }
            }
            let rx = std::mem::take(&mut self.rx);
            self.rx_total = None;
            let mut cur: &[u8] = &rx;
            while !cur.is_empty() {
                self.conn.read_tls(&mut cur).map_err(|_| IkeError::Crypto("TLS read failed"))?;
                self.conn.process_new_packets().map_err(|_| IkeError::Crypto("TLS handshake failed"))?;
            }
            // Drain any application data (TLS 1.3 protected success indication).
            let mut sink = [0u8; 256];
            loop {
                match self.conn.reader().read(&mut sink) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(_) => break, // WouldBlock: nothing (more) buffered
                }
            }
        }

        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.tx).map_err(|_| IkeError::Crypto("TLS write failed"))?;
        }
        if self.tx.is_empty() {
            return Ok(Self::ack());
        }
        Ok(self.next_fragment())
    }

    /// Whether the TLS handshake has completed (server authenticated by TLS).
    pub fn is_complete(&self) -> bool {
        !self.conn.is_handshaking()
    }

    /// The negotiated TLS version, once known.
    pub fn tls_version(&self) -> Option<ProtocolVersion> {
        self.conn.protocol_version()
    }

    /// The 64-byte MSK (RFC 5216 §2.3 for TLS 1.2; RFC 9190 §2.3 for TLS 1.3).
    pub fn msk(&self) -> Result<[u8; 64], IkeError> {
        if !self.is_complete() {
            return Err(IkeError::Crypto("EAP-TLS handshake not complete"));
        }
        let km = match self.conn.protocol_version() {
            Some(ProtocolVersion::TLSv1_3) => self
                .conn
                .export_keying_material([0u8; 128], b"EXPORTER_EAP_TLS_Key_Material", Some(&[EAP_TYPE_TLS])),
            _ => self.conn.export_keying_material([0u8; 128], b"client EAP encryption", None),
        }
        .map_err(|_| IkeError::Crypto("TLS key export failed"))?;
        let mut msk = [0u8; 64];
        msk.copy_from_slice(&km[..64]);
        Ok(msk)
    }
}

#[cfg(test)]
pub(crate) mod test_server {
    //! A minimal EAP-TLS *server* for tests (drives a rustls ServerConnection).
    use super::*;
    use rustls::server::WebPkiClientVerifier;
    use rustls::{ServerConfig, ServerConnection};

    pub struct EapTlsServer {
        pub conn: ServerConnection,
        tx: Vec<u8>,
        tx_off: usize,
        rx: Vec<u8>,
        pub frag: usize,
    }

    pub fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/fixtures/eap_tls/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    pub fn pk8(name: &str) -> PrivateKeyDer<'static> {
        let pem = String::from_utf8(fixture(name)).unwrap();
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        PrivateKeyDer::Pkcs8(b64_decode(&b64).into())
    }

    fn b64_decode(s: &str) -> Vec<u8> {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for c in s.bytes().filter(|c| *c != b'=') {
            let v = T.iter().position(|x| *x == c).unwrap() as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    impl EapTlsServer {
        pub fn new(versions: TlsVersions) -> Self {
            // ring's provider lacks post-quantum KX; strongSwan's EAP-TLS offers none either.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(fixture("ca.der"))).unwrap();
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
            let vers: &[&'static rustls::SupportedProtocolVersion] = match versions {
                TlsVersions::Tls12 => &[&rustls::version::TLS12],
                TlsVersions::Tls12And13 => &[&rustls::version::TLS13, &rustls::version::TLS12],
            };
            let mut cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(vers)
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![CertificateDer::from(fixture("server.der"))], pk8("server.pk8.pem"))
                .unwrap();
            cfg.send_tls13_tickets = 0;
            EapTlsServer { conn: ServerConnection::new(Arc::new(cfg)).unwrap(), tx: Vec::new(), tx_off: 0, rx: Vec::new(), frag: 500 }
        }

        pub fn start() -> Vec<u8> {
            method_data(flags::START, None, &[])
        }

        /// Feed a peer response; return the next request, or `None` when the
        /// handshake is done and the peer has nothing left to say (→ EAP-Success).
        pub fn handle_response(&mut self, data: &[u8]) -> Option<Vec<u8>> {
            let (f, _total, tls) = parse_method_data(data).unwrap();
            if self.tx_off > 0 {
                assert!(tls.is_empty(), "peer must ACK our fragment");
                return Some(self.next_fragment());
            }
            self.rx.extend_from_slice(tls);
            if f & flags::MORE != 0 {
                return Some(method_data(0, None, &[]));
            }
            let rx = std::mem::take(&mut self.rx);
            let mut cur: &[u8] = &rx;
            while !cur.is_empty() {
                self.conn.read_tls(&mut cur).unwrap();
                self.conn.process_new_packets().unwrap();
            }
            if !self.conn.is_handshaking() && self.conn.protocol_version() == Some(ProtocolVersion::TLSv1_3) && rx.len() > 0 {
                // RFC 9190 protected success indication.
                use std::io::Write;
                self.conn.writer().write_all(&[0]).unwrap();
            }
            while self.conn.wants_write() {
                self.conn.write_tls(&mut self.tx).unwrap();
            }
            if self.tx.is_empty() {
                return None;
            }
            Some(self.next_fragment())
        }

        fn next_fragment(&mut self) -> Vec<u8> {
            let remaining = self.tx.len() - self.tx_off;
            let first = self.tx_off == 0;
            let n = remaining.min(self.frag);
            let chunk = self.tx[self.tx_off..self.tx_off + n].to_vec();
            self.tx_off += n;
            let more = self.tx_off < self.tx.len();
            let out = method_data(if more { flags::MORE } else { 0 }, (first && more).then_some(self.tx.len()), &chunk);
            if !more {
                self.tx.clear();
                self.tx_off = 0;
            }
            out
        }

        pub fn msk(&self) -> [u8; 64] {
            let km = match self.conn.protocol_version() {
                Some(ProtocolVersion::TLSv1_3) => self
                    .conn
                    .export_keying_material([0u8; 128], b"EXPORTER_EAP_TLS_Key_Material", Some(&[EAP_TYPE_TLS])),
                _ => self.conn.export_keying_material([0u8; 128], b"client EAP encryption", None),
            }
            .unwrap();
            km[..64].try_into().unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_server::*;
    use super::*;

    fn peer(versions: TlsVersions, server_name: &str) -> EapTlsPeer {
        let cfg = client_config(&[fixture("ca.der")], vec![fixture("client.der")], pk8("client.pk8.pem"), versions).unwrap();
        EapTlsPeer::new(cfg, server_name).unwrap()
    }

    /// Run the EAP-TLS method to completion; returns (peer, server, rounds).
    fn run(mut p: EapTlsPeer, mut s: EapTlsServer) -> Result<(EapTlsPeer, EapTlsServer, usize), IkeError> {
        let mut req = EapTlsServer::start();
        for round in 1..100 {
            let resp = p.handle_request(&req)?;
            match s.handle_response(&resp) {
                Some(next) => req = next,
                None => return Ok((p, s, round)),
            }
        }
        panic!("EAP-TLS did not converge");
    }

    #[test]
    fn tls12_handshake_fragments_and_agrees_on_msk() {
        let (p, s, rounds) = run(peer(TlsVersions::Tls12, "vpn.test.local"), EapTlsServer::new(TlsVersions::Tls12)).unwrap();
        assert!(p.is_complete());
        assert_eq!(p.tls_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(p.msk().unwrap(), s.msk());
        // Server flight (certs) > 500 bytes and our cert flight > 1000 → fragmented both ways.
        assert!(rounds > 4, "rounds = {rounds}");
    }

    #[test]
    fn tls13_handshake_agrees_on_msk() {
        let (p, s, _) =
            run(peer(TlsVersions::Tls12And13, "vpn.test.local"), EapTlsServer::new(TlsVersions::Tls12And13)).unwrap();
        assert_eq!(p.tls_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(p.msk().unwrap(), s.msk());
    }

    #[test]
    fn wrong_server_name_fails() {
        assert!(run(peer(TlsVersions::Tls12, "evil.test.local"), EapTlsServer::new(TlsVersions::Tls12)).is_err());
    }

    #[test]
    fn untrusted_ca_fails() {
        // Trust the client cert itself as the "CA": the server chain will not verify.
        let cfg =
            client_config(&[fixture("client.der")], vec![fixture("client.der")], pk8("client.pk8.pem"), TlsVersions::Tls12).unwrap();
        let p = EapTlsPeer::new(cfg, "vpn.test.local").unwrap();
        assert!(run(p, EapTlsServer::new(TlsVersions::Tls12)).is_err());
    }

    #[test]
    fn msk_unavailable_before_completion_and_data_before_start_rejected() {
        let mut p = peer(TlsVersions::Tls12, "vpn.test.local");
        assert!(p.msk().is_err());
        assert!(p.handle_request(&[EAP_TYPE_TLS, 0, 1, 2]).is_err());
    }

    #[test]
    fn method_data_roundtrip() {
        let d = method_data(flags::MORE, Some(5000), &[1, 2, 3]);
        let (f, n, tls) = parse_method_data(&d).unwrap();
        assert_eq!((f & flags::MORE, n, tls), (flags::MORE, Some(5000), &[1u8, 2, 3][..]));
    }

    #[test]
    fn external_signer_client_auth_tls12_and_13() {
        use crate::ikev2::sign::ExternalSigner;
        struct Soft(p256::ecdsa::SigningKey);
        impl ExternalSigner for Soft {
            fn sign_digest_p256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, IkeError> {
                use p256::ecdsa::signature::hazmat::PrehashSigner;
                let sig: p256::ecdsa::Signature = self.0.sign_prehash(digest).map_err(|_| IkeError::Crypto("sign"))?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
        }
        use p256::pkcs8::DecodePrivateKey;
        let pem = String::from_utf8(fixture("client_ec.pk8.pem")).unwrap();
        let key = p256::ecdsa::SigningKey::from_pkcs8_pem(&pem).unwrap();
        for v in [TlsVersions::Tls12, TlsVersions::Tls12And13] {
            let cfg = client_config_with_signer(
                &[fixture("ca.der")],
                vec![fixture("client_ec.der")],
                Arc::new(Soft(key.clone())),
                v,
            )
            .unwrap();
            let p = EapTlsPeer::new(cfg, "vpn.test.local").unwrap();
            let (p, s, _) = run(p, EapTlsServer::new(v)).unwrap();
            assert_eq!(p.msk().unwrap(), s.msk());
        }
    }
}
