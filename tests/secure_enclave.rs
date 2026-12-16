#![cfg(target_os = "macos")]
//! R3: Secure Enclave backed ExternalSigner (macOS only). Tests never skip:
//! if the Secure Enclave is unavailable, generate() fails and the test panics
//! with the Security framework's error description.

use std::sync::{mpsc, Arc};
use std::time::Duration;

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use ryke::{
    AuthConfig, Client, DriverError, Identification, LocalAuth, PeerAuth, SeedEntropy, Server,
    ServerEvent, SigningKey,
};
use ryke_eval::pki::{Ca, HOUR, T0};
use ryke_eval::secure_enclave::SecureEnclaveSigner;
use sha2::{Digest, Sha256};

const NOW: u64 = T0 + HOUR;

fn new_signer() -> SecureEnclaveSigner {
    match SecureEnclaveSigner::generate() {
        Ok(s) => s,
        Err(e) => panic!("SecureEnclaveSigner::generate() failed (Secure Enclave unavailable?): {e}"),
    }
}

#[test]
fn se_key_signs_digest_and_verifies() {
    let signer = new_signer();
    let pk = signer.public_key_sec1();
    assert_eq!(pk.len(), 65, "SEC1 uncompressed public key must be 65 bytes");
    assert_eq!(pk[0], 0x04, "SEC1 uncompressed tag must be 0x04");
    let vk = VerifyingKey::from_sec1_bytes(&pk).expect("public key parses as P-256");

    let digest: [u8; 32] = Sha256::digest(b"ryke secure enclave signer test message").into();
    let s: &dyn ryke::ExternalSigner = &signer;
    let der = s.sign_digest_p256(&digest).expect("sign_digest_p256");
    let sig = Signature::from_der(&der).expect("signature is X9.62 DER");
    vk.verify_prehash(&digest, &sig).expect("signature verifies with SE public key");
}

#[test]
fn se_private_key_cannot_be_exported() {
    let signer = new_signer();
    assert!(
        signer.private_key_external_representation().is_none(),
        "private key on the Secure Enclave must not be exportable"
    );
}

type Results = (Result<ServerEvent, DriverError>, Result<ServerEvent, DriverError>);

#[test]
fn se_key_loopback_handshake_established() {
    let signer = Arc::new(new_signer());
    let vk = VerifyingKey::from_sec1_bytes(&signer.public_key_sec1()).expect("public key");

    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = ca.issue("gw.example", T0 - HOUR, T0 + 24 * HOUR);
    let client_dns = "client.example";
    let client_cert = ca.issue_for_public_key(client_dns, T0 - HOUR, T0 + 24 * HOUR, &vk);

    let server_auth = AuthConfig {
        id: Identification::fqdn(&server_leaf.dns_name),
        local: LocalAuth::Cert { key: server_leaf.signing_key(), chain: server_leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns: None, now_unix: NOW },
    };
    let client_auth = AuthConfig {
        id: Identification::fqdn(client_dns),
        local: LocalAuth::Cert {
            key: SigningKey::External(signer.clone()),
            chain: vec![client_cert],
        },
        peer: PeerAuth::Cert {
            cas: vec![ca.cert_der.clone()],
            expected_dns: Some(server_leaf.dns_name.clone()),
            now_unix: NOW,
        },
    };

    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x1234), server_auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let addr = server.local_addr().unwrap();

    let (tx, rx) = mpsc::channel::<Results>();
    let handle = std::thread::spawn(move || {
        let e1 = server.handle_one();
        let e2 = server.handle_one();
        tx.send((e1, e2)).unwrap();
    });

    let mut client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x5678)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let res = client.connect(addr, &client_auth, 0x1000_0001);

    let (e1, e2) = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    handle.join().unwrap();

    assert!(res.is_ok(), "client connect must succeed, got {:?}", res.err());
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(matches!(e2, Ok(ServerEvent::Established { .. })), "got {e2:?}");
}
