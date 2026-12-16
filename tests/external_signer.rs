//! R2: ExternalSigner / SigningKey::External. Client authenticates with a
//! signer that wraps a software p256 key (call-counted), over loopback UDP.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use ryke::{
    AuthConfig, Client, DriverError, ExternalSigner, Identification, IkeError, LocalAuth, PeerAuth,
    SeedEntropy, Server, ServerEvent, SigningKey, VerifyingKey,
};
use ryke_eval::pki::{Ca, HOUR, T0};
use sha2::{Digest, Sha256};

const NOW: u64 = T0 + HOUR;
const FAIL_MSG: &str = "ryke-eval-test-signer-failure";

/// Wraps a software P-256 key and counts calls.
struct CountingSigner {
    key: P256SigningKey,
    calls: Arc<AtomicUsize>,
}

impl ExternalSigner for CountingSigner {
    fn sign_digest_p256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, IkeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let sig: Signature = self
            .key
            .sign_prehash(digest)
            .map_err(|_| IkeError::Crypto("test signer failed"))?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

/// Always fails with a test-specific error.
struct FailingSigner {
    calls: Arc<AtomicUsize>,
}

impl ExternalSigner for FailingSigner {
    fn sign_digest_p256(&self, _digest: &[u8; 32]) -> Result<Vec<u8>, IkeError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(IkeError::Crypto("ryke-eval-test-signer-failure"))
    }
}

fn p256_key(seed: u8) -> P256SigningKey {
    P256SigningKey::from_slice(&[seed; 32]).expect("valid scalar")
}

type Results = (Result<ServerEvent, DriverError>, Result<ServerEvent, DriverError>);

/// Client leaf for `key`, signed by `ca`, and a client AuthConfig using `signer`.
fn client_setup(
    ca: &Ca,
    key: &P256SigningKey,
    signer: Arc<dyn ExternalSigner>,
    expected_dns: &str,
) -> (AuthConfig, Vec<u8>) {
    let leaf_der = ca.issue_for_public_key(
        "client.example",
        T0 - HOUR,
        T0 + 24 * HOUR,
        &P256VerifyingKey::from(key),
    );
    let auth = AuthConfig {
        id: Identification::fqdn("client.example"),
        local: LocalAuth::Cert {
            key: SigningKey::External(signer),
            chain: vec![leaf_der.clone()],
        },
        peer: PeerAuth::Cert {
            cas: vec![ca.cert_der.clone()],
            expected_dns: Some(expected_dns.to_string()),
            now_unix: NOW,
        },
    };
    (auth, leaf_der)
}

fn server_auth(ca: &Ca, dns: &str) -> AuthConfig {
    let leaf = ca.issue(dns, T0 - HOUR, T0 + 24 * HOUR);
    AuthConfig {
        id: Identification::fqdn(&leaf.dns_name),
        local: LocalAuth::Cert { key: leaf.signing_key(), chain: leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns: None, now_unix: NOW },
    }
}

/// Runs server (two handle_one calls) on a thread and connects the client.
/// Returns the client's connect outcome (Ok -> None) and the server results.
fn run(server_auth: AuthConfig, client_auth: AuthConfig) -> (Option<DriverError>, Results) {
    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x1234), server_auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let addr = server.local_addr().unwrap();

    let (tx, rx) = mpsc::channel::<Results>();
    let handle = std::thread::spawn(move || {
        let e1 = server.handle_one();
        let e2 = server.handle_one();
        let _ = tx.send((e1, e2));
    });

    let mut client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x5678)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let res = client.connect(addr, &client_auth, 0x1000_0001);
    let client_err = res.err();

    let server_results = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    handle.join().unwrap();
    (client_err, server_results)
}

#[test]
fn external_signer_handshake_succeeds_and_is_called() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let key = p256_key(0x11);
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = Arc::new(CountingSigner { key: key.clone(), calls: calls.clone() });
    let (client_auth, _) = client_setup(&ca, &key, signer, "gw.example");

    let (client_err, (e1, e2)) = run(server_auth(&ca, "gw.example"), client_auth);
    assert!(client_err.is_none(), "client connect must succeed, got {client_err:?}");
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(matches!(e2, Ok(ServerEvent::Established { .. })), "got {e2:?}");
    assert!(calls.load(Ordering::SeqCst) >= 1, "external signer must be called");
}

#[test]
fn failing_signer_error_is_returned_from_connect() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let key = p256_key(0x22);
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = Arc::new(FailingSigner { calls: calls.clone() });
    let (client_auth, _) = client_setup(&ca, &key, signer, "gw.example");

    let (client_err, _server) = run(server_auth(&ca, "gw.example"), client_auth);
    assert!(
        matches!(&client_err, Some(DriverError::Ike(IkeError::Crypto("ryke-eval-test-signer-failure")))),
        "got {client_err:?}"
    );
    let ike = match client_err {
        Some(DriverError::Ike(e)) => Some(e),
        _ => None,
    };
    assert_eq!(ike, Some(IkeError::Crypto(FAIL_MSG)));
    assert!(calls.load(Ordering::SeqCst) >= 1, "failing signer must be called");
}

#[test]
fn sign_ecdsa_p256_raw_is_64_bytes_and_verifies() {
    let key = p256_key(0x33);
    let calls = Arc::new(AtomicUsize::new(0));
    let sk = SigningKey::External(Arc::new(CountingSigner { key: key.clone(), calls: calls.clone() }));
    let octets = b"ryke-eval method 9 signed octets";

    let raw = sk.sign_ecdsa_p256_raw(octets).expect("sign");
    assert_eq!(raw.len(), 64);
    let sig = Signature::from_slice(&raw).expect("r||s");
    let digest = Sha256::digest(octets);
    P256VerifyingKey::from(&key).verify_prehash(&digest, &sig).expect("verify_prehash");
    assert!(calls.load(Ordering::SeqCst) >= 1);
}

#[test]
fn sign_auth_data_verifies_with_verify_auth_data() {
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let key = p256_key(0x44);
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = Arc::new(CountingSigner { key: key.clone(), calls: calls.clone() });
    let (_, leaf_der) = client_setup(&ca, &key, signer.clone(), "gw.example");
    let sk = SigningKey::External(signer);
    let octets = b"ryke-eval RFC 7427 signed octets";

    let auth = sk.sign_auth_data(octets).expect("sign_auth_data");
    let vk = VerifyingKey::from_cert_der(&leaf_der).expect("from_cert_der");
    vk.verify_auth_data(&auth, octets).expect("verify_auth_data");
    assert!(calls.load(Ordering::SeqCst) >= 1);
}
