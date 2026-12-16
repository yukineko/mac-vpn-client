//! R2: certificate-authenticated IKEv2 handshake (RFC 7427, ECDSA P-256)
//! between ryke's Client and Server over loopback UDP.

use std::sync::mpsc;
use std::time::Duration;

use ryke::{
    AuthConfig, Client, DriverError, Identification, IkeError, LocalAuth, PeerAuth, SeedEntropy,
    Server, ServerEvent,
};
use ryke_eval::pki::{Ca, Leaf, HOUR, T0};

const NOW: u64 = T0 + HOUR;

fn make_ca(name: &str) -> Ca {
    Ca::generate(name, T0 - HOUR, T0 + 24 * HOUR)
}

fn issue(ca: &Ca, dns: &str) -> Leaf {
    ca.issue(dns, T0 - HOUR, T0 + 24 * HOUR)
}

fn auth_for(leaf: &Leaf, ca: &Ca, expected_dns: Option<String>) -> AuthConfig {
    AuthConfig {
        id: Identification::fqdn(&leaf.dns_name),
        local: LocalAuth::Cert { key: leaf.signing_key(), chain: leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns, now_unix: NOW },
    }
}

type Results = (Result<ServerEvent, DriverError>, Result<ServerEvent, DriverError>);

/// Runs a server (IKE_SA_INIT + IKE_AUTH = two handle_one calls) on a thread,
/// connects a client, and returns the client result and the server results.
fn run(
    server_auth: AuthConfig,
    client_auth: AuthConfig,
) -> (bool, Option<IkeError>, Results) {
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
    let (ok, ike_err) = match res {
        Ok(_) => (true, None),
        Err(DriverError::Ike(e)) => (false, Some(e)),
        Err(DriverError::Io(_)) => (false, None),
    };

    let server_results = rx.recv_timeout(Duration::from_secs(15)).expect("server thread result");
    handle.join().unwrap();
    (ok, ike_err, server_results)
}

#[test]
fn cert_handshake_succeeds() {
    let ca = make_ca("test-ca");
    let server_leaf = issue(&ca, "gw.example");
    let client_leaf = issue(&ca, "client.example");

    let server_auth = auth_for(&server_leaf, &ca, None);
    let client_auth = auth_for(&client_leaf, &ca, Some(server_leaf.dns_name.clone()));

    let (ok, _, (e1, e2)) = run(server_auth, client_auth);
    assert!(ok, "client connect must succeed");
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(matches!(e2, Ok(ServerEvent::Established { .. })), "got {e2:?}");
}

#[test]
fn client_cert_from_other_ca_is_rejected_by_server() {
    let ca = make_ca("test-ca");
    let other_ca = make_ca("other-ca");
    let server_leaf = issue(&ca, "gw.example");
    let rogue_client_leaf = issue(&other_ca, "client.example");

    let server_auth = auth_for(&server_leaf, &ca, None);
    // Client trusts the real CA (so it would accept the server) but presents a
    // leaf signed by another CA.
    let client_auth = auth_for(&rogue_client_leaf, &ca, Some(server_leaf.dns_name.clone()));

    let (ok, _, (e1, e2)) = run(server_auth, client_auth);
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(
        matches!(e2, Err(DriverError::Ike(IkeError::AuthFailed))),
        "server must reject with AuthFailed, got {e2:?}"
    );
    assert!(!ok, "client connect must fail");
}

#[test]
fn server_cert_with_wrong_san_is_rejected_by_client() {
    let ca = make_ca("test-ca");
    let expected_dns = "gw.example";
    let server_leaf = issue(&ca, "evil.example");
    let client_leaf = issue(&ca, "client.example");

    let server_auth = auth_for(&server_leaf, &ca, None);
    let client_auth = auth_for(&client_leaf, &ca, Some(expected_dns.to_string()));

    let (ok, ike_err, (e1, e2)) = run(server_auth, client_auth);
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(
        matches!(e2, Ok(ServerEvent::Established { .. })),
        "server side auth must succeed, got {e2:?}"
    );
    assert!(!ok, "client connect must fail");
    assert_eq!(ike_err, Some(IkeError::AuthFailed));
}
