//! R4: a 4-hour client certificate is accepted by the server inside its validity
//! window and rejected with `AuthFailed` after it expires.

use std::sync::mpsc;
use std::time::Duration;

use ryke::{
    AuthConfig, Client, DriverError, Identification, IkeError, LocalAuth, PeerAuth, SeedEntropy, Server,
    ServerEvent,
};
use ryke_eval::pki::{Ca, Leaf, HOUR, T0};

const SERVER_DNS: &str = "gw.example";
const CLIENT_DNS: &str = "client.example";

struct Pki {
    ca: Ca,
    server_leaf: Leaf,
    client_leaf: Leaf,
}

fn pki() -> Pki {
    let ca = Ca::generate("ryke-eval test CA", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = ca.issue(SERVER_DNS, T0 - HOUR, T0 + 24 * HOUR);
    // Short-lived client certificate: valid for exactly 4 hours from T0.
    let client_leaf = ca.issue(CLIENT_DNS, T0, T0 + 4 * HOUR);
    Pki { ca, server_leaf, client_leaf }
}

fn server_cfg(p: &Pki, server_now: u64) -> AuthConfig {
    AuthConfig {
        id: Identification::fqdn(SERVER_DNS),
        local: LocalAuth::Cert { key: p.server_leaf.signing_key(), chain: p.server_leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![p.ca.cert_der.clone()], expected_dns: None, now_unix: server_now },
    }
}

fn client_cfg(p: &Pki) -> AuthConfig {
    AuthConfig {
        id: Identification::fqdn(CLIENT_DNS),
        local: LocalAuth::Cert { key: p.client_leaf.signing_key(), chain: p.client_leaf.chain() },
        peer: PeerAuth::Cert {
            cas: vec![p.ca.cert_der.clone()],
            expected_dns: Some(p.server_leaf.dns_name.clone()),
            now_unix: T0 + HOUR,
        },
    }
}

/// Runs the server on its own thread for two `handle_one` calls (SA_INIT, then
/// IKE_AUTH) and returns both results over a channel.
fn spawn_server(
    p: &Pki,
    server_now: u64,
) -> (std::net::SocketAddr, mpsc::Receiver<(Result<ServerEvent, DriverError>, Result<ServerEvent, DriverError>)>) {
    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x1234), server_cfg(p, server_now)).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let r1 = server.handle_one();
        let r2 = server.handle_one();
        let _ = tx.send((r1, r2));
    });
    (addr, rx)
}

fn new_client() -> Client<SeedEntropy> {
    let mut client = Client::bind("127.0.0.1:0", SeedEntropy::new(0x5678)).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client
}

#[test]
fn client_cert_accepted_within_validity() {
    let p = pki();
    let (addr, rx) = spawn_server(&p, T0 + HOUR);
    let mut client = new_client();

    let result = client.connect(addr, &client_cfg(&p), 0x1234_5678);
    let (sa, server_id, _child, _assigned) = result.expect("connect must succeed inside validity");
    assert_eq!(server_id, Identification::fqdn(SERVER_DNS));

    let (e1, e2) = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    match e2 {
        Ok(ServerEvent::Established { peer_id, spi_i, spi_r }) => {
            assert_eq!(peer_id, Identification::fqdn(CLIENT_DNS));
            assert_eq!(spi_i, sa.spi_i);
            assert_eq!(spi_r, sa.spi_r);
        }
        other => panic!("expected Established, got {other:?}"),
    }
}

#[test]
fn client_cert_rejected_after_expiry() {
    let p = pki();
    let (addr, rx) = spawn_server(&p, T0 + 5 * HOUR);
    let mut client = new_client();

    let result = client.connect(addr, &client_cfg(&p), 0x1234_5678);
    assert!(result.is_err(), "connect must fail when the server rejects the expired client cert");

    let (e1, e2) = rx.recv_timeout(Duration::from_secs(10)).expect("server thread result");
    assert!(matches!(e1, Ok(ServerEvent::SaInit { .. })), "got {e1:?}");
    assert!(
        matches!(e2, Err(DriverError::Ike(IkeError::AuthFailed))),
        "expected Err(Ike(AuthFailed)), got {e2:?}"
    );
}
