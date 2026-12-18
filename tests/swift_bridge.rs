#![cfg(target_os = "macos")]
//! R2: RykeBridge.swift connects to a forked loopback Server with a software
//! SecKey and echoes N=50 packets without loss or modification.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use p256::ecdsa::{SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use ryke::{
    AuthConfig, Identification, LocalAuth, PeerAuth, SeedEntropy, Server, ServerEvent,
    ServerTunnelConfig, Tunnel,
};
use ryke_eval::pki::{Ca, HOUR, T0};
use sha2::{Digest, Sha256};

const N: usize = 50;
const NOW: u64 = T0 + HOUR;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SDK chosen by `xcode-select`, unless SDKROOT is already set.
fn selected_sdk_root() -> Option<String> {
    if std::env::var_os("SDKROOT").is_some() {
        return None;
    }
    let dev = Command::new("xcode-select").arg("-p").output().ok()?;
    let dev = String::from_utf8(dev.stdout).ok()?.trim().to_string();
    let sdk = Command::new("xcrun")
        .env("DEVELOPER_DIR", &dev)
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .ok()?;
    let sdk = String::from_utf8(sdk.stdout).ok()?.trim().to_string();
    (!sdk.is_empty()).then_some(sdk)
}

/// Builds the staticlib; returns (.a path, native-static-libs tokens).
fn build_staticlib() -> (PathBuf, Vec<String>) {
    let out = Command::new(env!("CARGO"))
        .current_dir(root())
        .args(["rustc", "--lib", "--crate-type", "staticlib", "--message-format=json"])
        .args(["--", "--print", "native-static-libs"])
        .output()
        .expect("spawn cargo rustc");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "cargo rustc failed:\n{stderr}\n{stdout}");

    let mut archive: Option<PathBuf> = None;
    let mut libs: Option<String> = None;
    for line in stdout.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        match v["reason"].as_str() {
            Some("compiler-artifact") => {
                if let Some(files) = v["filenames"].as_array() {
                    for f in files.iter().filter_map(|f| f.as_str()) {
                        if f.ends_with(".a") {
                            archive = Some(PathBuf::from(f));
                        }
                    }
                }
            }
            Some("compiler-message") => {
                let m = v["message"]["message"].as_str().unwrap_or("");
                if let Some(rest) = m.strip_prefix("native-static-libs:") {
                    libs = Some(rest.to_string());
                }
            }
            _ => {}
        }
    }
    if libs.is_none() {
        for line in stderr.lines() {
            if let Some(i) = line.find("native-static-libs:") {
                libs = Some(line[i + "native-static-libs:".len()..].to_string());
            }
        }
    }
    let archive = archive.unwrap_or_else(|| panic!("no staticlib .a in cargo output:\n{stdout}"));
    assert!(archive.exists(), "staticlib missing: {}", archive.display());
    let libs = libs.unwrap_or_else(|| panic!("no native-static-libs note:\n{stderr}\n{stdout}"));
    (archive, libs.split_whitespace().map(|s| s.to_string()).collect())
}

fn build_swift(tmp: &Path) -> PathBuf {
    let cache = tmp.join("swift-cache");
    let exe = tmp.join("swift-bridge-test");
    let _ = std::fs::remove_file(&exe);
    let (archive, libs) = build_staticlib();

    let mut cmd = Command::new("swiftc");
    if let Some(sdk) = selected_sdk_root() {
        cmd.env("SDKROOT", sdk);
    }
    cmd.current_dir(root())
        .arg("-parse-as-library")
        .arg("-import-objc-header")
        .arg(root().join("include/ryke_vpn.h"))
        .arg(root().join("tests/swift/bridge_test.swift"))
        .arg(root().join("apple/PacketTunnel/RykeBridge.swift"))
        .arg(root().join("apple/PacketTunnel/TunnelSettings.swift"))
        .arg(&archive);
    let mut it = libs.iter();
    while let Some(t) = it.next() {
        if t == "-framework" {
            let f = it.next().expect("framework name after -framework");
            cmd.arg("-framework").arg(f);
        } else if t.starts_with("-l") || t.starts_with("-L") {
            cmd.arg(t);
        }
    }
    cmd.arg("-module-cache-path").arg(&cache).arg("-o").arg(&exe);
    let b = cmd.output().expect("spawn swiftc");
    assert!(
        b.status.success(),
        "swiftc failed ({:?}):\n{}",
        b.status,
        String::from_utf8_lossy(&b.stderr)
    );
    exe
}

fn line_value<'a>(stdout: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("swift output has no `{key}=` line:\n{stdout}"))
        .trim()
}

#[test]
fn swift_bridge_echoes_50_packets_through_forked_server() {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR")).join("swift-bridge");
    std::fs::create_dir_all(&tmp).unwrap();

    // PKI: server leaf from the CA; client leaf bound to a software p256 key.
    let ca = Ca::generate("test-ca", T0 - HOUR, T0 + 24 * HOUR);
    let server_leaf = ca.issue("gw.example", T0 - HOUR, T0 + 24 * HOUR);
    let client_key = P256SigningKey::from_slice(&[0x42; 32]).expect("valid scalar");
    let client_leaf_der = ca.issue_for_public_key(
        "client.example",
        T0 - HOUR,
        T0 + 24 * HOUR,
        &P256VerifyingKey::from(&client_key),
    );

    // Private key as X9.63: 04 || X || Y || D (97 bytes).
    let mut x963 = client_key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    assert_eq!(x963.len(), 65);
    x963.extend_from_slice(&client_key.to_bytes());
    assert_eq!(x963.len(), 97);

    let leaf_path = tmp.join("client-leaf.der");
    let ca_path = tmp.join("ca.der");
    let key_path = tmp.join("client-key.x963");
    std::fs::write(&leaf_path, &client_leaf_der).unwrap();
    std::fs::write(&ca_path, &ca.cert_der).unwrap();
    std::fs::write(&key_path, &x963).unwrap();

    // Build first so the Server's read timeout does not run during compilation.
    let exe = build_swift(&tmp);

    // Fork Server with virtual IP, 2 DNS, 2 routes.
    let server_auth = AuthConfig {
        id: Identification::fqdn(&server_leaf.dns_name),
        local: LocalAuth::Cert { key: server_leaf.signing_key(), chain: server_leaf.chain() },
        peer: PeerAuth::Cert { cas: vec![ca.cert_der.clone()], expected_dns: None, now_unix: NOW },
    };
    let mut server = Server::bind("127.0.0.1:0", SeedEntropy::new(0x5151), server_auth).unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    server.set_tunnel_config(ServerTunnelConfig {
        assign_ipv4: Some(ip(10, 8, 0, 5)),
        dns: vec![ip(10, 0, 0, 53), ip(10, 0, 0, 54)],
        remote_ts: vec![
            (ip(10, 0, 0, 0), ip(10, 255, 255, 255)),
            (ip(192, 168, 100, 0), ip(192, 168, 100, 255)),
        ],
    });
    let addr = server.local_addr().unwrap();

    // Echo thread: 50 packets back as-is; returns (echo count, digest of digests).
    let (tx, rx) = mpsc::channel::<(usize, [u8; 32])>();
    let handle = std::thread::spawn(move || {
        let _e1 = server.handle_one();
        let e2 = server.handle_one();
        let mut count = 0usize;
        let mut concat: Vec<u8> = Vec::new();
        if let Ok(ServerEvent::Established { spi_i, spi_r, .. }) = &e2 {
            let child = server.take_child(*spi_i, *spi_r).expect("child sa");
            let peer = server.peer_addr(*spi_i, *spi_r).expect("peer addr");
            let transport = server.into_transport();
            let mut t = Tunnel::new(child, transport, peer);
            t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            while count < N {
                let Ok((pkt, nh)) = t.recv() else { break };
                concat.extend_from_slice(&Sha256::digest(&pkt));
                if t.send(&pkt, nh).is_err() {
                    break;
                }
                count += 1;
            }
        }
        let digest: [u8; 32] = Sha256::digest(&concat).into();
        tx.send((count, digest)).unwrap();
    });

    let run = Command::new(&exe)
        .arg(addr.to_string())
        .arg("client.example")
        .arg("gw.example")
        .arg(&leaf_path)
        .arg(&ca_path)
        .arg(&key_path)
        .arg(NOW.to_string())
        .output()
        .expect("run swift-bridge-test");
    let stdout = String::from_utf8_lossy(&run.stdout).to_string();
    let stderr = String::from_utf8_lossy(&run.stderr).to_string();

    let (echoed, echo_digest) = rx.recv_timeout(Duration::from_secs(30)).expect("echo thread result");
    handle.join().expect("echo thread join");

    assert!(
        run.status.success(),
        "swift-bridge-test exited with {:?}\nstderr: {stderr}\nstdout: {stdout}",
        run.status
    );

    assert_eq!(
        line_value(&stdout, "tunnel"),
        "ip=10.8.0.5;dns=10.0.0.53,10.0.0.54;\
         routes=10.0.0.0-10.255.255.255,192.168.100.0-192.168.100.255",
        "TunnelInfo reported by Swift"
    );
    assert_eq!(echoed, N, "Server echoed {N} packets");
    assert_eq!(line_value(&stdout, "sent_count"), N.to_string());
    assert_eq!(
        line_value(&stdout, "sent_digest"),
        hex(&echo_digest),
        "Swift sent-packet digest equals the Server-side echoed digest"
    );
}
