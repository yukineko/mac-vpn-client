#![cfg(target_os = "macos")]
//! R4: Swift calls ryke_vpn_build_csr with a Secure Enclave key (no skipping).

use std::path::{Path, PathBuf};
use std::process::Command;

use der::{Decode, Encode};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use x509_cert::request::CertReq;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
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
        // Fallback: plain-text note on stderr.
        for line in stderr.lines() {
            if let Some(i) = line.find("native-static-libs:") {
                libs = Some(line[i + "native-static-libs:".len()..].to_string());
            }
        }
    }
    let archive = archive.unwrap_or_else(|| panic!("no staticlib .a in cargo output:\n{stdout}"));
    assert!(archive.exists(), "staticlib missing: {}", archive.display());
    let libs = libs.unwrap_or_else(|| panic!("no native-static-libs note:\n{stderr}\n{stdout}"));
    let toks: Vec<String> = libs.split_whitespace().map(|s| s.to_string()).collect();
    (archive, toks)
}

fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn field<'a>(stdout: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("smoke output has no `{key}=` line:\n{stdout}"))
        .trim()
}

#[test]
fn swift_secure_enclave_csr_smoke() {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(tmp).unwrap();
    let cache = tmp.join("swift-cache");
    let exe = tmp.join("swift-smoke");
    let _ = std::fs::remove_file(&exe);

    let smoke_src = root().join("tests/swift/smoke.swift");
    let source = std::fs::read_to_string(&smoke_src).expect("read smoke.swift");
    assert!(
        source.contains("kSecAttrTokenIDSecureEnclave"),
        "smoke.swift must use kSecAttrTokenIDSecureEnclave"
    );

    let (archive, libs) = build_staticlib();

    let mut cmd = Command::new("swiftc");
    cmd.current_dir(root())
        .arg("-import-objc-header")
        .arg(root().join("include/ryke_vpn.h"))
        .arg(&smoke_src)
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

    let r = Command::new(&exe).output().expect("run swift-smoke");
    let stdout = String::from_utf8_lossy(&r.stdout).to_string();
    let stderr = String::from_utf8_lossy(&r.stderr).to_string();
    assert!(
        r.status.success(),
        "swift-smoke exited with {:?} (Secure Enclave unavailable counts as failure):\nstderr: {stderr}\nstdout: {stdout}",
        r.status
    );

    let pubkey = from_hex(field(&stdout, "pubkey"));
    let tokenid = field(&stdout, "tokenid");
    let csr_der = from_hex(field(&stdout, "csr"));

    assert_eq!(tokenid, "com.apple.setoken", "key is not Secure Enclave backed");
    assert_eq!(pubkey.len(), 65, "SEC1 uncompressed P-256 key");
    assert_eq!(pubkey[0], 0x04);

    let csr = CertReq::from_der(&csr_der).expect("CSR DER parses as CertReq");
    let spki_bytes = csr.info.public_key.subject_public_key.raw_bytes();
    assert_eq!(spki_bytes, pubkey.as_slice(), "SPKI key equals Swift pubkey");

    // The signature must verify with the Swift key: the callback really signed.
    let vk = VerifyingKey::from_sec1_bytes(spki_bytes).expect("SPKI holds a P-256 point");
    let info_der = csr.info.to_der().expect("info encodes");
    let sig = Signature::from_der(csr.signature.raw_bytes()).expect("X9.62 DER signature");
    vk.verify(&info_der, &sig).expect("CSR signature verifies under Swift pubkey");

    // Negative control: tampered info must not verify.
    let mut bad = info_der.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(vk.verify(&bad, &sig).is_err());
}
