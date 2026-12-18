#![cfg(target_os = "macos")]
//! R1: TunnelSettings.swift / RotationPolicy.swift behave as specified, checked by a
//! swiftc-built test executable whose exit status is asserted here (no skipping).

use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// SDK for swiftc: an explicit SDKROOT wins; otherwise the macOS SDK of the developer
/// directory chosen by `xcode-select`.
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

#[test]
fn swift_tunnel_settings_and_rotation_policy() {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(tmp).unwrap();
    let cache = tmp.join("swift-cache-tunnel-settings");
    let exe = tmp.join("swift-tunnel-settings-test");
    let _ = std::fs::remove_file(&exe);

    let r = root();
    let test_src = r.join("tests/swift/tunnel_settings_test.swift");
    let settings_src = r.join("apple/PacketTunnel/TunnelSettings.swift");
    let rotation_src = r.join("apple/PacketTunnel/RotationPolicy.swift");
    for p in [&test_src, &settings_src, &rotation_src] {
        assert!(p.exists(), "missing source: {}", p.display());
    }

    let (archive, libs) = build_staticlib();

    let mut cmd = Command::new("swiftc");
    if let Some(sdk) = selected_sdk_root() {
        cmd.env("SDKROOT", sdk);
    }
    cmd.current_dir(&r)
        .arg("-parse-as-library")
        .arg("-import-objc-header")
        .arg(r.join("include/ryke_vpn.h"))
        .arg(&test_src)
        .arg(&settings_src)
        .arg(&rotation_src)
        .arg(&archive)
        .arg("-framework")
        .arg("NetworkExtension")
        .arg("-framework")
        .arg("Foundation");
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

    let run = Command::new(&exe).output().expect("run tunnel-settings test");
    assert!(
        run.status.success(),
        "tunnel-settings test exited with {:?}\nstderr: {}\nstdout: {}",
        run.status,
        String::from_utf8_lossy(&run.stderr),
        String::from_utf8_lossy(&run.stdout)
    );
}
