#![cfg(target_os = "macos")]
//! R3: the PacketTunnel network-extension sources compile and link into a dylib with swiftc,
//! the dylib defines the provider class and ryke_vpn_connect, and Info.plist / entitlements
//! carry the values an NE packet-tunnel extension needs.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn ext_dir() -> PathBuf {
    root().join("apple/PacketTunnel")
}

const SWIFT_FILES: [&str; 4] = [
    "PacketTunnelProvider.swift",
    "RykeBridge.swift",
    "TunnelSettings.swift",
    "RotationPolicy.swift",
];

const PROVIDER_CLASS: &str = "_OBJC_CLASS_$__TtC12PacketTunnel20PacketTunnelProvider";

/// SDK for swiftc: an explicit SDKROOT wins; otherwise the macOS SDK of the developer
/// directory chosen by xcode-select.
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

/// Builds the PacketTunnel dylib once per test process and returns its path.
fn dylib() -> &'static Path {
    static DYLIB: OnceLock<PathBuf> = OnceLock::new();
    DYLIB.get_or_init(|| {
        let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
        std::fs::create_dir_all(tmp).unwrap();
        let cache = tmp.join("ne-provider-cache");
        let out = tmp.join("libPacketTunnel.dylib");
        let _ = std::fs::remove_file(&out);

        let (archive, libs) = build_staticlib();

        let mut cmd = Command::new("swiftc");
        if let Some(sdk) = selected_sdk_root() {
            cmd.env("SDKROOT", sdk);
        }
        cmd.current_dir(root())
            .args(["-parse-as-library", "-emit-library", "-module-name", "PacketTunnel"])
            .arg("-import-objc-header")
            .arg(root().join("include/ryke_vpn.h"));
        for f in SWIFT_FILES {
            let p = ext_dir().join(f);
            assert!(p.is_file(), "missing source: {}", p.display());
            cmd.arg(p);
        }
        cmd.arg(&archive)
            .args(["-framework", "NetworkExtension", "-framework", "Security"]);
        let mut it = libs.iter();
        while let Some(t) = it.next() {
            if t == "-framework" {
                let f = it.next().expect("framework name after -framework");
                cmd.arg("-framework").arg(f);
            } else if t.starts_with("-l") || t.starts_with("-L") {
                cmd.arg(t);
            }
        }
        cmd.arg("-module-cache-path").arg(&cache).arg("-o").arg(&out);
        let b = cmd.output().expect("spawn swiftc");
        assert!(
            b.status.success(),
            "swiftc failed ({:?}):\n{}",
            b.status,
            String::from_utf8_lossy(&b.stderr)
        );
        assert!(out.is_file(), "dylib not produced: {}", out.display());
        out
    })
}

/// Returns the nm type letter of `symbol` (exact name match), if the symbol is listed.
fn nm_type(symbol: &str) -> Option<char> {
    let o = Command::new("nm").arg("-g").arg(dylib()).output().expect("spawn nm");
    assert!(o.status.success(), "nm failed: {}", String::from_utf8_lossy(&o.stderr));
    let text = String::from_utf8_lossy(&o.stdout).to_string();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() >= 2 && toks[toks.len() - 1] == symbol {
            let ty = toks[toks.len() - 2];
            if ty.len() == 1 {
                return ty.chars().next();
            }
        }
    }
    None
}

#[test]
fn dylib_builds() {
    assert!(dylib().is_file());
}

#[test]
fn provider_class_is_defined_not_undefined() {
    let ty = nm_type(PROVIDER_CLASS)
        .unwrap_or_else(|| panic!("{PROVIDER_CLASS} not present in nm output"));
    assert!(
        ty != 'U' && ty != 'u',
        "{PROVIDER_CLASS} is undefined (type {ty}); it must be defined by the dylib"
    );
}

#[test]
fn ryke_vpn_connect_is_defined_text_symbol() {
    let ty = nm_type("_ryke_vpn_connect").expect("_ryke_vpn_connect not present in nm output");
    assert_eq!(ty, 'T', "_ryke_vpn_connect must be defined (T), got {ty}");
}

fn plutil_lint(p: &Path) {
    let o = Command::new("plutil").arg("-lint").arg(p).output().expect("spawn plutil");
    assert!(
        o.status.success(),
        "plutil -lint failed for {}:\n{}{}",
        p.display(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn plutil_extract_raw(p: &Path, keypath: &str) -> String {
    let o = Command::new("plutil")
        .args(["-extract", keypath, "raw", "-o", "-"])
        .arg(p)
        .output()
        .expect("spawn plutil");
    assert!(
        o.status.success(),
        "plutil -extract {keypath} failed for {}:\n{}",
        p.display(),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn plutil_json(p: &Path) -> serde_json::Value {
    let o = Command::new("plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(p)
        .output()
        .expect("spawn plutil");
    assert!(
        o.status.success(),
        "plutil -convert json failed for {}:\n{}",
        p.display(),
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).expect("plutil json output parses")
}

#[test]
fn plists_lint_clean() {
    plutil_lint(&ext_dir().join("Info.plist"));
    plutil_lint(&ext_dir().join("PacketTunnel.entitlements"));
}

#[test]
fn info_plist_extension_point_is_packet_tunnel() {
    let v = plutil_extract_raw(
        &ext_dir().join("Info.plist"),
        "NSExtension.NSExtensionPointIdentifier",
    );
    assert_eq!(v, "com.apple.networkextension.packet-tunnel");
}

#[test]
fn info_plist_principal_class_is_module_qualified_provider() {
    let v = plutil_extract_raw(
        &ext_dir().join("Info.plist"),
        "NSExtension.NSExtensionPrincipalClass",
    );
    assert_eq!(v, "$(PRODUCT_MODULE_NAME).PacketTunnelProvider");
}

#[test]
fn entitlements_declare_packet_tunnel_provider_and_keychain_groups() {
    let v = plutil_json(&ext_dir().join("PacketTunnel.entitlements"));
    let ne = v
        .get("com.apple.developer.networking.networkextension")
        .unwrap_or_else(|| panic!("entitlements lack networkextension key: {v}"))
        .as_array()
        .unwrap_or_else(|| panic!("networkextension entitlement is not an array: {v}"));
    assert!(
        ne.iter().any(|e| e.as_str() == Some("packet-tunnel-provider")),
        "networkextension array lacks packet-tunnel-provider: {ne:?}"
    );
    assert!(
        v.get("keychain-access-groups").is_some(),
        "entitlements lack keychain-access-groups: {v}"
    );
}
