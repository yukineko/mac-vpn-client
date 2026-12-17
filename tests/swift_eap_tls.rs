#![cfg(target_os = "macos")]
//! The Swift wrapper (swift/RykeVPN.swift) type-checks against include/ryke_vpn.h
//! through the CRykeVPN module map.

use std::path::PathBuf;
use std::process::Command;

/// 期待: swiftc -typecheck が swift/RykeVPN.swift を include/module.modulemap 経由でエラーなく通す
#[test]
fn swift_wrapper_typechecks() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out = Command::new("xcrun")
        .args(["swiftc", "-typecheck", "-I"])
        .arg(root.join("include"))
        .arg(root.join("swift/RykeVPN.swift"))
        .output()
        .expect("spawn xcrun swiftc");
    assert!(
        out.status.success(),
        "swiftc -typecheck failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
