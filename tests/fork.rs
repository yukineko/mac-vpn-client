// R1: ryke 0.3.0 のフォーク(crates/ryke/)が [patch.crates-io] で解決されること。
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let p = root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{} を読めない: {e}", p.display()))
}

fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|e| panic!("{} を canonicalize できない: {e}", p.display()))
}

#[test]
fn cargo_metadata_resolves_ryke_to_fork() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata を起動できない");
    assert!(
        out.status.success(),
        "cargo metadata --locked が失敗(Cargo.lock 未更新の可能性): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("metadata が JSON でない");
    let pkgs = v["packages"].as_array().expect("packages が配列でない");
    let ryke: Vec<&serde_json::Value> = pkgs.iter().filter(|p| p["name"] == "ryke").collect();
    assert_eq!(ryke.len(), 1, "name == ryke のパッケージがちょうど1つではない: {}", ryke.len());
    let p = ryke[0];

    let mp = p["manifest_path"].as_str().expect("manifest_path が文字列でない");
    let expected = canon(&root().join("crates/ryke/Cargo.toml"));
    assert_eq!(
        canon(Path::new(mp)),
        expected,
        "ryke が crates/ryke ではなく別の場所(registry 版の疑い)に解決された: {mp}"
    );
    assert_eq!(p["version"], "0.3.0", "ryke の version が 0.3.0 でない: {}", p["version"]);
    assert_eq!(p["license"], "MIT", "ryke の license が MIT でない: {}", p["license"]);
}

#[test]
fn license_md_has_mit_and_upstream_author() {
    let s = read("crates/ryke/LICENSE.md");
    assert!(s.contains("MIT"), "crates/ryke/LICENSE.md に MIT が無い");
    assert!(s.contains("Chebotarev"), "crates/ryke/LICENSE.md に Chebotarev が無い");
}

#[test]
fn fork_md_mentions_upstream_version() {
    let s = read("crates/ryke/FORK.md");
    assert!(s.contains("0.3.0"), "crates/ryke/FORK.md に 0.3.0 が無い");
}

#[test]
fn root_manifest_keeps_pin_and_patches_to_path() {
    let s = read("Cargo.toml");
    assert!(
        s.lines().any(|l| l.replace(' ', "") == "ryke=\"=0.3.0\""),
        "ルート Cargo.toml に依存宣言 `ryke = \"=0.3.0\"` が無い"
    );
    let idx = s
        .find("[patch.crates-io]")
        .unwrap_or_else(|| panic!("ルート Cargo.toml に [patch.crates-io] 節が無い"));
    let rest = &s[idx + "[patch.crates-io]".len()..];
    let section = match rest.find("\n[") {
        Some(end) => &rest[..end],
        None => rest,
    };
    let line = section
        .lines()
        .find(|l| l.trim_start().starts_with("ryke"))
        .unwrap_or_else(|| panic!("[patch.crates-io] 節に ryke の指定が無い"));
    assert!(
        line.contains("crates/ryke"),
        "[patch.crates-io] の ryke に path = \"crates/ryke\" が無い: {line}"
    );
}
