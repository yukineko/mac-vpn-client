// R1: normal 依存グラフの license 検査。
// dev-dependency: serde_json (cargo metadata の JSON を読むため。実装担当が Cargo.toml に追加すること)
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::process::Command;

use ryke_eval::license::allowed;
use serde_json::Value;

// ---------- allowed() の単体テスト ----------

#[test]
fn slash_means_or() {
    assert!(allowed("MIT/Apache-2.0"));
}

#[test]
fn parens_and_precedence() {
    assert!(allowed("(MIT OR Apache-2.0) AND Unicode-3.0"));
}

#[test]
fn and_with_gpl_rejected() {
    assert!(!allowed("MIT AND GPL-3.0"));
}

#[test]
fn or_of_copyleft_rejected() {
    assert!(!allowed("GPL-2.0 OR LGPL-2.1"));
}

#[test]
fn empty_rejected() {
    assert!(!allowed(""));
    assert!(!allowed("   "));
}

#[test]
fn with_exception_treated_as_base() {
    assert!(allowed("Apache-2.0 WITH LLVM-exception"));
    assert!(allowed("MIT OR Apache-2.0 WITH LLVM-exception"));
    assert!(!allowed("GPL-2.0 WITH Classpath-exception-2.0"));
}

#[test]
fn not_on_list_rejected() {
    assert!(!allowed("MPL-2.0"));
    assert!(!allowed("Unlicense"));
    assert!(!allowed("BSL-1.0"));
}

#[test]
fn whole_allow_list_accepted() {
    for l in [
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Zlib",
        "CC0-1.0",
        "Unicode-3.0",
        "Unicode-DFS-2016",
    ] {
        assert!(allowed(l), "{l} should be allowed");
    }
}

#[test]
fn or_needs_one_allowed() {
    assert!(allowed("MIT OR GPL-3.0"));
    assert!(allowed("GPL-3.0 OR MIT"));
    assert!(allowed("GPL-3.0/MIT"));
    assert!(!allowed("MPL-2.0 OR GPL-3.0"));
}

#[test]
fn and_needs_all_allowed() {
    assert!(allowed("MIT AND ISC"));
    assert!(!allowed("MIT AND MPL-2.0"));
    assert!(!allowed("MPL-2.0 AND MIT"));
}

#[test]
fn and_binds_tighter_than_or() {
    // MIT OR (GPL AND ISC) -> MIT で満たせる
    assert!(allowed("MIT OR GPL-3.0 AND ISC"));
    // (GPL AND MIT) OR ISC -> ISC で満たせる
    assert!(allowed("GPL-3.0 AND MIT OR ISC"));
    // (MIT AND GPL) OR (GPL AND ISC) -> どちらも不可
    assert!(!allowed("MIT AND GPL-3.0 OR GPL-3.0 AND ISC"));
    // 括弧で優先を変えると不可になる: (MIT OR GPL) AND GPL
    assert!(!allowed("(MIT OR GPL-3.0) AND GPL-3.0"));
}

#[test]
fn nested_parens() {
    assert!(allowed("((MIT))"));
    assert!(allowed("(MIT AND (ISC OR GPL-3.0)) OR Zlib"));
    assert!(!allowed("(MIT AND (GPL-3.0 OR AGPL-3.0)) OR LGPL-2.1"));
}

#[test]
fn copyleft_families_rejected() {
    for l in ["GPL-3.0", "LGPL-2.1", "AGPL-3.0", "GPL-3.0-or-later", "LGPL-3.0-only", "AGPL-3.0-or-later"] {
        assert!(!allowed(l), "{l} must be rejected");
    }
}

// ---------- 依存グラフのテスト ----------

fn cargo_metadata() -> Value {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let out = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("failed to run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata --locked failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("cargo metadata output is not valid JSON")
}

#[test]
fn normal_dependency_licenses_are_allowed() {
    let meta = cargo_metadata();

    let packages = meta["packages"].as_array().expect("packages array");
    // id -> (name, version, license)
    let mut by_id: BTreeMap<String, (String, String, Option<String>)> = BTreeMap::new();
    for p in packages {
        let id = p["id"].as_str().expect("package id").to_string();
        let name = p["name"].as_str().expect("package name").to_string();
        let version = p["version"].as_str().expect("package version").to_string();
        let license = p["license"].as_str().map(|s| s.to_string());
        by_id.insert(id, (name, version, license));
    }

    let resolve = &meta["resolve"];
    assert!(resolve.is_object(), "resolve is missing from cargo metadata");
    let root = resolve["root"]
        .as_str()
        .expect("resolve.root must be a package id (single root crate)")
        .to_string();

    let mut deps_of: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for n in resolve["nodes"].as_array().expect("resolve.nodes") {
        let id = n["id"].as_str().expect("node id").to_string();
        let mut v = Vec::new();
        for d in n["deps"].as_array().expect("node deps") {
            let pkg = d["pkg"].as_str().expect("dep pkg").to_string();
            let normal = d["dep_kinds"]
                .as_array()
                .expect("dep_kinds")
                .iter()
                .any(|k| k["kind"].is_null());
            v.push((pkg, normal));
        }
        deps_of.insert(id, v);
    }

    // ルートから normal 依存だけを BFS
    let mut seen: HashSet<String> = HashSet::new();
    let mut q: VecDeque<String> = VecDeque::new();
    seen.insert(root.clone());
    q.push_back(root.clone());
    while let Some(id) = q.pop_front() {
        let deps = deps_of
            .get(&id)
            .unwrap_or_else(|| panic!("no resolve node for {id}"));
        for (pkg, normal) in deps {
            if *normal && seen.insert(pkg.clone()) {
                q.push_back(pkg.clone());
            }
        }
    }
    seen.remove(&root);

    let mut reached: Vec<&(String, String, Option<String>)> = Vec::new();
    for id in &seen {
        reached.push(by_id.get(id).unwrap_or_else(|| panic!("package {id} missing from packages")));
    }
    reached.sort();

    assert!(
        reached.iter().any(|(n, v, _)| n == "ryke" && v == "0.3.0"),
        "ryke 0.3.0 is not in the normal dependency graph; reached: {:?}",
        reached.iter().map(|(n, v, _)| format!("{n} {v}")).collect::<Vec<_>>()
    );

    let mut violations = Vec::new();
    for (name, version, license) in &reached {
        match license {
            None => violations.push(format!("{name} {version}: license missing")),
            Some(l) if l.trim().is_empty() => {
                violations.push(format!("{name} {version}: license empty"))
            }
            Some(l) if !allowed(l) => {
                violations.push(format!("{name} {version}: license {l:?} not allowed"))
            }
            _ => {}
        }
    }
    assert!(
        violations.is_empty(),
        "{} license violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}
