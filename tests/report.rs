// R5: docs/evaluation/ryke.md の機械検査。
// dev-dependency: regex, serde_json
use regex::Regex;
use std::path::{Path, PathBuf};
use std::process::Command;

const LABELS: [&str; 12] = [
    "DH グループ",
    "署名方式",
    "外部署名器",
    "NAT-T",
    "MOBIKE",
    "CHILD_SA rekey",
    "再認証",
    "anti-replay",
    "Traffic Selector",
    "DNS",
    "IPv6",
    "証明書検証範囲",
];
const VERDICTS: [&str; 4] = ["可", "不可", "部分", "未検証"];

fn report() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/evaluation/ryke.md");
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{} を読めない: {e}", p.display()))
}

/// `## <heading>` の節本文(次の `## ` 見出しまで)。見出し行は含まない。
fn section(text: &str, heading: &str) -> Result<String, String> {
    let want = format!("## {heading}");
    let mut found = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if found {
            if line.starts_with("## ") {
                break;
            }
            out.push(line);
        } else if line.trim_end() == want {
            found = true;
        }
    }
    if found {
        Ok(out.join("\n"))
    } else {
        Err(format!("見出し `{want}` がない"))
    }
}

fn cells(line: &str) -> Vec<String> {
    let t = line.trim();
    let t = t.strip_prefix('|').unwrap_or(t);
    let t = t.strip_suffix('|').unwrap_or(t);
    t.split('|').map(|c| c.trim().to_string()).collect()
}

fn is_separator(cs: &[String]) -> bool {
    !cs.is_empty()
        && cs
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
}

/// 機能対応表のデータ行(各行は [項目, 判定, 根拠, 所見])。
fn table_rows(text: &str) -> Result<Vec<Vec<String>>, Vec<String>> {
    let sec = section(text, "機能対応表").map_err(|e| vec![e])?;
    let mut errs = Vec::new();
    let mut rows = Vec::new();
    let mut header_seen = false;
    for line in sec.lines() {
        if !line.trim_start().starts_with('|') {
            continue;
        }
        let cs = cells(line);
        if !header_seen {
            if cs == ["項目", "判定", "根拠", "所見"] {
                header_seen = true;
            } else {
                errs.push(format!("表ヘッダが `| 項目 | 判定 | 根拠 | 所見 |` でない: {cs:?}"));
                return Err(errs);
            }
            continue;
        }
        if is_separator(&cs) {
            continue;
        }
        if cs.len() != 4 {
            errs.push(format!("表の行のセル数が 4 でない({}): {line}", cs.len()));
            continue;
        }
        rows.push(cs);
    }
    if !header_seen {
        errs.push("機能対応表の節に表ヘッダがない".into());
    }
    if errs.is_empty() {
        Ok(rows)
    } else {
        Err(errs)
    }
}

fn fail(errs: Vec<String>) {
    if !errs.is_empty() {
        panic!("{} 件の不足:\n- {}", errs.len(), errs.join("\n- "));
    }
}

fn ryke_dir() -> PathBuf {
    let out = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata を起動できない");
    assert!(
        out.status.success(),
        "cargo metadata 失敗: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("metadata が JSON でない");
    let pkg = v["packages"]
        .as_array()
        .expect("packages がない")
        .iter()
        .find(|p| p["name"] == "ryke")
        .expect("name == ryke のパッケージがない");
    let mp = pkg["manifest_path"].as_str().expect("manifest_path がない");
    Path::new(mp).parent().expect("manifest_path に親がない").to_path_buf()
}

#[test]
fn headings_present() {
    let t = report();
    let errs: Vec<String> = ["ライセンス", "機能対応表", "未検証事項", "推奨"]
        .iter()
        .filter_map(|h| section(&t, h).err())
        .collect();
    fail(errs);
}

#[test]
fn table_labels_exactly_once() {
    let rows = table_rows(&report()).unwrap_or_else(|e| {
        fail(e);
        unreachable!()
    });
    let mut errs = Vec::new();
    for l in LABELS {
        let n = rows.iter().filter(|r| r[0] == l).count();
        if n != 1 {
            errs.push(format!("項目 `{l}` の行が {n} 行(ちょうど 1 行であるべき)"));
        }
    }
    fail(errs);
}

#[test]
fn verdicts_valid() {
    let rows = table_rows(&report()).unwrap_or_else(|e| {
        fail(e);
        unreachable!()
    });
    let errs: Vec<String> = rows
        .iter()
        .filter(|r| !VERDICTS.contains(&r[1].as_str()))
        .map(|r| format!("`{}` の判定 `{}` が 可/不可/部分/未検証 でない", r[0], r[1]))
        .collect();
    fail(errs);
}

#[test]
fn evidence_references_resolve() {
    let rows = table_rows(&report()).unwrap_or_else(|e| {
        fail(e);
        unreachable!()
    });
    let dir = ryke_dir();
    let re = Regex::new(r"([A-Za-z0-9_./-]+\.rs):(\d+)").unwrap();
    let mut errs = Vec::new();
    for r in &rows {
        let mut any = false;
        for c in re.captures_iter(&r[2]) {
            any = true;
            let rel = &c[1];
            let line: usize = c[2].parse().unwrap_or(0);
            let p = dir.join(rel);
            match std::fs::read_to_string(&p) {
                Err(_) => errs.push(format!("`{}`: {rel} が {} に存在しない", r[0], dir.display())),
                Ok(s) => {
                    let n = s.lines().count();
                    if line < 1 || line > n {
                        errs.push(format!("`{}`: {rel}:{line} が範囲外(1..={n})", r[0]));
                    }
                }
            }
        }
        if !any {
            errs.push(format!("`{}`: 根拠に `<path>.rs:<行>` 参照がない", r[0]));
        }
    }
    fail(errs);
}

#[test]
fn external_signer_and_dh_rows() {
    let rows = table_rows(&report()).unwrap_or_else(|e| {
        fail(e);
        unreachable!()
    });
    let mut errs = Vec::new();
    match rows.iter().find(|r| r[0] == "外部署名器") {
        None => errs.push("外部署名器の行がない".into()),
        Some(r) => {
            if r[1] != "不可" && r[1] != "部分" {
                errs.push(format!("外部署名器の判定が 不可/部分 でない: `{}`", r[1]));
            }
            if !r[2].contains("src/ikev2/sign.rs:96") {
                errs.push("外部署名器の根拠に `src/ikev2/sign.rs:96` がない".into());
            }
        }
    }
    match rows.iter().find(|r| r[0] == "DH グループ") {
        None => errs.push("DH グループの行がない".into()),
        Some(r) => {
            if !r[3].contains("ECP-256") {
                errs.push("DH グループの所見に `ECP-256` がない".into());
            }
        }
    }
    fail(errs);
}

#[test]
fn unverified_section_terms() {
    let t = report();
    let mut errs = Vec::new();
    match section(&t, "未検証事項") {
        Err(e) => errs.push(e),
        Ok(s) => {
            for w in ["strongSwan", "既存サーバー", "NetworkExtension"] {
                if !s.contains(w) {
                    errs.push(format!("未検証事項の節に `{w}` がない"));
                }
            }
        }
    }
    fail(errs);
}

#[test]
fn recommendation_section() {
    let t = report();
    let mut errs = Vec::new();
    match section(&t, "推奨") {
        Err(e) => errs.push(e),
        Ok(s) => {
            let concl: Vec<&str> = s.lines().filter(|l| l.starts_with("結論: ")).collect();
            if concl.len() != 1 {
                errs.push(format!("`結論: ` で始まる行が {} 行(ちょうど 1 行であるべき)", concl.len()));
            } else {
                let rest = concl[0]["結論: ".len()..].trim();
                if rest != "条件付き採用" && rest != "不採用" {
                    errs.push(format!("結論が 条件付き採用/不採用 でない: `{rest}`"));
                }
            }
            for w in ["Secure Enclave", "ECP-256"] {
                if !s.contains(w) {
                    errs.push(format!("推奨の節に `{w}` がない"));
                }
            }
        }
    }
    fail(errs);
}
