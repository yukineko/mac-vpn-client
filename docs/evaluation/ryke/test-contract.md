# ryke-eval テスト共通の取り決め

target(git worktree): `<worktree>/eval-ryke`
spec: `docs/evaluation/ryke/specs/ryke-eval.toml` (要件 R1-R5 と acceptance を必ず読む)
ryke 0.3.0 ソース: `<cargo-registry>/ryke-0.3.0/`
  参考: tests/handshake_udp.rs、src/ikev2/{client.rs,server.rs,ike_auth.rs,sign.rs}、src/esp.rs、src/lib.rs、src/test_certs.rs

## crate 構成(実装は別の担当が後で作る。テスト担当は作らない)

- リポジトリ直下に単一 crate `ryke-eval`(lib 名 `ryke_eval`)。`ryke = "=0.3.0"` に依存。
- テストは `tests/<name>.rs` の integration test。Cargo.toml・src/ はテスト担当が作らない・触らない。
- テストは ryke の API(`ryke::...`)を直接使ってよい。

## ryke_eval が提供する API(実装担当はこの通りに作る)

```rust
// src/pki.rs  (pub mod pki)
pub const T0: u64 = 1_800_000_000;   // 固定の基準時刻(unix 秒)
pub const HOUR: u64 = 3600;

pub struct Ca { pub cert_der: Vec<u8>, /* 非公開: 鍵 */ }
impl Ca {
    /// 自己署名 CA(ECDSA P-256)。有効期間 [not_before, not_after](unix 秒)。
    pub fn generate(common_name: &str, not_before: u64, not_after: u64) -> Ca;
    /// この CA が署名したリーフ(ECDSA P-256、SAN dNSName = dns_name、CN = dns_name)。
    pub fn issue(&self, dns_name: &str, not_before: u64, not_after: u64) -> Leaf;
}

pub struct Leaf { pub cert_der: Vec<u8>, pub dns_name: String, /* 非公開: 鍵 */ }
impl Leaf {
    /// リーフの秘密鍵を ryke の署名鍵として返す(毎回同じ鍵)。
    pub fn signing_key(&self) -> ryke::SigningKey;
    /// LocalAuth::Cert の chain にそのまま渡せる [leaf_der]。
    pub fn chain(&self) -> Vec<Vec<u8>>;
}

// src/license.rs  (pub mod license)
/// spec R1 の規則で SPDX 風 license 式が許容リストだけで満たせるか。
/// `/` は OR、括弧を解釈、AND は OR より強く結合、`X WITH Y` は X。空文字列は false。
pub fn allowed(expr: &str) -> bool;
```

## テストの書き方

- ネットワークは 127.0.0.1 のエフェメラルポート(`"127.0.0.1:0"`)だけ。Server はスレッドで `handle_one` を回す。
- Client には `set_read_timeout(Some(Duration::from_secs(5)))` を必ず設定する。
- 壁時計(SystemTime::now)を使わない。時刻は `T0 + n * HOUR` で固定。
- 一時ファイルが要るなら環境変数 TMPDIR の下(sandbox で他は書き込み不可)。
- `fde evidence` は実行しない。git commit もしない(コーディネータが行う)。
- Cargo.toml が無いのでテストはまだビルドできない。ryke のソースを読み、API の型・シグネチャに正確に合わせて書くこと。
