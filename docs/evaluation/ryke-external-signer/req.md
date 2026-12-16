# ryke 外部署名器(Secure Enclave)対応の参考実装 (spec id: ryke-external-signer)

target: `<worktree>/ryke-signer` (branch feat/ryke-external-signer)

## 背景

評価(target `docs/evaluation/ryke.md` の推奨節)で、ryke 0.3.0 は「SigningKey が閉じた enum で外部署名器を差し込めない(src/ikev2/sign.rs:96)ため、このままでは端末鍵を Secure Enclave に置けない。フォークして署名器の trait(または署名クロージャ)を LocalAuth::Cert に通す必要がある」と判定した。
ユーザー判断(2026-12-16): Secure Enclave 対応を進める。参考実装でよい。ECP-256 はまずは不要。既存サーバーとの相互接続は後回し。

ryke 0.3.0 の該当箇所(`<cargo-registry>/ryke-0.3.0/`):
- `src/ikev2/sign.rs:96` SigningKey enum(RsaSha256 / EcdsaP256)
- `src/ikev2/sign.rs:115` `pub fn algorithm_id(&self)`、`sign_auth_data`(RFC 7427, DER 署名)、`sign_ecdsa_p256_raw`(method 9, r||s)
- `src/ikev2/ike_auth.rs:40` `LocalAuth::Cert { key: SigningKey, chain }`

## 要件

R1 フォーク: ryke 0.3.0 のソースを target の `crates/ryke/` に置き、ルート Cargo.toml の `[patch.crates-io]` で crates.io の ryke を差し替える(依存宣言 `ryke = "=0.3.0"` と version は 0.3.0 のまま)。上流の LICENSE.md(MIT と著作権表記)を保持し、`crates/ryke/FORK.md` に上流の版(0.3.0)・フォーク理由・変更点を書く。
  CMD: `cargo test --test fork` — cargo metadata で ryke パッケージの manifest_path が target の `crates/ryke/Cargo.toml` であること、version が 0.3.0、`crates/ryke/LICENSE.md` に `MIT` と `Chebotarev` が含まれ、`crates/ryke/FORK.md` に `0.3.0` が含まれることを検査する。

R2 外部署名器でのハンドシェイク: ryke に `pub trait ExternalSigner: Send + Sync` を追加し、ECDSA P-256 の SHA-256 ダイジェスト(32 バイト)を受け取って X9.62 DER の署名(SecKeyCreateSignature の ecdsaSignatureDigestX962SHA256 と同じ形式)を返すメソッドと、`SigningKey::External(std::sync::Arc<dyn ExternalSigner>)` を追加する。ryke::ExternalSigner と SigningKey は crate ルートから使える。sign_auth_data(RFC 7427)と sign_ecdsa_p256_raw(method 9 の r||s)の両方が External で動く。
  CMD: `cargo test --test external_signer` — テストはソフトウェア鍵(p256)を包んだ ExternalSigner(呼び出し回数を数える)を作り、その公開鍵のリーフ証明書(ryke_eval::pki の CA で発行。既存 API に公開鍵指定の発行が無ければ実装側で追加)で Client の LocalAuth::Cert を構成し、ryke Server(PeerAuth::Cert は CA のみ、時刻固定)とのハンドシェイクが成功し、署名器が 1 回以上呼ばれることを検査する。署名器が Err を返すときは Client::connect が panic せず Err を返す。sign_ecdsa_p256_raw の出力が 64 バイトで p256 の VerifyingKey で検証できる。

R3 Secure Enclave の参考署名器(macOS のみ): target に macOS 専用の参考実装 `ryke_eval::secure_enclave::SecureEnclaveSigner`(Security framework を使い、Secure Enclave 上に永続化しない一時的な P-256 鍵を作り、ExternalSigner を実装する。公開鍵を SEC1 非圧縮で取り出せる)を置く。
  CMD: `cargo test --test secure_enclave` — 鍵を作り、ダイジェストに署名し、取り出した公開鍵で p256 の検証が通ることを検査する。Secure Enclave が使えない環境(SE の無い Mac、権限不足)では理由つきでスキップではなく失敗させ、失敗時のエラー文を出す。platforms = ["macos"]。

R4 回帰ガード: 既存のテスト(license、cert_handshake、esp_roundtrip、cert_expiry、report)がフォーク後も通る。
  CMD: `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report`
  kind = "guard"

## 仮定

A1 参考実装である(ユーザー指示「参考の実装でいいので」)。エラー種別の網羅、RSA の外部署名、鍵の永続化・Keychain 管理、NetworkExtension への組み込みは範囲外(reversible、non-blocking)。
A2 ECP-256(DH グループ 19)は対応しない(ユーザー判断「ECP-256はまずは不要」)(reversible、non-blocking)。
A3 既存サーバー・strongSwan との相互接続は後回し(ユーザー判断)。検証は ryke 同士のループバック(reversible、non-blocking)。
A4 Secure Enclave の鍵生成は署名されていない CLI テストからでも一時鍵(kSecAttrIsPermanent = false)なら可能と想定する。不可ならその事実を FORK.md ではなく評価記録として報告し、R3 の扱いを人間に聞く(reversible、non-blocking)。
A5 フォークは [patch.crates-io] で行い version 0.3.0 を保つ。R1 のライセンス検査(tests/license.rs)は Security framework 用の依存(security-framework 等)も含めて許容リストを満たす必要がある(reversible、non-blocking)。
