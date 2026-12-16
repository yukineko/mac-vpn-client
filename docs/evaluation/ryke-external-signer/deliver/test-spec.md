# テスト仕様書

## 1. この文書について

この文書は、対象リポジトリの仕様(要件と受入基準)と、それぞれを確かめた試験コマンドをまとめたものです。fde というツールが取った記録から機械的に作られています。fde を知らなくても読めるように、用語を下に示します。

- **要件**: 仕様が定める、満たすべき条件です。要件 ID(例: R1)で区別します。
- **受入基準**: 要件を満たしたと判断するための条件です。要件ごとに番号を付けて並べます。
- **失敗確認(RED)**: 修正を入れる前に試験を実行し、期待どおり失敗することを確かめた記録です。
- **合格確認(GREEN)**: 失敗確認の後に同じ試験を実行し、合格することを確かめた記録です。
- **適合済み(PASS)**: 失敗確認を取らず、試験が合格することだけを確かめた記録です。すでに仕様に適合していたものに使います。
- **証跡 ID**: 記載を記録や仕様に結びつける ID です。`EV-<n>` は記録の ID で、n は記録簿の n 番目の記録を指します。`SPEC-<12 桁>` は仕様全体、後ろに要件 ID が付くものはその要件の文、さらに `-A<n>` が付くものは n 番目の受入基準を指します。
- **伏せ字**: 秘密の値や個人のパスを `[REDACTED]` の印や `~` などに置き換えること。既知の形式だけが対象で、完全ではありません。

## 2. 対象

- 対象リポジトリ: `ryke-signer`
- 仕様 ID: `ryke-external-signer`
- 仕様 fingerprint (sha256 の全 64 桁): `533e8deda4631ba9c2c8ad4215b0c23eaabf43b2a59a7f9c68b24575013251d4`
- 仕様の証跡 ID: SPEC-533e8deda463

## 3. 試験項目

### R1

- 要件文 (SPEC-533e8deda463-R1): ``ryke 0.3.0 のソースを target の crates/ryke/ に置き、ルート Cargo.toml の [patch.crates-io] で crates.io の ryke を差し替える。依存宣言 `ryke = "=0.3.0"` と version 0.3.0 は変えず、上流の LICENSE.md と FORK.md(上流版・理由・変更点)を同梱する。``
- 受入基準:
  1. `` `cargo test --test fork` が pass する。 `` (SPEC-533e8deda463-R1-A1)
  2. ``tests/fork.rs が `cargo metadata` を実行し、name が ryke のパッケージの manifest_path が target の `crates/ryke/Cargo.toml` と一致し、version が `0.3.0`、license が `MIT` であることを assert する。crates.io 版(registry の ryke-0.3.0)に解決された場合は fail する。`` (SPEC-533e8deda463-R1-A2)
  3. ``tests/fork.rs が `crates/ryke/LICENSE.md` を読み、`MIT` と `Chebotarev` の両方を含むことを assert する。`` (SPEC-533e8deda463-R1-A3)
  4. ``tests/fork.rs が `crates/ryke/FORK.md` を読み、`0.3.0` を含むことを assert する。FORK.md にはフォーク理由(SigningKey が閉じた enum で外部署名器を差し込めないこと)と変更点も書く。`` (SPEC-533e8deda463-R1-A4)
  5. ``ルート Cargo.toml の依存宣言は `ryke = "=0.3.0"` のままで、[patch.crates-io] に ryke の path 指定がある。Cargo.lock は更新して commit され、`cargo metadata --locked` が成功する。`` (SPEC-533e8deda463-R1-A5)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test fork` (失敗確認 EV-1 / 合格確認 EV-4)

### R2

- 要件文 (SPEC-533e8deda463-R2): ``ryke に `pub trait ExternalSigner: Send + Sync`(P-256 の SHA-256 ダイジェスト 32 バイトを受け取り X9.62 DER 署名を返す)と `SigningKey::External(Arc<dyn ExternalSigner>)` を追加し、RFC 7427 署名(sign_auth_data)と method 9 署名(sign_ecdsa_p256_raw の r||s)の両方を External で動かす。``
- 受入基準:
  1. `` `cargo test --test external_signer` が pass する。 `` (SPEC-533e8deda463-R2-A1)
  2. `` `ryke::ExternalSigner` と `ryke::SigningKey` が crate ルートから参照でき、tests/external_signer.rs が `ryke::SigningKey::External(std::sync::Arc::new(..))` を構築できる。 `` (SPEC-533e8deda463-R2-A2)
  3. ``tests/external_signer.rs はソフトウェア鍵(p256)を包み、呼び出し回数を AtomicUsize で数える ExternalSigner を定義する。その公開鍵のリーフ証明書を `ryke_eval::pki` の CA で発行し、Client の `LocalAuth::Cert { key: SigningKey::External(..), chain }` を構成する。PeerAuth::Cert は CA のみ・時刻固定(now_unix 固定)の Server と loopback でハンドシェイクし、`Client::connect` が Ok で、Server 側が `ServerEvent::Established` を返すことを assert する。`` (SPEC-533e8deda463-R2-A3)
  4. `上記ハンドシェイク後、署名器の呼び出し回数が 1 以上であることを assert する。` (SPEC-533e8deda463-R2-A4)
  5. ``ExternalSigner の必須メソッドは `sign_digest_p256` だけで、秘密鍵を返す・露出するメソッドを持たない。`` (SPEC-533e8deda463-R2-A5)
  6. ``署名器が `Err(IkeError::Crypto("<テスト固有の文字列>"))` を返す場合、`Client::connect` は panic せず、その値と一致する `Err(DriverError::Ike(IkeError::Crypto("<テスト固有の文字列>")))` を返し、失敗する署名器の呼び出し回数が 1 以上であることを assert する(テストは `catch_unwind` なしで通常の `Result` として受ける)。Client と Server の両方に有限の read timeout(10 秒以下)を設定し、Server スレッドの結果待ちにも timeout を付けて hang しない。`` (SPEC-533e8deda463-R2-A6)
  7. `` `SigningKey::External(..).sign_ecdsa_p256_raw(octets)` の戻り値が 64 バイトで、`p256::ecdsa::VerifyingKey::verify_prehash`(SHA-256(octets) に対して)で検証が通ることを assert する。 `` (SPEC-533e8deda463-R2-A7)
  8. `method 9 はハンドシェイクでは使われない(ryke の Server は常に Digital Signature を要求する)ため、上の単体検査だけで担保する。その旨を FORK.md に書く。docs/evaluation/ryke.md(上流 0.3.0 の評価)は変更しない。` (SPEC-533e8deda463-R2-A8)
  9. `` `SigningKey::External(..).sign_auth_data(octets)` の戻り値が `[len][DER alg][DER 署名]` 形式で、`VerifyingKey::verify_auth_data` で検証が通ることを assert する。 `` (SPEC-533e8deda463-R2-A9)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test external_signer` (失敗確認 EV-2 / 合格確認 EV-5)

### R3

- 要件文 (SPEC-533e8deda463-R3): ``macOS 専用の参考実装 `ryke_eval::secure_enclave::SecureEnclaveSigner` を追加する。Security framework で Secure Enclave 上に永続化しない一時的な P-256 鍵を作り、ExternalSigner を実装し、公開鍵を SEC1 非圧縮形式で取り出せるようにする。``
- 受入基準:
  1. `` `cargo test --test secure_enclave` が macOS で pass する(platforms = ["macos"])。 `` (SPEC-533e8deda463-R3-A1)
  2. ``tests/secure_enclave.rs は `SecureEnclaveSigner` の鍵を生成し、32 バイトのダイジェストに署名する。取り出した SEC1 非圧縮公開鍵(65 バイト、先頭 0x04)から `p256::ecdsa::VerifyingKey::from_sec1_bytes` を作り、署名を `verify_prehash` で検証して通ることを assert する。署名は `&dyn ryke::ExternalSigner` 経由(`sign_digest_p256`)で呼ぶ。`` (SPEC-533e8deda463-R3-A2)
  3. ``秘密鍵が Secure Enclave 上にあることを示すため、生成した秘密鍵の外部表現の取り出し(SecKeyCopyExternalRepresentation、security-framework の `external_representation()`)が失敗する(None / Err)ことを assert する。ソフトウェア鍵へのフォールバックは実装しない。`` (SPEC-533e8deda463-R3-A3)
  4. ``SecureEnclaveSigner を `SigningKey::External` に包み、R2 と同じ loopback ハンドシェイク(CA が SE の公開鍵に対してリーフを発行、Server は PeerAuth::Cert で CA のみ、時刻固定)が成功して Server が `ServerEvent::Established` を返すことを assert する。`` (SPEC-533e8deda463-R3-A4)
  5. ``鍵は `kSecAttrTokenIDSecureEnclave` を指定し、`kSecAttrIsPermanent = false` で作る(security-framework では `set_location` を呼ばない)。永続化しないことはコードレビューで確認する項目で、テストでは機械検査しない。`` (SPEC-533e8deda463-R3-A5)
  6. `Secure Enclave が使えない環境(SE の無い Mac、権限不足)では、テストはスキップせず fail する。fail メッセージに Security framework のエラー文(CFError の description)を含める。` (SPEC-533e8deda463-R3-A6)
  7. `` `SecureEnclaveSigner` は `#[cfg(target_os = "macos")]` の下にあり、macOS 以外では `cargo build` が通る(macOS 以外の環境が無いのでコードレビューで確認する項目で、テストでは機械検査しない)。tests/secure_enclave.rs も同じ cfg で囲む。 `` (SPEC-533e8deda463-R3-A7)
  8. ``Security framework 用の依存(例: security-framework)は `[target.'cfg(target_os = "macos")'.dependencies]` に置く。`` (SPEC-533e8deda463-R3-A8)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test secure_enclave` (失敗確認 EV-3 / 合格確認 EV-6)

### R4

- 要件文 (SPEC-533e8deda463-R4): `フォーク後も既存テスト(license、cert_handshake、esp_roundtrip、cert_expiry、report)がすべて通る回帰ガードとする。`
- 受入基準:
  1. `` `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report` が終了コード 0 で終わる。 `` (SPEC-533e8deda463-R4-A1)
  2. ``tests/license.rs の normal 依存グラフ検査で、`ryke 0.3.0`(path 版)と R3 で追加した依存(security-framework 等)の推移的依存を含む全 package の license が許容リストを満たす。`` (SPEC-533e8deda463-R4-A2)
  3. ``既存の `tests/` を、R1〜R3 のために編集して弱めていない(このブランチの分岐点 49de8dd との差分 `git diff 49de8dd -- tests/license.rs tests/cert_handshake.rs tests/esp_roundtrip.rs tests/cert_expiry.rs tests/report.rs` が空)。`` (SPEC-533e8deda463-R4-A3)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
