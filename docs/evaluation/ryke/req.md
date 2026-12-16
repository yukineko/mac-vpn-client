# ryke 評価 (spec id: ryke-eval)

target: `<worktree>/eval-ryke` (branch eval/ryke)

## 背景

macOS 向け IKEv2 VPN クライアントを NEPacketTunnelProvider + Rust の IKEv2/ESP 実装で作る(target `docs/DESIGN.md:9` 「| 実装方式 | NetworkExtension (NEPacketTunnelProvider) + Rust の IKEv2/ESP 実装(FFI) |」、`docs/DESIGN.md:10` 「| ライセンス | GPL 不可(strongSwan / Libreswan は使わない) |」、`docs/DESIGN.md:6` の認証 「短期クライアント証明書(有効期間 4 時間)+ TOTP」)。
候補ライブラリ ryke 0.3.0(crates.io)を、クライアントに採用できるか評価する。このランは評価のみで、VPN クライアント本体は作らない。

ryke の根拠(ソース `<cargo-registry>/ryke-0.3.0/`):
- `README.md:45` 「MIT — see [LICENSE.md](LICENSE.md).」
- `src/ikev2/ike_auth.rs:40` 「Cert { key: SigningKey, chain: Vec<Vec<u8>> },」(LocalAuth、クライアント証明書認証)
- `src/ikev2/ike_auth.rs:50` 「Cert { cas: Vec<Vec<u8>>, expected_dns: Option<String>, now_unix: u64 },」(PeerAuth、期限判定の時刻)
- `src/ikev2/negotiate.rs:71` 「let dh_id = [transform_id::X25519, transform_id::MODP_2048, transform_id::MODP_1024]」(ECP-256 なし)
- `src/ikev2/client.rs:58` 「pub fn connect(」 / `src/lib.rs:84` 「pub use ikev2::server::{Server, ServerEvent};」

## 成果物

target に Rust crate `ryke-eval`(Cargo.toml をリポジトリ直下に置く単一 crate、ryke = "=0.3.0" に依存)と、評価レポート `docs/evaluation/ryke.md` を作る。

## 要件

R1 ライセンス: `ryke-eval` の normal 依存グラフ(dev/build 依存を除く、ryke と推移的依存すべて)の各 package の license 式が許容リスト(MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, CC0-1.0, Unicode-3.0, Unicode-DFS-2016。`OR` 式はいずれか 1 つが許容なら可、`AND` 式は全部が許容で可)だけで構成され、GPL/LGPL/AGPL を含まない。ryke が依存に含まれること。license が空の package があれば失敗。
  CMD: `cargo test --test license`

R2 証明書認証ハンドシェイク: ryke の Client(LocalAuth::Cert、ECDSA P-256 鍵とテスト用 CA が署名したリーフ証明書)と ryke の Server(PeerAuth::Cert でそのテスト用 CA を信頼)が 127.0.0.1 のエフェメラル UDP ポートで IKE_SA_INIT と IKE_AUTH を完了し、Client 側は Server の証明書を検証して Server の Identification を得る。
  CMD: `cargo test --test cert_handshake`

R3 ESP パケット往復(ソケット無し): R2 と同じ手順で得た ChildSa の組で、クライアント側で暗号化した IPv4 パケット(有効な IPv4 ヘッダを持つバイト列)をサーバー側の ChildSa で復号すると元のバイト列と一致し、逆方向も一致する。暗号化・復号はバイト列の入出力だけで行い(NEPacketTunnelProvider の packetFlow と接続できる形)、改ざんした ESP パケットの復号は失敗する。
  CMD: `cargo test --test esp_roundtrip`

R4 短期証明書の期限: 有効期間 4 時間(notBefore = T、notAfter = T + 4h)のクライアント証明書で、Server の now_unix が期間内(T + 1h)なら R2 のハンドシェイクが成功し、期限後(T + 5h)なら Server が IKE_AUTH を拒否して Client の connect がエラーになる。
  CMD: `cargo test --test cert_expiry`

R5 評価レポート: `docs/evaluation/ryke.md` が存在し、次の 4 つの見出し(`## ライセンス`、`## 機能対応表`、`## 未検証事項`、`## 推奨`)を持ち、機能対応表には少なくとも DH グループ、署名方式、外部署名器(Secure Enclave)の差し込み可否、NAT-T、MOBIKE、CHILD_SA rekey、証明書差し替えによる再認証の行がある。
  CMD: `cargo test --test report`

## 仮定

A1 ryke は 0.3.0 に固定して評価する(reversible、non-blocking)。
A2 既存 IKEv2 サーバーの proposal(DH グループ・暗号)はまだ入手していない。評価は ryke の既定(X25519、AES-GCM-16-256、PRF-HMAC-SHA256)で行い、ECP-256 非対応などはレポートの所見として記録する(reversible、non-blocking)。
A3 独立実装(strongSwan・既存サーバー)との相互接続はこのランでは行わない(Docker が無く、root 権限と外部サーバーへの送信を避ける)。ryke 同士のループバックで代替し、レポートの「未検証事項」に明記する(reversible、non-blocking)。
A4 テスト用の CA と証明書はテスト内で生成するか固定のテストデータを target に置く。ネットワークは 127.0.0.1 のみ使う(reversible、non-blocking)。
