# クライアント中核機能の参考実装 (spec id: ryke-client-core)

target: `<worktree>/client-core` (branch feat/client-core)

## 背景

ユーザー判断(2026-12-16): 次の実装として「1 anti-replay + 2 DNS/経路」「3 証明書の切り替え」「4 SE 鍵で CSR 作成」を進める。参考実装でよい(前ランの指示を継続)。ECP-256・既存サーバー相互接続・NetworkExtension 本体は範囲外。

根拠(target のフォーク `crates/ryke/`):
- `crates/ryke/src/esp.rs:76` `pub fn seal(&mut self, ...)` / `esp.rs:115` `pub fn open(&self, packet: &[u8])` — open は &self で受信側の連番を記録しない(anti-replay なし。docs/evaluation/ryke.md の anti-replay 行「不可」)。
- `crates/ryke/src/ikev2/ike_auth.rs:385` `inner_out.push((PayloadType::TrafficSelectorResponder, full_tunnel_ts()));` — Server は TSr を常に全経路で返す。
- `crates/ryke/src/ikev2/client.rs` `Client::connect` は `(CompletedSaInit, Identification, ChildSa, Option<Ipv4Addr>)` を返し、CP の DNS と TSr を捨てる。
- docs/DESIGN.md: 「setTunnelNetworkSettings: 仮想 IP / includedRoutes / DNS」「Secure Enclave 端末鍵 + 4 時間証明書の更新」。

## 要件

R1 ESP anti-replay: フォークの ESP 受信側に RFC 4303 §3.4.3 のスライディングウィンドウ(幅 64 以上)を実装する。同じ連番の 2 回目は拒否、ウィンドウより古い連番は拒否、ウィンドウ内の順不同到着は受理、改ざんパケット(ICV 不一致)は連番を記録せず拒否。R2 の正のケースと同じ loopback ハンドシェイクで得た ChildSa で検査する。
  CMD: `cargo test --test anti_replay`

R2 構成情報の受け取り: Client が IKE_AUTH 応答の CP(INTERNAL_IP4_ADDRESS、INTERNAL_IP4_DNS)と TSr を構造体で返す API を追加する(既存の `Client::connect` のシグネチャは変えない)。テスト相手としてフォークの Server が返す DNS と TSr(IPv4 範囲の一覧)を設定できるようにする(既定は従来どおり全経路)。loopback で Server が設定した仮想 IP・DNS 2 件・TSr 2 範囲(例 10.0.0.0/8 と 192.168.100.0/24 に相当する範囲)が Client 側の戻り値と一致する。既定設定の Server では TSr が全経路(0.0.0.0-255.255.255.255)として返る。
  CMD: `cargo test --test tunnel_config`

R3 4 時間証明書の切り替え(make-before-break): `ryke_eval::rotation` に、証明書の notAfter と現在時刻から切り替えが必要か判定する関数(期限の 30 分前から true)と、新しい鍵・証明書で新しい IKE SA を確立して新しい ChildSa を返す処理を置く。loopback で、旧リーフ(T〜T+4h)で接続済みの状態から、T+3h30m に新リーフ(T+3h〜T+7h)で切り替えると新しい SA が Established になり、新 ChildSa でパケットが往復し、旧 ChildSa も切り替え直後はまだ往復できる(古い SA の破棄は呼び出し側の責任)。判定関数は T+3h29m で false、T+3h30m で true、notAfter 以降も true。
  CMD: `cargo test --test rotation`

R4 Secure Enclave 鍵での CSR: `ryke_eval::csr` に、`&dyn ryke::ExternalSigner` と公開鍵(p256 VerifyingKey)・CN・SAN の DNS 名から PKCS#10 CSR(DER、ecdsa-with-SHA256)を作る関数を置く。ソフトウェア署名器で作った CSR を x509-cert で解析し、subject CN、extensionRequest の SAN dNSName、公開鍵が一致し、CSR の署名が公開鍵で検証できる。macOS では SecureEnclaveSigner でも同じ検査が通る。
  CMD: `cargo test --test csr`

R5 回帰ガード: 既存テストがすべて通る。
  CMD: `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report --test fork --test external_signer --test secure_enclave`
  kind = "guard"

## 仮定

A1 参考実装(ユーザー指示)。IPv6、拡張シーケンス番号(ESN)、旧 SA の DELETE 送信、発行 API への送信は範囲外(reversible、non-blocking)。
A2 anti-replay のウィンドウ幅は 64(RFC 4303 の推奨最小)。EspSa の open が状態を持つため &mut self に変わってよい(既存テストを壊さない範囲で)(reversible、non-blocking)。
A3 切り替えの余裕は 30 分固定(4 時間証明書に対して。設定可能化は範囲外)(reversible、non-blocking)。
A4 TSr は IPv4 の開始・終了アドレスの範囲で表す(includedRoutes への変換は呼び出し側)(reversible、non-blocking)。
A5 新しい依存は tests/license.rs の許容リストを満たす(reversible、non-blocking)。
