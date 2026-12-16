# Swift から呼べる C ABI 層の参考実装 (spec id: ryke-ffi)

target: `<worktree>/ffi` (branch feat/ffi)

## 背景

ユーザー指示(2026-12-16):「じゃあABIの層を用意して」。前回の提案「5 Swift 向け C ABI: NetworkExtension の Swift から Rust を呼ぶ層(staticlib・パケット受け渡し関数)」を実装する。参考実装でよい(これまでの方針を継続)。NetworkExtension アプリ本体・Xcode プロジェクト・既存サーバー相互接続・ECP-256 は範囲外。

根拠(target):
- `crates/ryke/src/tunnel.rs:27` `pub fn new(sa: ChildSa, transport: UdpTransport, peer: SocketAddr) -> Self` / `:41` `pub fn send(&mut self, inner: &[u8], next_header: u8)` / `:49` `pub fn recv(&mut self)`(送信元を検査しない)。
- `crates/ryke/src/ikev2/client.rs:84` `connect_with_config` は `(CompletedSaInit, Identification, ChildSa, TunnelConfig)` を返すが、Client の UdpTransport を取り出す API が無い。
- `crates/ryke/src/ikev2/ike_auth.rs:40` `Cert { key: SigningKey, chain: Vec<Vec<u8>> }`、`:50` `Cert { cas: Vec<Vec<u8>>, expected_dns: Option<String>, now_unix: u64 }`。
- `ryke::ExternalSigner`(sign.rs)、`ryke_eval::rotation::needs_rotation`、`ryke_eval::csr::build_csr` は既存。
- docs/DESIGN.md: NEPacketTunnelProvider + Rust IKEv2/ESP を FFI で使う。

## 設計(テスト担当・実装担当が従う)

- `Cargo.toml` の `[lib]` に `crate-type = ["rlib", "staticlib"]`。FFI は `src/ffi.rs`(`pub mod ffi`)、手書きの C ヘッダ `include/ryke_vpn.h`。新しい依存は追加しない(cbindgen も使わない)。
- 署名はコールバック: `typedef int32_t (*ryke_sign_fn)(void *ctx, const uint8_t digest[32], uint8_t *sig_out, size_t sig_cap, size_t *sig_len);` 0 で成功、sig_out に X9.62 DER の ECDSA 署名。Swift 側は SecKeyCreateSignature(Secure Enclave 鍵)で実装する想定。FFI 内部でこれを ExternalSigner に包む。
- 状態コード(int32_t): `RYKE_OK = 0`、`RYKE_ERR_ARG = -1`(NULL・不正な文字列/アドレス/DER)、`RYKE_ERR_IKE = -2`(通信・IKE・相手認証の失敗)、`RYKE_ERR_SIGNER = -3`(署名コールバックの失敗)、`RYKE_ERR_BUFFER = -4`(出力バッファ不足。必要長を *len に書く)、`RYKE_ERR_TIMEOUT = -5`、`RYKE_ERR_PANIC = -6`(Rust の panic を catch_unwind で捕まえたとき。FFI 境界を unwind が越えない)。
- 関数:
  - `int32_t ryke_vpn_connect(const RykeConnectParams *p, RykeSession **out_session, RykeTunnelInfo *out_info);` p: `server`(NUL 終端 "a.b.c.d:port")、`client_id_dns`(自分の Identification の DNS 名)、`client_chain_der`/`client_chain_len`(リーフ DER 1 本)、`ca_der`/`ca_len`(信頼する CA 1 本)、`server_id_dns`(期待する相手 SAN、NULL なら検査しない)、`sign`/`sign_ctx`、`now_unix`、`timeout_ms`。成功時に IKE と同じ UDP ソケットで ESP を送受信するセッションを返す(フォークに `Client::into_transport(self) -> UdpTransport` を足してよい)。
  - `RykeTunnelInfo`: 固定長(確保不要)。`has_ipv4`、`ipv4[4]`、`dns_count`・`dns[4][4]`、`route_count`・`routes[16]`(各 `start[4]`、`end[4]`)。上限を超えた分は切り捨て、`*_truncated` フラグを立てる。
  - `int32_t ryke_vpn_send(RykeSession *s, const uint8_t *pkt, size_t len);` IPv4 パケットを ESP(next header 4)で送る。
  - `int32_t ryke_vpn_recv(RykeSession *s, uint8_t *buf, size_t cap, size_t *out_len, uint32_t timeout_ms);` 受信して復号した内側パケット。cap 不足なら `RYKE_ERR_BUFFER` で *out_len に必要長、パケットはセッションに保持し次の呼び出しで返す。時間切れは `RYKE_ERR_TIMEOUT`。改ざん・リプレイは `RYKE_ERR_IKE`。
  - `void ryke_vpn_free(RykeSession *s);`(NULL 可)
  - `int32_t ryke_vpn_needs_rotation(uint64_t not_after, uint64_t now);` 1/0。
  - `int32_t ryke_vpn_build_csr(ryke_sign_fn sign, void *ctx, const uint8_t *pub_sec1, size_t pub_len, const char *cn, const char *san_dns, uint8_t *out, size_t cap, size_t *out_len);`
- スレッド: 1 つの RykeSession を複数スレッドから同時に使わない(呼び出し側の責任、ヘッダに明記)。

## 要件

R1 セッション(loopback): Rust 統合テストが `ryke_eval::ffi` の extern "C" 関数を直接(unsafe で)呼ぶ。p256 ソフトウェア鍵の署名コールバックで、仮想 IP・DNS 2 件・経路 2 範囲を設定したフォークの Server(別スレッド)に ryke_vpn_connect すると RYKE_OK で、RykeTunnelInfo が設定値と一致。Server 側は Established の SPI で take_child した ChildSa と、Server 側で bind した UdpTransport の Tunnel(peer = セッションのローカルアドレス。セッションのアドレスは Server が受けた IKE の送信元から得る)を作る。ryke_vpn_send したパケットを Server 側 Tunnel::recv で受けて一致、Server 側 Tunnel::send したパケットを ryke_vpn_recv で受けて一致(next header 4)。受信が無ければ timeout_ms 後に RYKE_ERR_TIMEOUT。小さい cap で RYKE_ERR_BUFFER と必要長、続けて十分な cap で同じパケットが返る。最後に ryke_vpn_free。
  CMD: `cargo test --test ffi_session`

R2 エラーと安全性: NULL の params / out_session / 不正な server 文字列 / 壊れた DER で RYKE_ERR_ARG(*out_session は NULL のまま)。署名コールバックが非 0 を返すと RYKE_ERR_SIGNER でセッションは作られない。相手の SAN が server_id_dns と違うと RYKE_ERR_IKE。ryke_vpn_free(NULL) は何もしない。ryke_vpn_needs_rotation の境界(not_after=T+4h で T+3h29m→0、T+3h30m→1)。ryke_vpn_build_csr: cap 不足で RYKE_ERR_BUFFER と必要長、十分な cap で CSR が x509-cert で解析でき CN・SAN が一致し SPKI 由来の鍵で署名検証 Ok。コールバック内で panic を起こすテスト用署名器では RYKE_ERR_PANIC または RYKE_ERR_SIGNER が返りプロセスは落ちない。
  CMD: `cargo test --test ffi_errors`

R3 C ヘッダの整合: テストが `cargo build --lib` で staticlib を作り、`cc` で tests/c/smoke.c(include/ryke_vpn.h を include)をコンパイルして libryke_eval.a と macOS の必要フレームワーク(Security、CoreFoundation など)にリンクし実行する。smoke は sizeof(RykeConnectParams)、sizeof(RykeTunnelInfo)、各状態コードの値を出力し、Rust 側 `std::mem::size_of` と ffi の定数と一致する。smoke から ryke_vpn_needs_rotation の境界と ryke_vpn_connect(NULL…) == RYKE_ERR_ARG、ryke_vpn_free(NULL) を呼び期待どおり。中間生成物は target/ 以下に置く。
  CMD: `cargo test --test c_header`

R4 Swift からの呼び出し(macOS): テストが staticlib を作り、`swiftc -import-objc-header include/ryke_vpn.h tests/swift/smoke.swift` で libryke_eval.a とリンクして実行する(module cache は target/ 以下)。smoke.swift は Secure Enclave の一時鍵(kSecAttrTokenIDSecureEnclave、永続化しない)を作り、`@convention(c)` の署名コールバック(SecKeyCreateSignature、ecdsaSignatureDigestX962SHA256)で ryke_vpn_build_csr を呼び、公開鍵(SEC1 非圧縮)と CSR の DER を hex で標準出力に出す。Rust テストが CSR を解析し、SPKI が Swift の出した公開鍵と一致し、その鍵で署名検証 Ok。Secure Enclave が使えないとき smoke は非 0 終了しテストは失敗する(スキップしない)。
  CMD: `cargo test --test swift_smoke`

R5 回帰ガード: 既存テストがすべて通る。
  CMD: `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report --test fork --test external_signer --test secure_enclave --test anti_replay --test tunnel_config --test rotation --test csr --test csr_secure_enclave`
  kind = "guard"

## 仮定

A1 参考実装(ユーザー指示)。NetworkExtension アプリ本体・Xcode プロジェクト・XCFramework 化・iOS・x86_64 クロスビルド・IPv6・非同期 API・複数 CA/中間 CA は範囲外(reversible、non-blocking)。
A2 ESP は IKE と同じ UDP ソケットで送受信する(ryke の Tunnel は UDP カプセル化。NAT-T の非 ESP マーカーの扱いはフォークの既存挙動に従う)(reversible、non-blocking)。
A3 ヘッダは手書き(cbindgen は依存を増やすので使わない)。整合は R3 の sizeof・定数比較で担保する(reversible、non-blocking)。
A4 R4 は fde の sandbox 内で swiftc と Secure Enclave が使える前提。前ランで SE 鍵生成は sandbox 内で動いた。swiftc が sandbox で動かなければ R4 は未計測として報告する(reversible、non-blocking)。
A5 新しい依存を追加しない(tests/license.rs の許容リストは維持)(reversible、non-blocking)。
