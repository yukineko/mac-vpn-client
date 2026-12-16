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

- 対象リポジトリ: `ffi`
- 仕様 ID: `ryke-ffi`
- 仕様 fingerprint (sha256 の全 64 桁): `c9e820b34100f89d6d4d385548a040ac26241ed6deb8c53978c317f351b378b5`
- 仕様の証跡 ID: SPEC-c9e820b34100

## 3. 試験項目

### R1

- 要件文 (SPEC-c9e820b34100-R1): `ryke_vpn_connect で loopback のフォーク Server に接続すると、IKE と同じ UDP ソケットで ESP を送受信するセッションと設定値どおりの RykeTunnelInfo が得られ、send/recv/timeout/buffer 不足が仕様どおり動く。`
- 受入基準:
  1. `` `cargo test --test ffi_session` が exit 0 になる。テストは `ryke_eval::ffi` の extern "C" 関数を unsafe で直接呼ぶ。 `` (SPEC-c9e820b34100-R1-A1)
  2. `p256 ソフトウェア鍵の署名コールバックで、仮想 IP・DNS 2 件・経路 2 範囲を設定した別スレッドの Server に ryke_vpn_connect すると戻り値が RYKE_OK(0)。RykeTunnelInfo の has_ipv4/ipv4/dns_count/dns/route_count/routes が設定値とすべて一致し、*_truncated は偽。` (SPEC-c9e820b34100-R1-A2)
  3. ``ryke_vpn_send(IPv4 パケット)を Server 側 Tunnel(Established の SPI で take_child した ChildSa、`Server::into_transport(self)` で取り出した Server の IKE ソケット、peer = `Server::peer_addr(spi_i, spi_r)` が返す IKE の送信元アドレス)の recv で受けると、内側パケットが送信バイト列と一致し next header が 4。`` (SPEC-c9e820b34100-R1-A3)
  4. `Server 側 Tunnel::send(pkt, 4) したパケットを ryke_vpn_recv で受けると RYKE_OK で、out_len と buf の内容が pkt と一致する。` (SPEC-c9e820b34100-R1-A4)
  5. `Server から何も送らずに ryke_vpn_recv(timeout_ms=N) を呼ぶと RYKE_ERR_TIMEOUT(-5) が返る。経過時間は N ms 以上で、N に対して過大でない上限(テストで定義)以内。` (SPEC-c9e820b34100-R1-A5)
  6. `pkt 長より小さい cap で ryke_vpn_recv を呼ぶと RYKE_ERR_BUFFER(-4) が返り、*out_len に pkt 長が入る。続けて十分な cap で呼ぶと、同じパケットが RYKE_OK で返る。` (SPEC-c9e820b34100-R1-A6)
  7. `最後に ryke_vpn_free(session) を呼んでもテストがクラッシュしない。` (SPEC-c9e820b34100-R1-A7)
  8. `Server に DNS 5 件・経路 17 範囲を設定した別の接続では RYKE_OK で、dns_count == 4・route_count == 16、dns_truncated と routes_truncated が真、先頭 4 件・16 範囲が設定順に一致する。` (SPEC-c9e820b34100-R1-A8)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test ffi_session` (失敗確認 EV-1 / 合格確認 EV-5)

### R2

- 要件文 (SPEC-c9e820b34100-R2): `FFI 層は、不正引数・署名失敗・相手 SAN 不一致・panic を所定の状態コードで返し、プロセスを落とさない。needs_rotation と build_csr も仕様どおり動く。`
- 受入基準:
  1. `` `cargo test --test ffi_errors` が exit 0 になる。 `` (SPEC-c9e820b34100-R2-A1)
  2. `params が NULL、out_session が NULL、server が不正文字列、client_chain_der が壊れている、ca_der が壊れている、のそれぞれで ryke_vpn_connect が RYKE_ERR_ARG(-1) を返す。DER は FFI 側で x509-cert により事前に解析して検査する(ryke は壊れた CA を黙って捨てるため)。規約: 失敗時は out_session が非 NULL なら *out_session に NULL を書く。テストは *out_session を NULL 以外の番兵値で初期化し、失敗後に NULL になっていることを確かめる。` (SPEC-c9e820b34100-R2-A2)
  3. `署名コールバックが非 0 を返すと ryke_vpn_connect が RYKE_ERR_SIGNER(-3) を返し、*out_session は NULL(番兵値から書き換わる)でセッションは作られない。` (SPEC-c9e820b34100-R2-A3)
  4. `Server の SAN が server_id_dns と異なると ryke_vpn_connect が RYKE_ERR_IKE(-2) を返す。` (SPEC-c9e820b34100-R2-A4)
  5. `ryke_vpn_free(NULL) は何もせず、クラッシュしない。` (SPEC-c9e820b34100-R2-A5)
  6. `ryke_vpn_needs_rotation(not_after = T+4h, now = T+3h29m) == 0、now = T+3h30m で == 1。` (SPEC-c9e820b34100-R2-A6)
  7. `ryke_vpn_build_csr は、cap 不足なら RYKE_ERR_BUFFER を返し *out_len に必要長を書く。必要長の cap なら RYKE_OK で、出力が x509-cert で CertReq として解析できる。CN と SAN(dns)が引数と一致し、SPKI から作った鍵で署名検証が Ok になる。` (SPEC-c9e820b34100-R2-A7)
  8. `コールバック内で panic するテスト用署名器を渡した ryke_vpn_connect と ryke_vpn_build_csr が、RYKE_ERR_PANIC(-6) または RYKE_ERR_SIGNER(-3) を返す。テストプロセスは abort せず、後続の assert が実行される。` (SPEC-c9e820b34100-R2-A8)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test ffi_errors` (失敗確認 EV-2 / 合格確認 EV-6)

### R3

- 要件文 (SPEC-c9e820b34100-R3): `手書き C ヘッダ include/ryke_vpn.h が Rust 側の構造体サイズ・状態コードと一致し、C から staticlib をリンクして呼べる。`
- 受入基準:
  1. `` `cargo test --test c_header` が exit 0 になる。テストは `cargo build --lib` で作った staticlib(libryke_eval.a)と tests/c/smoke.c(include/ryke_vpn.h を include)を `cc` でコンパイルし、macOS の必要フレームワークとリンクして実行する。 `` (SPEC-c9e820b34100-R3-A1)
  2. `smoke の出力する sizeof(RykeConnectParams) と sizeof(RykeTunnelInfo)、および両構造体の全フィールドの offsetof が、Rust 側の std::mem::size_of と std::mem::offset_of! と一致する(Rust 側の構造体は #[repr(C)])。` (SPEC-c9e820b34100-R3-A2)
  3. ``smoke.c は全 FFI 関数を、ヘッダの型どおりの関数ポインタ変数に代入してコンパイルが通る(シグネチャの取り違えを型で検出する)。Rust テスト側も全 FFI 関数を、ヘッダの宣言を書き写した `unsafe extern "C" fn(...)` 型の変数に代入してコンパイルが通る。`` (SPEC-c9e820b34100-R3-A3)
  4. `入れ子の cargo は env!("CARGO") で呼び、staticlib のパスは --message-format=json の出力から得る。リンク指定は --print native-static-libs で得る。中間生成物は target/ 以下に置く。` (SPEC-c9e820b34100-R3-A4)
  5. `RYKE_OK、RYKE_ERR_ARG、RYKE_ERR_IKE、RYKE_ERR_SIGNER、RYKE_ERR_BUFFER、RYKE_ERR_TIMEOUT、RYKE_ERR_PANIC の値が、それぞれ 0、-1、-2、-3、-4、-5、-6 で、ffi の定数と一致する。` (SPEC-c9e820b34100-R3-A5)
  6. `smoke が ryke_vpn_needs_rotation の境界(T+3h29m→0、T+3h30m→1)、ryke_vpn_connect(NULL,…) == RYKE_ERR_ARG、ryke_vpn_free(NULL) の無害性を確認し、exit 0 で終わる。` (SPEC-c9e820b34100-R3-A6)
  7. `中間生成物は target/ 以下にだけ置き、リポジトリ追跡ファイルを汚さない。` (SPEC-c9e820b34100-R3-A7)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test c_header` (失敗確認 EV-3 / 合格確認 EV-7)

### R4

- 要件文 (SPEC-c9e820b34100-R4): `Swift から Secure Enclave 鍵の署名コールバックで ryke_vpn_build_csr を呼べ、得られた CSR が Swift 出力の公開鍵と整合する。`
- 受入基準:
  1. `` `cargo test --test swift_smoke` が exit 0 になる。テストは staticlib を作り、`swiftc -import-objc-header include/ryke_vpn.h tests/swift/smoke.swift` で libryke_eval.a とリンクして実行する。module cache は target/ 以下に置く。 `` (SPEC-c9e820b34100-R4-A1)
  2. `smoke.swift は kSecAttrTokenIDSecureEnclave の一時鍵(永続化しない)を作り、@convention(c) の署名コールバック(SecKeyCreateSignature、ecdsaSignatureDigestX962SHA256)で ryke_vpn_build_csr を呼ぶ。公開鍵(SEC1 非圧縮)と CSR の DER を hex で標準出力に出す。` (SPEC-c9e820b34100-R4-A2)
  3. `Rust テストが CSR を解析し、SPKI の公開鍵が Swift の出した公開鍵と一致する。その鍵で CSR の署名検証が Ok になる(コールバックが実際にその秘密鍵で署名したことの確認。SPKI 一致は入力コピーでも成り立つので単独では根拠にしない)。` (SPEC-c9e820b34100-R4-A3)
  4. `smoke.swift は生成した鍵の属性から kSecAttrTokenID を読み出して標準出力に出し、Rust テストがそれが Secure Enclave のトークン ID(com.apple.setoken)であることを確かめる。テストはソースに kSecAttrTokenIDSecureEnclave が含まれることも確かめる。` (SPEC-c9e820b34100-R4-A4)
  5. `Secure Enclave が使えず smoke が非 0 で終了した場合、テストは skip ではなく fail する。` (SPEC-c9e820b34100-R4-A5)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test swift_smoke` (失敗確認 EV-4 / 合格確認 EV-8)

### R5

- 要件文 (SPEC-c9e820b34100-R5): `既存テストが回帰しない。FFI 追加で新しい依存を増やさない。`
- 受入基準:
  1. `` `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report --test fork --test external_signer --test secure_enclave --test anti_replay --test tunnel_config --test rotation --test csr --test csr_secure_enclave` が exit 0 になる。 `` (SPEC-c9e820b34100-R5-A1)
  2. ``Cargo.toml の [dependencies] に新規 crate が増えておらず、tests/license.rs の許容リストが変更されていない。確認はコードレビューで `git diff c07db1b -- Cargo.toml Cargo.lock src/license.rs` を見て行う(Cargo.toml は [lib] crate-type の追加だけ、Cargo.lock に新規 crate なし、src/license.rs は無変更)。`` (SPEC-c9e820b34100-R5-A2)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
