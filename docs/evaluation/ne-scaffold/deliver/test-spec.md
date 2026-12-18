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

- 対象リポジトリ: `ne-scaffold`
- 仕様 ID: `ne-scaffold`
- 仕様 fingerprint (sha256 の全 64 桁): `33a6e8c558e77b3ebc892cfa1aa7874e3cdf35128dcc1de5a31dddf152da52a5`
- 仕様の証跡 ID: SPEC-33a6e8c558e7

## 3. 試験項目

### R1

- 要件文 (SPEC-33a6e8c558e7-R1): `RykeTunnelInfo を NEPacketTunnelNetworkSettings に変換し、IPv4 範囲を最小の CIDR 分割に直す TunnelSettings.swift と、証明書切り替えの判定ロジック RotationPolicy.swift が、swiftc ビルドしたテスト実行ファイルで期待どおりに動く。`
- 受入基準:
  1. `` `cargo test --test swift_tunnel_settings` が exit 0 で通る（tests/swift/tunnel_settings_test.swift と apple/PacketTunnel/TunnelSettings.swift を swiftc でビルドして実行し、実行ファイルの exit 0 を Rust テストが assert する）。 `` (SPEC-33a6e8c558e7-R1-A1)
  2. `範囲 10.0.0.0–10.255.255.255 は 10.0.0.0/255.0.0.0 の 1 本だけになる。` (SPEC-33a6e8c558e7-R1-A2)
  3. `範囲 192.168.100.0–192.168.100.255 は /24（255.255.255.0）の 1 本だけになる。` (SPEC-33a6e8c558e7-R1-A3)
  4. `範囲 10.0.0.1–10.0.0.6 は 10.0.0.1/255.255.255.255、10.0.0.2/255.255.255.254、10.0.0.4/255.255.255.254、10.0.0.6/255.255.255.255 のちょうど 4 本になる。` (SPEC-33a6e8c558e7-R1-A4)
  5. `範囲 0.0.0.0–255.255.255.255 は NEIPv4Route.default() になる。NEIPv4Route の比較は == ではなく destinationAddress と destinationSubnetMask の値で行う(== はオブジェクト同一性のため)。` (SPEC-33a6e8c558e7-R1-A5)
  6. `start > end の範囲は、変換が分割結果を返さずエラーにする。` (SPEC-33a6e8c558e7-R1-A6)
  7. `仮想 IP（dns_count=2、route_count=2 の RykeTunnelInfo）から作った設定は次を満たす。ipv4Settings.addresses が仮想 IP、subnetMasks が ["255.255.255.255"]、includedRoutes が経路を CIDR 分割した結果、dnsSettings.servers が DNS 2 件。変換は RykeTunnelInfo に加えて接続先 server 文字列("a.b.c.d:port")を入力に取り、tunnelRemoteAddress がそのホスト部(a.b.c.d)と一致する。` (SPEC-33a6e8c558e7-R1-A7)
  8. `証明書切り替えの判定ロジックを NE に依存しない apple/PacketTunnel/RotationPolicy.swift に置き(CertificateSource プロトコルを含む)、テストダブルの CertificateSource で検査する: ryke_vpn_needs_rotation 相当の判定が 1 のとき新しい証明書を取得して再接続を要求し、0 のときは何もしない。テスト実行ファイルは RotationPolicy.swift もビルドに含める(判定関数は C ABI の ryke_vpn_needs_rotation を注入可能な関数として受け取り、テストでは固定値を返す関数を渡す)。` (SPEC-33a6e8c558e7-R1-A8)
  9. `has_ipv4 == 0 の RykeTunnelInfo はエラーになる。` (SPEC-33a6e8c558e7-R1-A9)
  10. `dns_truncated == 1 または routes_truncated == 1 のとき、変換結果と警告の両方を返す（変換は続ける）。両方 0 のときは警告が空。` (SPEC-33a6e8c558e7-R1-A10)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test swift_tunnel_settings` (失敗確認 EV-1 / 合格確認 EV-4)

### R2

- 要件文 (SPEC-33a6e8c558e7-R2): `RykeBridge.swift が、ソフトウェア SecKey 署名で loopback のフォーク Server に接続し、N 個のパケットを欠落・改変なしでエコー往復できる。`
- 受入基準:
  1. `` `cargo test --test swift_bridge` が exit 0 で通る。 `` (SPEC-33a6e8c558e7-R2-A1)
  2. `Rust テストは別スレッドでフォークの Server を起動する。Server は仮想 IP、DNS 2 件、経路 2 件を設定済みで、受けた Tunnel パケットをそのまま送り返す（エコー）。` (SPEC-33a6e8c558e7-R2-A2)
  3. `Rust テストは p256 ソフトウェア鍵で(Ca::issue_for_public_key で)証明書・CA・秘密鍵（X9.63 の 04||X||Y||D）を発行し、一時ファイルに書いて Swift 実行ファイル（tests/swift/bridge_test.swift + RykeBridge.swift + TunnelSettings.swift）に渡す。あわせて server アドレス、client_id、server_id、証明書検査に使う now_unix(テストの固定時刻 T0 + n*HOUR。実時計は証明書の有効期間前なので使わない)も引数で渡し、RykeSession.connect は now_unix を引数に取る。` (SPEC-33a6e8c558e7-R2-A3)
  4. `Swift は SecKeyCreateWithData で SecKey を作り、kSecKeyAlgorithmECDSASignatureDigestX962SHA256 で署名するコールバックを使って接続する。` (SPEC-33a6e8c558e7-R2-A4)
  5. `Swift は別スレッドで N=50 個のパケットを send し、受信ループで 50 個を受ける。全パケットが送信内容とバイト一致するときだけ exit 0、1 個でも欠落・不一致なら非 0。` (SPEC-33a6e8c558e7-R2-A5)
  6. `Rust 側のエコーは Server 側 Tunnel を別スレッドで回し、エコーしたパケット数と内容の SHA-256 の連結ダイジェストをチャネルで返す。エコーは 50 個で終わる(または 5 秒の read timeout で終わる)。テストはそのスレッドを join し、エコー数 == 50 と、Swift が出力した送信パケットのダイジェストとの一致を assert する(Server を経由せずに Swift だけで通ることを防ぐ)。` (SPEC-33a6e8c558e7-R2-A6)
  7. `Rust テストは Swift の exit 0 を assert する。さらに Swift が出力した TunnelInfo が、仮想 IP・DNS 2 件・経路 2 件（10.0.0.0–10.255.255.255、192.168.100.0–192.168.100.255）と一致することを assert する。` (SPEC-33a6e8c558e7-R2-A7)
  8. `RykeSession への send / recv / close はすべて 1 つのロックで直列化される。recv は短いタイムアウト（既定 20ms）で回り、RYKE_ERR_TIMEOUT はエラーとせず空として扱う。これにより、受信ループが回っていても send が待たされ続けない。ロックによる直列化はこのテストでは検出できない(ロック無しでも UDP と別 SA のため通りうる)ので、コードレビューで確認し、テストでは未検証として報告する(A3)。` (SPEC-33a6e8c558e7-R2-A8)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test swift_bridge` (失敗確認 EV-2 / 合格確認 EV-5)

### R3

- 要件文 (SPEC-33a6e8c558e7-R3): `apple/PacketTunnel の 4 つの Swift ファイル(PacketTunnelProvider・RykeBridge・TunnelSettings・RotationPolicy)が swiftc でコンパイル・リンクでき、Info.plist と entitlements が NE 拡張として必要な値を持つ。`
- 受入基準:
  1. `` `cargo test --test ne_provider_build` が exit 0 で通る。 `` (SPEC-33a6e8c558e7-R3-A1)
  2. ``Rust テストは、PacketTunnelProvider.swift、RykeBridge.swift、TunnelSettings.swift、RotationPolicy.swift を `swiftc -parse-as-library -emit-library -module-name PacketTunnel -import-objc-header include/ryke_vpn.h` でビルドし、成功する。ビルドには libryke_eval.a、-framework NetworkExtension、-framework Security、ヘッダ記載の native-static-libs を渡す。`` (SPEC-33a6e8c558e7-R3-A2)
  3. ``出力 dylib を `nm` で見ると、定義済み(U でない)の `_OBJC_CLASS_$__TtC12PacketTunnel20PacketTunnelProvider` が存在する(フレームワーク側の NEPacketTunnelProvider の未定義参照では満たせない。NSClassFromString("PacketTunnel.PacketTunnelProvider") が解決する名前であり、PRODUCT_MODULE_NAME=PacketTunnel のときの Info.plist の値に対応する)。`` (SPEC-33a6e8c558e7-R3-A3)
  4. `ryke_vpn_connect が未解決（U）でなく、定義済みの記号として dylib に含まれる。` (SPEC-33a6e8c558e7-R3-A4)
  5. `` `plutil -lint` が Info.plist と PacketTunnel.entitlements の両方で成功する。 `` (SPEC-33a6e8c558e7-R3-A5)
  6. `Info.plist の NSExtension.NSExtensionPointIdentifier が com.apple.networkextension.packet-tunnel。` (SPEC-33a6e8c558e7-R3-A6)
  7. `Info.plist の NSExtension.NSExtensionPrincipalClass が $(PRODUCT_MODULE_NAME).PacketTunnelProvider。` (SPEC-33a6e8c558e7-R3-A7)
  8. `entitlements の com.apple.developer.networking.networkextension 配列に packet-tunnel-provider が含まれる。また keychain-access-groups キーが存在する。` (SPEC-33a6e8c558e7-R3-A8)
  9. `PacketTunnelProvider.swift の証明書切り替えは ryke_vpn_needs_rotation で判定し、CertificateSource プロトコル経由で新しい証明書を得る。この配線は実機でしか動かせないため、コンパイル・リンクとコードレビューのみで確認し、動作は未検証として報告する（A2）。` (SPEC-33a6e8c558e7-R3-A9)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test ne_provider_build` (失敗確認 EV-3 / 合格確認 EV-6)

### R4

- 要件文 (SPEC-33a6e8c558e7-R4): `既存の Rust テスト群が、この変更の後もすべて通る（回帰ガード）。`
- 受入基準:
  1. `` `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report --test fork --test external_signer --test secure_enclave --test anti_replay --test tunnel_config --test rotation --test csr --test csr_secure_enclave --test ffi_session --test ffi_errors --test c_header --test swift_smoke` が exit 0 で通る。 `` (SPEC-33a6e8c558e7-R4-A1)
  2. `新しい Rust 依存を追加しない（Cargo.toml / Cargo.lock の依存が増えない）。Rust 側の変更は tests/*.rs の追加だけにとどまる。` (SPEC-33a6e8c558e7-R4-A2)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
