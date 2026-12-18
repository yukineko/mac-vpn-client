# NEPacketTunnelProvider の雛形 (spec id: ne-scaffold)

target: `<worktree>/ne-scaffold` (branch feat/ne-scaffold)

## 背景

ユーザー選択(2026-12-19、/fde): 「NE 拡張の雛形」。libryke_eval.a(C ABI、include/ryke_vpn.h)を使う NEPacketTunnelProvider の Swift 雛形を作り、swiftc でのコンパイル・リンクまでを検証する。実機での起動(Apple Developer Team・entitlement)は範囲外。参考実装でよい(これまでの方針)。

根拠(target):
- docs/DESIGN.md:13 「| 実装方式 | NetworkExtension (NEPacketTunnelProvider) + Rust の IKEv2/ESP 実装(FFI) |」
- docs/DESIGN.md:16 「| スプリットトンネル | `includedRoutes` で VPN 側サブネットだけを流す |」
- docs/DESIGN.md:22-23 「packetFlow  <-> FFI <-> Rust IKEv2/ESP」「setTunnelNetworkSettings: 仮想 IP / includedRoutes / DNS」
- include/ryke_vpn.h: 「Threading: a RykeSession must not be used from more than one thread at a time.」、`RykeRoute { start[4], end[4] }`(IPv4 の開始・終了範囲)、`ryke_sign_fn`。
- tests/swift_smoke.rs: swiftc + staticlib のビルド手順(SDKROOT 回避、module cache を target/ 以下)。

## 置き場所と構成

`apple/PacketTunnel/`:
- `TunnelSettings.swift`: RykeTunnelInfo → NEPacketTunnelNetworkSettings への変換と、IPv4 範囲 → CIDR(アドレスとサブネットマスク)の最小分割。
- `RykeBridge.swift`: C ABI の Swift ラッパ。`RykeSession`(connect / send / recv / close)、SecKey による署名コールバック(ctx に Unmanaged で SecKey を渡す、kSecKeyAlgorithmECDSASignatureDigestX962SHA256)。1 セッションへの全呼び出しを 1 つのロックで直列化する(ヘッダのスレッド規約のため)。recv は短いタイムアウト(既定 20ms)で回し、送信が待たされ続けないようにする。
- `PacketTunnelProvider.swift`: NEPacketTunnelProvider のサブクラス。startTunnel で providerConfiguration(server、server_id、client_id、クライアント証明書 DER、CA DER、鍵の application tag)を読み、Keychain から SE 鍵を引いて接続 → setTunnelNetworkSettings → packetFlow.readPackets を ryke send へ、受信ループを packetFlow.writePackets へ中継。stopTunnel で停止。証明書切り替えは ryke_vpn_needs_rotation で判定し、新しい証明書を得る `CertificateSource` プロトコル(発行 API は範囲外)経由で再接続する。
- `Info.plist`(NSExtension / NSExtensionPointIdentifier = com.apple.networkextension.packet-tunnel、NSExtensionPrincipalClass)と `PacketTunnel.entitlements`(com.apple.developer.networking.networkextension = [packet-tunnel-provider]、keychain-access-groups)。

## 要件

R1 経路と設定の変換: Swift のテスト実行ファイル(tests/swift/tunnel_settings_test.swift と TunnelSettings.swift を swiftc でビルド)を Rust テストが実行し exit 0。検査: 10.0.0.0–10.255.255.255 → 10.0.0.0/255.0.0.0 の 1 本、192.168.100.0–192.168.100.255 → /24 の 1 本、10.0.0.1–10.0.0.6 → 10.0.0.1/32・10.0.0.2/31・10.0.0.4/31・10.0.0.6/32(最小分割)、0.0.0.0–255.255.255.255 → デフォルト経路(NEIPv4Route.default())、start > end は拒否。RykeTunnelInfo(仮想 IP・DNS 2・経路 2)から作った NEPacketTunnelNetworkSettings の tunnelRemoteAddress、ipv4Settings.addresses / subnetMasks(255.255.255.255)、includedRoutes、dnsSettings.servers が期待どおり。仮想 IP が無い info はエラー。dns_truncated / routes_truncated が立っていると警告を返す(変換は続ける)。
  CMD: `cargo test --test swift_tunnel_settings`

R2 Swift ブリッジの往復(loopback): Rust テストが別スレッドでフォークの Server(仮想 IP・DNS・経路設定あり)を起動し、クライアント鍵(p256 ソフトウェア鍵)で発行した証明書・CA・秘密鍵(X9.63 の 04||X||Y||D)を一時ファイルに書いて、Swift の実行ファイル(tests/swift/bridge_test.swift + RykeBridge.swift + TunnelSettings.swift)を起動する。Swift は SecKeyCreateWithData でソフトウェア SecKey を作り RykeBridge で接続、TunnelInfo を出力、別スレッドで N 個(例 50)のパケットを send しながら受信ループで N 個を受ける。Server 側 Tunnel は受けたパケットをそのまま送り返す(エコー)。Swift は全エコーが元と一致すれば exit 0。Rust テストは exit 0 と出力の TunnelInfo を検査。
  CMD: `cargo test --test swift_bridge`

R3 Provider のコンパイルとリンク: Rust テストが apple/PacketTunnel の 3 つの Swift ファイルを `swiftc -parse-as-library -emit-library`(module 名 PacketTunnel、-import-objc-header include/ryke_vpn.h、libryke_eval.a、-framework NetworkExtension -framework Security とヘッダ記載の native libs)でビルドし成功する。出力 dylib に PacketTunnelProvider のクラスメタデータ(`nm` で `PacketTunnel` と `PacketTunnelProvider` を含む型メタデータの記号)と ryke_vpn_connect の参照が解決済みで含まれる。Info.plist と entitlements を `plutil -lint` で検査し、NSExtensionPointIdentifier が com.apple.networkextension.packet-tunnel、NSExtensionPrincipalClass が `$(PRODUCT_MODULE_NAME).PacketTunnelProvider`、entitlements の com.apple.developer.networking.networkextension に packet-tunnel-provider を含む。
  CMD: `cargo test --test ne_provider_build`

R4 回帰ガード: 既存テストがすべて通る。
  CMD: `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report --test fork --test external_signer --test secure_enclave --test anti_replay --test tunnel_config --test rotation --test csr --test csr_secure_enclave --test ffi_session --test ffi_errors --test c_header --test swift_smoke`
  kind = "guard"

## 仮定

A1 参考実装。実機での NE 起動・Xcode プロジェクト・コンテナアプリ(NETunnelProviderManager の設定)・署名・iOS・IPv6・証明書発行 API・オンデマンド接続は範囲外(reversible、non-blocking)。
A2 startTunnel / stopTunnel / 証明書切り替えの配線は実機でしか動かせないので、R3 のコンパイル・リンクとコードレビューで確かめる(動作は未検証として報告)(reversible、non-blocking)。
A3 1 セッションの呼び出しはロックで直列化し、recv は短いタイムアウトで回す(FFI 側をスレッド安全にする変更は範囲外)(reversible、non-blocking)。
A4 SE 鍵は Keychain に永続化した鍵(kSecAttrApplicationTag で引く)を想定する。R2 のテストはソフトウェア SecKey を使う(SE 鍵での署名は既存の swift_smoke が担う)(reversible、non-blocking)。
A5 新しい Rust 依存を追加しない。Rust 側の変更はテスト(tests/*.rs)だけ(reversible、non-blocking)。
A6 swiftc・NetworkExtension.framework は fde の sandbox 内で使える前提(前ランで swiftc + Security は動いた)。使えなければ RED のまま報告する(reversible、non-blocking)。
