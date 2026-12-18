# ne-scaffold テスト共通の取り決め

target(git worktree): `<worktree>/ne-scaffold` (branch feat/ne-scaffold)
spec(自分の要件の statement・acceptance・関連 assumption を一字一句読む): `docs/evaluation/ne-scaffold/specs/ne-scaffold.toml`
C ヘッダ: include/ryke_vpn.h。swiftc + staticlib のビルド手順の参考: tests/swift_smoke.rs(cargo rustc --crate-type staticlib、native-static-libs、SDK、-module-cache-path)、tests/c_header.rs の selected_sdk_root()。
Server 側 Tunnel の作り方の参考: tests/ffi_session.rs。証明書: ryke_eval::pki::{Ca, T0, HOUR}、Ca::issue_for_public_key。

## 実装担当が後で作る Swift API(apple/PacketTunnel/、テストはこの通りに使う)

```swift
// TunnelSettings.swift  (import NetworkExtension)
struct IPv4CIDR: Equatable { let address: String; let mask: String }   // 例 "10.0.0.0", "255.0.0.0"
enum TunnelSettingsError: Error, Equatable { case invalidRange, noAssignedAddress, invalidServer }
enum TunnelSettingsWarning: Equatable { case dnsTruncated, routesTruncated }
/// start/end は IPv4 文字列。0.0.0.0–255.255.255.255 は [IPv4CIDR(address: "0.0.0.0", mask: "0.0.0.0")]。
func cidrs(start: String, end: String) throws -> [IPv4CIDR]
/// server は "a.b.c.d:port"。全経路は NEIPv4Route.default() を使う。
func makeNetworkSettings(info: RykeTunnelInfo, server: String) throws
    -> (settings: NEPacketTunnelNetworkSettings, warnings: [TunnelSettingsWarning])

// RotationPolicy.swift  (NE に依存しない)
protocol CertificateSource { func fetchCertificate() throws -> (leafDER: Data, notAfter: UInt64) }
enum RotationAction: Equatable { case none, reconnect(leafDER: Data, notAfter: UInt64) }
struct RotationPolicy {
    init(source: CertificateSource,
         needsRotation: @escaping (UInt64, UInt64) -> Int32 = { ryke_vpn_needs_rotation($0, $1) })
    func evaluate(currentNotAfter: UInt64, now: UInt64) throws -> RotationAction
}

// RykeBridge.swift  (import Security)
enum RykeError: Error, Equatable { case status(Int32) }
final class RykeSession {
    static func connect(server: String, clientID: String, serverID: String?,
                        leafDER: Data, caDER: Data, key: SecKey,
                        nowUnix: UInt64, timeoutMs: UInt32) throws -> (RykeSession, RykeTunnelInfo)
    func send(_ packet: Data) throws
    /// タイムアウト(RYKE_ERR_TIMEOUT)は nil。既定 20ms。
    func recv(timeoutMs: UInt32 = 20) throws -> Data?
    func close()   // 冪等
}
```

## テストの書き方
- Swift テスト実行ファイルは tests/swift/ に置き、Rust テスト(tests/<name>.rs、全体 `#![cfg(target_os = "macos")]`)が swiftc でビルドして実行する。出力は CARGO_TARGET_TMPDIR 以下。SDKROOT 未設定なら xcode-select の SDK を使う。
- Swift テストは失敗時に stderr にメッセージを出して exit(1)。スキップしない。
- 自分の担当ファイルだけを書く。apple/・src/・crates/・include/・Cargo.toml は触らない。`fde`・git commit は実行しない。実装前なのでビルドは通らない。
