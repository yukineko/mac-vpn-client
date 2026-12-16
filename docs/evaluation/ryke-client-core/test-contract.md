# ryke-client-core テスト共通の取り決め

target(git worktree): `<worktree>/client-core` (branch feat/client-core)
spec(自分の要件の statement と acceptance を一字一句読む): `docs/evaluation/ryke-client-core/specs/ryke-client-core.toml`
既存の書き方の参考: target の tests/cert_handshake.rs、tests/external_signer.rs、tests/esp_roundtrip.rs、tests/secure_enclave.rs
フォーク ryke: target の crates/ryke/(src/esp.rs、src/ikev2/{client,server,ike_auth,payload}.rs)
既存 API: ryke_eval::pki::{Ca, Leaf, T0, HOUR}(Ca::generate / issue / issue_for_public_key)、ryke_eval::secure_enclave::SecureEnclaveSigner(macOS)、ryke::{ExternalSigner, SigningKey, ...}

## 実装担当が後で作る API(テストはこの通りに使う)

```rust
// R2: ryke(フォーク)。crate ルートから使える。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelConfig {
    pub assigned_ipv4: Option<std::net::Ipv4Addr>,
    pub dns: Vec<std::net::Ipv4Addr>,
    /// TSr を IPv4 の (開始, 終了) 範囲で。
    pub remote_ts: Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)>,
}
impl<E: Entropy> Client<E> {
    pub fn connect_with_config(&mut self, server: SocketAddr, cfg: &AuthConfig, child_spi: u32)
        -> Result<(CompletedSaInit, Identification, ChildSa, TunnelConfig), DriverError>;
}
/// Server 側でクライアントに返す設定。Default は「仮想 IP なし・DNS なし・TSr 全経路」(従来どおり)。
#[derive(Debug, Clone, Default)]
pub struct ServerTunnelConfig {
    pub assign_ipv4: Option<std::net::Ipv4Addr>,
    pub dns: Vec<std::net::Ipv4Addr>,
    /// 空なら全経路(0.0.0.0-255.255.255.255)。
    pub remote_ts: Vec<(std::net::Ipv4Addr, std::net::Ipv4Addr)>,
}
impl<E> Server<E> { pub fn set_tunnel_config(&mut self, cfg: ServerTunnelConfig); }

// R3: ryke_eval::rotation
pub const ROTATION_MARGIN_SECS: u64 = 1800;
/// now >= not_after - ROTATION_MARGIN_SECS なら true。
pub fn needs_rotation(not_after: u64, now: u64) -> bool;
/// 新しい鍵・証明書(cfg)で 127.0.0.1:0 に新しい Client を bind し read_timeout を設定して接続、
/// 新しい ChildSa と Server の Identification を返す(旧 SA には触らない)。
pub fn rotate(server: std::net::SocketAddr, cfg: &ryke::AuthConfig, child_spi: u32,
              read_timeout: std::time::Duration) -> Result<(ryke::ChildSa, ryke::Identification), ryke::DriverError>;

// R4: ryke_eval::csr
/// PKCS#10 CSR(DER、ecdsa-with-SHA256)。subject CN = common_name、extensionRequest の SAN dNSName = dns_san。
pub fn build_csr(signer: &dyn ryke::ExternalSigner, public_key: &p256::ecdsa::VerifyingKey,
                 common_name: &str, dns_san: &str) -> Result<Vec<u8>, String>;
```

R1(anti-replay)は新 API なし: 既存の `EspSa::seal(&mut self, ..)` / `EspSa::open(&self, ..)` のまま挙動が変わる。

## テストの書き方
- 127.0.0.1 のエフェメラルポートのみ。Client/Server とも read timeout 5 秒、Server スレッドの結果待ち recv_timeout 10 秒。時刻は T0 + n*HOUR 固定。
- 自分の担当の tests/<name>.rs だけを書く。Cargo.toml・src/・crates/ は触らない。`fde`・git commit は実行しない。実装前なのでビルドは通らない。
