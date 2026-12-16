# ryke-ffi テスト共通の取り決め

target(git worktree): `<worktree>/ffi` (branch feat/ffi)
spec(自分の要件の statement と acceptance を一字一句読む): `docs/evaluation/ryke-ffi/specs/ryke-ffi.toml`
C ヘッダ(正。変更しない): target の include/ryke_vpn.h
既存の書き方の参考: tests/tunnel_config.rs、tests/rotation.rs、tests/csr.rs、tests/csr_secure_enclave.rs、tests/external_signer.rs
既存 API: ryke_eval::pki::{Ca, Leaf, T0, HOUR}、ryke::{Server, ServerEvent, ServerTunnelConfig, Tunnel, UdpTransport, AuthConfig, ...}

## 実装担当が後で作る Rust 側 API(テストはこの通りに使う)

```rust
// ryke_eval::ffi(src/ffi.rs)。ヘッダと同名・同レイアウト。
pub const RYKE_OK: i32 = 0; pub const RYKE_ERR_ARG: i32 = -1; pub const RYKE_ERR_IKE: i32 = -2;
pub const RYKE_ERR_SIGNER: i32 = -3; pub const RYKE_ERR_BUFFER: i32 = -4;
pub const RYKE_ERR_TIMEOUT: i32 = -5; pub const RYKE_ERR_PANIC: i32 = -6;
pub const RYKE_MAX_DNS: usize = 4; pub const RYKE_MAX_ROUTES: usize = 16;
pub type RykeSignFn = Option<unsafe extern "C-unwind" fn(ctx: *mut c_void, digest: *const u8,
    sig_out: *mut u8, sig_cap: usize, sig_len: *mut usize) -> i32>;
#[repr(C)] pub struct RykeConnectParams { pub server: *const c_char, pub client_id_dns: *const c_char,
    pub client_chain_der: *const u8, pub client_chain_len: usize, pub ca_der: *const u8, pub ca_len: usize,
    pub server_id_dns: *const c_char, pub sign: RykeSignFn, pub sign_ctx: *mut c_void,
    pub now_unix: u64, pub timeout_ms: u32 }
#[repr(C)] #[derive(Default, Clone, Copy)] pub struct RykeRoute { pub start: [u8; 4], pub end: [u8; 4] }
#[repr(C)] #[derive(Default, Clone, Copy)] pub struct RykeTunnelInfo { pub has_ipv4: u8, pub ipv4: [u8; 4],
    pub dns_truncated: u8, pub routes_truncated: u8, pub dns_count: u32, pub dns: [[u8; 4]; 4],
    pub route_count: u32, pub routes: [RykeRoute; 16] }
pub enum RykeSession {}  // 不透明(実体は内部の別型でよい)
#[no_mangle] pub unsafe extern "C" fn ryke_vpn_connect(params: *const RykeConnectParams,
    out_session: *mut *mut RykeSession, out_info: *mut RykeTunnelInfo) -> i32;
#[no_mangle] pub unsafe extern "C" fn ryke_vpn_send(s: *mut RykeSession, packet: *const u8, len: usize) -> i32;
#[no_mangle] pub unsafe extern "C" fn ryke_vpn_recv(s: *mut RykeSession, buf: *mut u8, cap: usize,
    out_len: *mut usize, timeout_ms: u32) -> i32;
#[no_mangle] pub unsafe extern "C" fn ryke_vpn_free(s: *mut RykeSession);
#[no_mangle] pub extern "C" fn ryke_vpn_needs_rotation(not_after: u64, now: u64) -> i32;
#[no_mangle] pub unsafe extern "C" fn ryke_vpn_build_csr(sign: RykeSignFn, ctx: *mut c_void,
    pub_sec1: *const u8, pub_len: usize, cn: *const c_char, san_dns: *const c_char,
    out: *mut u8, cap: usize, out_len: *mut usize) -> i32;

// フォーク ryke に追加
impl<E> Client<E> { pub fn into_transport(self) -> UdpTransport; }
impl<E> Server<E> { pub fn into_transport(self) -> UdpTransport;
                    pub fn peer_addr(&self, spi_i: u64, spi_r: u64) -> Option<SocketAddr>; }
```

Rust テストでの型照合(R3)は `let _: unsafe extern "C" fn(*const RykeConnectParams, *mut *mut RykeSession, *mut RykeTunnelInfo) -> i32 = ryke_vpn_connect;` のように全関数を代入する。

## テストの書き方
- 127.0.0.1 のエフェメラルポートのみ。read timeout 5 秒、Server スレッドの結果待ち recv_timeout 10 秒。時刻は T0 + n*HOUR 固定。
- Server 側: Established を受けたら take_child(spi_i, spi_r) と peer_addr(spi_i, spi_r) を先に取り、その後 into_transport で Tunnel::new(child, transport, peer)。
- 署名コールバック: ctx に `*const p256::ecdsa::SigningKey` を渡し、digest に PrehashSigner で署名して DER を書く(tests/external_signer.rs の流儀)。
- 入れ子のビルド(R3・R4): `std::process::Command::new(env!("CARGO"))`、`--message-format=json` から staticlib(.a)のパス、`cargo rustc --lib --crate-type staticlib -- --print native-static-libs` でリンク指定。cc / swiftc の出力・module cache は target/ 以下(`env!("CARGO_TARGET_TMPDIR")` が使える)。
- 自分の担当のテストファイルだけを書く。Cargo.toml・src/・crates/・include/ は触らない。`fde`・git commit は実行しない。実装前なのでビルドは通らない。
