# ryke-external-signer テスト共通の取り決め

target(git worktree): `<worktree>/ryke-signer` (branch feat/ryke-external-signer)
spec(必ず全部読む): `docs/evaluation/ryke-external-signer/specs/ryke-external-signer.toml`
既存の取り決め(ryke_eval::pki 等): `docs/evaluation/ryke/test-contract.md`
既存テストの書き方の参考: target の tests/cert_handshake.rs(Server スレッド・timeout・固定時刻)
上流 ryke 0.3.0: `<cargo-registry>/ryke-0.3.0/`

## 実装担当が後で作る API(テストはこの通りに使う)

```rust
// ryke(フォーク、crates/ryke/)
pub trait ExternalSigner: Send + Sync {
    /// P-256 の SHA-256 ダイジェストに署名し、X9.62 DER の ECDSA 署名を返す。
    fn sign_digest_p256(&self, digest: &[u8; 32]) -> Result<Vec<u8>, ryke::IkeError>;
}
// ryke::SigningKey に variant 追加:
//   SigningKey::External(std::sync::Arc<dyn ExternalSigner>)
// ryke::ExternalSigner は crate ルートから re-export。

// ryke_eval::pki に追加
impl Ca {
    /// 指定公開鍵のリーフ証明書 DER(SAN dNSName = CN = dns_name)。
    pub fn issue_for_public_key(&self, dns_name: &str, not_before: u64, not_after: u64,
                                public_key: &p256::ecdsa::VerifyingKey) -> Vec<u8>;
}

// ryke_eval::secure_enclave (#[cfg(target_os = "macos")])
pub struct SecureEnclaveSigner { /* 非公開 */ }
impl SecureEnclaveSigner {
    /// Secure Enclave 上に一時(非永続)P-256 鍵を作る。失敗時は CFError の説明文。
    pub fn generate() -> Result<SecureEnclaveSigner, String>;
    /// 公開鍵 SEC1 非圧縮(65 バイト、先頭 0x04)。
    pub fn public_key_sec1(&self) -> Vec<u8>;
    /// 秘密鍵の外部表現(SecKeyCopyExternalRepresentation)。SE 鍵なら None。
    pub fn private_key_external_representation(&self) -> Option<Vec<u8>>;
}
impl ryke::ExternalSigner for SecureEnclaveSigner { ... }
```

## テストの書き方

- ネットワークは 127.0.0.1 のエフェメラルポートのみ。Client/Server とも read timeout 5 秒、Server スレッドの結果待ちは recv_timeout 10 秒。
- 時刻は ryke_eval::pki::T0 + n*HOUR で固定(壁時計禁止)。
- p256 は ryke-eval の normal 依存にあるのでテストから `p256::...` を使える(version 0.13)。
- Cargo.toml・src/・crates/ は触らない。自分の担当の tests/<name>.rs だけを書く。
- `fde`・git commit は実行しない。実装がまだ無いのでビルドは通らない。型はこの取り決めと ryke ソースに合わせる。
