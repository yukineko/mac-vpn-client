# mac-vpn

IKEv2 VPN クライアントのライブラリ(社内配布)。設計方針は [docs/DESIGN.md](docs/DESIGN.md)。

## なぜ作ったか

macOS 標準の VPN(IKEv2)は、接続すると全トラフィック(フルレンジ)を VPN に取られてしまい、
VPN 側のサブネットだけを流す使い方ができず、実用にならない。そこで IKEv2 / ESP を自前で実装し、
アプリ側が経路(`includedRoutes` など)を決められるクライアントにした。

IKE・ESP・EAP-TLS はすべてユーザー空間の Rust 実装で、OS の VPN 機能にも
カーネルの IPsec にも依存しない。そのため **macOS だけでなく Linux でも使える**
(Linux x86_64 向けの静的ライブラリと、動作確認用 CLI がそのまま動く)。

## できること

- IKEv2(strongSwan と同じ `aes256-sha256-modp2048` / AES-GCM)
- 認証: 証明書(RFC 7427)、EAP-TLS(strongSwan `rightauth=eap-tls`)
- クライアント鍵: メモリ上の PKCS#8 鍵、または外部署名(Secure Enclave の P-256 鍵など)
- NAT 越え(UDP 4500)、ユーザー空間 ESP、DPD 応答、NAT keepalive
- 呼び出し口: Rust API / C ABI(`include/ryke_vpn.h`) / Swift ラッパー(`swift/RykeVPN.swift`)

## 利用側で用意するもの(EAP-TLS)

ライブラリは接続処理だけを持つ。次は利用側(アプリやサーバー運用側)が用意して渡す:

| もの | 形式 | 備考 |
|---|---|---|
| VPN サーバーの FQDN | 文字列 | サーバー証明書の SAN(dNSName)と一致していること |
| CA 証明書 | DER(C/Swift)/ PEM か DER(CLI) | サーバー証明書の検証に使う。信頼するのはこれだけ |
| クライアント証明書 | DER(C/Swift)/ PEM(CLI) | EKU は clientAuth |
| クライアント秘密鍵 | PKCS#8 | または外部署名コールバック(P-256、Secure Enclave など) |
| EAP identity(UPN) | 文字列 | サーバーがクライアント証明書の CN / SAN と照合する |

あわせて、利用側で次を実装・確認すること:

- **実サーバーでの初回接続確認**(ライブラリのテストは自前の応答側相手で、strongSwan 実機とは未確認)
- 受け取った仮想 IP / DNS / 経路を OS に設定する部分(macOS は NEPacketTunnelProvider、Linux は TUN など)
- サーバー側で接続許可に追加条件がある場合(事前認証など)はその手続き

詳細(サーバー設定の想定、API の例、制限)は [docs/EAP-TLS.md](docs/EAP-TLS.md)。

## 動作確認(Linux / macOS)

```
cd crates/ryke
cargo run --example eap_tls_connect -- --server <FQDN> --ca ca.crt --cert user.crt --key user.key --identity <UPN>
```

接続して、仮想 IP を送信元にトンネル越しの ping を打つ(root / TUN 不要)。

## ライブラリのビルド

- macOS 上: `scripts/build-lib.sh` → `dist/{debug,release}/libryke_eval.a`(universal、各スライスのリンク確認つき)
- Linux 上: `scripts/build-lib-linux.sh` → `dist/linux-x86_64/{debug,release}/libryke_eval.a` と
  `dist/macos-universal/{debug,release}/libryke_eval.a`(zig cc によるクロスビルド。`ZIG="python3 -m ziglang"` でも可)
- どちらも `dist/include/`(`ryke_vpn.h`、`module.modulemap`)と `dist/swift/RykeVPN.swift` を出力する

リンクフラグ: Linux は `-lpthread -ldl -lm`、macOS は `-framework Security -framework CoreFoundation -liconv`。

## ライセンス

MIT([LICENSE](LICENSE))。`crates/ryke` は ryke 0.3.0(MIT、Vladimir Chebotarev)のフォークで、
上流の著作権表示は [crates/ryke/LICENSE.md](crates/ryke/LICENSE.md) に残している。
主な依存のライセンス: rustls(Apache-2.0 / ISC / MIT)、ring(Apache-2.0 AND ISC)、RustCrypto 各 crate(MIT / Apache-2.0)。
GPL のコードは含まない。
