# mac-vpn

macOS 向け IKEv2 VPN クライアント(社内配布)。設計方針は [docs/DESIGN.md](docs/DESIGN.md)。
EAP-TLS 接続の使い方と必要なものは [docs/EAP-TLS.md](docs/EAP-TLS.md)。

## ライブラリのビルド

- macOS 上: `scripts/build-lib.sh` → `dist/{debug,release}/libryke_eval.a`(universal、各スライスのリンク確認つき)
- Linux 上: `scripts/build-lib-linux.sh` → `dist/linux-x86_64/{debug,release}/libryke_eval.a` と
  `dist/macos-universal/{debug,release}/libryke_eval.a`(zig cc によるクロスビルド。`ZIG="python3 -m ziglang"` でも可)
