# mac-vpn 設計方針

macOS 向け IKEv2 VPN クライアント。OS 標準 VPN の「全トラフィックを取られる」「証明書を OS が管理する」問題を避けるため、独自クライアントとして作る。

## 合意済みの決定 (2026-12-16)

| 項目 | 決定 |
|---|---|
| プロトコル | IKEv2(既存の IKEv2 サーバーと既存の短期証明書発行 API を使う。クライアントのみ作る) |
| 認証 | 短期クライアント証明書(有効期間 4 時間)+ TOTP |
| TOTP の頻度 | 一定時間ごと(例: 1 日 1 回)。発行サーバー側でセッションを得る。IKEv2 は証明書のみ |
| 証明書更新 | 無操作で自動。OS の認証ダイアログはインストール時の数回のみ |
| 実装方式 | NetworkExtension (NEPacketTunnelProvider) + Rust の IKEv2/ESP 実装(FFI) |
| ライセンス | GPL 不可(strongSwan / Libreswan は使わない) |
| 配布 | 社内のみ |
| スプリットトンネル | `includedRoutes` で VPN 側サブネットだけを流す |

## 構成

```
NEPacketTunnelProvider (Swift)
  packetFlow  <-> FFI <-> Rust IKEv2/ESP (IKE は UDP 500/4500 の自前ソケット)
  setTunnelNetworkSettings: 仮想 IP / includedRoutes / DNS
  NWPathMonitor: ネットワーク切替 -> MOBIKE / 再接続
  Secure Enclave 端末鍵 + 4 時間証明書の更新
```

## 候補ライブラリ

- ryke (crates.io, MIT): IKEv2 initiator/responder + userspace ESP。評価は `docs/evaluation/ryke.md`。
