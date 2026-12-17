# EAP-TLS 接続 — 利用者向けガイド

ryke(`crates/ryke`)に追加した、strongSwan サーバーへの IKEv2 / EAP-TLS 接続の使い方と、接続に必要なものをまとめる。

## 状態

| 項目 | 状態 |
|---|---|
| 実装 | 済み(main) |
| ユニットテスト | 通過(EAP-TLS は rustls サーバー相手に TLS 1.2 / 1.3 とも MSK 一致を確認) |
| C ABI 結合テスト | 通過(`tests/ffi_eap_tls.rs`: 自前の応答側相手に接続 → ESP 越し ping → 切断。PKCS#8 鍵と署名コールバックの両方) |
| 実 strongSwan との接続 | **未確認**。利用側で初回接続して確認すること |
| C ABI(`ryke_vpn.h`) | `ryke_vpn_connect_eap_tls` / `ryke_vpn_disconnect` / `ryke_vpn_last_error` |
| Swift | `swift/RykeVPN.swift`(`RykeEapTlsSession`)。Mac 上で `tests/swift_eap_tls.rs` が型チェックする(この環境では未実行) |

## 接続に必要なもの

| もの | 形式 | 用途 |
|---|---|---|
| VPN サーバーの FQDN | 文字列 | 接続先。サーバー証明書の SAN(dNSName)と一致している必要がある(IKE と TLS の両方で検証) |
| CA 証明書 | PEM または DER | サーバー証明書の検証(信頼するのはこの CA のみ) |
| クライアント証明書 | PEM | EAP-TLS のクライアント認証。EKU は clientAuth |
| クライアント秘密鍵 | PEM(PKCS#8 / PKCS#1 / SEC1) | 同上 |
| EAP identity(UPN) | 文字列 | サーバーはこれがクライアント証明書の CN / SAN に含まれることを検証する |

PKCS#12 しか無い場合は PEM に変換する:

```
openssl pkcs12 -in user.p12 -clcerts -nokeys -out user.crt
openssl pkcs12 -in user.p12 -nocerts -nodes -out user.key
```

## 想定するサーバー設定(strongSwan)

```
conn %default
    keyexchange=ikev2
    ike=aes256-sha256-modp2048!
    esp=aes256-sha256-modp2048!
conn <name>
    leftauth=pubkey          # サーバーは証明書署名(RFC 7427)
    leftsendcert=always
    rightauth=eap-tls
    eap_identity=%identity   # サーバーが EAP-Identity を要求
    rightsourceip=<pool>     # 仮想 IP を払い出す
    rightdns=<dns>
```

クライアントの振る舞い:

- 暗号: IKE / ESP とも AES-CBC-256 + HMAC-SHA2-256-128、DH は MODP-2048(group 14)。AES-GCM も引き続き使える
- IDi: クライアントの LAN 側 IPv4(`ID_IPV4_ADDR`)。EAP-Identity に UPN を入れる
- EAP のデータを送る前に、サーバーの IKE 署名・証明書チェーン・FQDN を検証する
- EAP-TLS: 既定は TLS 1.2。`TlsVersions::Tls12And13` で 1.3 も提示する
- 仮想 IP と DNS を CP(CFG_REQUEST)で要求する
- NAT-T: 常に UDP 4500 へ移り、ESP を UDP カプセル化する(`ConnectOptions::force_natt`)
- 接続後: サーバーからの DPD に応答、NAT keepalive、終了時に IKE SA を削除

## Rust API

Rust のアプリ(objc2 などで Apple のフレームワークを呼ぶものを含む)は、静的ライブラリではなく
`crates/ryke` を crate として直接依存に加える(静的ライブラリを Rust バイナリにリンクすると std が重複する)。
Secure Enclave 鍵は `ExternalSigner` を実装して `client_config_with_signer` に渡す。

```rust
use ryke::ikev2::eap_tls::client_config;
use ryke::ikev2::eap_tls_client::connect;
use ryke::{aes256_sha256_modp2048_offer, ConnectOptions, EapTlsConfig, Identification, OsEntropy, TlsVersions};

let tls = client_config(&[ca_der], vec![client_cert_der], client_key, TlsVersions::Tls12)?;
let cfg = EapTlsConfig {
    id: Identification { id_type: 1, data: local_ipv4.octets().to_vec() },
    eap_identity: upn.as_bytes().to_vec(),
    cas: vec![ca_der],
    server_name: fqdn.into(),
    now_unix,
    tls,
};
let opts = ConnectOptions {
    server: "<server-ip>:500".parse()?,
    offer: aes256_sha256_modp2048_offer(),
    force_natt: true,
    timeout: std::time::Duration::from_secs(3),
    attempts: 4,
};
let mut session = connect(&mut OsEntropy::new()?, &opts, cfg)?;
// session.tunnel: 仮想 IP / DNS / TSr
// session.send(ip_packet, 4) / session.recv(&mut entropy) / session.keepalive(..) / session.close(..)
```

失敗時の `EapTlsFailure` は理由を文字列で持つ(例: `server returned NO_PROPOSAL_CHOSEN (14)`、`server sent EAP-Failure ...`)。

## C ABI

```c
RykeEapTlsParams p = {0};
p.server = "vpn.example.com:500";
p.server_name = "vpn.example.com";
p.eap_identity = "alice@example.com";
p.ca_der = ca; p.ca_len = ca_len;                       /* DER、連結可 */
p.client_chain_der = cert; p.client_chain_len = cert_len;
p.client_key_der = pkcs8; p.client_key_len = pkcs8_len; /* または sign / sign_ctx */
p.now_unix = time(NULL);
RykeSession *s; RykeTunnelInfo info;
if (ryke_vpn_connect_eap_tls(&p, &s, &info) != RYKE_OK) {
    char msg[256]; ryke_vpn_last_error(msg, sizeof msg);   /* 失敗理由 */
}
/* ryke_vpn_send / ryke_vpn_recv(待機中に DPD 応答と keepalive も行う) */
ryke_vpn_disconnect(s);
```

## Swift

`include/` を import パスに加えて `import CRykeVPN`(または bridging header で `ryke_vpn.h`)。

```swift
let s = try RykeEapTlsSession.connect(
    server: "vpn.example.com:500", serverName: "vpn.example.com", eapIdentity: "alice@example.com",
    caDER: ca, clientChainDER: cert, key: .secKey(secureEnclaveKey))   // .pkcs8(Data) も可
// s.tunnel.ipv4 / dns / routes
try s.send(packet)
let reply = try s.receive(timeoutMs: 1000)   // nil = タイムアウト
s.disconnect()
```

## 動作確認用 CLI

```
cd crates/ryke
cargo run --example eap_tls_connect -- \
    --server <FQDN> --ca ca.crt --cert user.crt --key user.key --identity <UPN> \
    [--ping <トンネル先の IPv4>] [--count 4] [--tls13] [--stay 60]
```

接続後、仮想 IP を送信元にしてトンネル越しに ICMP echo を送る(TUN 不要・root 不要)。`--ping` を省くと払い出された DNS に送る。

## ライブラリのビルド

| ホスト | コマンド | 出力 |
|---|---|---|
| macOS | `scripts/build-lib.sh` | `dist/{debug,release}/libryke_eval.a`(universal、各スライスのリンク確認つき) |
| Linux | `scripts/build-lib-linux.sh` | `dist/linux-x86_64/…` と `dist/macos-universal/…`(zig cc でクロス。`ZIG="python3 -m ziglang"` 可) |

リンクフラグ:

- Linux: `libryke_eval.a -lpthread -ldl -lm`
- macOS: `libryke_eval.a -framework Security -framework CoreFoundation -liconv`

Linux 上で作った macOS 版は strip しておらず、Mac 上でのリンク確認もしていない。

## 未対応・制限

- IKE メッセージの分割(RFC 7383)は**受信側だけ**対応(AES-CBC + HMAC-SHA2、GCM とも)。`IKE_SA_INIT` で N(IKEV2_FRAGMENTATION_SUPPORTED) を送り、サーバーが SKF に分割した IKE_AUTH の各応答・INFORMATIONAL を、順不同・重複を許して 1 断片ずつ ICV 検証しながら集めて再構成する。欠けたときは要求の再送でサーバーに全断片を再送させる。クライアントが送る側の分割は未実装(EAP-TLS の応答は 1000 バイト区切りで小さい)
- CREATE_CHILD_SA による rekey の CBC 対応(サーバーが `rekey=no` なら影響なし)
- サーバー証明書の失効確認(CRL / OCSP)はクライアント側では行わない
