# ryke 0.3.0 評価

対象: crates.io の `ryke` 0.3.0(Rust 製 IKEv2 ライブラリ)。docs/DESIGN.md の macOS IKEv2 クライアント(NEPacketTunnelProvider + Rust、4 時間証明書 + 1 日 1 回 TOTP、Secure Enclave 端末鍵、GPL 不可、社内配布)の IKEv2 制御プレーン候補として、ソースを読んで判定した。根拠は ryke パッケージ直下からの相対パスと行番号で示す。実機・実サーバーでの動作確認は行っていない(仮定 A3)。

## ライセンス

MIT(README.md:45、全文は LICENSE.md)。GPL ではなく、社内配布に支障はない。依存クレート(ryke-eval の normal 依存 101 crate)のライセンスは tests/license.rs で検査し、すべて MIT / Apache-2.0 / BSD / Unicode-3.0 などの許容リストで満たせることを確認した(ring・aws-lc-rs は含まない)。

## 機能対応表

判定の意味: 可 = ソース上で実装されている、不可 = 実装がない、部分 = 一部のみ(または利用側の実装が前提)、未検証 = ソースだけでは決められない。いずれもソースを読んだ事実であり、他実装との相互接続や実行での確認ではない。

| 項目 | 判定 | 根拠 | 所見 |
| --- | --- | --- | --- |
| DH グループ | 部分 | src/ikev2/negotiate.rs:71, src/ikev2/exchange.rs:90 | X25519 / MODP_2048 / MODP_1024 だけで、ECP-256(グループ 19)がない。クライアントの既定提案は X25519 のみ。既存サーバーが ECP-256 しか受け付けない構成だと SA_INIT で NO_PROPOSAL_CHOSEN になる。ECP-256 の追加には KE 生成と共有秘密の導出の追加が必要(推奨の節を参照)。 |
| 署名方式 | 部分 | src/ikev2/sign.rs:18, src/ikev2/sign.rs:96 | RFC 7427 の署名は RSA PKCS#1 v1.5 SHA-256 と ECDSA P-256 SHA-256 を送信・検証できる。RSASSA-PSS は検証のみで送信できない。SHA-384 以上や Ed25519 は無い。端末鍵が P-256 なら方式自体は合う。 |
| 外部署名器 | 不可 | src/ikev2/sign.rs:96, src/ikev2/ike_auth.rs:40 | SigningKey は RsaSha256 と EcdsaP256 のメモリ上の鍵だけの閉じた enum で、LocalAuth::Cert がそれを直接保持する。署名コールバックや trait は無いため、Secure Enclave のような取り出せない鍵では署名できない。フォークして署名器を trait 化する必要がある。 |
| NAT-T | 部分 | src/ikev2/natt.rs:23, src/ikev2/natt.rs:80, src/ikev2/exchange.rs:292, src/ikev2/client.rs:39 | NAT 検出ハッシュ、non-ESP マーカーの付け外し、応答側の NAT 検出通知はある。ただしイニシエータの Client::sa_init は NAT 検出通知を送らず、500 から 4500 への切り替え(ポート移行)もしない。UDP ソケットは利用側が用意する前提で、transport.rs の冒頭にも 4500 は今後の対応と書かれている。 |
| MOBIKE | 部分 | src/ikev2/mobike.rs:4, src/ikev2/mobike.rs:26, src/ikev2/ike_auth.rs:388 | UPDATE_SA_ADDRESSES の構築・検出と MOBIKE_SUPPORTED 通知の生成だけ。ソケットの張り替えと SA の相手アドレス更新は利用側の仕事と明記されている。MOBIKE_SUPPORTED を通知するのは応答側で、イニシエータとしての経路更新の状態機械は無い。 |
| CHILD_SA rekey | 部分 | src/ikev2/rekey.rs:1, src/ikev2/rekey.rs:84, src/ikev2/rekey.rs:174 | CREATE_CHILD_SA による CHILD_SA の rekey は、イニシエータ側の要求生成と完了処理、応答側の処理が揃っている。ただし PFS(DH)なしで、有効期限のタイマー管理は無く、いつ rekey するかは利用側が決める。IKE SA の rekey は応答側のみ(src/ikev2/ike_rekey.rs:55)で、イニシエータ側が無い。 |
| 再認証 | 部分 | src/ikev2/client.rs:69, src/ikev2/ike_auth.rs:40 | reauth 専用の API や AUTH_LIFETIME の扱いは無い。ただし Client::connect を新しい AuthConfig(新しい証明書と鍵の LocalAuth::Cert)で呼べば新しい IKE SA を張れるので、新証明書での作り直し自体は可能。旧 SA から新 SA への切り替えと旧 SA の削除は利用側が組む必要がある。4 時間証明書には、この「新規接続で置き換える」方式で対応することになる。 |
| anti-replay | 不可 | src/esp.rs:115 | ESP の open は &self で、シーケンス番号のウィンドウを持たない。リプレイされたパケットを拒否できないので、データプレーンに使うなら受信側で自前のウィンドウ(&mut な状態)を足す必要がある。Network Extension 側にデータプレーンを任せる設計なら影響は小さい。 |
| Traffic Selector | 部分 | src/ikev2/payload.rs:339, src/ikev2/eap_auth.rs:101 | IPv4 の 0.0.0.0 から 255.255.255.255 の全範囲(ipv4_any)と IPv4 単一ホストの TS だけを作る。任意のレンジを提案する API は無く、split tunnel の TS は作れない。full tunnel の用途なら足りる。 |
| DNS | 部分 | src/ikev2/client.rs:69, src/ikev2/payload.rs:549, src/ikev2/ike_auth.rs:75 | CP の応答側は DNS(INTERNAL_IP4_DNS)を載せられる。しかしイニシエータの Client::connect が返すのは仮想 IPv4(Option<Ipv4Addr>)だけで、DNS は返さない。DNS の取得にはペイロードを自前でパースする(下位 API を直接使う)必要がある。 |
| IPv6 | 不可 | src/ikev2/payload.rs:334, src/ikev2/payload.rs:549 | TS 種別の定数があるだけで使われていない。CP は IPv4 の仮想アドレスだけで、IPv6 の仮想アドレス・TS・CP の処理は実装がない。DESIGN.md が IPv6 を要求するなら追加実装が必要。 |
| 証明書検証範囲 | 部分 | src/ikev2/sign.rs:329, src/ikev2/sign.rs:343, src/ikev2/sign.rs:388 | 署名の連鎖、リーフと中間 CA の有効期間、BasicConstraints(CA) だけを検証する。pathLenConstraint、name constraints、EKU/KeyUsage、失効(CRL/OCSP)は見ない。trust anchor 自身の有効期間も見ない。ID と証明書の結び付けは expected_dns を渡したときだけで、渡さなければ ID は証明書と照合されない。4 時間証明書では失効の欠如は影響が小さいが、EKU と ID の結び付けは呼び出し側で補う必要がある。 |

## 未検証事項

このランでは次を検証していない(仮定 A3)。判定はすべてソースを読んだ事実に基づく。

- strongSwan との相互接続。ryke 同士のループバックのみで、独立実装との IKEv2 相互運用(提案の選択、通知、フラグメント、AUTH の形式)は未確認。
- 既存サーバー(IKEv2 ゲートウェイ)との相互接続。サーバーの proposal(DH グループ・暗号・PRF)と認証方式は未入手(仮定 A2)で、ECP-256 のみの構成かどうかが分からない。
- NetworkExtension(NEPacketTunnelProvider)拡張内での動作。サンドボックス下の UDP ソケット、エントロピー源、メモリ制限、拡張の署名と entitlement の下で動くかは未確認。
- 暗号実装の監査と成熟度。0.3.0 の若いクレートで、第三者監査の記録は確認していない。RustCrypto 系の依存クレートの上に自前で状態機械と ESP を書いているため、採用前の監査かファジングが要る。
- 性能・長時間運用(rekey の繰り返し、パケットロス時の再送、DPD)と、IKE フラグメント(src/ikev2/fragment.rs)の相互運用。
- Secure Enclave の鍵での署名(ryke 側に差し込み口が無いため、フォークなしでは試せない)。

## 推奨

結論: 条件付き採用

条件付きとする理由と条件は次のとおり。採否の最終判断は人間が行う。本レポートは判断材料であり、事業上の判断(フォークの保守コストを負うか、別の実装にするか)はここでは決めない。

- Secure Enclave: SigningKey が閉じた enum で外部署名器を差し込めない(src/ikev2/sign.rs:96)ため、このままでは端末鍵を Secure Enclave に置けない。フォークして署名器の trait(または署名クロージャ)を LocalAuth::Cert に通す必要がある。変更は sign.rs と ike_auth.rs の数か所で、見積もりは 100 から 300 行程度、数日規模。Secure Enclave は ECDSA P-256 を持てるので、ryke の ECDSA P-256 方式とは合う。ただし 4 時間証明書の鍵を端末鍵とするか、署名ごとに Secure Enclave を呼ぶかの設計は DESIGN.md 側で決める。
- ECP-256: DH が X25519 / MODP のみ(src/ikev2/negotiate.rs:71)で、既存サーバーが ECP-256(グループ 19)を要求する場合は接続できない。ECP-256 の KE 生成・共有秘密の追加と提案への登録が必要で、p256 クレートが既に依存にあるため見積もりは 100 から 200 行程度。まず既存サーバーの proposal を入手(仮定 A2)して、必要かどうかを確定するのが先。
- そのほか採用前に補うもの: ESP の anti-replay(NEPacketTunnelProvider は ESP を処理しないので、ユーザー空間 ESP 側で実装が要る)、DNS の取得(下位 API で CP をパース)、証明書検証の EKU と expected_dns の指定、再認証の切り替え手順、NAT-T のイニシエータ側(NAT 検出とポート 4500 への移行)。MOBIKE の経路更新は利用側で実装する。
- 条件が満たせない場合(フォークを保守できない、サーバーが ECP-256 のみで追加実装も難しい、strongSwan 等との相互接続で問題が出る)は不採用とし、別の IKEv2 実装を検討する。上の未検証事項の相互接続テストを先に行うことを勧める。
