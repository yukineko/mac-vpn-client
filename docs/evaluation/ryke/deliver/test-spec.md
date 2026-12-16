# テスト仕様書

## 1. この文書について

この文書は、対象リポジトリの仕様(要件と受入基準)と、それぞれを確かめた試験コマンドをまとめたものです。fde というツールが取った記録から機械的に作られています。fde を知らなくても読めるように、用語を下に示します。

- **要件**: 仕様が定める、満たすべき条件です。要件 ID(例: R1)で区別します。
- **受入基準**: 要件を満たしたと判断するための条件です。要件ごとに番号を付けて並べます。
- **失敗確認(RED)**: 修正を入れる前に試験を実行し、期待どおり失敗することを確かめた記録です。
- **合格確認(GREEN)**: 失敗確認の後に同じ試験を実行し、合格することを確かめた記録です。
- **適合済み(PASS)**: 失敗確認を取らず、試験が合格することだけを確かめた記録です。すでに仕様に適合していたものに使います。
- **証跡 ID**: 記載を記録や仕様に結びつける ID です。`EV-<n>` は記録の ID で、n は記録簿の n 番目の記録を指します。`SPEC-<12 桁>` は仕様全体、後ろに要件 ID が付くものはその要件の文、さらに `-A<n>` が付くものは n 番目の受入基準を指します。
- **伏せ字**: 秘密の値や個人のパスを `[REDACTED]` の印や `~` などに置き換えること。既知の形式だけが対象で、完全ではありません。

## 2. 対象

- 対象リポジトリ: `eval-ryke`
- 仕様 ID: `ryke-eval`
- 仕様 fingerprint (sha256 の全 64 桁): `34a08456af508405d91a80b3e6a5a683e132c833e345424ba17d0160f21d6596`
- 仕様の証跡 ID: SPEC-34a08456af50

## 3. 試験項目

### R1

- 要件文 (SPEC-34a08456af50-R1): `ryke-eval の normal 依存グラフ(dev/build 依存を除き、ルート package ryke-eval 自身も除く)の全 package の license 式が許容リストだけで構成され、GPL/LGPL/AGPL を含まない。依存は Cargo.lock で固定される。`
- 受入基準:
  1. `` `cargo test --test license` が exit 0 になる。テストは `cargo metadata --format-version 1 --locked` の resolve グラフをルートから normal 依存(dep_kinds の kind が null)だけで辿る。 `` (SPEC-34a08456af50-R1-A1)
  2. `normal 依存グラフに ryke 0.3.0 が含まれる。含まれなければ失敗する。` (SPEC-34a08456af50-R1-A2)
  3. `license が空または欠落した package が 1 つでもあれば失敗する(license_file だけの package も失敗)。` (SPEC-34a08456af50-R1-A3)
  4. ``許容リストは MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, CC0-1.0, Unicode-3.0, Unicode-DFS-2016。式の解釈: `/` は OR とみなす。括弧を解釈し、AND は OR より強く結合する(SPDX)。`X WITH Y` は X として扱う。OR はいずれか 1 つが許容なら可、AND は全項が許容で可。GPL/LGPL/AGPL を含む項は許容にならない。`` (SPEC-34a08456af50-R1-A4)
  5. ``式の解析器自体の単体テストを同じテストファイルに置く: `MIT/Apache-2.0` は可、`(MIT OR Apache-2.0) AND Unicode-3.0` は可、`MIT AND GPL-3.0` は不可、`GPL-2.0 OR LGPL-2.1` は不可、空文字列は不可。`` (SPEC-34a08456af50-R1-A5)
  6. `リポジトリ直下に Cargo.lock を commit する。` (SPEC-34a08456af50-R1-A6)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test license` (失敗確認 EV-1 / 合格確認 EV-6)

### R2

- 要件文 (SPEC-34a08456af50-R2): `ryke の Client と Server が、双方とも証明書(RFC 7427 署名、ECDSA P-256)で認証し、127.0.0.1 のエフェメラル UDP ポートで IKE_SA_INIT と IKE_AUTH を完了する。別 CA の証明書は Server が拒否する。`
- 受入基準:
  1. `` `cargo test --test cert_handshake` が exit 0 になる。 `` (SPEC-34a08456af50-R2-A1)
  2. `テスト用 CA 1 つと、その CA が署名した Server 用リーフ・Client 用リーフ(いずれも ECDSA P-256)を使う。` (SPEC-34a08456af50-R2-A2)
  3. `Server の AuthConfig: local = LocalAuth::Cert(Server リーフと鍵)、peer = PeerAuth::Cert { cas = [テスト用 CA の証明書だけ] }。Client の AuthConfig: local = LocalAuth::Cert(Client リーフと鍵)、peer = PeerAuth::Cert { cas = [テスト用 CA の証明書だけ] }。cas にリーフ証明書を入れてはならない。` (SPEC-34a08456af50-R2-A3)
  4. `基準時刻 T を固定値で置き、CA とリーフはすべて T - 1h から T + 24h まで有効にする。Server と Client の PeerAuth::Cert の now_unix はどちらも T + 1h に固定する(壁時計を使わない)。` (SPEC-34a08456af50-R2-A4)
  5. `Client の PeerAuth::Cert に expected_dns = Some(Server リーフの SAN の DNS 名) を指定する。` (SPEC-34a08456af50-R2-A5)
  6. `Client には有限の read timeout(10 秒以下)を設定する。` (SPEC-34a08456af50-R2-A6)
  7. `正のケース: Client::connect が Ok を返す。` (SPEC-34a08456af50-R2-A7)
  8. `負のケース 1: 別に生成した CA が署名した Client リーフで接続すると、Server の handle_one が Err(DriverError::Ike(IkeError::AuthFailed)) を返し、Client::connect は timeout 内に Err を返す。` (SPEC-34a08456af50-R2-A8)
  9. `負のケース 2: 同じテスト用 CA が署名したが SAN が expected_dns と異なる Server リーフを Server が使うと、Server の handle_one は ServerEvent::Established を返し(Server 側の認証は成功)、Client::connect は Err(DriverError::Ike(IkeError::AuthFailed)) を返す。` (SPEC-34a08456af50-R2-A9)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test cert_handshake` (失敗確認 EV-2 / 合格確認 EV-7)

### R3

- 要件文 (SPEC-34a08456af50-R3): `R2 の正のケースと同じハンドシェイクで得た ChildSa の組で、ソケットを使わないバイト列 API(EspSa::seal / EspSa::open)により IPv4 パケットを双方向に暗号化・復号でき、改ざんは検出される。`
- 受入基準:
  1. `` `cargo test --test esp_roundtrip` が exit 0 になる。 `` (SPEC-34a08456af50-R3-A1)
  2. `Client 側の ChildSa は Client::connect の戻り値、Server 側の ChildSa は Server::take_child で得たものを使う。EspSa::new や ChildSa::derive でテスト自身が鍵を作ってはならない。` (SPEC-34a08456af50-R3-A2)
  3. `有効な IPv4 ヘッダを持つバイト列(20 バイト以上)を Client の outbound.seal で暗号化し、Server の inbound.open で復号すると元のバイト列と next_header が一致する。Server の outbound → Client の inbound の逆方向も一致する。` (SPEC-34a08456af50-R3-A3)
  4. `暗号文の任意の 1 バイトを反転したパケットの open は Err を返す。` (SPEC-34a08456af50-R3-A4)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test esp_roundtrip` (失敗確認 EV-3 / 合格確認 EV-8)

### R4

- 要件文 (SPEC-34a08456af50-R4): `有効期間 4 時間のクライアント証明書について、Server の now_unix が期間内なら認証が成功し、期限後なら Server が IKE_AUTH を AuthFailed で拒否する。`
- 受入基準:
  1. `` `cargo test --test cert_expiry` が exit 0 になる。 `` (SPEC-34a08456af50-R4-A1)
  2. `基準時刻 T を固定値で置く。Client リーフは notBefore = T、notAfter = T + 4h。テスト用 CA と Server リーフは T - 1h から T + 24h まで有効にする。R2 と同じく cas は CA の証明書だけ。` (SPEC-34a08456af50-R4-A2)
  3. `Client の PeerAuth::Cert の now_unix は T + 1h(Server 証明書の期間内)に固定する。` (SPEC-34a08456af50-R4-A3)
  4. `Server の PeerAuth::Cert の now_unix が T + 1h のとき Client::connect は Ok を返す。` (SPEC-34a08456af50-R4-A4)
  5. `Server の now_unix が T + 5h のとき、Server の handle_one が Err(DriverError::Ike(IkeError::AuthFailed)) を返し、Client::connect は有限の read timeout(10 秒以下)内に Err を返す。` (SPEC-34a08456af50-R4-A5)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test cert_expiry` (失敗確認 EV-4 / 合格確認 EV-9)

### R5

- 要件文 (SPEC-34a08456af50-R5): `評価レポート docs/evaluation/ryke.md が、ライセンス・機能対応表・未検証事項・推奨を、判定と ryke ソースの根拠つきで記述する。`
- 受入基準:
  1. `` `cargo test --test report` が exit 0 になる。テストは docs/evaluation/ryke.md を読んで以下を検査する。 `` (SPEC-34a08456af50-R5-A1)
  2. ``見出し `## ライセンス`、`## 機能対応表`、`## 未検証事項`、`## 推奨` がある。`` (SPEC-34a08456af50-R5-A2)
  3. ``機能対応表は列 `| 項目 | 判定 | 根拠 | 所見 |` を持つ Markdown 表で、項目セルが次のラベルと完全一致する行がそれぞれちょうど 1 行ある: DH グループ、署名方式、外部署名器、NAT-T、MOBIKE、CHILD_SA rekey、再認証、anti-replay、Traffic Selector、DNS、IPv6、証明書検証範囲。`` (SPEC-34a08456af50-R5-A3)
  4. `各行の判定セル(前後の空白を除く)は 可 / 不可 / 部分 / 未検証 のいずれかと完全一致する。` (SPEC-34a08456af50-R5-A4)
  5. ``各行の根拠セルは `<相対パス>.rs:<行番号>` 形式の参照を 1 つ以上含み、テストは `cargo metadata` で得た ryke パッケージのディレクトリ基準でそのファイルが存在し行番号がファイルの行数以内であることを確かめる。`` (SPEC-34a08456af50-R5-A5)
  6. ``外部署名器の行の判定は 不可 または 部分 で、根拠に `src/ikev2/sign.rs:96` を含む。DH グループの行の所見に `ECP-256` が現れる。`` (SPEC-34a08456af50-R5-A6)
  7. `` `## 未検証事項` の節に、strongSwan、既存サーバー、NetworkExtension の 3 語がそれぞれ現れる。 `` (SPEC-34a08456af50-R5-A7)
  8. `` `## 推奨` の節に `結論: ` で始まる行がちょうど 1 行あり、その残りが `条件付き採用` または `不採用` と完全一致する(無条件の `採用` は不可)。同じ節に `Secure Enclave` と `ECP-256` が現れる。 `` (SPEC-34a08456af50-R5-A8)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test report` (失敗確認 EV-5 / 合格確認 EV-11)
