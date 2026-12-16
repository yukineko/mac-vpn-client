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

- 対象リポジトリ: `client-core`
- 仕様 ID: `ryke-client-core`
- 仕様 fingerprint (sha256 の全 64 桁): `7908525355a8f716e055222dae3cdf05e7d3c57e4c566879555adaeab9071147`
- 仕様の証跡 ID: SPEC-7908525355a8

## 3. 試験項目

### R1

- 要件文 (SPEC-7908525355a8-R1): `フォークの ESP 受信側に RFC 4303 §3.4.3 のスライディングウィンドウ(幅 64 以上)を実装し、重複・ウィンドウ外の古い連番・ICV 不一致のパケットを拒否する。`
- 受入基準:
  1. ``tests/anti_replay.rs が R2 の正のケースと同じ loopback ハンドシェイクで得た ChildSa を使い、`cargo test --test anti_replay` が成功する。`` (SPEC-7908525355a8-R1-A1)
  2. `同じ連番のパケットを 2 回 open すると、1 回目は Ok で平文が元と一致し、2 回目は Err になる。` (SPEC-7908525355a8-R1-A2)
  3. `受信済みの最大連番から 64 以上古い連番のパケットは Err になる(最大連番 N を受理した後、連番 N-64 は拒否される)。` (SPEC-7908525355a8-R1-A3)
  4. `ウィンドウ内(最大連番から 63 以内)の未受信の連番は、順不同で到着しても Ok になり、平文が一致する。` (SPEC-7908525355a8-R1-A4)
  5. `ICV を改ざんしたパケットは Err になり、その連番は記録されない。同じ連番の正規パケットをその後に open すると Ok になる。` (SPEC-7908525355a8-R1-A5)
  6. ``既存の esp_roundtrip テストが引き続き通る(R5)。そのため `EspSa::open` は `&self` のまま、受信ウィンドウは内部可変性(Cell / Mutex 等)で持つ。`` (SPEC-7908525355a8-R1-A6)
  7. `境界: 連番 N(N >= 64)を受理した後、N-63 は Ok、N-64 は Err。N+1 以降の新しい連番は Ok でウィンドウが進む。` (SPEC-7908525355a8-R1-A7)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test anti_replay` (失敗確認 EV-1 / 合格確認 EV-5)

### R2

- 要件文 (SPEC-7908525355a8-R2): `Client が IKE_AUTH 応答の CP(INTERNAL_IP4_ADDRESS、INTERNAL_IP4_DNS)と TSr を構造体で返す API を追加し、テスト用に Server が返す仮想 IP・DNS(複数)・TSr を設定できるようにする(現状 server.rs:103 は responder_process_auth に None を渡し仮想 IP を割り当てないので、その配線も含む)。既存の Client::connect のシグネチャは変えない。Client 側の値は受信した IKE_AUTH 応答だけから得る。`
- 受入基準:
  1. `` `cargo test --test tunnel_config` が成功する。 `` (SPEC-7908525355a8-R2-A1)
  2. `Server に仮想 IP、DNS 2 件、TSr 2 範囲(10.0.0.0/8 と 192.168.100.0/24 に相当する開始・終了アドレス)を設定して loopback で接続すると、新 API の戻り値の仮想 IP、DNS 2 件(順序込み)、TSr の 2 範囲(IPv4 の開始・終了アドレス)が設定値とすべて一致する。` (SPEC-7908525355a8-R2-A2)
  3. `Server を既定設定にすると、新 API の TSr が 0.0.0.0 から 255.255.255.255 の 1 範囲として返る。` (SPEC-7908525355a8-R2-A3)
  4. ``既存の `Client::connect` のシグネチャ `(CompletedSaInit, Identification, ChildSa, Option<Ipv4Addr>)` が変わらず、既存呼び出しのテストがコンパイルして通る(R5)。`` (SPEC-7908525355a8-R2-A4)
  5. ``新 API は CP の DNS と TSr を捨てずに保持する(Server が CP に載せる DNS は現状 `a.dns[0]` の 1 件だけなので、2 件を載せるよう拡張される)。`` (SPEC-7908525355a8-R2-A5)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test tunnel_config` (失敗確認 EV-2 / 合格確認 EV-6)

### R3

- 要件文 (SPEC-7908525355a8-R3): `` `ryke_eval::rotation` に、証明書の notAfter と現在時刻から切り替え要否を判定する関数(期限の 30 分前から true)と、新しい鍵・証明書で新しい IKE SA を確立して新しい ChildSa を返す処理を置く。 ``
- 受入基準:
  1. `` `cargo test --test rotation` が成功する。 `` (SPEC-7908525355a8-R3-A1)
  2. `判定関数は、notAfter が T+4h のとき、現在時刻 T+3h29m で false、T+3h30m で true、notAfter(T+4h)以降(T+4h、T+5h)でも true を返す。` (SPEC-7908525355a8-R3-A2)
  3. ``loopback で、旧リーフ(notBefore T、notAfter T+4h)で接続済みの状態から、Server の now を T+3h30m として新リーフ(T+3h から T+7h)で切り替えると、新しい IKE SA が確立し Server 側が `ServerEvent::Established` を返す。`` (SPEC-7908525355a8-R3-A3)
  4. `新 ChildSa でパケットが往復する(seal した平文が open 後に一致する)。` (SPEC-7908525355a8-R3-A4)
  5. `切り替え直後は旧 ChildSa でもパケットが往復する(旧 SA の破棄は処理側で行わない)。` (SPEC-7908525355a8-R3-A5)
  6. ``新リーフは旧リーフと異なる DNS 名で発行し、切り替え時の Server の `ServerEvent::Established { peer_id }` が新リーフの名前と一致することを assert する(旧証明書での再接続では通らない)。Server の now は AuthConfig で bind 時に渡すので、T+3h30m の Server を新たに bind する。`` (SPEC-7908525355a8-R3-A6)
  7. ``新しい Server 側 ChildSa は新しい Established の SPI で `take_child(spi_i, spi_r)` して得る。新旧の SPI の組が異なり、旧 Client outbound で seal したパケットを新 Server inbound で open すると Err になることを assert する。`` (SPEC-7908525355a8-R3-A7)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test rotation` (失敗確認 EV-3 / 合格確認 EV-7)

### R4

- 要件文 (SPEC-7908525355a8-R4): `` `ryke_eval::csr` に、`&dyn ryke::ExternalSigner`、公開鍵(p256 VerifyingKey)、CN、SAN の DNS 名から PKCS#10 CSR(DER、ecdsa-with-SHA256)を作る関数を置く。 ``
- 受入基準:
  1. `` `cargo test --test csr --test csr_secure_enclave` が成功する。 `` (SPEC-7908525355a8-R4-A1)
  2. `ソフトウェア署名器(ExternalSigner 実装)で作った CSR の DER を x509-cert で解析でき、署名アルゴリズム OID が ecdsa-with-SHA256(1.2.840.10045.4.3.2)である。` (SPEC-7908525355a8-R4-A2)
  3. `解析結果の subject CN、extensionRequest の SAN dNSName、公開鍵(SPKI)が入力と一致する。` (SPEC-7908525355a8-R4-A3)
  4. `CSR の署名が、CertificationRequestInfo の DER に対して公開鍵で検証できる。` (SPEC-7908525355a8-R4-A4)
  5. ``macOS では `ryke_eval::secure_enclave::SecureEnclaveSigner` を `&dyn ExternalSigner` として渡して同じ検査が通る。Secure Enclave が使えない環境ではスキップせず失敗する(既存 R3 の方針に従う)。SE 版は `#![cfg(target_os = "macos")]` の別テストファイル tests/csr_secure_enclave.rs に置き、R4 の CMD は `cargo test --test csr --test csr_secure_enclave` で両方を実行する(証跡は macOS で取る)。`` (SPEC-7908525355a8-R4-A5)
  6. ``CSR の署名検証はテスト側で行い実装の補助関数を使わない: CSR を x509-cert の CertReq として解析し、その SPKI から作った p256::ecdsa::VerifyingKey で `signature::Verifier::verify(&csr.info.to_der(), &Signature::from_der(csr.signature.raw_bytes()))` が Ok。`` (SPEC-7908525355a8-R4-A6)
  7. `CSR のために新しい依存を追加しない(x509-cert の builder、p256、der、spki、sha2 は既存)。` (SPEC-7908525355a8-R4-A7)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
  - `cargo test --test csr --test csr_secure_enclave` (失敗確認 EV-4 / 合格確認 EV-8)

### R5

- 要件文 (SPEC-7908525355a8-R5): `回帰ガード: 既存テストがすべて通る。`
- 受入基準:
  1. `` `cargo test --test license --test cert_handshake --test esp_roundtrip --test cert_expiry --test report --test fork --test external_signer --test secure_enclave` が成功する。 `` (SPEC-7908525355a8-R5-A1)
  2. `R1 から R4 の追加依存(x509-cert 等)が tests/license.rs の許容リストを満たし、license テストが落ちない。` (SPEC-7908525355a8-R5-A2)
  3. `注: anti-replay 導入後、esp_roundtrip の改ざんテストは同じ連番の再受信として先に拒否されるため ICV 検査の回帰ガードにならない。ICV 検査は R1 の「改ざんパケットは連番を記録せず拒否し、その後の正規パケットは Ok」が担う。` (SPEC-7908525355a8-R5-A3)
- 成績に数える試験コマンド(失敗確認ごとの、最後の合格確認):
