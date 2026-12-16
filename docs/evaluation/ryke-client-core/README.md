# クライアント中核機能の記録(fde ラン ryke-client-core)

参考実装。ESP anti-replay(R1)、構成情報 DNS・TSr の受け取り(R2)、4 時間証明書の切り替え(R3)、Secure Enclave 鍵での CSR(R4)。
フォークの変更点は `crates/ryke/FORK.md`、ryke_eval 側は `src/rotation.rs` と `src/csr.rs`。

| ファイル | 内容 |
|---|---|
| `req.md` | 要件の素材 |
| `specs/ryke-client-core.toml` | 批准した spec(R1〜R5、仮定 A1〜A5) |
| `verdict.json` | 委任批准の判定(敵対的検証の指摘と解決) |
| `test-contract.md` | テスト担当と実装担当で共有した API 取り決め |
| `deliver/` | fde deliver が生成したテスト仕様・結果・対応表 |

ローカルパスは伏せ字: `<worktree>` = 評価用 git worktree の置き場。
