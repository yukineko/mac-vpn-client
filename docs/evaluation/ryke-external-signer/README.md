# ryke 外部署名器(Secure Enclave)対応の記録(fde ラン ryke-external-signer)

参考実装。フォーク本体は `crates/ryke/`(変更点は `crates/ryke/FORK.md`)、Secure Enclave 署名器は `src/secure_enclave.rs`。

| ファイル | 内容 |
|---|---|
| `req.md` | 要件の素材 |
| `specs/ryke-external-signer.toml` | 批准した spec(R1〜R4、仮定 A1〜A8) |
| `verdict.json` | 委任批准の判定(敵対的検証の指摘と解決) |
| `test-contract.md` | テスト担当と実装担当で共有した API 取り決め |
| `deliver/` | fde deliver が生成したテスト仕様・結果・対応表 |

ローカルパスは伏せ字: `<worktree>` = 評価用 git worktree の置き場、`<cargo-registry>` = cargo の registry ソースディレクトリ。
