# ryke 評価の記録(fde ラン ryke-eval)

評価の結論は [../ryke.md](../ryke.md)。ここには評価を進めたときの仕様・批准・納品の記録を置く。

| ファイル | 内容 |
|---|---|
| `req.md` | 要件の素材(spec の元) |
| `specs/ryke-eval.toml` | 批准した spec(要件 R1〜R5、仮定 A1〜A7) |
| `specforge.toml` | spec 下書きに使った specforge の設定 |
| `specforge-log/` | specforge の normalize agent の出力(中間ログ) |
| `verdict.json` | 委任批准の判定(敵対的検証の指摘と解決) |
| `test-contract.md` | テスト担当と実装担当で共有した API 取り決め |
| `deliver/test-spec.md` | fde deliver が生成したテスト仕様 |
| `deliver/test-report.md` | fde deliver が生成したテスト結果 |
| `deliver/traceability.csv` | 要件とテスト・証跡の対応表 |

記録中のローカルパスは伏せ字にしてある: `<worktree>` = 評価用 git worktree の置き場、`<cargo-registry>` = cargo の registry ソースディレクトリ(`~/.cargo/registry/src/<index>/`)。
