# C ABI 層の記録(fde ラン ryke-ffi)

参考実装。Swift(NEPacketTunnelProvider)から呼ぶ C ABI。ヘッダは `include/ryke_vpn.h`、実装は `src/ffi.rs`、staticlib は `libryke_eval.a`。

| ファイル | 内容 |
|---|---|
| `req.md` | 要件の素材(ABI の設計を含む) |
| `specs/ryke-ffi.toml` | 批准した spec(R1〜R5、仮定 A1〜A8) |
| `verdict.json` | 委任批准の判定(敵対的検証の指摘と解決) |
| `test-contract.md` | テスト担当と実装担当で共有した Rust 側 API の取り決め |
| `deliver/` | fde deliver が生成したテスト仕様・結果・対応表 |

ローカルパスは伏せ字: `<worktree>` = 評価用 git worktree の置き場。
