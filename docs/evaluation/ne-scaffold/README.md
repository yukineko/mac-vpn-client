# NEPacketTunnelProvider 雛形の記録(fde ラン ne-scaffold)

参考実装。`apple/PacketTunnel/` に Swift の NE 拡張の雛形(TunnelSettings・RotationPolicy・RykeBridge・PacketTunnelProvider、Info.plist、entitlements)。
実機での起動・Xcode プロジェクト・コンテナアプリは範囲外で、startTunnel 以降の配線はコンパイル・リンクとコードレビューのみ。

| ファイル | 内容 |
|---|---|
| `req.md` | 要件の素材(構成の設計を含む) |
| `specs/ne-scaffold.toml` | 批准した spec(R1〜R4、仮定 A1〜A11) |
| `verdict.json` | 委任批准の判定(敵対的検証の指摘と解決) |
| `test-contract.md` | テスト担当と実装担当で共有した Swift API の取り決め |
| `deliver/` | fde deliver が生成したテスト仕様・結果・対応表 |

ローカルパスは伏せ字: `<worktree>` = 評価用 git worktree の置き場。
