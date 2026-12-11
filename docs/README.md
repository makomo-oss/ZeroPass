# ZeroPass の設計文書

ZeroPass の設計・仕様・判断の記録。実装はこれらに従い、形式を変えるときは先に仕様を改める（`.claude/PLAN.md` §7.1）。2026-12-11（P8-01）に、すべての仕様を実装と突き合わせて版を確定した。

## 全体

| 文書 | 版 | 内容 |
|---|---|---|
| [threat-model.md](threat-model.md) | 1.3 | 脅威モデル: 守る資産、攻撃者、信頼境界、目標と対策、範囲外、未解決事項、残存リスク |
| [adr/](adr/README.md) | — | 設計判断の記録（ADR-0001〜） |
| [audit.md](audit.md) | — | 外部のセキュリティ監査の依頼書（英語）: 範囲、問い、範囲外、未決の事項（P8-02） |
| [ai-review/](ai-review/README.md) | — | AI によるセキュリティレビュー（外部監査ではない）: 方法、レビュアーへの指示、範囲、プロンプト（P8-02 の前に） |
| [release.md](release.md) | — | リリースの手順（保守者向け）: 最初の準備、版、タグ、下書きの確かめ方、ストア、セキュリティの修正 |
| [poc-report.md](poc-report.md) | 1.0 | Phase 1・2 の PoC の結果と G-01 の判断 |

## 利用者向けの文書（`user/`、英語）

| 文書 | 内容 |
|---|---|
| [user/README.md](user/README.md) | 利用者向けの文書の入口 |
| [user/guide.md](user/guide.md) | ユーザーガイド: インストール、金庫、拡張、端末の追加、Android、AI のためのログイン、更新 |
| [user/recovery.md](user/recovery.md) | バックアップと復旧の手順 |
| [user/security.md](user/security.md) | セキュリティの説明（ホワイトペーパー）: 暗号、同期、プロセスの分離、守れないこと |
| [../SECURITY.md](../SECURITY.md) | 脆弱性の報告の仕方 |

利用者向けの文書は、本書の仕様を要約したもので、食い違えば仕様が正しい。仕様を変えたら、利用者向けの文書も合わせる。

## 仕様（`spec/`）

| 仕様 | 版 | 内容 | 実装 |
|---|---|---|---|
| [crypto.md](spec/crypto.md) | 1.1 | 鍵階層、エンベロープ、KDF、キースロット、ハードウェア鍵ストア、復旧鍵、アイテムの暗号化 | `crates/zp-crypto`、`crates/zp-vault`、`crates/zp-hwkey` |
| [sync.md](spec/sync.md) | 1.1 | op、HLC、バージョンベクタ、マージ、端末レジストリ、同期セッション、鍵の更新 | `crates/zp-sync`、`crates/zp-vault` |
| [pairing.md](spec/pairing.md) | 1.1 | 端末の鍵、Noise（XXpsk3・IK）、QR コード、参加、鍵の受け渡し | `crates/zp-pairing`、`crates/zp-drive` |
| [lan.md](spec/lan.md) | 1.0 | mDNS、匿名タグ、ローカルリンクへの限定 | `crates/zp-transport` |
| [ble.md](spec/ble.md) | 1.1 | GATT、リンク、回転するタグ | `crates/zp-transport`、`apps/android` |
| [ipc.md](spec/ipc.md) | 1.1 | ローカル IPC、接続元の検査、役割、サンドボックス、デーモンのプロセス、鍵エージェント | `crates/zp-ipc`、`crates/zp-sandbox`、`bins/zp-vaultd`、`bins/zp-keyagent` |
| [hardening.md](spec/hardening.md) | 1.1 | プロセスの硬化、クリップボード | `crates/zp-sandbox`、`crates/zp-clipboard` |
| [extension.md](spec/extension.md) | 1.2 | ブラウザ拡張と拡張ブリッジ、オリジンの照合、保存の提案、TOTP、パスキー、AI のためのログイン | `apps/extension`、`bins/zp-nmh`、`crates/zp-origin` |
| [passkey.md](spec/passkey.md) | 1.0 | パスキーの作成と署名、RP ID、Android | `crates/zp-passkey` |
| [export.md](spec/export.md) | 1.0 | 暗号化エクスポートとインポート | `crates/zp-vault`、`crates/zp-import` |
| [broker.md](spec/broker.md) | 1.0 | Agent Broker（MCP）、承認、ZeroPass によるログイン、監査ログ | `bins/zp-broker`、`bins/zp-vaultd` |
| [android.md](spec/android.md) | 1.1 | Android アプリ（分離プロセス、Keystore、同期、自動入力、Credential Manager） | `apps/android`、`crates/zp-ffi` |
| [update.md](spec/update.md) | 1.3 | 配布と更新（Windows）: セットアップの exe、1 行のインストール、更新の情報と署名、更新の確認 | `bins/zp-setup`、`bins/zp-update`、`packaging/windows` |

版の付け方: G-01（2026-11-14）で凍結した仕様（crypto・sync・pairing・lan・ble）は、互換性のない変更を形式やプロトコルのバージョンを上げて行う。凍結の後の追加は、各仕様の末尾の改訂履歴にある。ほかの仕様は P8-01 で 1.0 とした。

## 確認の記録

| 文書 | 内容 |
|---|---|
| [bench/phase1.md](bench/phase1.md) | 解錠と一覧の計測（P1-15） |
| [extension-sites.md](extension-sites.md) | 主要サイトでの拡張の動作確認（P4-05） |
