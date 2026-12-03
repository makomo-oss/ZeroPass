# ADR-0013: Agent Broker の MCP サーバーは自作し、`rmcp` を使わない

- 状態: 採用
- 日付: 2026-12-03
- 関連: [ADR-0001](0001-technology-stack.md)（8）、[ADR-0004](0004-process-architecture.md)、脅威モデル §5.8・§5.9、タスク P7-01・P7-02、`docs/spec/broker.md`

## 背景

ADR-0001 は、AI 連携を「MCP サーバー（公式 Rust SDK `rmcp`、stdio）」とした。ADR-0004 は、Agent Broker（`zp-broker`）にネットワークを持たせない（標準入出力と IPC だけ）とした。ブローカーは AI のクライアントが起動するプロセスで、AI に最も近い部品であり、依存は少ないほどよい。

ブローカーが MCP で行うのは、`initialize` の版の取り決め、`tools/list`、`tools/call`（4 つのツール）、`ping`、`notifications/cancelled` だけである（`broker.md` §3）。

### 評価（2026-12-03、`rmcp` 3.12.1）

既定の機能を切り、`server`・`macros` に、標準入出力のトランスポート（`transport-io`）を加えた構成で、依存ツリー（`cargo tree --edges normal`）を調べた。

| 観点 | 結果 |
|---|---|
| ネットワーク系クレート | `transport-io` は `tokio` の `net` を有効にし、`mio`・`socket2` が入る。どちらも `scripts/check-offline-deps.sh` で禁じたクレートである。`transport-io` を外し、`transport-async-rw` に自前の標準入出力をつなげば避けられる |
| 依存の数 | `transport-io` ありで 71 個。外しても 67 個で、うち 38 個は拡張ブリッジ（`zp-nmh`。ブローカーとほぼ同じ依存になる）の依存ツリーにない: `tokio`・`tokio-util`・`futures` 一式・`schemars`・`darling`・`jiff`・`tracing`・`uuid`・`indexmap` ほか |
| 実行のモデル | 非同期（`tokio`）。ZeroPass のほかのプロセスはすべて同期のスレッドで動き、IPC のクライアント（`zp-client`）も同期である |
| ライセンス | Apache-2.0。GPL-3.0 と両立する |

## 決定

1. **MCP サーバーは `bins/zp-broker` に自作する。** `rmcp` は使わない。ADR-0001 の 8 のうち「公式 Rust SDK `rmcp`」の記述は、本 ADR で置き換える（MCP サーバーとして stdio で提供することは変えない）。
2. JSON の読み書きは `serde`・`serde_json`（拡張ブリッジがすでに使っている）で行う。非同期ランタイムは入れない。標準入力を読むスレッドが要求を振り分け、ツールの呼び出しはそれぞれのスレッドで行い、標準出力への書き込みは 1 つのロックでまとめる。
3. 範囲は `broker.md` §3 のとおり。MCP の版は 2024-11-05 から 2025-11-25 までを受け付け、サーバーからクライアントへの要求（sampling、elicitation など）、リソース、プロンプト、HTTP のトランスポートは実装しない。
4. `zp-broker` を `scripts/check-offline-deps.sh` のオフラインのクレートに加える。

## 検討した代替案

| 案 | 却下理由 |
|---|---|
| `rmcp` を `transport-io` 付きで使う | `mio`・`socket2` が入り、オフラインの検査に通らない |
| `rmcp` を `transport-async-rw` と自前の標準入出力で使う | 38 個の新しい依存と非同期ランタイムが、4 つのツールのために入る。MCP の版が進むたびに `rmcp` の大きな版の更新（3.x まで速く進んでいる）に追従する負担もある |
| 別の MCP のクレート | 公式でなく、`rmcp` と同じく非同期のものが多い。依存を減らす利点がない |

## 結果

- MCP の読み書き（JSON-RPC 2.0、版の取り決め、ツールの定義と結果の形）を自分で持つ。正しさは単体試験と、実際の MCP クライアント（Claude Code など）からの呼び出しで確かめる。
- MCP の新しい版で必須の変更が入れば、`zp-broker` を直す。受け付ける版を増やすのはそのときである。
- サーバーからの通知（進み具合、ツールの一覧の変化）や、HTTP のトランスポートが要るようになれば、この ADR を見直す。
