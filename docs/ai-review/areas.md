# レビューの範囲

[brief.md](brief.md) の指示とあわせて使います。プロンプトが、領域（A〜G）か単位（Q1〜Q12）のどれか 1 つを指定します。

- **領域（A〜G）**: 大きなモデル向け。設計と実装を、仕様と突き合わせて見る。
- **単位（Q1〜Q12）**: 小さなモデル向け。数千行のコードの中から、[§3](#3-単位の共通チェックリスト) のチェックリストの種類の誤りを探す。

どの範囲でも、[脅威モデル](../threat-model.md)の §7（防御範囲外）は指摘せず、§8・§9 は説明より悪いときだけ書きます（brief.md §3）。各範囲の「既知」も同じです。

## 1. 領域

### A. 暗号の設計

- **読むもの**: [crypto.md](../spec/crypto.md)、[sync.md](../spec/sync.md)、[pairing.md](../spec/pairing.md)、[lan.md](../spec/lan.md)、[ble.md](../spec/ble.md)、[passkey.md](../spec/passkey.md)、[export.md](../spec/export.md)、[update.md](../spec/update.md) §5〜§7、[脅威モデル](../threat-model.md)、ADR 0002・0003・0005・0007・0011・0012・0016。コードは、仕様の意味を確かめるときだけ。
- **問い**:
  1. 鍵の階層: パスワード・ワンタイムコード・パスキーの 3 つの独立した金庫鍵、アイテムの版ごとの新しい鍵、AAD の結び付け（crypto.md §4.1）。AAD が防がない行の巻き戻しは、同期の版ベクトルで本当に捕まるか。
  2. マスターパスワード: Argon2id のパラメーターとその調整、金庫を読むときに受け入れる範囲（資源を使い尽くさせる値）。
  3. ハードウェアの鍵ストア: ラップ用の鍵を、ランダムなチャレンジへの**決定的な署名**から HKDF で導く（Windows Hello の RSA PKCS #1 v1.5、Android Keystore の HMAC。crypto.md §7）。健全か。TPM のない PC、ソフトウェアの Keystore で何が起きるか。
  4. 復旧キット（crypto.md §8）、暗号化エクスポート（export.md）。
  5. 同期: Ed25519 で署名した操作、ハイブリッド論理時計、版ベクトル、後勝ちの統合、端末レジストリ、失効と鍵の更新（sync.md §8）。ペア済みの端末が 1 台乗っ取られたとき、被害はどこまで広がるか。
  6. ペアリングとチャネル: ペアリングは Noise `XXpsk3`（QR か入力するコード。60 秒、1 回）、同期は Noise `IK`、鍵の受け渡し。
  7. 発見: 回転する 8 バイトのタグ、通信をリンクの中に留める（アドレスの検査、TTL 1）。
  8. パスキー: ES256 と EdDSA、RP ID の検査、フラグ、カウンター（常に 0）。
  9. 更新の署名: minisign の Ed25519（ハッシュしてから署名する形式だけ）、鍵は所有者の PC、新しい版だけを知らせる（update.md §5・§6、ADR-0016）。古い情報を見せ続ける攻撃（更新を止める）をどう考えるか。
- **既知**: 失効した端末が残った端末の金庫ファイルを得ると、新しい世代の鍵を導ける（sync.md §8.6）。チャネル鍵は金庫ファイルに平文（脅威モデル §9）。量子計算機（脅威モデル §7）。

### B. 暗号と金庫の実装

- **コード**: `crates/zp-crypto`、`crates/zp-hwkey`、`crates/zp-vault`、`crates/zp-import`、`crates/zp-sync`、`crates/zp-pairing`、`crates/zp-drive`、`crates/zp-passkey`、`fuzz/`
- **仕様**: crypto.md（§10 にテストベクトル）、sync.md、pairing.md、passkey.md、export.md
- **問い**:
  1. 仕様の暗号の構成どおりか: AAD のフィールドがすべて結び付けられているか、nonce の作り方、鍵の型がドメインの取り違えを防いでいるか、検証してから使っているか。
  2. 金庫ファイル（SQLite）を信頼できない入力として読むとき: Argon2id のパラメーターの上限、長さ、件数。SQL は値を束縛しているか。
  3. 同期の操作と端末レジストリ: 署名を検証してから適用しているか、未来の時刻の拒否、版ベクトルの比較、失効した端末の操作の扱い、鍵の更新の順序。
  4. Noise: 静的鍵のピン留め、知らない鍵の拒否、ハンドシェイクの状態の扱い、鍵の受け渡しのペイロード。
  5. パスキー: RP ID とオリジンの照合、署名の対象、ユーザーの確認のフラグ。
  6. インポート（CSV など）の解析。秘密の消去（`zeroize`）と、`Debug` やエラーに秘密が出ないこと。
- **既知**: A と同じ。

### C. Windows のローカルの攻撃面

- **コード**: `bins/zp-vaultd`、`bins/zp-keyagent`、`bins/zp-cli`、`bins/zp-autostart`、`crates/zp-ipc`、`crates/zp-client`、`crates/zp-sandbox`、`crates/zp-clipboard`、`apps/desktop`（`src-tauri/src` と `src`）
- **仕様**: [ipc.md](../spec/ipc.md)、[hardening.md](../spec/hardening.md)、ADR 0004・0006・0007・0008・0009・0014
- **相手**: 同じ利用者の権限で動くマルウェア（T5）。
- **問い**:
  1. 名前付きパイプ: 作り方（先に作られる乗っ取り、インスタンスの数、セキュリティ記述子）、相手のプロセスの確かめ方（実行ファイルのパス。プロセス ID の再利用、確かめてから使うまでの入れ替え）、サーバー側をクライアントが確かめること。
  2. 役割: 要求ごとに役割の制限が効いているか（ブリッジは一致するオリジンのログイン 1 件だけ、など）。デーモンの中のドメインごとのプロセス（ADR-0007）の間の境界。
  3. AppContainer のサンドボックス、プロセスの硬化、子プロセスへのハンドルの継承、DLL の探索。
  4. 鍵エージェント: 封をした署名の受け渡し（ipc.md §13）。
  5. デスクトップアプリ: Tauri のコマンドとして公開しているもの、CSP、ページが外のコンテンツを読み込まないこと、秘密を画面とクリップボードに出す範囲、`zp-update` の実行（`updates.rs`）。
  6. `zp-cli`: マスターパスワードの受け取り方（引数・環境変数・標準入力）、出力に秘密を出す範囲。
- **既知**: 同じ利用者のマルウェアを完全には止めない（脅威モデル §9、ipc.md §3.3）。実行ファイルの署名は確かめない（ADR-0015 §7）。シェルを持つ AI エージェントが `zp-cli` を使えること（脅威モデル §8 の 6）。

### D. ブラウザー拡張と AI エージェント

- **コード**: `apps/extension/src`、`bins/zp-nmh`、`crates/zp-origin`、`bins/zp-broker`、それらの要求を受ける `bins/zp-vaultd/src/bridge.rs` と `broker.rs`
- **仕様**: [extension.md](../spec/extension.md)、[broker.md](../spec/broker.md)、ADR 0013・0014
- **相手**: 悪意ある Web サイト（T6）、悪意ある・乗っ取られた AI エージェント（T7）。
- **問い**:
  1. オリジンの照合: 登録可能ドメイン（Public Suffix List）、IDN と punycode、ポート、スキーム、サブドメイン、iframe、`about:blank`、`data:`。
  2. 入力: 見えるフィールドだけか、利用者の操作を起点にしているか、ページが拡張のバックグラウンドに話しかけられないか（送り手の検査）。
  3. WebAuthn の横取り: RP ID とオリジン、ページが偽れるもの。
  4. ネイティブメッセージング: 拡張 ID の許可リスト、メッセージの大きさの上限、ブリッジの役割。
  5. ブローカー: MCP の応答に秘密を含めないこと、承認とタブ・サイトの結び付け、1 回だけの許可と時間の制限、AI エージェントが渡す文字列（サイト名、理由）による承認画面の偽装やプロンプトインジェクション、監査ログ。
- **既知**: 乗っ取られた拡張・ブリッジは、その役割で許された範囲のことができる（脅威モデル §9）。

### E. 端末どうしの通信

- **コード**: `bins/zp-syncd`、`crates/zp-transport`、`crates/zp-drive`、通信に関わる `crates/zp-pairing` と `crates/zp-sync`（`wire.rs`、`frame.rs`、`session.rs`）
- **仕様**: lan.md、ble.md、pairing.md、sync.md、ADR-0005
- **相手**: 同じ LAN の攻撃者（T2）、近くの無線の攻撃者（T3）、乗っ取られたペア済みの端末。
- **問い**:
  1. 受け入れるアドレス（プライベートとリンクローカルだけ）、TTL 1、mDNS の受信の解析。
  2. フレームの長さと数の上限（TCP、BLE の分割と組み立て）、接続の数、遅い相手（資源を使い尽くさせる攻撃）。
  3. ペアリングのコード: 60 秒・1 回、入力するコードの総当たり、知らない端末からの接続の扱い。
  4. 同期の最中の悪意ある相手: 大量の操作、壊れた操作、順序の入れ替え。
  5. 発見のタグによる追跡（回転の間隔、何から導くか）。
- **既知**: 最後の ACK の TTL、BLE のサービス UUID が固定（脅威モデル §9）。

### F. ビルド・配布・更新

- **コード**: `bins/zp-setup`、`bins/zp-update`、`packaging/windows/`、`scripts/`、`.github/workflows/`、`deny.toml`、`Cargo.toml`、`rust-toolchain.toml`
- **仕様**: ADR 0015・0016、[update.md](../spec/update.md)、[release.md](../release.md)
- **相手**: サプライチェーンの攻撃者（T8）、開発元（T9）、GitHub のリリースを書き換えられる者、同じ利用者の権限のマルウェア（T5。ダウンロードしたファイルを入れ替える）。
- **問い**:
  1. `zp-setup`: 組み込んだパッケージの解析と取り出し（パスの走査、大きさの上限、圧縮爆弾）、管理者の権限で自分を起動し直す流れ、取り出す場所（Program Files の下）、インストーラーの実行（PowerShell、モジュールの場所）。
  2. `zp-update`: 署名の検証、`update.json` の解析、版の比較、HTTP（転送、上限、時間）、ダウンロードしたセットアップを確かめてから実行するまでの入れ替え（`%LOCALAPPDATA%` は利用者が書ける）、設定のファイル。
  3. `install.ps1`・`install-zeropass.ps1`・`uninstall.ps1`: 権限、ハッシュと来歴の確かめ方、止めるプロセスの選び方。
  4. ワークフロー: 権限、アクションの固定、`${{ }}` の式によるインジェクション、PR から動く部分、成果物の受け渡し、2 回のビルドの比較、来歴の証明。
  5. `scripts/sign-update.ps1`: 所有者が騙されて別のファイルに署名する道筋がないか。
- **既知**: コード署名はまだない。更新の署名鍵とリリースを握る者は、改ざんした版を知らせられる（脅威モデル §9）。

### G. Android

- **コード**: `apps/android`、`crates/zp-ffi`
- **仕様**: [android.md](../spec/android.md)、ADR-0012
- **問い**:
  1. 分離した金庫のプロセスとアプリのプロセスの間（Binder で渡すソケット）。アプリのプロセスが乗っ取られたとき、何が得られるか。
  2. 外に公開したコンポーネント（マニフェスト）、インテントの扱い、バックアップ（`allowBackup`）、画面の保護（`FLAG_SECURE`）、ログ。
  3. 自動入力と Credential Manager: 要求元のパッケージの確かめ方、ブラウザーの許可リスト、WebView が名乗るドメイン（脅威モデルの B9）。
  4. Keystore: 鍵の作り方（利用者の認証、生体認証の登録の変更で無効になるか）。
  5. `zp-ffi`: FFI の境界の `unsafe`、パニックが境界を越えないこと。
- **既知**: スマホの復旧キットを使う方法がない（脅威モデル §8 の 9）。

## 2. 単位（小さなモデル向け）

各単位は、挙げたファイルを 1 つずつ読み、§3 のチェックリストの誤りを探します。テストのファイル（`tests.rs`、`tests/`）は、何が試されているかを知るためだけに読みます。

| 単位 | コード | 仕様 | 特に |
|---|---|---|---|
| Q1 | `crates/zp-crypto`、`crates/zp-hwkey` | crypto.md | エンベロープの開け方（検証してから復号）、AAD、鍵の型、復旧キーの符号化の解析 |
| Q2 | `crates/zp-vault/src` の `keys.rs`・`keyslots.rs`・`domains.rs`・`recovery.rs`・`export.rs`・`join.rs`・`device.rs` | crypto.md §5〜§8、export.md | 鍵のスロットの読み込み、KDF のパラメーターの上限、エクスポートのファイルの解析 |
| Q3 | `crates/zp-vault/src` の `items.rs`・`model.rs`・`store.rs`・`schema.rs`・`vault.rs`・`totp.rs`、`crates/zp-import` | crypto.md §4 | アイテムの復号と解析、`otpauth://` の解析、インポートの CSV |
| Q4 | `crates/zp-sync` | sync.md | `wire.rs`・`frame.rs` の解析の上限、`op.rs` の署名の検証、`registry.rs`、`rotation.rs` |
| Q5 | `crates/zp-pairing`、`crates/zp-drive` | pairing.md | Noise のメッセージの長さ、QR コードの解析、状態の取り違え |
| Q6 | `crates/zp-ipc`、`crates/zp-client` | ipc.md | `proto.rs`・`codec.rs` の解析の上限、`sys/windows.rs` の相手の確かめ方、`server.rs` |
| Q7 | `bins/zp-vaultd/src`（`front.rs`・`broker.rs`・`service.rs`・`pairing.rs`・`bridge.rs`・`back.rs`・`worker.rs`・`embedded.rs`） | ipc.md、broker.md | 要求ごとの役割の検査、ロックの状態、秘密を返す応答 |
| Q8 | `crates/zp-origin`、`bins/zp-nmh`、`apps/extension/src/lib` | extension.md | オリジンの照合、メッセージの解析の上限 |
| Q9 | `bins/zp-broker` | broker.md | 応答に秘密が入らないこと、JSON-RPC の解析、承認の待ち方 |
| Q10 | `bins/zp-update`、`bins/zp-setup` | update.md | 署名と `update.json` の検証、ダウンロード、パッケージの解析と取り出しのパス |
| Q11 | `crates/zp-transport`、`bins/zp-syncd` | lan.md、ble.md | 受信の解析、アドレスの検査、上限 |
| Q12 | `crates/zp-sandbox`、`crates/zp-clipboard`、`bins/zp-keyagent`、`apps/desktop/src-tauri/src` | hardening.md、ipc.md §13 | `unsafe`、Windows の API の戻り値の扱い、デスクトップのコマンドの入力 |

## 3. 単位の共通チェックリスト

1. 信頼できない入力（ファイル、ネットワーク、ほかのプロセス、ページ）の長さ・数・深さに上限がない。
2. 信頼できない入力での `unwrap`・`expect`・`panic!`・添字・スライス・`as` の変換・整数のあふれ。
3. エラーのとき、拒否せずに通してしまう（fail-open）。`Result` を無視する（`let _ =`、`.ok()`）ことで検査が抜ける。
4. 検証の前に使う（署名・MAC・長さ・型・オリジン）。
5. 秘密がログ・エラーメッセージ・`Debug`・`Display` に出る。使い終わった秘密を消さない。MAC やタグを `==` で比べる。
6. OS 以外の乱数。nonce やチャレンジの再利用。
7. ファイルとパス: `..` による走査、リンク、作成と使用の間の入れ替え（TOCTOU）、作るファイルの権限。
8. `unsafe` の前提（ポインターの長さ、寿命、Windows の API の戻り値）が守られていない。
9. コメントや仕様に書いたことと違う動き。
