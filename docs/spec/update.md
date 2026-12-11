# 配布と更新（Windows）

- 版: 1.3（2026-12-11、所有者の鍵）
- 関連: [ADR-0016](../adr/0016-setup-and-update-checks.md)、[ADR-0015](../adr/0015-releases-and-updates.md)、[ADR-0008](../adr/0008-windows-installation.md)、[脅威モデル](../threat-model.md) §5.11

Windows 版をどう入れ、どう更新するか。セットアップの exe（`zp-setup`）、1 行のインストール、リリースに置く更新の情報（`update.json`）とその署名、更新を確かめるプログラム（`zp-update`）、デスクトップアプリでの知らせ方を定める。

## 1. リリースのファイル

| ファイル | 作るもの | 中身 |
|---|---|---|
| `ZeroPass-<版>-windows-x64-setup.exe` | ワークフロー | セットアップ（§3） |
| `ZeroPass-<版>-windows-x64.zip` | ワークフロー | パッケージ（ADR-0008）。セットアップの中身と同じファイル |
| `ZeroPass-<版>-windows-x64.buildinfo.txt` | ワークフロー | コミット、道具の版、署名する前の各ファイルとセットアップの SHA-256（ADR-0015 の 3） |
| `install-zeropass.ps1` | ワークフロー | 1 行のインストール（§4） |
| `update.json` | ワークフロー | 更新の情報（§5） |
| `update.json.minisig` | 所有者 | `update.json` の署名（§5.2、§7） |
| `ZeroPass-<版>-sbom.zip` | ワークフロー | SBOM（ADR-0015 の 5） |
| `SHA256SUMS` | ワークフロー | 上の、ワークフローが作るファイルの SHA-256 |

版は SemVer 2.0 で、ワークスペースの版（`Cargo.toml`）、パッケージの `VERSION`、各プログラムの `--version` と同じである。タグは `v<版>`。版の新旧は SemVer の順序で比べる（`0.1.0-beta.1` < `0.1.0-beta.2` < `0.1.0`）。

## 2. 流れ

1. タグを打つと、ワークフローがパッケージ、セットアップ、`install-zeropass.ps1`、`update.json` を作り、下書きのリリースに置く（ベータ版も pre-release にしない。ADR-0016 の 5）。
2. 所有者は下書きを確かめ、`update.json` に署名して `update.json.minisig` を加え（§7）、公開する。
3. 利用者は、README のリンクからリリースの最新版のセットアップを取ってきて実行するか、1 行のコマンド（§4）で入れる。
4. デスクトップアプリは起動時に `zp-update` で新しい版を確かめ、あれば知らせる（§8）。利用者が「更新」を選ぶと、`zp-update` がセットアップを取ってきて確かめ、実行する（§6.4）。

## 3. セットアップ（`zp-setup`）

### 3.1 使い方

```text
ZeroPass-<版>-windows-x64-setup.exe [--quiet] [--no-launch]
ZeroPass-<版>-windows-x64-setup.exe --extract <ディレクトリ>
```

- 引数なし: 管理者の確認（UAC）の後、`install.ps1` の出力を窓（コンソール）に出しながら入れる。失敗すれば、窓は Enter を押すまで残る（理由を読めるように）。終われば、結果を知らせ、入ったなら「ZeroPass を開くか」を尋ねる。
- `--quiet`: 何も尋ねず、窓も出さない（CI のため）。UAC の確認は出る。`install.ps1` の出力はログ（§3.2）に書く。
- `--no-launch`: 終わっても ZeroPass を開くかを尋ねない。
- `--extract <ディレクトリ>`: 中身（§3.3）を、空の、またはまだないディレクトリに書き出すだけで、入れない（管理者の権限は要らない）。セットアップが zip と同じファイルを持つことを確かめるため（`scripts/compare-packages.ps1` で比べられる）。ほかのオプションとは併せない。
- 終了コード: 0 は入った（`--extract` では書き出した）、1 は失敗した、2 は利用者が UAC の確認を断った。
- 知らない引数は失敗とし、使い方を伝える（`--quiet` か `--extract` があれば標準エラーに、なければメッセージボックスで）。

### 3.2 手順

1. 権限のないまま起動する（マニフェストは `asInvoker`。マニフェストがなければ、名前に「setup」を含むので、Windows が起動の前に管理者の権限を求めてしまう）。中身を取り出して形式と版を確かめ（§3.3）、中身がない、壊れているなら、管理者の権限を求めずに失敗とする。
   - すでに管理者の権限で動いていれば（管理者のターミナル、CI）、起動し直さず、その場で 3. を行う。終わっても ZeroPass を開くかを尋ねず、スタートメニューから開くよう伝える（開けば、ZeroPass も管理者の権限で動いてしまう）。
2. 自分を管理者の権限で起動し直し（`ShellExecuteEx`、動詞 `runas`、内部の引数 `--elevated`）、終わるのを待つ。
3. 管理者の権限で動く側:
   1. `%ProgramFiles%\ZeroPass Setup\` の下に、新しいディレクトリ（名前は乱数）を作る。Program Files の下なので、アクセス権を受け継ぎ、利用者は読めるが書き換えられない。すでにあれば作り直さず、失敗とする。
   2. 中身（§3.3）をそこに取り出す。
   3. `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <そこ>\install.ps1` を実行する（標準入力は空。`install.ps1` は何も尋ねない）。モジュールの場所（`PSModulePath`）は `%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules` にする。セットアップを起動したプログラムのものは渡さない。PowerShell 7 のものだと、Windows PowerShell は PowerShell 7 のモジュールを読もうとして失敗する。また、管理者の権限で動くインストーラーが、利用者のドキュメントのフォルダーにあるモジュールを読まないようにする。`--quiet` でなければ、新しいコンソールの窓（題は「ZeroPass setup」）で実行し、失敗したら Enter を待つ。`--quiet` なら、標準出力と標準エラーを `%ProgramFiles%\ZeroPass Setup\setup.log` に書く。
   4. 取り出したディレクトリを消す。`setup.log` は失敗したときだけ残し、ほかに何も残らなければ `%ProgramFiles%\ZeroPass Setup\` も消す（`uninstall.ps1` も消す）。
   5. 入れば 0、失敗すれば 1 で終わる。
4. 権限のない側: 入ったなら、`--quiet` でも `--no-launch` でもなければ、ZeroPass を開くかを尋ね、開くなら `%ProgramFiles%\ZeroPass\zeropass.exe` を権限のないまま起動する。管理者の権限で動いた側が 1 で終わったなら、理由はそちらが伝えている。ほかの終了コードなら、思わぬ形で止まったと伝える。

`%ProgramFiles%` と `System32` は、環境変数ではなく Windows に尋ねる（`SHGetKnownFolderPath`、`GetSystemDirectoryW`）。

管理者の権限で動く側は、利用者が書き換えられる場所に書かない（シンボリックリンクなどで別のファイルを書かせられないように）。ログも Program Files の下に置く。

### 3.3 中身

ビルドのときに、パッケージのディレクトリから作って、プログラムに組み込む。

- 形式: 次の並びを raw DEFLATE（RFC 1951）で圧縮したもの。
  - 先頭に `ZPSETUP1`（8 バイト）。
  - ファイルごとに、パスの長さ（u16、リトルエンディアン）、パス（UTF-8、区切りは `/`）、大きさ（u64、リトルエンディアン）、中身。
  - 終わりに、長さ 0 のパス。
- ファイルはパスのバイト順に並べ、時刻も属性も持たない。同じパッケージからは同じ中身になる。
- 取り出すとき、パスを確かめる: 空でない、260 バイト以下、絶対パスでない、要素が空・`.`・`..` でない、制御文字と `\:*?"<>|` を含まない、末尾が `.` や空白でない、装置の名前（`CON`、`PRN`、`AUX`、`NUL`、`COM1`〜`COM9`、`LPT1`〜`LPT9`。後ろに `.` と拡張子が付いても同じ）でない。パスのバイト順に並んでいなければ（同じパスが 2 度あっても）、壊れているとする。合計の大きさは 1 GiB まで。
- `VERSION`（版。英数字と `.`、`-`、`+` だけで 64 文字まで）と `install.ps1` を含まなければ、壊れているとする。
- ファイルは、新しく作る（すでにあるファイルを上書きしない）。

### 3.4 ビルド

`scripts/package-windows.ps1` は、パッケージのディレクトリを作って（証明書があれば署名して）から、環境変数 `ZEROPASS_SETUP_PACKAGE` にそのディレクトリを渡して `zp-setup` をビルドし、`ZeroPass-<版>-windows-x64-setup.exe` として置く。変数がなければ、中身を持たないセットアップになり、実行すると「パッケージを含まない」と言って終わる（ワークスペースのビルドやテストのため）。

- 中身は、ビルドスクリプトが圧縮する（miniz_oxide、レベル 9）。アイコン、マニフェスト、版の情報（`FileDescription` は「ZeroPass setup」）も組み込む。
- パッケージのスクリプトは、できたセットアップを `--extract` で取り出し、パッケージと同じファイルであることを確かめる。違えば止まる。
- セットアップもパッケージと同じフラグでビルドするので、同じパッケージからは同じファイルになる。`buildinfo.txt` は、署名する前のセットアップの SHA-256 も載せる。リリースのワークフローと `scripts/check-reproducible.ps1` は、2 つのビルドのセットアップと `install-zeropass.ps1` をバイトごとに比べる。
- コード署名を始めたら（ADR-0015 の 4）、セットアップは署名したファイルを持つので、バイトごとには比べられない。そのときは、取り出した中身を `scripts/compare-packages.ps1` で比べる（署名を除いて比べる）。

## 4. 1 行のインストール（`install-zeropass.ps1`）

```powershell
irm https://github.com/makomo-oss/ZeroPass/releases/latest/download/install-zeropass.ps1 | iex
```

`scripts/package-windows.ps1` が、`packaging/windows/install-zeropass.ps1` の `{version}`、`{setup}`、`{sha256}` を埋めて作る（セットアップに署名したなら、署名した後の SHA-256）。埋めていない雛形は、何もせずにそう伝える。ASCII だけで書く（`irm` が文字コードをどう読んでも同じになる）。

1. 64 ビットの Windows でなければ止まる。
2. `https://github.com/makomo-oss/ZeroPass/releases/download/v{version}/{setup}` を、`%TEMP%` の新しいディレクトリに取ってくる。
3. SHA-256 を `{sha256}` と比べる。違えば止まる。
4. `gh` があり、サインインしていて（`gh auth status`）、`gh attestation` を持つ版なら、`gh attestation verify <セットアップ> --repo makomo-oss/ZeroPass` で来歴を確かめる。確かめられなければ止まる。サインインしていない、古いなら、確かめないことを伝えて続ける。
5. セットアップを `--quiet` で実行して待ち（UAC の確認は出る）、結果を伝える。失敗したなら、セットアップのログ（§3.2）があれば見せる。取ってきたファイルを消す。

Windows PowerShell 5.1 でも動く（GitHub が求める TLS 1.2 を足す。外部のプログラムが標準エラーに書くことで止まらないようにする）。CI は、ダウンロードの代わりに手元のセットアップを渡して、この流れを実行する（`scripts/smoke-install-windows.ps1` の 5）。

`iex` で利用者の PowerShell の中で動くので、`exit` を使わない（窓が閉じる）。すべてを 1 つのスクリプトブロックの中で行う。

## 5. 更新の情報（`update.json`）

### 5.1 形式

UTF-8（BOM なし）の JSON で、16 KiB まで。

```json
{
  "format": 1,
  "version": "0.1.0-beta.2",
  "windows-x64": {
    "file": "ZeroPass-0.1.0-beta.2-windows-x64-setup.exe",
    "size": 10485760,
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }
}
```

- `format` は 1。知らないフィールドは無視する。
- `version` は SemVer。
- `file` は `ZeroPass-<version>-windows-x64-setup.exe` そのもの。
- `size` は 1 以上 1 GiB 以下。`sha256` は小文字の 16 進 64 文字。

### 5.2 署名

- `update.json.minisig` は、`update.json` のバイト列そのものへの minisign の署名（4 KiB まで）。ハッシュしてから署名する現行の形式（`ED`）だけを受け入れ、古い形式（`Ed`）は受け入れない。
- `zp-update` は、組み込んだ公開鍵（§7）で、署名と「信頼できるコメント」への署名を確かめる。信頼できるコメント（所有者の手順は `ZeroPass <版>` を入れる）は、判断には使わない。

## 6. `zp-update`

### 6.1 コマンド

| コマンド | すること |
|---|---|
| `zp-update check [--json]` | いま確かめる（§6.3） |
| `zp-update auto --json` | デスクトップアプリが起動時に実行する（§6.5） |
| `zp-update install` | 新しい版を入れる（§6.4） |
| `zp-update settings [--automatic on\|off] [--json]` | 自動の確認の設定を見る、変える |

### 6.2 問い合わせる先

- `https://github.com/makomo-oss/ZeroPass/releases/latest/download/update.json` と `…/update.json.minisig`
- `https://github.com/makomo-oss/ZeroPass/releases/download/v<版>/<file>`（`install` だけ。`<版>` と `<file>` は署名を確かめた `update.json` から）

WinHTTP を使う。HTTPS だけで、転送には従うが、HTTPS から HTTP へは従わない（GitHub はダウンロードを自分の保存先へ転送する）。プロキシは OS の設定（自動）。Cookie を使わず、資格情報を送らない。User-Agent は `ZeroPass-update/<入っている版>`。大きさの上限: `update.json` は 16 KiB、署名は 4 KiB、セットアップは `update.json` の `size`。時間の上限: 名前解決と接続は 15 秒、送信と受信はそれぞれ 30 秒。

### 6.3 確かめ方

1. 公開鍵が組み込まれていなければ「確かめられない」（`no-key`）。
2. `update.json` と署名を取ってくる。`update.json` が 404 なら「確かめられない」（`no-release`。公開したリリースがまだない）。
3. 署名を確かめ（§5.2）、形式を確かめる（§5.1）。どちらかが違えば失敗とする。
4. `version` が入っている版より新しければ「新しい版がある」、そうでなければ「最新」。

### 6.4 入れ方

1. §6.3 をもう一度行い、新しい版がなければ終わる。
2. セットアップを `%LOCALAPPDATA%\ZeroPass\Update\` に取ってくる（以前に取ってきたものは消す）。`size` を超えたら止める。
3. ファイルを、ほかのプロセスが読めるが書き換えも消すこともできない共有モードで開き、大きさと SHA-256 を `update.json` と比べる。
4. ファイルを開いたまま、セットアップを実行し（引数なし。標準入出力は渡さない。UAC と窓はセットアップが出す）、終わるのを待つ。セットアップが終われば（UAC を断った、など）、その終了コードで終わる。
5. インストールが始まると、インストーラーが動いている ZeroPass のプログラムを終わらせるので、`zp-update` もそこで終わる。そのときには管理者の権限のセットアップが動いており、Windows は動いているプログラムのファイルを書き換えさせないので、ファイルを開いておく必要はもうない。

言葉は、取ってくる前と実行する前に標準出力に書く。入れなかったときは、標準エラーに `zp-update: ZeroPass <版> was not installed: <理由>` と書く（デスクトップアプリは、`zp-update: ` を除いて見せる）。終了コードは、UAC を断ったとき 2、ほかの失敗は 1。1. で新しい版がなかったときは、確かめた結果を標準出力に書き、最新なら 0、ほかは 1 で終わる。取ってきたセットアップは、次の `install` が消す。

### 6.5 起動時の確認（`auto`）

- 設定は `%LOCALAPPDATA%\ZeroPass\Update\settings.json`（`{"automatic": true, "last_check": <UNIX 秒>}`）。Windows の利用者ごとで、金庫には入れない。ファイルがなければ、自動の確認は有効とする。
- 自動の確認が無効なら `off` を返す。前の確認から 20 時間たっていなければ `skipped` を返す（時計が戻っていれば確かめる）。そうでなければ §6.3 を行い、成否にかかわらず時刻を記録する。

### 6.6 出力（`--json`）

1 行の JSON。

```json
{"status":"available","installed":"0.1.0","version":"0.1.1","notes":"https://github.com/makomo-oss/ZeroPass/releases/tag/v0.1.1"}
{"status":"up-to-date","installed":"0.1.1"}
{"status":"unavailable","installed":"0.1.1","reason":"no-key"}
{"status":"off"}
{"status":"skipped"}
{"status":"error","installed":"0.1.1","error":"…"}
```

`settings --json` は `{"automatic":true,"last_check":1765400000,"installed":"0.1.1"}`（確かめたことがなければ `last_check` は `null`）。終了コードは、`error` のとき 1、ほかは 0。

### 6.7 プロセス

金庫を開かず、金庫デーモンにもつながらない。同期デーモンと同じく、起動時にプロセスを固める（`zp_sandbox::harden_network_process`、`hardening.md`）。動的なコードの禁止のもとでも WinHTTP は動く（HTTPS、別のホストへの転送、大きさの上限。`cargo test -p zp-update -- --ignored` が github.com に問い合わせて確かめる。CI では実行しない）。プロキシの自動構成（PAC）のもとでは試していない。管理者の権限では動かさない（セットアップが自分で求める）。

## 7. 署名の鍵と所有者の手順

- 初めに 1 度: minisign（`winget install jedisct1.minisign`）の `minisign -G -E -p "$env:USERPROFILE\.minisign\minisign.pub" -s "$env:USERPROFILE\.minisign\minisign.key"`（PowerShell）で Ed25519 の鍵を作る（パスワードで暗号化する。minisign 2 は `-E` がないと SLH-DSA の鍵を作るが、`zp-update` は Ed25519 だけを受け入れる。§5.2）。秘密鍵は所有者の PC にだけ置き、パスワードとともにオフラインの控えを持つ。公開鍵（`minisign.pub` の 2 行目）を `bins/zp-update/src/keys.rs` の `PUBLIC_KEY` と README に書く。鍵がない間、`zp-update` は `no-key` を返し、何も知らせない。2026-12-11 に作り、公開鍵（鍵 ID `6986E5707040B376`）を入れた。
- リリースごと: ワークフローが下書きを作った後、所有者の PC で `scripts/sign-update.ps1 -Tag v<版>` が次を行う。所有者はそれから公開する（`docs/release.md` §4）。
  1. 下書きの `update.json` と `SHA256SUMS` を取ってくる（`gh`）。
  2. `update.json` を見せ、`SHA256SUMS` が挙げるファイルであること、この版のセットアップを、`SHA256SUMS` の SHA-256 と下書きのファイルの大きさで挙げていることを確かめる。
  3. 尋ねてから、minisign で署名する（信頼できるコメントは `ZeroPass <版>`。パスワードは minisign が尋ねる）。
  4. 署名を、タグのコミットの `keys.rs` の公開鍵で、現行の形式（`-H`）として確かめる。
  5. `update.json.minisig` を下書きに加える（`-Replace` なら置き換える）。
- 鍵を替えるとき: 新しい公開鍵を入れたリリースを、古い鍵で署名する（入っている版は古い鍵を持つ。ADR-0016）。そのリリースでは、`-SecretKey` に古い秘密鍵を、`-PublicKey` に古い公開鍵を渡す。鍵を失えば、入っている版は新しいリリースを知らせない。利用者は新しい版を自分で入れる。

## 8. デスクトップアプリ

アプリは `zp-update` を別のプロセスとして実行し（窓を出さない。標準出力と標準エラーを読む）、自分ではネットワークを使わない（`apps/desktop/src-tauri/src/updates.rs`）。

- 最初の画面を出した後、自分と同じディレクトリの `zp-update auto --json` を実行する。`available` なら、窓の右下に重ねて「ZeroPass <版> is available.」、リリースの説明の URL（文字だけ。アプリはリンクを開かない）、「Update」「Not now」を出す。ほかの結果は出さない（失敗も。設定の画面で確かめられる）。「Not now」は、次にアプリを開くまで出さない。
- 「Update」は `zp-update install` を実行する。UAC と窓はセットアップが出し、インストールは動いている ZeroPass のプログラム（このアプリも）を終わらせてから入れ、終われば ZeroPass を開くかを尋ねる。アプリは終わらされる前に片付けられないので、`install` を実行する前に、クリップボードに写したものを消す。入らなかったとき（UAC を断った、確かめられなかった、など）は、`zp-update` が書いたことをそのまま出す。
- 設定の画面の「Updates」: 「Check for updates when ZeroPass opens」（`zp-update settings --automatic on|off --json`）、「Check now」（`zp-update check --json`。結果を文で出し、新しい版があれば「Update」）、確かめるとき GitHub に見えるもの（この PC のアドレスと入っている版）。入っている版は「About」にある。
- `zp-update` がなければ（開発用のビルド）、何も確かめない（ページには `{"status":"not-checked"}`。設定の画面は「This build of ZeroPass does not check for updates.」）。起動の時間を計るために起動したとき（`--startup-time`）も確かめない。

## 9. 改訂履歴

| 版 | 日付 | タスク | 内容 |
|---|---|---|---|
| 1.0 | 2026-12-11 | P8-06 | 初版 |
| 1.1 | 2026-12-11 | P8-07 | セットアップと 1 行のインストールを作って決めたこと: `--extract`、知らない引数、すでに管理者の権限で動いているとき、`-NonInteractive`、パスの確かめ方（末尾、装置の名前、順序）、ビルドでの確かめ方と署名したときの比べ方、インストーラーに渡すモジュールの場所（§3）。1 行のインストールは `--quiet` で実行し、`gh` はサインインしているときだけ使う（§4） |
| 1.2 | 2026-12-11 | P8-08 | `zp-update` とデスクトップアプリを作って決めたこと: `install` はインストーラーに終わらされること、セットアップに標準入出力を渡さないこと、言葉と終了コード（§6.4）。WinHTTP と硬化の確かめ方（§6.7）。鍵の作り方、`sign-update.ps1` の確かめ方、鍵を替えるとき（§7）。知らせの出し方、`install` の前にクリップボードを消すこと、設定の画面、`not-checked`（§8） |
| 1.3 | 2026-12-11 | — | 所有者の鍵を作った。minisign 2 では `-G -E` で Ed25519 の鍵を作ること（§7） |
