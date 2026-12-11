# リリースの手順（保守者向け）

- 関連: [ADR-0015](adr/0015-releases-and-updates.md)（決定）、[脅威モデル](threat-model.md) §5.11、`.github/workflows/release.yml`、`.github/release-notes.md`
- タスク: P8-05 の準備（2026-12-11）

ADR-0015 の決定を、所有者が行う操作の順に並べたもの。リリースを作るのはワークフローで、所有者は版を上げ、タグを打ち、下書きを確かめて公開する。

## 1. 最初のベータの前に（一度だけ）

| 項目 | 操作 | なぜ |
|---|---|---|
| 非公開の脆弱性報告 | リポジトリの Settings の「Code security」で「Private vulnerability reporting」を有効にする | `SECURITY.md` が案内する窓口。いまは無効 |
| 所有者のアカウント | 多要素認証（パスキーかセキュリティキー）を確かめる | アカウントを乗っ取った者はリリースを作れる（脅威モデル §5.11） |
| タグの保護（任意） | ルールセットで、`v*` のタグを作れるのを所有者だけにする | タグがリリースのワークフローを動かす |
| コード署名 | 証明書の経路を選ぶ（ADR-0015 の 4。推奨は SignPath Foundation への申請）。得たら、ワークフローに署名の手順を加える | それまでのリリースは署名のないベータ |
| 拡張のストア | Chrome ウェブストア、Microsoft Edge アドオン、Firefox のアドオン（AMO）の開発者アカウントを作る。ストアが決める拡張の ID を、`extension.md` §2、ブリッジの許可リスト（`bins/zp-nmh/src/main.rs` の `CHROME_EXTENSIONS`）、Native Messaging のホストの `allowed_origins`（`packaging/windows/install.ps1` の `$ChromeExtensions`）に加える | ADR-0015 の 9。開発版の ID は展開した拡張だけのもの |
| Android | Google Play の開発者アカウント。リリース用の署名鍵を作ってリポジトリの外に置く（または Play App Signing）。`apps/android/app/build.gradle.kts` に、鍵をリポジトリの外から読むリリースの署名設定を加える | ADR-0015 の 6。いまはデバッグビルドだけ |

## 2. 版を上げる

版は SemVer。ベータは `-beta.N` のような後ろ付けにする。ベータも pre-release にはしない: 1 行のインストールと更新の確認は「最新のリリース」を読むが、GitHub は pre-release を最新にしない（ADR-0016 の 5）。

1. 次のファイルの版を同じにする。
   - `Cargo.toml` の `[workspace.package]` の `version`（すべてのプログラムの版）
   - `apps/desktop/package.json` と `apps/extension/package.json` の `version`
   - `apps/android/app/build.gradle.kts` の `versionName`。`versionCode` は 1 増やす
2. ロックファイルを合わせる: `cargo update --workspace`、両方のアプリで `npm install --package-lock-only`。
3. 拡張の `manifest.json` の `version` は数字だけになる（WXT が `0.1.0-beta.1` を `0.1.0` にし、Chrome 系には元の版を `version_name` に入れる）。ストアは同じ `version` の再提出を受け付けないので、ストアに出す版は数字の部分を毎回上げる（`0.1.0-beta.1` の次は `0.1.1-beta.1` など）。
4. PR にして、CI を通してからマージする。

## 3. タグを打つ

```powershell
git switch main
git pull --ff-only
git tag -a v0.1.0-beta.1 -m "ZeroPass 0.1.0-beta.1"
git push origin v0.1.0-beta.1
```

タグが `v` ＋ `Cargo.toml` の版でなければ、ワークフローは最初に止まる。ワークフローは次を行う（ADR-0015 の 2〜5）。

1. パッケージ（zip）、セットアップ（`ZeroPass-<版>-windows-x64-setup.exe`）、1 行のインストールのスクリプト（`install-zeropass.ps1`）を作る（`scripts/package-windows.ps1`、`docs/spec/update.md` §3・§4）。
2. 別のランナーの別のディレクトリでもう一度作り、パッケージは署名を除いて、セットアップと 1 行のスクリプトはバイトごとに同じことを確かめる。違えば、リリースを作らない。
3. SBOM を作る（`scripts/sbom.sh`）。
4. すべてのファイルの `SHA256SUMS` と来歴の証明（artifact attestation）を作り、下書きのリリースを作る。

## 4. 下書きを確かめて公開する

1. ワークフローの実行がすべて成功したこと（再ビルドの比較を含む）。
2. 空のディレクトリに下書きのファイルを取ってきて、来歴を確かめる。

   ```powershell
   gh release download v0.1.0-beta.1 --repo makomo-oss/ZeroPass --dir <空のディレクトリ>
   gh attestation verify <空のディレクトリ>\ZeroPass-0.1.0-beta.1-windows-x64.zip --repo makomo-oss/ZeroPass
   gh attestation verify <空のディレクトリ>\ZeroPass-0.1.0-beta.1-windows-x64-setup.exe --repo makomo-oss/ZeroPass
   ```

3. （任意）タグのコミットを手元でビルドし、`scripts/compare-packages.ps1 -Reference <zip> -Candidate <手元のパッケージ>` で比べる。同じにならないときは、`buildinfo.txt` の道具の版を比べる。
4. まっさらな PC（仮想マシン）に下書きのセットアップで入れて（UAC の確認、終わった後に開くかの問い）、金庫を作り、拡張で入力するところまで使う。
5. 下書きの「What changed」を書く。セキュリティの修正なら、影響する版を書く。
6. 公開する。
7. 公開した後、まっさらな PC で 1 行のインストール（README）を試す。`releases/latest` は公開したリリースだけを指すので、下書きのうちは試せない。

## 5. ストアに出す

- 拡張: `apps/extension` で `npm run zip` と `npm run zip:firefox`（`.output/` に zip ができる。Firefox 用はソースの zip も作る。AMO は、ビルドした拡張のソースを求める）。Firefox の manifest は、データを集めないことを宣言している（`extension.md` §2）。提出の前に、AMO の検査（または Mozilla の `web-ext lint`）を通す。手元ではまだ通していない。
- Android: リリースの署名設定（§1）ができてから、署名した App Bundle を作る。

## 6. セキュリティの修正

1. 報告を受けたら、GitHub のセキュリティアドバイザリーの下書きで扱う（非公開の一時的なフォークで直せる）。
2. 直した版を §2〜§4 のとおりリリースする。
3. アドバイザリーを公開する（影響する版、直した版、報告者のクレジット）。ZeroPass は更新を知らせないので、リリースとアドバイザリーが利用者への知らせになる（ADR-0015 の 1）。
