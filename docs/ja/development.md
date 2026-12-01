# 開発

[English](../development.md)

ビルド、テスト、画面の確かめ方。設計は [architecture.md](architecture.md) と [ui.md](ui.md) を見てください。

テストも画面の撮影も `~/.gnupg` には触りません。一時的な鍵束を使います。アプリやテストを自分の鍵束に向けないで
ください。

## ビルドとテスト

```sh
cargo test --workspace                      # Rust。結合テストは一時的な --homedir で gpg を動かす
cargo clippy --workspace --all-targets -- -D warnings
scripts/build-core.sh && (cd apps/macos && swift test)
scripts/build-app.sh snapshot               # dist/Amonhen GPG Snapshot.app とその zip
```

`.github/workflows` のワークフローを変えたら、[actionlint](https://github.com/rhysd/actionlint) と
[zizmor](https://docs.zizmor.sh)（`brew install actionlint zizmor`）で確かめます。

```sh
actionlint && zizmor --persona=pedantic .
```

- `scripts/build-core.sh` は Rust のコアを静的ライブラリとしてビルドし、Swift のバインディングを生成します（生成物は
  コミットしません）。
- `scripts/swift-build.sh` は `apps/macos` で `swift build` を実行し、アプリに本当の SDK の版を記録させます（Swift 6.4
  のままでは対応する最低の版が記録され、macOS が昔の見た目で出します）。
- `scripts/build-app.sh [stable|snapshot]` は、`AMONHEN_SIGN_IDENTITY` があればそれで署名し（なければ ad-hoc）、
  App Store Connect の API キーがあれば公証します（`scripts/notarize.sh`）。自動更新のため Sparkle.framework を
  アプリに入れ、`AMONHEN_SPARKLE_KEY` があれば `dist/appcast.xml` も作ります（`scripts/appcast.sh`）。
- 結合テストは `gpg` がなければ飛ばします。鍵サーバーを使うテストは、`scripts/test-keyserver.sh up`（Podman）で
  手元に鍵サーバーを立て、`AMONHEN_TEST_KEYSERVER=hkp://127.0.0.1:11371` を付けたときだけ動きます。

## 画面を確かめる

```sh
scripts/snapshots.sh [dist/snapshots] [light|dark]
```

デバッグ版をビルドし、サンプルの鍵束（`scripts/sample-keyring.sh`）を作って、3 つの場所とすべてのシートを撮り、
最後にその鍵束の gpg-agent を止めます。本物の窓を開いて `screencapture` で撮るので、初めはスクリプトを動かす
アプリに「画面収録」の許可が要ります。

1 枚だけ撮るとき:

```sh
"$(scripts/swift-build.sh --show-bin-path)/AmonhenGpg" --homedir "$(scripts/sample-keyring.sh)" --snapshot out.png --place mine
```

起動の引数: `--homedir <dir>`、`--gpg <path>`（設定で選んだ gpg より先）、`--keyserver <url>`、`--snapshot <file.png>`（窓を撮って終わる）、
`--place mine|others|staging`、`--sheet extend|create|revoke|certify|details|detailnames|detailkeys|detailsignatures|otherdetails|delete|userids`、
`--stage <file>`（先に鍵のファイルを「受け入れ前の鍵」に入れる）、`--appearance light|dark`、`--search <text>`（検索欄に入れておく）。
`--place`・`--search`・`--stage`・`--appearance` は `--snapshot` なしでも効く。窓を開いて、ほかの方法で操作して撮るため
（`screencapture` には画面収録の許可が要り、ssh からのセッションにはない）。

## アイコンとバナー

どちらもコードで描いています。スクリプトを直して、もう一度実行します。

```sh
swift scripts/make-icon.swift      # apps/macos/Icons（16・32・64 px を確かめる AppIcon-sizes.png も）
swift scripts/make-banner.swift    # docs/images/banner.png
```

## ランディングページ

ランディングページ（https://fukusaka.github.io/amonhen-gpg/）は `site/` の素の HTML です。英語の `index.html` と
日本語の `ja/index.html` があり、両方を直します。`{{VERSION}}` は最新の正式版に置き換わります。手元で見るには:

```sh
scripts/build-site.sh /tmp/site 0.6.2    # 版を省くと、最新のリリースを GitHub に聞く（gh）
python3 -m http.server -d /tmp/site
```

`.github/workflows/pages.yml` が、`main` で `site/`・絵・アイコンが変わったときと、正式版を出したあと（`release.yml`
が最後に動かす）に作り直して GitHub Pages に出すので、ダウンロードのリンクは最新の版を指します。

## リリース

CI（`.github/workflows/ci.yml`）は、`main` への push と pull request のたびにテストを流します。ただし、Markdown のファイル・`docs/`・`site/` だけを変える pull request では流しません。テストは同じ中身（tree）につき 1 回です。pull request のテストが通ると成果物 `tested-<tree>` を残し、同じ tree の `main` への push（または、試した親から文書だけを変えたもの）ではテストを飛ばします（`scripts/ci-tested-tree.sh`）。`main` がもう先に進んだコミットでは、macOS のテストと snapshot を先のコミットの CI に任せます（`scripts/ci-main-moved.sh`）。その実行は通ったことになります。CodeQL は pull request では流さず、`main` への push のたびに Rust と Actions を、週に 1 回は Swift も含めてすべてを調べます。`main` では、通ったら署名・公証した
snapshot を作り、`snapshot` の pre-release を置き換えます。`Cargo.toml` の版を上げたコミットでは、snapshot の代わりに正式版を
コンパイルし、署名の鍵を使わずに 30 日残します（`stable-compiled`。`scripts/ci-release-commit.sh`）。`Cargo.toml`
と同じ版の `v<版>` のタグを打ち、CI が通っていれば、承認を待ってから、そのコンパイルしたもの（なければコンパイルから）を
組み立てて署名・公証し、Release を作ります（`release.yml`）。署名と公証の secret は、環境 `release` に置いてあります。
環境 `publish` は secret を持たず承認者を求めるので、誰かが承認するまで、署名も Release もしません。
`scripts/build-app.sh` は、`scripts/compile-app.sh` と `scripts/package-app.sh` の両方を行います。

アプリは [Sparkle](https://sparkle-project.org) で自分を新しくします（`apps/macos/Sources/AmonhenGpg/Updates.swift`）。
どの Release にも、zip と並べてその版だけを載せた `appcast.xml` を置きます。正式版のアプリは最新の Release のものを、
snapshot のアプリは `snapshot` の pre-release のものを見ます（`SUFeedURL`。`scripts/package-app.sh` が書く）。
`scripts/appcast.sh` は、環境 `release` の secret `AMONHEN_SPARKLE_KEY` の EdDSA の鍵で zip と appcast の両方に署名し、
アプリは `Info.plist` の公開鍵（`SUPublicEDKey`・`SURequireSignedFeed`）で署名されていないものを受け付けません。
その secret がなければ、組み立ては止まります。秘密鍵は管理する人のログインキーチェーンにあります（Sparkle の
`generate_keys`）。失うと、利用者は新しい公開鍵のビルドへ一度だけ手で更新することになります。

利用者から見える変更は、`CHANGELOG.md`（英語だけ）の `Unreleased` に書きます。コミットごとではなく、リリースごとに
まとめます。版を出すときは:

1. `CHANGELOG.md` の `## Unreleased` を `## [x.y.z] - YYYY-MM-DD` に改め、そのすぐ下に短い要約の段落があることを
   確かめる。要約は Release の説明になり（`scripts/changelog-notes.sh x.y.z`）、なければリリースが止まる。
2. `Cargo.toml` の `version` を `x.y.z` にし、`main` にマージして CI を待つ。
3. 必要なら、先に署名と公証を確かめる: `main` で Build のワークフローを手で起動する
   （`gh workflow run build.yml --ref main`）。正式版と同じく app を作って署名・公証し、zip を 1 週間、成果物に残す。
   Release は作らない。
4. そのコミットに `vx.y.z` のタグを打って push する。
5. Release のワークフローが「Approve the release」で止まったら承認する（実行の画面の Review deployments）。
   そのあとで署名・公証し、Release を作る。却下すれば何も署名せず、Release も作られない。
   後でやり直すなら、同じ実行の失敗したジョブを流し直す。
