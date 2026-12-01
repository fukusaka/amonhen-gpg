#!/bin/sh
# Amonhen GPG のアプリの実行ファイルをコンパイルする（Rust のコア → Swift のリリースビルド）。署名の鍵は使わない。
#   scripts/compile-app.sh
# 出力: dist/bin/AmonhenGpg と、.app に入れる Sparkle.framework.zip、appcast に署名する sign_update。組み立てと署名は scripts/package-app.sh（両方を続けて行うのは scripts/build-app.sh）。
# ci.yml は版を上げたコミットでこれだけを済ませて成果物に残し、タグの release.yml が承認のあとで組み立てる。
set -eu
cd "$(dirname "$0")/.."
scripts/build-core.sh >&2
scripts/swift-build.sh -c release --product AmonhenGpg >&2
bin_dir=$(scripts/swift-build.sh -c release --show-bin-path)
mkdir -p dist/bin
cp "$bin_dir/AmonhenGpg" dist/bin/AmonhenGpg
# 自動更新の Sparkle.framework（scripts/package-app.sh が .app に入れる）。成果物に残すと symlink が落ちるので zip にする。
rm -f dist/bin/Sparkle.framework.zip
ditto -c -k --keepParent "$bin_dir/Sparkle.framework" dist/bin/Sparkle.framework.zip
# appcast に署名する道具（scripts/appcast.sh）。Sparkle と同じ版のもの。
cp apps/macos/.build/artifacts/sparkle/Sparkle/bin/sign_update dist/bin/sign_update
# ほかの Mac でも動くよう、OS のもの以外のライブラリを指していないか確かめる（.app に入れる Sparkle は除く）。
if otool -L dist/bin/AmonhenGpg | tail -n +2 | grep -vE '^[[:space:]]+(/System/Library/|/usr/lib/|@rpath/Sparkle\.framework/)'; then
    echo "the app links libraries outside the system (above)" >&2
    exit 1
fi
# 記録された SDK の版が、ビルドに使った SDK の版と同じか（違えば macOS が古い見た目で出す）。
built_sdk=$(otool -l dist/bin/AmonhenGpg | awk '/LC_BUILD_VERSION/ { found = 1 } found && $1 == "sdk" { print $2; exit }')
if [ "$built_sdk" != "$(xcrun --sdk macosx --show-sdk-version)" ]; then
    echo "the app records SDK $built_sdk, not $(xcrun --sdk macosx --show-sdk-version)" >&2
    exit 1
fi
