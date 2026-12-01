#!/bin/sh
# Amonhen GPG のアプリの実行ファイルをコンパイルする（Rust のコア → Swift のリリースビルド）。署名の鍵は使わない。
#   scripts/compile-app.sh
# 出力: dist/bin/AmonhenGpg。組み立てと署名は scripts/package-app.sh（両方を続けて行うのは scripts/build-app.sh）。
# ci.yml は版を上げたコミットでこれだけを済ませて成果物に残し、タグの release.yml が承認のあとで組み立てる。
set -eu
cd "$(dirname "$0")/.."
scripts/build-core.sh >&2
scripts/swift-build.sh -c release --product AmonhenGpg >&2
bin=$(scripts/swift-build.sh -c release --show-bin-path)/AmonhenGpg
mkdir -p dist/bin
cp "$bin" dist/bin/AmonhenGpg
# ほかの Mac でも動くよう、OS のもの以外のライブラリを指していないか確かめる。
if otool -L dist/bin/AmonhenGpg | tail -n +2 | grep -vE '^[[:space:]]+(/System/Library/|/usr/lib/)'; then
    echo "the app links libraries outside the system (above)" >&2
    exit 1
fi
# 記録された SDK の版が、ビルドに使った SDK の版と同じか（違えば macOS が古い見た目で出す）。
built_sdk=$(otool -l dist/bin/AmonhenGpg | awk '/LC_BUILD_VERSION/ { found = 1 } found && $1 == "sdk" { print $2; exit }')
if [ "$built_sdk" != "$(xcrun --sdk macosx --show-sdk-version)" ]; then
    echo "the app records SDK $built_sdk, not $(xcrun --sdk macosx --show-sdk-version)" >&2
    exit 1
fi
