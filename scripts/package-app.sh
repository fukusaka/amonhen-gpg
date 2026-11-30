#!/bin/sh
# scripts/compile-app.sh が作った dist/bin/AmonhenGpg から Amonhen GPG.app を組み立てる（組み立てと署名 → zip → 公証）。
#   scripts/package-app.sh [stable|snapshot]
# 出力: dist/<アプリ名>.app と dist/<アプリ名>-<版>.zip（最後の行に zip の場所）。
# snapshot は正式版と並べて入れられるように、名前とバンドル ID を変える。
# 署名: AMONHEN_SIGN_IDENTITY にキーチェーンの証明書の名前があればそれで、なければ ad-hoc（scripts/codesign.sh）。
# 公証: 公証の鍵（scripts/notarize.sh）があれば公証して結果を綴じ込む。
# gpg は入っていない。アプリは PATH と Homebrew・GPG Suite の場所から探す（GpgProgram.locate）。
set -eu
cd "$(dirname "$0")/.."
mode=${1:-stable}
version=$(scripts/version.sh "$mode")
case "$mode" in
stable)
    name="Amonhen GPG"
    bundle_id="io.github.fukusaka.amonhen.gpg"
    icon="AppIcon"
    ;;
snapshot)
    name="Amonhen GPG Snapshot"
    bundle_id="io.github.fukusaka.amonhen.gpg.snapshot"
    # 右下にオレンジの帯のあるアイコン（正式版と見分ける）。
    icon="AppIcon-Snapshot"
    ;;
*)
    echo "usage: $0 [stable|snapshot]" >&2
    exit 2
    ;;
esac
# CFBundleVersion は数字とピリオドだけ。snapshot は「次の patch」＋コミット数にする。
build_number=$(echo "$version" | sed -E 's/-snapshot\.([0-9]+).*/.\1/')

if [ ! -f dist/bin/AmonhenGpg ]; then
    echo "dist/bin/AmonhenGpg is missing (run scripts/compile-app.sh first)" >&2
    exit 1
fi
app="dist/$name.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp dist/bin/AmonhenGpg "$app/Contents/MacOS/AmonhenGpg"
# 別の実行の成果物から取ってくると、実行できる印が落ちている。
chmod 755 "$app/Contents/MacOS/AmonhenGpg"
# 画面の文字の訳（apps/macos/Sources/AmonhenGpg/Localization.swift は .app なら Resources から読む）。
cp -R apps/macos/Localization/*.lproj "$app/Contents/Resources/"
# アイコン（scripts/make-icon.swift で描く）。
cp "apps/macos/Icons/$icon.icns" "$app/Contents/Resources/AppIcon.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>$name</string>
    <key>CFBundleDisplayName</key><string>$name</string>
    <key>CFBundleIdentifier</key><string>$bundle_id</string>
    <key>CFBundleExecutable</key><string>AmonhenGpg</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleLocalizations</key><array><string>en</string><string>ja</string></array>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleVersion</key><string>$build_number</string>
    <key>LSMinimumSystemVersion</key><string>14.4</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
PLIST
scripts/codesign.sh "$app"
codesign --verify --strict "$app"

zip="dist/$(echo "$name" | tr ' ' '-')-$version.zip"
rm -f "$zip"
ditto -c -k --keepParent "$app" "$zip"
# 出力は標準エラーへ（最後の行は zip の場所）。
scripts/notarize.sh "$app" "$zip" >&2
echo "$zip"
