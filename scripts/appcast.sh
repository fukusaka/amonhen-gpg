#!/bin/sh
# 自動更新（Sparkle）の appcast を作る。載せるのは、いま作った 1 つの版だけ。zip と appcast の両方に EdDSA の署名を
# 付ける（アプリは署名のない appcast も zip も受け付けない。Info.plist の SURequireSignedFeed・SUPublicEDKey）。
#   scripts/appcast.sh <stable|snapshot> <app> <zip>
# 出力: dist/appcast.xml。zip と並べて Release に載せる。アプリは正式版なら最新の Release の、snapshot なら
# snapshot の Release の appcast.xml を見る（scripts/package-app.sh の SUFeedURL）。
# 鍵: AMONHEN_SPARKLE_KEY（Sparkle の generate_keys -x で書き出したもの）。なければ何もしない（手元のビルド）。
# 署名に使う sign_update は、scripts/compile-app.sh が dist/bin に置く。
set -eu
cd "$(dirname "$0")/.."
mode=$1 app=$2 zip=$3
out=dist/appcast.xml
rm -f "$out"
if [ -z "${AMONHEN_SPARKLE_KEY:-}" ]; then
    echo "自動更新の鍵がないので、appcast を作らない"
    exit 0
fi
repo=https://github.com/fukusaka/amonhen-gpg
version=$(scripts/version.sh "$mode")
build_number=$(plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist")
name=$(basename "$zip")
# Release の資産の URL では + を %2B にする（snapshot の版の +<コミット>）。
encoded=$(printf '%s' "$name" | sed 's/+/%2B/g')
case "$mode" in
stable)
    url="$repo/releases/download/v$version/$encoded"
    title="Amonhen GPG $version"
    notes=$(scripts/changelog-notes.sh "$version")
    ;;
snapshot)
    url="$repo/releases/download/snapshot/$encoded"
    title="Amonhen GPG Snapshot $version"
    notes="The latest development build ($version). Changes not released yet are under Unreleased in the changelog: $repo/blob/main/CHANGELOG.md"
    ;;
*)
    echo "usage: $0 <stable|snapshot> <app> <zip>" >&2
    exit 2
    ;;
esac
sign_update=dist/bin/sign_update
chmod 755 "$sign_update"
signature=$(printf '%s' "$AMONHEN_SPARKLE_KEY" | "$sign_update" --ed-key-file - -p "$zip")
length=$(stat -f %z "$zip")
date=$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S +0000')
# 要約に ]]> があると CDATA が切れる。
case "$notes" in *']]>'*)
    echo "the release notes contain ]]>" >&2
    exit 1
    ;;
esac
cat > "$out" <<XML
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
    <channel>
        <title>$title</title>
        <link>$repo</link>
        <item>
            <title>$title</title>
            <pubDate>$date</pubDate>
            <sparkle:version>$build_number</sparkle:version>
            <sparkle:shortVersionString>$version</sparkle:shortVersionString>
            <sparkle:minimumSystemVersion>14.4</sparkle:minimumSystemVersion>
            <sparkle:fullReleaseNotesLink>$repo/blob/main/CHANGELOG.md</sparkle:fullReleaseNotesLink>
            <description sparkle:format="markdown"><![CDATA[$notes]]></description>
            <enclosure url="$url" length="$length" type="application/octet-stream" sparkle:edSignature="$signature"/>
        </item>
    </channel>
</rss>
XML
# appcast そのものに署名を綴じ込む。
printf '%s' "$AMONHEN_SPARKLE_KEY" | "$sign_update" --ed-key-file - --disable-signing-warning "$out"
echo "appcast: $out ($title)"
