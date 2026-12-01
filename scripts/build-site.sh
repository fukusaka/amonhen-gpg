#!/bin/sh
# ランディングページ（site/）を <出力先> に作る。ページの {{VERSION}} を、いまの正式版（v* の、pre-release でない
# 最新）の版に置き換え、絵はリポジトリの中のものを写す。版は引数でも渡せる（手元で試すとき。省くと gh で GitHub に
# 聞く）。
#   scripts/build-site.sh <出力先> [<版>]
set -eu

out=${1:?usage: scripts/build-site.sh <out> [<version>]}
root=$(cd "$(dirname "$0")/.." && pwd)

if [ $# -ge 2 ]; then
  version=$2
else
  tag=$(gh release list --repo fukusaka/amonhen-gpg --exclude-drafts --exclude-pre-releases --limit 100 \
    --json tagName --jq '[.[].tagName | select(test("^v[0-9]"))][0] // empty')
  if [ -z "$tag" ]; then
    echo "build-site: no stable release found" >&2
    exit 1
  fi
  version=${tag#v}
fi

rm -rf "$out"
mkdir -p "$out"
cp -R "$root/site/." "$out/"
find "$out" -name '*.html' | while IFS= read -r page; do
  sed -e "s/{{VERSION}}/$version/g" "$page" > "$page.tmp"
  mv "$page.tmp" "$page"
done
if grep -rl '{{' "$out" --include='*.html' >&2; then
  echo "build-site: placeholders left in the pages above" >&2
  exit 1
fi

mkdir -p "$out/images"
cp "$root/docs/images/my-keys.png" "$root/docs/images/my-keys.ja.png" "$root/docs/images/banner.png" "$out/images/"
cp "$root/apps/macos/Icons/AppIcon.png" "$out/images/icon.png"
echo "build-site: app $version -> $out"
