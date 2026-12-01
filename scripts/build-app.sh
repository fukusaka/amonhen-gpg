#!/bin/sh
# Amonhen GPG.app を作る（scripts/compile-app.sh でコンパイルし、scripts/package-app.sh で組み立てて署名・公証する）。
#   scripts/build-app.sh [stable|snapshot]
# 出力: dist/<アプリ名>.app と dist/<アプリ名>-<版>.zip（最後の行に zip の場所）。
set -eu
cd "$(dirname "$0")/.."
case "${1:-stable}" in
stable | snapshot) ;;
*)
    echo "usage: $0 [stable|snapshot]" >&2
    exit 2
    ;;
esac
scripts/compile-app.sh
scripts/package-app.sh "${1:-stable}"
