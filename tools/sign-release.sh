#!/bin/sh
# Подписать и опубликовать релиз Keyhandoff — на компьютере автора (ключ подписи есть только в его Связке).
#
#   sh tools/sign-release.sh v2.4.1
#   CHECK_ONLY=1 sh tools/sign-release.sh v2.4.0   # только сверить уже выпущенный релиз с тегом (без подписи)
#
# GitHub Actions (release.yml) собирает архив и публикует ЧЕРНОВИК релиза без подписи. Этот скрипт:
#   1) скачивает черновик и проверяет суммы файлов по SHA256SUMS.txt;
#   2) сверяет черновик с тегом в git: каждый файл архива (кроме собранных программ prebuilt/) и установщики
#      побайтно равны файлам тега, ничего лишнего и ничего не пропало, версия совпадает с тегом;
#   3) подписывает SHA256SUMS.txt ключом из Связки через `kh run` — значение ключа не попадает ни в вывод, ни на диск;
#   4) загружает SHA256SUMS.txt.sig, публикует релиз и проверяет подпись уже опубликованного.
# Готовые программы для Mac (prebuilt/) собраны GitHub Actions из того же тега — их байты так не сверить.
set -eu

TAG="${1:-}"
REPO="${KEYHANDOFF_REPO:-rdm9x/keyhandoff}"
ITEM="${KEYHANDOFF_SIGNING_ITEM:-Связка · релизы/Ключ подписи релизов (Ed25519)}"
[ -n "$TAG" ] || { echo "usage: sh tools/sign-release.sh vX.Y.Z"; exit 1; }
cd "$(dirname "$0")/.."
KH="$(command -v kh || echo "$HOME/.local/bin/kh")"
die() { echo "✗ $*" >&2; exit 1; }
ok() { echo "✓ $*"; }

[ -n "${CHECK_ONLY:-}" ] || [ "$(gh release view "$TAG" -R "$REPO" --json isDraft -q .isDraft)" = true ] || die "$TAG — не черновик (или его нет)"
git fetch -q origin "refs/tags/$TAG:refs/tags/$TAG" 2>/dev/null || true
git rev-parse -q --verify "refs/tags/$TAG" >/dev/null || die "нет тега $TAG в git"

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
gh release download "$TAG" -R "$REPO" -D "$W" -p 'SHA256SUMS.txt' -p '*.zip' -p 'install.sh' -p 'install.ps1'
VER="${TAG#v}"
ZIP="svyazka-$VER.zip"
# в SHA256SUMS.txt — ровно архив и два установщика, суммы сходятся
[ "$(awk '{print $2}' "$W/SHA256SUMS.txt" | sort | tr '\n' ' ')" = "$(printf '%s\n' "$ZIP" install.ps1 install.sh | sort | tr '\n' ' ')" ] \
  || die "в SHA256SUMS.txt не те файлы: $(awk '{print $2}' "$W/SHA256SUMS.txt" | tr '\n' ' ')"
(cd "$W" && shasum -a 256 -c SHA256SUMS.txt >/dev/null) || die "суммы файлов черновика не сходятся"
ok "суммы черновика сходятся"

# установщики и архив = файлы тега
for f in install.sh install.ps1; do git show "$TAG:$f" | cmp -s - "$W/$f" || die "$f в черновике отличается от $TAG"; done
mkdir "$W/x" && unzip -q "$W/$ZIP" -d "$W/x"
EXCL='^(pack\.sh|\.gitignore)$|^(\.github|docs|test|drafts|promo|tools)/'
git -c core.quotepath=off ls-tree -r --name-only "$TAG" | grep -Ev "$EXCL" | sort > "$W/want"
(cd "$W/x/svyazka" && find . -type f | sed 's#^\./##' | grep -v '^prebuilt/' | sort) > "$W/have"
cmp -s "$W/want" "$W/have" || { diff "$W/want" "$W/have" | head -20; die "состав архива отличается от $TAG"; }
while IFS= read -r f; do git show "$TAG:$f" | cmp -s - "$W/x/svyazka/$f" || die "$f в архиве отличается от $TAG"; done < "$W/want"
grep -q "^const VERSION = '$VER';" "$W/x/svyazka/app.js" || die "версия в app.js ≠ $VER"
ok "архив и установщики совпадают с тегом $TAG ($(wc -l < "$W/want" | tr -d ' ') файлов; prebuilt/ — сборка GitHub Actions)"
[ -n "${CHECK_ONLY:-}" ] && exit 0

# подпись: ключ приходит из Связки только в окружение команды подписи
"$KH" run "$ITEM" -- node cli/sign-release.mjs "$W/SHA256SUMS.txt"
[ -s "$W/SHA256SUMS.txt.sig" ] || die "подпись не создана"
gh release upload "$TAG" -R "$REPO" "$W/SHA256SUMS.txt.sig"
gh release edit "$TAG" -R "$REPO" --draft=false --latest >/dev/null
ok "релиз опубликован"

# проверка опубликованного: та же подпись, тот же ключ, что в установщиках
mkdir "$W/pub" && gh release download "$TAG" -R "$REPO" -D "$W/pub" -p 'SHA256SUMS.txt' -p 'SHA256SUMS.txt.sig'
node -e 'const c=require("crypto"),f=require("fs");const [s,g,k]=process.argv.slice(1);process.exit(c.verify(null,f.readFileSync(s),f.readFileSync(k,"utf8"),Buffer.from(f.readFileSync(g,"utf8").trim(),"base64"))?0:1)' \
  "$W/pub/SHA256SUMS.txt" "$W/pub/SHA256SUMS.txt.sig" cli/release-key.pub || die "подпись опубликованного релиза не сходится!"
ok "подпись опубликованного релиза проверена: $(gh release view "$TAG" -R "$REPO" --json url -q .url)"
