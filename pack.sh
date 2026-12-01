#!/bin/sh
# Собрать архив Связки для передачи: dist/svyazka-<версия>.zip (только файлы из git, без .git, личного и тестов:
# без папки test/ тестовый режим в установленной Связке не включается)
set -e
cd "$(dirname "$0")"
VER=$(sed -n "s/^const VERSION = '\(.*\)';/\1/p" app.js)
OUT="dist/svyazka-$VER.zip"
B="$(mktemp -d)"
trap 'rm -rf "$B"' EXIT
mkdir -p "$B/svyazka" dist
git -c core.quotepath=off ls-files | grep -v -e '^pack.sh$' -e '^.gitignore$' -e '^.github/' -e '^docs/' -e '^test/' -e '^drafts/' -e '^promo/' -e '^tools/' | while IFS= read -r f; do
  mkdir -p "$B/svyazka/$(dirname "$f")"
  cp -p "$f" "$B/svyazka/$f"
done
# готовые программы для macOS (собирает CI: ARCHS="arm64 x86_64" sh cli/build-mac.sh prebuilt/macos)
[ -d prebuilt ] && cp -R prebuilt "$B/svyazka/prebuilt"
chmod +x "$B/svyazka/install.sh" "$B/svyazka/cli/"*.sh "$B/svyazka/cli/svyazka.mjs"
rm -f "$OUT"
(cd "$B" && COPYFILE_DISABLE=1 zip -qrX "$OLDPWD/$OUT" svyazka)
echo "$OUT ($(du -h "$OUT" | cut -f1 | tr -d ' '), $(unzip -l "$OUT" | tail -1 | awk '{print $2}') файлов)"
