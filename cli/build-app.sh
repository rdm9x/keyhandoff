#!/bin/sh
# Собрать приложение Связки из исходников и поставить (для разработки; нужны Command Line Tools):
# /Applications/Keyhandoff.app (или ~/Applications, если /Applications закрыт) — см. cli/place-app.sh.
# Обычная установка берёт готовое приложение из релиза — см. install.sh.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
B="$(mktemp -d)"
trap 'rm -rf "$B"' EXIT
sh "$HERE/build-mac.sh" "$B" >/dev/null
APP="$(sh "$HERE/place-app.sh" "$B/Keyhandoff.app")"
echo "Готово: $APP"
