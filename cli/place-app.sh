#!/bin/sh
# Положить приложение Связки на место: sh cli/place-app.sh <собранный Keyhandoff.app>  → печатает итоговый путь.
#
# - /Applications, если туда можно писать без sudo (у администратора Мака обычно можно), иначе ~/Applications:
#   так Связка видна в Finder → «Программы» и в Launchpad.
# - Замена почти мгновенная: новая копия рядом, затем переименование; старая удаляется после.
# - Прежние копии (Связка.app до 2.5, или в другой папке) убираются; вход в систему (LaunchAgent) — на новый путь.
# - LaunchServices и Spotlight узнают о приложении сразу; в поиске — «Связка», «Keyhandoff» и «Svyazka».
#   В Finder на русской системе имя — «Связка», на остальных — «Keyhandoff» (папка всегда Keyhandoff.app).
set -e
SRC="${1:?укажите собранный Keyhandoff.app}"
NAME="Keyhandoff.app"
# SVYAZKA_APPS_DIR — вместо /Applications (проверки: настоящие «Программы» не трогаются)
SYS="${SVYAZKA_APPS_DIR:-/Applications}"
if [ -w "$SYS" ]; then DIR="$SYS"; else DIR="$HOME/Applications"; fi
mkdir -p "$DIR"
APP="$DIR/$NAME"
LS=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

rm -rf "$APP.new" "$APP.old"
cp -R "$SRC" "$APP.new"
xattr -dr com.apple.quarantine "$APP.new" 2>/dev/null || true
[ -d "$APP" ] && mv "$APP" "$APP.old"
mv "$APP.new" "$APP"
rm -rf "$APP.old"
touch "$APP"

# прежние места и имена
for old in "$HOME/Applications/Связка.app" "$SYS/Связка.app" "$HOME/Applications/$NAME" "$SYS/$NAME"; do
  [ "$old" = "$APP" ] && continue
  [ -e "$old" ] || continue
  "$LS" -u "$old" >/dev/null 2>&1 || true
  rm -rf "$old" 2>/dev/null || true
done

# запуск при входе (если был включён) — на новый путь
PL="$HOME/Library/LaunchAgents/local.svyazka.menubar.plist"
if [ -f "$PL" ]; then
  /usr/libexec/PlistBuddy -c "Delete :ProgramArguments" "$PL" >/dev/null 2>&1 || true
  /usr/libexec/PlistBuddy -c "Add :ProgramArguments array" \
    -c "Add :ProgramArguments:0 string /usr/bin/open" -c "Add :ProgramArguments:1 string -g" -c "Add :ProgramArguments:2 string -a" \
    -c "Add :ProgramArguments:3 string $APP" -c "Add :ProgramArguments:4 string --args" -c "Add :ProgramArguments:5 string --background" "$PL" >/dev/null 2>&1 || true
fi

# проверка (SVYAZKA_APPS_DIR): в LaunchServices и Spotlight не регистрировать — иначе тестовая копия могла бы открыться
# вместо настоящей
[ -n "${SVYAZKA_APPS_DIR:-}" ] && { echo "$APP"; exit 0; }
# сразу в LaunchServices и Spotlight; ключевые слова — чтобы находилось и по латинице
"$LS" -f "$APP" >/dev/null 2>&1 || true
KW="$(mktemp)"
printf '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array><string>Связка</string><string>Keyhandoff</string><string>Svyazka</string></array></plist>' > "$KW"
plutil -convert binary1 "$KW" 2>/dev/null && xattr -wx com.apple.metadata:kMDItemKeywords "$(xxd -p "$KW" | tr -d '\n')" "$APP" 2>/dev/null || true
rm -f "$KW"
mdimport "$APP" >/dev/null 2>&1 || true
echo "$APP"
