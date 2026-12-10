// svyazka-touchid — помощник Связки для Touch ID и связки ключей macOS.
//
//   svyazka-touchid "причина"                 подтвердить Touch ID (или паролем входа в Mac)
//   svyazka-touchid --store АККАУНТ           сохранить секрет из stdin в связку ключей
//   svyazka-touchid --load АККАУНТ "причина"  Touch ID → вывести секрет в stdout
//   svyazka-touchid --delete АККАУНТ          удалить секрет
//
// Коды выхода: 0 — успех, 1 — отказ или отмена, 2 — Touch ID недоступен / ошибка системы, 3 — секрета нет.
// Секрет — ключ хранилища (не мастер-пароль). Запись в связке ключей создаёт этот помощник,
// поэтому без вопросов её может прочитать только он; любой другой программе macOS покажет запрос доступа.

import Foundation
import Cocoa
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import Security
import Darwin

let service = "Svyazka"
let args = Array(CommandLine.arguments.dropFirst())

func verify(_ reason: String) -> Int32 {
  let ctx = LAContext()
  ctx.localizedCancelTitle = ProcessInfo.processInfo.environment["SVYAZKA_CANCEL_TITLE"] ?? "Ввести пароль" // язык задаёт svyazka
  var err: NSError?
  guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return 2 }
  let sem = DispatchSemaphore(value: 0)
  var code: Int32 = 2
  ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason.isEmpty ? (ProcessInfo.processInfo.environment["SVYAZKA_DEFAULT_REASON"] ?? "открыть Связку") : reason) { ok, e in
    if ok { code = 0 }
    else if let e = e as? LAError {
      switch e.code {
      case .userCancel, .authenticationFailed, .userFallback, .appCancel: code = 1
      default: code = 2
      }
    }
    sem.signal()
  }
  if sem.wait(timeout: .now() + 120) == .timedOut { return 1 }
  return code
}

func query(_ account: String) -> [String: Any] {
  [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
}

func store(_ account: String) -> Int32 {
  let data = FileHandle.standardInput.readDataToEndOfFile()
  guard !data.isEmpty else { return 2 }
  SecItemDelete(query(account) as CFDictionary)
  var q = query(account)
  q[kSecValueData as String] = data
  q[kSecAttrLabel as String] = "Связка — ключ хранилища"
  q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
  return SecItemAdd(q as CFDictionary, nil) == errSecSuccess ? 0 : 2
}

// Невидимые и меняющие направление текста символы (нулевой ширины, bidi, BOM) — ими можно спрятать или перевернуть
// часть текста в окне. Тире и многоточие (U+2010…U+2027) — обычные знаки, их не трогаем.
func invisible(_ u: Unicode.Scalar) -> Bool {
  let v = u.value
  return (0x200B...0x200F).contains(v) || (0x2028...0x202E).contains(v) || (0x2060...0x206F).contains(v) || (0xFFF9...0xFFFB).contains(v) || v == 0xFEFF
}

// Кто запустил помощника: имя файла родительского процесса (у Связки — node)
func parentName() -> String {
  var buf = [CChar](repeating: 0, count: 4096)
  let n = proc_pidpath(getppid(), &buf, UInt32(buf.count))
  return n > 0 ? URL(fileURLWithPath: String(cString: buf)).lastPathComponent : "?"
}

// Язык слов помощника — как у Связки (svyazka передаёт SVYAZKA_HELPER_LANG), иначе — как у системы.
// Рамка окна («… is trying to …», «Touch ID or enter your password…») — системная, она всегда на языке macOS.
func helperRu() -> Bool {
  switch ProcessInfo.processInfo.environment["SVYAZKA_HELPER_LANG"] {
  case "ru": return true
  case "en": return false
  default: return (Locale.preferredLanguages.first ?? "").hasPrefix("ru")
  }
}

// argv и окружение процесса своего пользователя (sysctl KERN_PROCARGS2)
func procArgs(_ pid: pid_t) -> (args: [String], env: [String])? {
  var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
  var size = 0
  guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
  var buf = [UInt8](repeating: 0, count: size)
  guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0, size > 4 else { return nil }
  let argc = Int(buf.withUnsafeBytes { $0.load(as: Int32.self) })
  var i = 4
  while i < size && buf[i] != 0 { i += 1 } // путь запуска
  while i < size && buf[i] == 0 { i += 1 }
  var strs: [String] = []
  while i < size && strs.count < argc + 2000 {
    var j = i
    while j < size && buf[j] != 0 { j += 1 }
    strs.append(String(decoding: buf[i..<j], as: UTF8.self))
    i = j + 1
  }
  guard argc >= 1, strs.count >= argc else { return nil }
  return (Array(strs[0..<argc]), Array(strs[argc...].prefix { !$0.isEmpty }))
}

// Файлы svyazka.mjs этой установки: ~/.svyazka/app и тот, на который указывает обёртка ~/.local/bin/svyazka (клон git)
func ourScripts() -> Set<String> {
  // домашняя папка — из учётной записи, не из $HOME (его задаёт вызывающий)
  let home = getpwuid(getuid()).map { String(cString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
  let real = { (p: String) in URL(fileURLWithPath: p).resolvingSymlinksInPath().path }
  var s: Set<String> = [real(home + "/.svyazka/app/cli/svyazka.mjs")]
  if let w = try? String(contentsOfFile: home + "/.local/bin/svyazka", encoding: .utf8), w.contains("файл создал установщик") {
    for line in w.split(separator: "\n") where line.hasPrefix("exec ") {
      let parts = line.split(separator: "'", omittingEmptySubsequences: false)
      if parts.count >= 3, parts[1].hasSuffix("/cli/svyazka.mjs") { s.insert(real(String(parts[1]))) }
    }
  }
#if PREVIEW
  if let x = ProcessInfo.processInfo.environment["SVYAZKA_PREVIEW_SCRIPT"] { s.insert(real(x)) } // только проверочная сборка
#endif
  return s
}

// Помощника запустил сам агент Связки: родитель — node, первый аргумент — svyazka.mjs этой установки, без NODE_OPTIONS
// и DYLD_* (через них в node попал бы чужой код). Тогда причину сформировал агент Связки — она показывается как есть.
func calledByOurAgent() -> Bool {
  let ppid = getppid()
  var buf = [CChar](repeating: 0, count: 4096)
  guard proc_pidpath(ppid, &buf, UInt32(buf.count)) > 0, URL(fileURLWithPath: String(cString: buf)).lastPathComponent == "node" else { return false }
  guard let p = procArgs(ppid), p.args.count >= 2 else { return false }
  if p.env.contains(where: { $0.hasPrefix("NODE_OPTIONS=") || $0.hasPrefix("DYLD_") }) { return false }
  return ourScripts().contains(URL(fileURLWithPath: p.args[1]).resolvingSymlinksInPath().path)
}

// Причина в окне Touch ID при выдаче ключа хранилища. Вызвал агент Связки — его короткая причина («открыть Связку»,
// «открыть Связку для Claude Code»). Любая другая программа — слова помощника и имя этой программы, а текст от неё —
// только после них, одной короткой строкой (любая программа может запустить помощника).
func loadReason(_ reason: String) -> String {
  let ru = helperRu()
  let clean = String(reason.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) || invisible($0) ? " " : Character($0) }).prefix(160)
  if calledByOurAgent() {
    let r = clean.trimmingCharacters(in: .whitespaces)
    return r.isEmpty ? (ru ? "открыть Связку" : "open Keyhandoff") : r
  }
  let who = parentName()
  return ru ? "выдать ключ хранилища Связки программе «\(who)». \(clean)" : "give the Keyhandoff vault key to “\(who)”. \(clean)"
}

func load(_ account: String, _ reason: String) -> Int32 {
  var probe = query(account)
  probe[kSecReturnAttributes as String] = true
  guard SecItemCopyMatching(probe as CFDictionary, nil) == errSecSuccess else { return 3 }
  let v = verify(loadReason(reason))
  guard v == 0 else { return v }
  var q = query(account)
  q[kSecReturnData as String] = true
  var out: AnyObject?
  let st = SecItemCopyMatching(q as CFDictionary, &out)
  guard st == errSecSuccess, let data = out as? Data else { return st == errSecItemNotFound ? 3 : 2 }
  FileHandle.standardOutput.write(data)
  return 0
}

// ── Окно запроса перед Touch ID ──
// Системное окно Touch ID показывает одну строку причины мелким жирным текстом («… is trying to <причина>») — в ней
// не разобрать, что просят. Если svyazka передал SVYAZKA_ASK (JSON), сначала показываем своё простое окно: кто просит,
// крупно — название ключа и полка, одной строкой — для чего; полный текст (программы, команда) — под «Подробнее».
// Это окно ничего не решает само. Если есть Touch ID — в окне сразу значок отпечатка (LAAuthenticationView): касание
// датчика и есть разрешение, отдельного системного окна нет. Для каждого запроса — свой LAContext (касание относится
// только к этому запросу, повторное использование выключено). «Разрешить…» — запасной путь: системное окно с паролем Mac
// (нет датчика, крышка закрыта, Touch ID не узнал палец). «Запретить», Esc, закрытие и 2 минуты без ответа — отказ. Весь текст — от вызывающего (может быть от агента): управляющие символы и bidi вычищаются, длина режется.
struct Ask: Decodable {
  let head: String; let title: String
  let sub: String?; let line: String?; let details: String?
  let allow: String?; let deny: String?; let more: String?; let touch: String?
  let open: Bool?
}

func clean(_ s: String?, _ max: Int, lines: Bool = false) -> String {
  let bad = CharacterSet.controlCharacters.union(.illegalCharacters)
  let v = (s ?? "").unicodeScalars.map { u -> String in
    if lines && u == "\n" { return "\n" }
    if bad.contains(u) || invisible(u) { return " " }
    return String(u)
  }.joined()
  return v.count > max ? String(v.prefix(max - 1)) + "…" : v
}

// чем закончилось окно запроса
enum AskResult { case touched, allow, deny }
let touchedCode = NSApplication.ModalResponse(rawValue: 7701)   // Touch ID в самом окне — пройден

final class AskTarget: NSObject {
  var details: NSScrollView!
  var more: NSButton!
  @objc func allow() { NSApp.stopModal(withCode: .OK) }
  @objc func deny() { NSApp.stopModal(withCode: .cancel) }
  @objc func toggle() {
    details.isHidden = more.state == .off
    details.window.map { w in w.setContentSize(w.contentView!.fittingSize) }
  }
}

func label(_ text: String, _ font: NSFont, _ color: NSColor = .labelColor, lines: Int = 1) -> NSTextField {
  let l = NSTextField(wrappingLabelWithString: text)
  l.font = font; l.textColor = color
  l.maximumNumberOfLines = lines
  l.lineBreakMode = lines == 1 ? .byTruncatingTail : .byWordWrapping
  l.cell?.truncatesLastVisibleLine = true
  l.isSelectable = false
  l.preferredMaxLayoutWidth = 352
  return l
}

func appIcon() -> NSImage {
  let fm = FileManager.default, home = fm.homeDirectoryForCurrentUser.path
  for p in ["/Applications/Keyhandoff.app", home + "/Applications/Keyhandoff.app", "/Applications/Связка.app"] where fm.fileExists(atPath: p) {
    return NSWorkspace.shared.icon(forFile: p)
  }
  return NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil) ?? NSImage()
}

func askPanel(_ a: Ask, reason: String) -> AskResult {
  let app = NSApplication.shared
  app.setActivationPolicy(.accessory)
  app.finishLaunching()
  let W: CGFloat = 352
  let target = AskTarget()

  let icon = NSImageView(image: appIcon())
  icon.translatesAutoresizingMaskIntoConstraints = false
  icon.widthAnchor.constraint(equalToConstant: 40).isActive = true
  icon.heightAnchor.constraint(equalToConstant: 40).isActive = true
  let head = label(clean(a.head, 120), .systemFont(ofSize: 13, weight: .medium), .secondaryLabelColor, lines: 2)
  let top = NSStackView(views: [icon, head])
  top.orientation = .horizontal; top.alignment = .centerY; top.spacing = 10

  var views: [NSView] = [top]
  let title = label(clean(a.title, 300), .systemFont(ofSize: 17, weight: .semibold), lines: 3)
  views.append(title)
  let sub = clean(a.sub, 160)
  if !sub.isEmpty { views.append(label(sub, .systemFont(ofSize: 13), .secondaryLabelColor, lines: 2)) }
  let line = clean(a.line, 200)
  if !line.isEmpty { views.append(label(line, .monospacedSystemFont(ofSize: 11.5, weight: .regular), .secondaryLabelColor)) }

  let det = clean(a.details, 1500, lines: true)
  if !det.isEmpty {
    let more = NSButton(title: "", target: target, action: #selector(AskTarget.toggle))
    more.bezelStyle = .disclosure
    more.setButtonType(.pushOnPushOff)
    let moreLabel = label(clean(a.more, 40).isEmpty ? "Подробнее" : clean(a.more, 40), .systemFont(ofSize: 12), .secondaryLabelColor)
    let moreRow = NSStackView(views: [more, moreLabel])
    moreRow.orientation = .horizontal; moreRow.spacing = 4
    let click = NSClickGestureRecognizer(target: more, action: #selector(NSButton.performClick(_:)))
    moreLabel.addGestureRecognizer(click)
    views.append(moreRow)

    let tv = NSTextView()
    tv.string = det
    tv.isEditable = false; tv.isSelectable = true
    tv.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    tv.textColor = .secondaryLabelColor
    tv.drawsBackground = false
    tv.textContainerInset = NSSize(width: 4, height: 6)
    tv.isVerticallyResizable = true
    tv.textContainer?.widthTracksTextView = true
    let sv = NSScrollView()
    sv.documentView = tv
    sv.hasVerticalScroller = true
    sv.borderType = .lineBorder
    sv.drawsBackground = false
    sv.translatesAutoresizingMaskIntoConstraints = false
    sv.widthAnchor.constraint(equalToConstant: W).isActive = true
    sv.heightAnchor.constraint(equalToConstant: 110).isActive = true
    tv.frame = NSRect(x: 0, y: 0, width: W - 4, height: 110)
    tv.autoresizingMask = [.width]
    target.details = sv; target.more = more
    sv.isHidden = a.open != true
    more.state = a.open == true ? .on : .off
    views.append(sv)
  }

  let deny = NSButton(title: clean(a.deny, 30).isEmpty ? "Запретить" : clean(a.deny, 30), target: target, action: #selector(AskTarget.deny))
  deny.keyEquivalent = "\u{1b}"
  let allow = NSButton(title: clean(a.allow, 30).isEmpty ? "Разрешить" : clean(a.allow, 30), target: target, action: #selector(AskTarget.allow))
  allow.keyEquivalent = "\r"
  for b in [deny, allow] { b.controlSize = .large; b.translatesAutoresizingMaskIntoConstraints = false; b.widthAnchor.constraint(greaterThanOrEqualToConstant: 110).isActive = true }
  let spacer = NSView()
  let buttons = NSStackView(views: [spacer, deny, allow])
  buttons.orientation = .horizontal; buttons.spacing = 8
  buttons.translatesAutoresizingMaskIntoConstraints = false
  buttons.widthAnchor.constraint(equalToConstant: W).isActive = true

  // Touch ID прямо в окне: свой контекст на этот запрос, без повторного использования прошлого касания.
  // SVYAZKA_NO_EMBED=1 — без него (проверка запасного пути)
  var ctx: LAContext? = LAContext()
  ctx?.touchIDAuthenticationAllowableReuseDuration = 0
  var probe: NSError?
  if ProcessInfo.processInfo.environment["SVYAZKA_NO_EMBED"] == "1" || ctx?.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &probe) != true { ctx = nil }
  if let ctx {
    let finger = LAAuthenticationView(context: ctx, controlSize: .regular)
    finger.translatesAutoresizingMaskIntoConstraints = false
    finger.widthAnchor.constraint(equalToConstant: 30).isActive = true
    finger.heightAnchor.constraint(equalToConstant: 30).isActive = true
    let hint = label(clean(a.touch, 60).isEmpty ? "Приложите палец, чтобы разрешить" : clean(a.touch, 60), .systemFont(ofSize: 13, weight: .medium), .labelColor)
    let row = NSStackView(views: [finger, hint])
    row.orientation = .horizontal; row.alignment = .centerY; row.spacing = 10
    views.append(row)
  }
  views.append(buttons)

  let stack = NSStackView(views: views)
  stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 8
  stack.setCustomSpacing(14, after: top)
  stack.setCustomSpacing(16, after: views[views.count - 2])
  stack.edgeInsets = NSEdgeInsets(top: 30, left: 24, bottom: 20, right: 24)
  for v in views where v is NSTextField { v.translatesAutoresizingMaskIntoConstraints = false; v.widthAnchor.constraint(equalToConstant: W).isActive = true }
  head.widthAnchor.constraint(equalToConstant: W - 50).isActive = true

  let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: W + 48, height: 200), styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
  panel.titlebarAppearsTransparent = true
  panel.titleVisibility = .hidden
  panel.isMovableByWindowBackground = true
  panel.level = .modalPanel
  panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
  panel.standardWindowButton(.miniaturizeButton)?.isHidden = true
  panel.standardWindowButton(.zoomButton)?.isHidden = true
  panel.contentView = stack
  panel.setContentSize(stack.fittingSize)
  panel.center()
  NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: panel, queue: nil) { _ in app.stopModal(withCode: .cancel) }
  app.activate(ignoringOtherApps: true)
  panel.makeKeyAndOrderFront(nil)
  panel.makeFirstResponder(allow)
  // без ответа 2 минуты — отказ
  let timer = Timer(timeInterval: 120, repeats: false) { _ in app.stopModal(withCode: .cancel) }
  RunLoop.main.add(timer, forMode: .modalPanel)
  // окно уже на экране (кто, ключ, полка видны до касания) — сразу ждём палец. Успех — только настоящая биометрия
  // этого контекста; ошибка (не узнал, заблокирован) — окно остаётся, дальше кнопкой «Разрешить…» через пароль Mac
  if let ctx {
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason.isEmpty ? "Связка" : reason) { ok, _ in
      guard ok else { return }
      RunLoop.main.perform(inModes: [.modalPanel, .default]) { if panel.isVisible { app.stopModal(withCode: touchedCode) } }
      CFRunLoopWakeUp(CFRunLoopGetMain())
    }
  }
  let r = app.runModal(for: panel)
  timer.invalidate()
  ctx?.invalidate()   // ответили кнопкой / закрыли / время вышло — касание больше не принимается
  panel.orderOut(nil)
  return r == touchedCode ? .touched : r == .OK ? .allow : .deny
}

func confirm(_ reason: String) -> Int32 {
  if let j = ProcessInfo.processInfo.environment["SVYAZKA_ASK"], let d = j.data(using: .utf8), let a = try? JSONDecoder().decode(Ask.self, from: d) {
    switch askPanel(a, reason: reason) {
    case .touched: return 0          // палец приложен в окне запроса
    case .deny: return 1
    case .allow: break               // запасной путь: системное окно (Touch ID или пароль Mac)
    }
  }
  return verify(reason)
}

switch args.first {
case "--store": exit(args.count > 1 ? store(args[1]) : 2)
case "--load": exit(args.count > 1 ? load(args[1], args.count > 2 ? args[2] : "") : 2)
#if PREVIEW
// только в проверочной сборке (swiftc -D PREVIEW): напечатать причину окна выдачи ключа, без Touch ID
case "--preview": print(loadReason(args.count > 1 ? args[1] : "")); exit(0)
#endif
case "--delete": exit(args.count > 1 ? (SecItemDelete(query(args[1]) as CFDictionary) == errSecSuccess ? 0 : 3) : 2)
default: exit(confirm(args.joined(separator: " ")))
}
