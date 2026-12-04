// Keyhandoff.app («Связка» на русской системе) — окно для Связки на Mac.
// Запускает (или находит) агент svyazka, берёт у него одноразовый адрес интерфейса и показывает его во встроенном WebKit.
// Команду svyazka (~/.local/bin/svyazka — обёртка с путём к Node) ставит установщик; само окно путей не знает,
// поэтому одна и та же сборка подходит всем (её собирает CI для релиза).

import Cocoa
import WebKit

// Проверочная сборка (bundle id …test, sh cli/build-mac.sh с SVYAZKA_BUNDLE_ID=local.svyazka.app.test): без значка в Dock,
// пометка TEST в окне и в строке меню — чтобы её нельзя было спутать с настоящей Связкой. В релиз не попадает.
let testBuild = Bundle.main.bundleIdentifier?.hasSuffix(".test") == true
let showNote = Notification.Name((Bundle.main.bundleIdentifier ?? "local.svyazka.app") + ".show")

// Язык меню — тот же, что у интерфейса: агент отдаёт адрес с ?lang=ru|en; до этого — из настроек Связки или системы
var english: Bool = {
  let cfg = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".svyazka/config.json")
  if let d = try? Data(contentsOf: cfg), let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let l = j["lang"] as? String { return l == "en" }
  return !(Locale.preferredLanguages.first ?? "").hasPrefix("ru")
}()
func L(_ ru: String, _ en: String) -> String { english ? en : ru }

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, WKScriptMessageHandler {
  var window: NSWindow!
  var web: WKWebView!
  var menuBar: MenuBar!
  var nearby: Nearby!   // Mac ↔ Mac рядом: мост Multipeer для агента (nearby.swift)
  // --background: запуск при входе — только значок в строке меню, без окна и без Touch ID
  let background = CommandLine.arguments.contains("--background")

  static let bg = NSColor(name: nil) { a in
    a.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
      ? NSColor(srgbRed: 0.027, green: 0.035, blue: 0.059, alpha: 1)
      : NSColor(srgbRed: 0.91, green: 0.925, blue: 0.96, alpha: 1)
  }

  func applicationDidFinishLaunching(_ n: Notification) {
    // Связка уже запущена (та же сборка из другого места, повторный запуск, вход в систему при открытом окне) —
    // вторая копия не открывается: просит первую показать окно (если это не тихий запуск при входе) и выходит
    let me = ProcessInfo.processInfo.processIdentifier
    if let id = Bundle.main.bundleIdentifier,
       NSRunningApplication.runningApplications(withBundleIdentifier: id).contains(where: { $0.processIdentifier != me && !$0.isTerminated }) {
      if !background { DistributedNotificationCenter.default().postNotificationName(showNote, object: nil, userInfo: nil, deliverImmediately: true) }
      exit(0)
    }
    DistributedNotificationCenter.default().addObserver(forName: showNote, object: nil, queue: .main) { [weak self] _ in self?.showWindow() }
    buildMenu()
    let cfg = WKWebViewConfiguration()
    cfg.websiteDataStore = .default()
    // страница знает, что она в окне Mac: отступ сверху под кнопки окна (фон идёт под заголовок)
    cfg.userContentController.addUserScript(WKUserScript(source: "document.documentElement.classList.add('macwin')", injectionTime: .atDocumentStart, forMainFrameOnly: true))
    // тема выбрана в самой Связке (светлая/тёмная/авто) — окно и подложка страницы следуют ей, а не теме macOS
    cfg.userContentController.add(self, name: "theme")
    web = WKWebView(frame: .zero, configuration: cfg)
    web.navigationDelegate = self
    web.uiDelegate = self
    web.setValue(false, forKey: "drawsBackground")
    web.underPageBackgroundColor = Self.bg // если страница всё же сдвинется у края — под ней цвет приложения, а не чёрный
    web.allowsMagnification = true

    window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 960, height: 620),
                      styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                      backing: .buffered, defer: false)
    window.title = testBuild ? L("Связка (тест)", "Keyhandoff (test)") : "Связка"
    window.titlebarAppearsTransparent = true
    window.titleVisibility = .hidden // название и так в боковой панели
    window.backgroundColor = Self.bg
    window.minSize = NSSize(width: 380, height: 520)
    // веб-страница во всё окно, сверху — прозрачная полоса, за которую окно можно таскать (и двойной клик — развернуть)
    let root = NSView()
    web.translatesAutoresizingMaskIntoConstraints = false
    let drag = DragBar()
    drag.translatesAutoresizingMaskIntoConstraints = false
    root.addSubview(web); root.addSubview(drag)
    NSLayoutConstraint.activate([
      web.leadingAnchor.constraint(equalTo: root.leadingAnchor), web.trailingAnchor.constraint(equalTo: root.trailingAnchor),
      web.topAnchor.constraint(equalTo: root.topAnchor), web.bottomAnchor.constraint(equalTo: root.bottomAnchor),
      drag.leadingAnchor.constraint(equalTo: root.leadingAnchor), drag.trailingAnchor.constraint(equalTo: root.trailingAnchor),
      drag.topAnchor.constraint(equalTo: root.topAnchor), drag.heightAnchor.constraint(equalToConstant: 28),
    ])
    if testBuild {   // плашка TEST в правом верхнем углу окна
      let tag = NSTextField(labelWithString: "TEST")
      tag.font = .systemFont(ofSize: 11, weight: .heavy); tag.textColor = .black
      tag.drawsBackground = true; tag.backgroundColor = NSColor(srgbRed: 1, green: 0.54, blue: 0, alpha: 1)
      tag.translatesAutoresizingMaskIntoConstraints = false
      root.addSubview(tag)
      NSLayoutConstraint.activate([tag.topAnchor.constraint(equalTo: root.topAnchor, constant: 7), tag.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -10)])
    }
    window.contentView = root
    window.center()
    window.setFrameAutosaveName("SvyazkaCompact") // новое имя — чтобы компактный размер применился и у тех, кто уже открывал окно
    window.isReleasedWhenClosed = false
    window.delegate = self
    menuBar = MenuBar(open: { [weak self] in self?.showWindow() }, lock: { [weak self] in self?.lockAll() })
    let home = ProcessInfo.processInfo.environment["SVYAZKA_HOME"].map { URL(fileURLWithPath: $0) }
      ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".svyazka")
    nearby = Nearby(dir: home)
    nearby.windowOpen = { [weak self] in DispatchQueue.main.sync { self?.window?.isVisible ?? false } }
    // значок в строке меню должен быть и после перезагрузки: при первом запуске включаем запуск при входе (выключается в меню)
    if ProcessInfo.processInfo.environment["SVYAZKA_HOME"] == nil, !UserDefaults.standard.bool(forKey: "loginItemSet") { LoginItem.enable(); UserDefaults.standard.set(true, forKey: "loginItemSet") }
    if background { NSApp.setActivationPolicy(.accessory) } else { showWindow() }
  }

  // Окно закрыли — Связка остаётся в строке меню; страница выгружается, чтобы расшифрованные данные не висели в памяти
  func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { false }
  func windowWillClose(_ n: Notification) {
    web.loadHTMLString("", baseURL: nil)
    NSApp.setActivationPolicy(.accessory)
  }
  func applicationShouldHandleReopen(_ s: NSApplication, hasVisibleWindows: Bool) -> Bool { showWindow(); return true }

  func showWindow() {
    if !window.isVisible {
      NSApp.setActivationPolicy(testBuild ? .accessory : .regular)
      loadUI()
    }
    window.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }

  // «Заблокировать» из строки меню: агент закрывается, открытое окно возвращается к экрану входа
  func lockAll() {
    DispatchQueue.global(qos: .userInitiated).async {
      _ = Self.svyazka(["lock"])
      DispatchQueue.main.async { if self.window.isVisible { self.loadUI() } }
    }
  }

  @objc func reloadUI() { loadUI() }
  // адрес окна (http://127.0.0.1:порт): навигация разрешена только внутри него
  var uiOrigin: String? = nil
  static func origin(_ u: URL) -> String? { u.host.map { "\(u.scheme ?? "")://\($0):\(u.port ?? 80)" } }

  func loadUI() {
    DispatchQueue.global(qos: .userInitiated).async {
      let res = Self.svyazka(["ui", "--print"])
      DispatchQueue.main.async {
        if let s = res.out, let u = URL(string: s), u.scheme == "http", u.host == "127.0.0.1", u.port != nil {
          self.uiOrigin = Self.origin(u)
          let en = URLComponents(url: u, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "lang" }?.value == "en"
          if en != english { english = en; self.buildMenu() }
          self.window.title = L("Связка", "Keyhandoff")
          self.web.load(URLRequest(url: u))
        } else {
          let msg = (res.err ?? "").replacingOccurrences(of: "<", with: "&lt;")
          self.web.loadHTMLString("""
            <body style="font:15px -apple-system;padding:48px 32px;color:#888">
            <h2 style="color:#ccc;font-weight:600">\(L("Связка не запустилась", "Keyhandoff didn't start"))</h2>
            <p>\(msg)</p><p>\(L("Проверьте в Терминале", "Check in Terminal")): <code>svyazka status</code>. \(L("Обновить окно — ⌘R.", "Reload the window — ⌘R."))</p></body>
            """, baseURL: nil)
        }
      }
    }
  }

  static func svyazka(_ args: [String]) -> (out: String?, err: String?) {
    let p = Process()
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    p.executableURL = URL(fileURLWithPath: home + "/.local/bin/svyazka")
    p.arguments = args
    var env = ProcessInfo.processInfo.environment
    // запасной путь к node для старой установки ссылкой (#!/usr/bin/env node)
    env["PATH"] = (env["PATH"].map { $0 + ":" } ?? "") + "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin:" + home + "/.svyazka/node/bin"
    p.environment = env
    let out = Pipe(), err = Pipe()
    p.standardOutput = out
    p.standardError = err
    do { try p.run() } catch { return (nil, error.localizedDescription) }
    let o = out.fileHandleForReading.readDataToEndOfFile()
    let e = err.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    let trim = { (d: Data) in String(data: d, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) }
    return (p.terminationStatus == 0 ? trim(o) : nil, trim(e))
  }

  // ссылки наружу — в браузер; скачивание бэкапа — через окно сохранения
  func webView(_ w: WKWebView, decidePolicyFor a: WKNavigationAction, decisionHandler h: @escaping (WKNavigationActionPolicy) -> Void) {
    if a.shouldPerformDownload { return h(.download) }
    guard let u = a.request.url else { return h(.cancel) }
    if u.scheme == "about" || (uiOrigin != nil && Self.origin(u) == uiOrigin) { return h(.allow) }
    // наружу — только обычные ссылки, в браузере; остальное (file:, другие порты, свои схемы) — нет
    if ["http", "https"].contains(u.scheme ?? ""), u.host != "127.0.0.1", u.host != "localhost" { NSWorkspace.shared.open(u) }
    h(.cancel)
  }
  func webView(_ w: WKWebView, decidePolicyFor r: WKNavigationResponse, decisionHandler h: @escaping (WKNavigationResponsePolicy) -> Void) {
    h(r.canShowMIMEType ? .allow : .download)
  }
  func webView(_ w: WKWebView, navigationAction a: WKNavigationAction, didBecome d: WKDownload) { d.delegate = self }
  func webView(_ w: WKWebView, navigationResponse r: WKNavigationResponse, didBecome d: WKDownload) { d.delegate = self }
  func download(_ d: WKDownload, decideDestinationUsing r: URLResponse, suggestedFilename name: String, completionHandler h: @escaping (URL?) -> Void) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = name
    panel.beginSheetModal(for: window) { h($0 == .OK ? panel.url : nil) }
  }

  // target=_blank
  func webView(_ w: WKWebView, createWebViewWith c: WKWebViewConfiguration, for a: WKNavigationAction, windowFeatures f: WKWindowFeatures) -> WKWebView? {
    if let u = a.request.url, ["http", "https"].contains(u.scheme ?? ""), u.host != "127.0.0.1", u.host != "localhost" { NSWorkspace.shared.open(u) }
    return nil
  }
  // <input type=file> — импорт бэкапа
  func webView(_ w: WKWebView, runOpenPanelWith p: WKOpenPanelParameters, initiatedByFrame f: WKFrameInfo, completionHandler h: @escaping ([URL]?) -> Void) {
    let panel = NSOpenPanel()
    panel.allowsMultipleSelection = p.allowsMultipleSelection
    panel.canChooseDirectories = false
    panel.beginSheetModal(for: window) { h($0 == .OK ? panel.urls : nil) }
  }
  // страница сообщает выбранную тему: "light" / "dark" / "auto". Только главный кадр; меняется лишь оформление окна
  func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) {
    guard m.name == "theme", m.frameInfo.isMainFrame, let t = m.body as? String else { return }
    let a: NSAppearance? = t == "light" ? NSAppearance(named: .aqua) : t == "dark" ? NSAppearance(named: .darkAqua) : nil
    window?.appearance = a
  }
  func webViewWebContentProcessDidTerminate(_ w: WKWebView) { loadUI() }

  func buildMenu() {
    let main = NSMenu()
    let appItem = NSMenuItem()
    main.addItem(appItem)
    let appMenu = NSMenu()
    appMenu.addItem(withTitle: L("Обновить", "Reload"), action: #selector(reloadUI), keyEquivalent: "r")
    appMenu.addItem(.separator())
    appMenu.addItem(withTitle: L("Скрыть Связку", "Hide Keyhandoff"), action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
    appMenu.addItem(withTitle: L("Завершить Связку", "Quit Keyhandoff"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    appItem.submenu = appMenu

    let editItem = NSMenuItem()
    main.addItem(editItem)
    let edit = NSMenu(title: L("Правка", "Edit"))
    edit.addItem(withTitle: L("Отменить", "Undo"), action: Selector(("undo:")), keyEquivalent: "z")
    let redo = edit.addItem(withTitle: L("Повторить", "Redo"), action: Selector(("redo:")), keyEquivalent: "z")
    redo.keyEquivalentModifierMask = [.command, .shift]
    edit.addItem(.separator())
    edit.addItem(withTitle: L("Вырезать", "Cut"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
    edit.addItem(withTitle: L("Скопировать", "Copy"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
    edit.addItem(withTitle: L("Вставить", "Paste"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
    edit.addItem(withTitle: L("Выбрать всё", "Select All"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
    editItem.submenu = edit

    let winItem = NSMenuItem()
    main.addItem(winItem)
    let win = NSMenu(title: L("Окно", "Window"))
    win.addItem(withTitle: L("Свернуть", "Minimize"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
    win.addItem(withTitle: L("Закрыть", "Close"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
    winItem.submenu = win
    NSApp.mainMenu = main
  }
}

// Полоса заголовка поверх страницы: таскает окно, двойной клик — как у обычного заголовка
final class DragBar: NSView {
  override var mouseDownCanMoveWindow: Bool { true }
  override func mouseDown(with e: NSEvent) {
    if e.clickCount == 2 { window?.performZoom(nil) } else { window?.performDrag(with: e) }
  }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(testBuild ? .accessory : .regular)
app.run()
