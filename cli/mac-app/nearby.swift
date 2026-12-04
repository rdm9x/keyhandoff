// Связка рядом без общей сети: Mac ↔ Mac через Multipeer Connectivity (Bluetooth или прямой Wi-Fi между Маками, AWDL).
// Приложение — только мост: агент Связки говорит со «соседями» тем же протоколом, что и в локальной сети (UDP-сообщения
// + TCP), а мост переносит эти байты через Multipeer. Что именно передаётся, мост не понимает и не хранит: связывание
// и обмен шифрует сам агент (cli/pair.mjs), Multipeer шифрует ещё раз (.required).
//
//   агент → UDP 127.0.0.1:47824 (мост) → Multipeer → мост на другом Маке → UDP 127.0.0.1:47823 (его агент)
//   TCP агента к соседу → локальный порт моста (127.0.0.1:N) → Multipeer → мост там → TCP к его агенту
//
// Рекламируется Связка только пока это нужно: есть связанные устройства (~/.svyazka/device.json) или открыто окно.
// В имени для Multipeer — случайный id, не имя компьютера.

import Foundation
import MultipeerConnectivity
import Network

final class Nearby: NSObject, MCSessionDelegate, MCNearbyServiceAdvertiserDelegate, MCNearbyServiceBrowserDelegate {
  static let service = "svyazka-sync"
  // порты можно задать для проверки двух мостов на одном Маке (как у агента: SVYAZKA_NEAR_PORT, SVYAZKA_BRIDGE_PORT)
  static let env = ProcessInfo.processInfo.environment
  // по отдельности и с явным типом: «static let a = … ?? 47823, b = … ?? 47824» в Swift давал обоим 47823 —
  // мост садился на порт агента и пересылал сам себе (шторм кадров, обрывы)
  static let agentPort: UInt16 = UInt16(env["SVYAZKA_NEAR_PORT"] ?? "") ?? 47823
  static let bridgePort: UInt16 = UInt16(env["SVYAZKA_BRIDGE_PORT"] ?? "") ?? 47824
  // имя в эфире — случайное, но постоянное для этой установки: после перезапуска сосед не видит «нового» пира рядом
  // со старым (дубли сессий обрывали связь)
  private let me: MCPeerID = {
    let k = "svyazka.nearby.peer"
    if let d = UserDefaults.standard.data(forKey: k), let p = try? NSKeyedUnarchiver.unarchivedObject(ofClass: MCPeerID.self, from: d) { return p }
    let p = MCPeerID(displayName: String(UUID().uuidString.prefix(12)))
    if let d = try? NSKeyedArchiver.archivedData(withRootObject: p, requiringSecureCoding: true) { UserDefaults.standard.set(d, forKey: k) }
    return p
  }()
  private var nearbyPeers: Set<MCPeerID> = []   // найденные браузером — чтобы пригласить снова после обрыва
  private lazy var session: MCSession = { let s = MCSession(peer: me, securityIdentity: nil, encryptionPreference: .required); s.delegate = self; return s }()
  private var advertiser: MCNearbyServiceAdvertiser?
  private var browser: MCNearbyServiceBrowser?
  private let q = DispatchQueue(label: "svyazka.nearby")
  private var udp: NWConnection?            // в агент: 127.0.0.1:47823 от порта моста
  private var udpIn: NWListener?            // от агента: 127.0.0.1:47824
  private var relays: [String: NWListener] = [:]   // «пир:порт его агента» → локальный порт для нашего агента
  private var conns: [String: NWConnection] = [:]  // id соединения → TCP (наш агент или агент того Мака)
  private let dir: URL
  var windowOpen: () -> Bool = { false }

  // журнал состояния моста (~/.svyazka/nearby.log): найден / подключён / сколько кадров — без содержимого
  private var counts: [String: Int] = [:]
  private func log(_ s: String) {
    let line = ISO8601DateFormatter().string(from: Date()) + " " + s + "\n"
    let url = dir.appendingPathComponent("nearby.log")
    if let h = try? FileHandle(forWritingTo: url) { h.seekToEndOfFile(); h.write(line.data(using: .utf8)!); try? h.close() }
    else { try? line.data(using: .utf8)!.write(to: url) }
  }
  private func count(_ k: String) { counts[k, default: 0] += 1 }

  init(dir: URL) {
    self.dir = dir
    super.init()
    Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in self?.q.async {
      guard let self, !self.counts.isEmpty else { return }
      self.log("кадры: " + self.counts.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " ") + " · пиров: \(self.session.connectedPeers.count)")
      self.counts = [:]
    } }
    Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.q.async { self?.tick() } }
    q.async { self.tick() }
  }

  // включать, только когда есть связанные устройства или открыто окно Связки
  private func wanted() -> Bool {
    if Self.env["SVYAZKA_NEARBY_ALWAYS"] == "1" || windowOpen() { return true }
    guard let d = try? Data(contentsOf: dir.appendingPathComponent("device.json")),
          let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let peers = j["peers"] as? [Any] else { return false }
    return !peers.isEmpty
  }
  private func tick() {
    let on = wanted()
    if on && advertiser == nil { start() } else if !on && advertiser != nil && session.connectedPeers.isEmpty { stop() }
  }
  private func start() {
    log("старт: id \(me.displayName), агент :\(Self.agentPort), мост :\(Self.bridgePort)")
    let a = MCNearbyServiceAdvertiser(peer: me, discoveryInfo: nil, serviceType: Self.service)
    a.delegate = self; a.startAdvertisingPeer(); advertiser = a
    let b = MCNearbyServiceBrowser(peer: me, serviceType: Self.service)
    b.delegate = self; b.startBrowsingForPeers(); browser = b
    // сообщения агента → всем соседям
    if let l = try? NWListener(using: .udp, on: NWEndpoint.Port(rawValue: Self.bridgePort)!) {
      l.newConnectionHandler = { [weak self] c in
        guard let self else { return }
        c.start(queue: self.q)
        // поток «мост ↔ агент» — один на обе стороны: через него же и пишем в агента
        if self.udp == nil { self.udp = c }
        self.receiveUDP(c)
      }
      l.stateUpdateHandler = { [weak self] st in self?.log("мост UDP: \(st)") }
      l.start(queue: q); udpIn = l
    }
  }
  private func stop() {
    log("стоп")
    advertiser?.stopAdvertisingPeer(); advertiser = nil
    browser?.stopBrowsingForPeers(); browser = nil
    udpIn?.cancel(); udpIn = nil
    session.disconnect()
  }

  private func receiveUDP(_ c: NWConnection) {
    c.receiveMessage { [weak self] data, _, _, err in
      guard let self else { return }
      if let data, !data.isEmpty { self.count("агент→пиры"); self.broadcast(["t": "udp", "d": data.base64EncodedString()]) }
      if err == nil { self.receiveUDP(c) }
    }
  }
  // В агента — тем же потоком 127.0.0.1:мост ↔ 127.0.0.1:агент, через который агент пишет мосту: второй сокет к тому
  // же адресу macOS не отправляет (или он перехватывает ответы агента). Агент ещё ничего не присылал — открываем поток
  // сами с порта моста и слушаем его: ответы агента приходят сюда же.
  private func toAgent(_ data: Data) {
    if udp == nil {
      let p = NWParameters.udp
      p.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: Self.bridgePort)!)
      p.allowLocalEndpointReuse = true
      let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: Self.agentPort)!, using: p)
      c.start(queue: q); udp = c
      receiveUDP(c)
    }
    count("пиры→агент")
    udp?.send(content: data, completion: .contentProcessed { _ in })
  }

  // ── кадры между мостами: JSON { t: udp | open | data | close, … } ──
  private func send(_ obj: [String: Any], to peers: [MCPeerID]) {
    guard !peers.isEmpty, let d = try? JSONSerialization.data(withJSONObject: obj) else { return }
    try? session.send(d, toPeers: peers, with: .reliable)
  }
  private func broadcast(_ obj: [String: Any]) { send(obj, to: session.connectedPeers) }

  func session(_ s: MCSession, didReceive data: Data, fromPeer peer: MCPeerID) {
    q.async { self.frame(data, from: peer) }
  }
  private func frame(_ data: Data, from peer: MCPeerID) {
    guard let m = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let t = m["t"] as? String else { return }
    count("кадр " + t)
    switch t {
    case "udp":
      // сообщение агента того Мака: его TCP-порт подменяем на наш локальный порт моста к нему
      guard let b = m["d"] as? String, let raw = Data(base64Encoded: b), var j = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
            let port = j["port"] as? Int else { return }
      relay(peer: peer, port: port) { local in
        j["port"] = Int(local)
        if let out = try? JSONSerialization.data(withJSONObject: j) { self.toAgent(out) }
      }
    case "open":
      // наш агент — сервер для того Мака: подключиться к нему и гнать байты
      guard let id = m["c"] as? String, let port = m["port"] as? Int, let p = NWEndpoint.Port(rawValue: UInt16(port)) else { return }
      let c = NWConnection(host: "127.0.0.1", port: p, using: .tcp)
      conns[id] = c
      pump(c, id: id, peer: peer)
      c.start(queue: q)
    case "data":
      guard let id = m["c"] as? String, let b = m["d"] as? String, let d = Data(base64Encoded: b) else { return }
      conns[id]?.send(content: d, completion: .contentProcessed { _ in })
    case "close":
      if let id = m["c"] as? String { conns[id]?.cancel(); conns[id] = nil }
    default: break
    }
  }

  // локальный TCP-порт, через который наш агент подключается к агенту на том Маке
  private func relay(peer: MCPeerID, port: Int, ready: @escaping (UInt16) -> Void) {
    let key = "\(peer.displayName):\(port)"
    if let l = relays[key], let p = l.port { return ready(p.rawValue) }
    let params = NWParameters.tcp
    params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
    guard let l = try? NWListener(using: params) else { return }
    l.newConnectionHandler = { [weak self] c in
      guard let self else { return }
      let id = UUID().uuidString
      self.conns[id] = c
      self.send(["t": "open", "c": id, "port": port], to: [peer])
      self.pump(c, id: id, peer: peer)
      c.start(queue: self.q)
    }
    l.stateUpdateHandler = { st in if case .ready = st, let p = l.port { ready(p.rawValue) } }
    relays[key] = l
    l.start(queue: q)
  }
  // байты TCP → кадры «data» (кусками по 48 КБ)
  private func pump(_ c: NWConnection, id: String, peer: MCPeerID) {
    c.receive(minimumIncompleteLength: 1, maximumLength: 48 * 1024) { [weak self] data, _, done, err in
      guard let self else { return }
      if let data, !data.isEmpty { self.send(["t": "data", "c": id, "d": data.base64EncodedString()], to: [peer]) }
      if done || err != nil { self.send(["t": "close", "c": id], to: [peer]); c.cancel(); self.conns[id] = nil; return }
      self.pump(c, id: id, peer: peer)
    }
  }

  // ── Multipeer: находим «svyazka-sync» рядом; приглашает тот, чей id меньше; принимаем всех — проверяет агент ──
  func browser(_ b: MCNearbyServiceBrowser, foundPeer peer: MCPeerID, withDiscoveryInfo info: [String: String]?) {
    let invite = me.displayName < peer.displayName
    q.async { self.nearbyPeers.insert(peer); self.log("найден пир \(peer.displayName)" + (invite ? " — приглашаю" : " — жду приглашения")) }
    if invite && !session.connectedPeers.contains(peer) { b.invitePeer(peer, to: session, withContext: nil, timeout: 30) }
  }
  func browser(_ b: MCNearbyServiceBrowser, lostPeer peer: MCPeerID) { q.async { self.nearbyPeers.remove(peer); self.log("пир пропал \(peer.displayName)") } }
  func browser(_ b: MCNearbyServiceBrowser, didNotStartBrowsingForPeers e: Error) { q.async { self.log("поиск не запустился: \(e.localizedDescription)") } }
  func advertiser(_ a: MCNearbyServiceAdvertiser, didNotStartAdvertisingPeer e: Error) { q.async { self.log("реклама не запустилась: \(e.localizedDescription)") } }
  func advertiser(_ a: MCNearbyServiceAdvertiser, didReceiveInvitationFromPeer peer: MCPeerID, withContext c: Data?, invitationHandler h: @escaping (Bool, MCSession?) -> Void) {
    // уже связаны с этим пиром — второе приглашение (после перезапуска у соседа) не принимаем: две сессии рвут друг друга
    let dup = session.connectedPeers.contains(peer)
    q.async { self.log("приглашение от \(peer.displayName) — " + (dup ? "уже подключён, отклоняю" : "принимаю")) }
    h(!dup, dup ? nil : session)
  }
  func session(_ s: MCSession, peer: MCPeerID, didChange state: MCSessionState) {
    q.async { self.log("пир \(peer.displayName): " + (state == .connected ? "подключён" : state == .connecting ? "подключается" : "отключён")) }
    // сосед появился: запустить агента (если не запущен) — он объявит себя, и обмен пойдёт как в локальной сети
    if state == .connected { DispatchQueue.main.async { _ = AppDelegate.svyazka(["status", "--json"]) } }
    if state == .notConnected {
      q.async {
        self.relays = self.relays.filter { k, l in if k.hasPrefix(peer.displayName + ":") { l.cancel(); return false }; return true }
        // обрыв: если сосед всё ещё рядом — пригласить снова через 3 с (приглашает тот же, у кого id меньше)
        if self.me.displayName < peer.displayName, self.nearbyPeers.contains(peer) {
          self.q.asyncAfter(deadline: .now() + 3) {
            guard self.browser != nil, !self.session.connectedPeers.contains(peer) else { return }
            self.log("приглашаю снова \(peer.displayName)")
            self.browser?.invitePeer(peer, to: self.session, withContext: nil, timeout: 30)
          }
        }
      }
    }
  }
  func session(_ s: MCSession, didReceive stream: InputStream, withName n: String, fromPeer p: MCPeerID) {}
  func session(_ s: MCSession, didStartReceivingResourceWithName n: String, fromPeer p: MCPeerID, with progress: Progress) {}
  func session(_ s: MCSession, didFinishReceivingResourceWithName n: String, fromPeer p: MCPeerID, at url: URL?, withError e: Error?) {}
}
