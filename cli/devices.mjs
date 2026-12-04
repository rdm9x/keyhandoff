// Синхронизация «рядом»: связанные устройства сами обмениваются хранилищем, когда они в одной сети (Mac↔Mac — ещё и
// по Bluetooth/AWDL через приложение, см. cli/mac-app). Связывает только человек — в окне приложения, с кодом и Touch ID
// на обоих; агенты этого не умеют (нет команды). По сети идёт только зашифрованный файл хранилища внутри зашифрованного
// канала; ключ хранилища — один раз, при связывании, и только после Touch ID на отдающем.
//
// ~/.svyazka/device.json (0600): id, имя, постоянный ключ X25519 этого устройства и открытые ключи связанных — чтобы
// обмен шёл и при закрытом хранилище: принятый файл ждёт в ~/.svyazka/incoming/ и сливается при следующем открытии.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { newKeyPair, b64, lineChannel, pairInitiator, pairResponder, syncInitiator, syncResponder } from './pair.mjs';
import { startNearby } from './nearby.mjs';

const readJSON = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; } };
const writeJSON = (p, v) => { const tmp = p + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(v, null, 1), { mode: 0o600 }); fs.renameSync(tmp, p); };
const short = (text) => crypto.createHash('sha256').update(String(text || '')).digest('hex').slice(0, 16);
const need = (m, t) => { if (!m || m.t !== t) throw new Error(`expected ${t}`); return m; };

// ctx — из агента: dir, name, uid(), t(), audit(), confirm(text), unlocked(), vaultText(), items(),
// merge(text) → stats, adopt(text, rawB64) → новый текст файла, devices() / setDevices(list), loopback (проверки)
export function deviceSync(ctx) {
  const DEV = path.join(ctx.dir, 'device.json'), IN = path.join(ctx.dir, 'incoming'), STATE = path.join(ctx.dir, 'state.json');
  let me = readJSON(DEV);
  if (!me?.id || !me.priv) {
    const k = newKeyPair();
    me = { id: ctx.uid(), name: ctx.name, pub: b64(k.pub), priv: b64(k.priv), peers: [] };
    writeJSON(DEV, me);
  }
  const ident = () => ({ id: me.id, name: me.name, pub: Buffer.from(me.pub, 'base64'), priv: Buffer.from(me.priv, 'base64') });
  const known = (id) => me.peers.find((p) => p.id === id)?.pub || null;
  const peers = new Map(); // id → { addr, port, h }
  const last = (readJSON(STATE) || {}).sync || {}; // id → { name, at, mine, theirs, note }
  let near = null, beaconTimer = null, uiSeen = 0, pairing = null, busy = new Set();

  const dbg = (...a) => { if (ctx.debug) fs.appendFileSync(path.join(ctx.dir, 'near.log'), new Date().toISOString().slice(11, 23) + ' ' + a.join(' ') + '\n'); };
  const saveState = () => { const s = readJSON(STATE) || {}; s.sync = last; writeJSON(STATE, s); };
  // список связанных — из хранилища (когда открыто) в device.json, чтобы обмен шёл и при закрытом
  const refreshPeers = () => {
    if (!ctx.unlocked()) return;
    const list = ctx.devices().filter((d) => d.id !== me.id).map((d) => ({ id: d.id, name: d.name, pub: d.pub }));
    if (JSON.stringify(list) !== JSON.stringify(me.peers)) { me.peers = list; writeJSON(DEV, me); }
  };

  async function ensureNear() {
    if (near) return near;
    near = await startNearby({ id: me.id, onMessage, onConnection, loopback: ctx.loopback || null, host: ctx.loopback ? '127.0.0.1' : '0.0.0.0' });
    beaconTimer = setInterval(beacon, ctx.beaconMs || 15000);
    beaconTimer.unref?.();
    beacon();
    return near;
  }
  function beacon() {
    refreshPeers();
    if (!near) return;
    // связанных нет, окно Связки закрыто минуту — перестать слушать сеть
    if (!me.peers.length && !pairing && Date.now() - uiSeen > 60000) { clearInterval(beaconTimer); near.stop(); near = null; return; }
    if (me.peers.length) near.say({ kind: 'beacon', h: short(ctx.vaultText()) });
    if (pairing?.stage === 'seek') near.say({ kind: 'seek' });
  }

  function onMessage(m, addr, rport) {
    dbg('msg', m.kind, m.id, 'known=' + !!known(m.id));
    if (m.kind === 'beacon' && known(m.id)) {
      peers.set(m.id, { addr, port: m.port, h: m.h });
      const l = last[m.id] || {};
      // начинает обмен одно из двух (с меньшим id) — иначе оба ждали бы друг друга; второе отвечает
      if (me.id < m.id && (l.theirs !== m.h || l.mine !== short(ctx.vaultText()))) syncWith(m.id).catch((e) => dbg('sync fail', e.message));
    }
    // поиск при связывании: отвечаем, только пока у человека открыто окно Связки и хранилище открыто
    if (m.kind === 'seek' && ctx.unlocked() && Date.now() - uiSeen < 8000 && !pairing?.peer) near.reply({ kind: 'here', name: me.name }, addr, rport);
    if (m.kind === 'here' && pairing?.stage === 'seek') pairing.found.set(m.id, { id: m.id, name: String(m.name || '?').slice(0, 80), addr, port: m.port });
  }

  async function onConnection(sock) {
    const ch = lineChannel(sock);
    try {
      const first = await ch.recv();
      if (first.t === 'sync-hello') {
        const s = await syncResponder(ch, ident(), known, first);
        await exchange(s.ch, s.peer.id);
      } else if (first.t === 'pair-hello') {
        if (!ctx.unlocked() || Date.now() - uiSeen > 8000 || pairing?.peer) return ch.close();
        pairing = { role: 'in', stage: 'connecting', found: new Map() };
        await runPairing(() => pairResponder(ch, ident(), confirmFn(), first), false);
      } else ch.close();
    } catch (e) { dbg('conn fail', e.message); if (pairing?.role === 'in' && !pairing.done) fail(e); ch.close(); }
  }

  // обмен файлами хранилища со связанным устройством (оба уже доказали ключи)
  async function exchange(sc, id) {
    try {
      const mine = ctx.vaultText();
      sc.send({ t: 'vault', text: mine });
      const theirs = need(await sc.recv(), 'vault');
      sc.close();
      const p = me.peers.find((x) => x.id === id);
      let note = '';
      if (ctx.unlocked()) {
        const st = await ctx.merge(theirs.text);
        const n = st.added + st.updated + st.removed;
        if (n) ctx.audit(t('{0} (рядом)', p?.name || '?'), 'sync', '', t('новых {0}, обновлено {1}, удалено {2}', st.added, st.updated, st.removed));
        note = n ? t('+{0} ~{1} −{2}', st.added, st.updated, st.removed) : '';
      } else {
        fs.mkdirSync(IN, { recursive: true, mode: 0o700 });
        writeJSON(path.join(IN, id + '.json'), { text: theirs.text, at: Date.now() });
        note = t('ждёт открытия Связки');
      }
      last[id] = { name: p?.name || '?', at: Date.now(), mine: short(ctx.vaultText()), theirs: short(theirs.text), note };
      saveState();
    } catch (e) { dbg('exchange fail', e.message); throw e; }
  }
  async function syncWith(id) {
    const p = peers.get(id);
    if (!p || busy.has(id)) return;
    busy.add(id);
    try {
      const sock = await near.connect(p.addr, p.port);
      const ch = lineChannel(sock, { timeout: 30000 });
      try { const s = await syncInitiator(ch, ident(), known); await exchange(s.ch, id); } catch (e) { ch.close(); throw e; }
    } finally { busy.delete(id); }
  }

  /* ── связывание: шаги для окна приложения ── */
  const t = (...a) => ctx.t(...a);
  const fail = (e) => { if (pairing) { pairing.stage = 'error'; pairing.error = String(e?.message || e); pairing.done = true; } };
  // код показан — ждём «Код совпадает» в окне, затем Touch ID; ответ уходит другой стороне
  const confirmFn = () => (code, peer) => new Promise((res) => {
    Object.assign(pairing, { stage: 'code', code, peer, answer: res });
  });
  async function runPairing(run, initiator) {
    try {
      const r = await run();
      pairing.stage = 'handoff';
      const sc = r.ch, peer = r.peer;
      // чей мастер-пароль остаётся: у кого пусто — тот принимает; оба с ключами — решает человек у инициатора
      sc.send({ t: 'info', items: ctx.items(), salt: JSON.parse(ctx.vaultText() || '{}').salt || null });
      const info = need(await sc.recv(), 'info');
      const mySalt = JSON.parse(ctx.vaultText() || '{}').salt || null;
      let keeperIsMe;
      if (initiator) {
        if (mySalt && mySalt === info.salt) keeperIsMe = true;
        else if (!ctx.items()) keeperIsMe = false;
        else if (!info.items) keeperIsMe = true;
        else keeperIsMe = await new Promise((res) => Object.assign(pairing, { stage: 'choose', peerItems: info.items, choose: res }));
        sc.send({ t: 'keeper', initiator: keeperIsMe });
      } else keeperIsMe = !need(await sc.recv(), 'keeper').initiator;
      pairing.stage = 'handoff';
      const devs = [{ id: me.id, name: me.name, pub: me.pub, at: Date.now() }, { id: peer.id, name: peer.name, pub: peer.pub, at: Date.now() }];
      if (mySalt && mySalt === info.salt) {
        // одно хранилище уже на обоих (связывали раньше): просто обменяться
        await ctx.setDevices(devs);
        sc.send({ t: 'vault', text: ctx.vaultText() });
        await ctx.merge(need(await sc.recv(), 'vault').text);
      } else if (keeperIsMe) {
        await ctx.setDevices(devs);
        sc.send({ t: 'vault', text: ctx.vaultText(), raw: ctx.raw() });
        await ctx.merge(need(await sc.recv(), 'vault').text);
      } else {
        const v = need(await sc.recv(), 'vault');
        await ctx.adopt(v.text, v.raw);
        await ctx.setDevices(devs);
        sc.send({ t: 'vault', text: ctx.vaultText() });
      }
      refreshPeers();
      ctx.audit(t('приложение'), 'pair', peer.name, keeperIsMe ? t('мастер-пароль этого устройства') : t('мастер-пароль устройства «{0}»', peer.name));
      Object.assign(pairing, { stage: 'done', done: true, keeperIsMe });
      last[peer.id] = { name: peer.name, at: Date.now(), mine: short(ctx.vaultText()), theirs: '', note: t('связано') };
      saveState();
      await ensureNear();
    } catch (e) { fail(e); }
  }

  return {
    me: () => ({ id: me.id, name: me.name }),
    // при открытии хранилища: слить принятое, пока было закрыто; есть связанные — слушать соседей
    async onUnlock() {
      refreshPeers();
      let files = [];
      try { files = fs.readdirSync(IN).filter((f) => f.endsWith('.json')); } catch {}
      for (const f of files) {
        const x = readJSON(path.join(IN, f));
        try { if (x?.text) await ctx.merge(x.text); } catch {}
        fs.rmSync(path.join(IN, f), { force: true });
      }
      if (me.peers.length) await ensureNear().catch(() => {});
    },
    async start() { if (me.peers.length) await ensureNear().catch(() => {}); },
    changed() { if (near && me.peers.length) setTimeout(beacon, 300).unref?.(); },
    status() {
      return me.peers.map((p) => ({ id: p.id, name: p.name, at: last[p.id]?.at || null, note: last[p.id]?.note || '', near: peers.has(p.id) }));
    },
    // окно приложения: шаги связывания
    async ui(a) {
      uiSeen = Date.now();
      // окно открыто и хранилище открыто — слушать сеть (второе устройство при связывании находит это)
      if (ctx.unlocked()) await ensureNear().catch(() => {});
      const view = () => ({
        me: { id: me.id, name: me.name }, devices: this.status(),
        pairing: pairing && { role: pairing.role, stage: pairing.stage, code: pairing.code || null, peer: pairing.peer ? { name: pairing.peer.name } : null,
          found: [...(pairing.found?.values() || [])].map((x) => ({ id: x.id, name: x.name })), error: pairing.error || null,
          peerItems: pairing.peerItems ?? null, keeperIsMe: pairing.keeperIsMe ?? null },
      });
      if (a.action === 'start') {
        if (!ctx.unlocked()) throw new Error(t('Откройте Связку'));
        pairing = { role: 'out', stage: 'seek', found: new Map(), until: Date.now() + 120000 };
        await ensureNear();
        beacon();
      } else if (a.action === 'connect' && pairing?.stage === 'seek') {
        const p = pairing.found.get(a.id);
        if (!p) throw new Error(t('Устройство пропало из сети'));
        pairing.stage = 'connecting';
        near.connect(p.addr, p.port).then((sock) => runPairing(() => pairInitiator(lineChannel(sock), ident(), confirmFn()), true), fail);
      } else if (a.action === 'confirm' && pairing?.stage === 'code') {
        const answer = pairing.answer;
        pairing.stage = 'waiting';
        let ok = !!a.ok;
        // «Код совпадает» — ещё и Touch ID: связывание отдаёт другому устройству ключ хранилища
        if (ok) { try { await ctx.confirm(t('связать это устройство с «{0}» (код {1})', pairing.peer.name, pairing.code)); } catch { ok = false; } }
        answer(ok);
      } else if (a.action === 'choose' && pairing?.stage === 'choose') {
        pairing.choose(a.keeper === 'me');
      } else if (a.action === 'cancel') {
        pairing?.answer?.(false);
        pairing = null;
      } else if (a.action === 'unpair') {
        await ctx.unpair(a.id);
        me.peers = me.peers.filter((p) => p.id !== a.id);
        writeJSON(DEV, me);
        delete last[a.id]; saveState();
      }
      return view();
    },
    stop() { clearInterval(beaconTimer); near?.stop(); near = null; },
  };
}
