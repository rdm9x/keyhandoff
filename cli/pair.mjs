// Связывание устройств и обмен между связанными — протокол поверх любого канала сообщений (локальная сеть, Multipeer).
//
// Связывание (как numeric comparison в Bluetooth LE): у каждого устройства постоянный ключ X25519 (личность) и разовый
// ключ на сеанс. Ответчик сначала присылает обязательство Cb = H(свои ключи, ключи инициатора, nB), потом стороны
// обмениваются случайными nA и nB. Код на экране = 6 цифр из H(все открытые ключи, nA, nB). Подменивший ключи посередине
// должен выбрать свой nB до того, как узнает nA, поэтому совпасть коды могут с вероятностью 1 из миллиона.
// Человек сверяет коды и подтверждает на обоих (Touch ID) — только после этого устройства запоминают друг друга.
//
// Обмен: обе стороны знают постоянные ключи друг друга; ключ сеанса = HKDF(DH(разовые) ‖ DH(постоянные) ‖ DH(смешанные)).
// Чужое устройство (ключа нет в списке связанных) не принимается; подделавшее id без постоянного ключа не расшифрует.
import crypto from 'node:crypto';

const SPKI = Buffer.from('302a300506032b656e032100', 'hex'); // заголовок открытого ключа X25519 в DER
export const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => Buffer.from(String(s || ''), 'base64');
const H = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.isBuffer(p) ? p : Buffer.from(String(p))))).digest();

export function newKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return { pub: publicKey.export({ type: 'spki', format: 'der' }).subarray(-32), priv: privateKey.export({ type: 'pkcs8', format: 'der' }) };
}
const pubKey = (raw) => {
  const r = unb64(raw);
  if (r.length !== 32) throw new Error('bad key');
  return crypto.createPublicKey({ key: Buffer.concat([SPKI, r]), format: 'der', type: 'spki' });
};
const privKey = (der) => crypto.createPrivateKey({ key: Buffer.from(der), format: 'der', type: 'pkcs8' });
const dh = (priv, pubRaw) => crypto.diffieHellman({ privateKey: privKey(priv), publicKey: pubKey(pubRaw) });
const kdf = (ikm, salt, info) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

// 6 цифр из хеша (без перекоса заметного глазу: 2^48 по модулю 10^6)
export const codeOf = (h) => String(h.readUIntBE(0, 6) % 1e6).padStart(6, '0');

// Канал сообщений: send(obj), recv() → obj (или ошибка по таймауту / закрытию)
export function lineChannel(sock, { timeout = 120000 } = {}) {
  let buf = '';
  const queue = [], waiters = [];
  let closed = null;
  sock.setEncoding('utf8');
  sock.on('data', (d) => {
    buf += d;
    if (buf.length > 64 << 20) { sock.destroy(); return; }
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      let m; try { m = JSON.parse(line); } catch { continue; }
      const w = waiters.shift(); if (w) w.res(m); else queue.push(m);
    }
  });
  const end = (e) => { closed = e || new Error('closed'); while (waiters.length) waiters.shift().rej(closed); };
  sock.on('close', () => end()); sock.on('error', end);
  return {
    send: (m) => { if (!sock.destroyed) sock.write(JSON.stringify(m) + '\n'); },
    recv: () => queue.length ? Promise.resolve(queue.shift()) : closed ? Promise.reject(closed) : new Promise((res, rej) => {
      const w = { res: (m) => { clearTimeout(tm); res(m); }, rej: (e) => { clearTimeout(tm); rej(e); } };
      const tm = setTimeout(() => { const k = waiters.indexOf(w); if (k >= 0) waiters.splice(k, 1); rej(new Error('timeout')); }, timeout);
      waiters.push(w);
    }),
    close: () => sock.end(),
  };
}

// Зашифрованный канал поверх обычного: AES-256-GCM, свой ключ и счётчик на каждое направление
export function secure(ch, key, initiator) {
  const kOut = kdf(key, Buffer.alloc(0), initiator ? 'a2b' : 'b2a'), kIn = kdf(key, Buffer.alloc(0), initiator ? 'b2a' : 'a2b');
  let nOut = 0, nIn = 0;
  const iv = (n) => { const b = Buffer.alloc(12); b.writeUIntBE(n, 6, 6); return b; };
  return {
    send(obj) {
      const c = crypto.createCipheriv('aes-256-gcm', kOut, iv(nOut++));
      const ct = Buffer.concat([c.update(JSON.stringify(obj)), c.final(), c.getAuthTag()]);
      ch.send({ t: 'enc', c: b64(ct) });
    },
    async recv() {
      const m = await ch.recv();
      if (m?.t !== 'enc') throw new Error('expected encrypted message');
      const ct = unb64(m.c);
      const d = crypto.createDecipheriv('aes-256-gcm', kIn, iv(nIn++));
      d.setAuthTag(ct.subarray(-16));
      return JSON.parse(Buffer.concat([d.update(ct.subarray(0, -16)), d.final()]).toString('utf8'));
    },
    close: () => ch.close?.(),
  };
}

const need = (m, t) => { if (!m || m.t !== t) throw new Error(`expected ${t}, got ${m?.t}`); return m; };

// me = { id, name, pub, priv } (постоянный ключ устройства).
// confirm(code, peer) → Promise<boolean>: показать код человеку и дождаться «Код совпадает» + Touch ID.
// → { peer: { id, name, pub }, ch: зашифрованный канал } или ошибка (код не подтверждён / не совпал / подмена)
export async function pairInitiator(ch, me, confirm) {
  const e = newKeyPair(), nA = crypto.randomBytes(32);
  ch.send({ t: 'pair-hello', id: me.id, name: me.name, pub: b64(me.pub), eph: b64(e.pub) });
  const r = need(await ch.recv(), 'pair-commit');
  ch.send({ t: 'pair-nonce', n: b64(nA) });
  const rn = need(await ch.recv(), 'pair-nonce');
  const nB = unb64(rn.n);
  // обязательство ответчика должно сходиться с его ключами и nB, присланным уже после nA
  if (!H('commit', unb64(r.pub), unb64(r.eph), me.pub, e.pub, nB).equals(unb64(r.commit))) throw new Error('commitment mismatch');
  return finish(ch, me, e, { id: r.id, name: r.name, pub: r.pub, eph: r.eph }, nA, nB, true, confirm);
}

export async function pairResponder(ch, me, confirm, first = null) {
  const h = first || need(await ch.recv(), 'pair-hello');
  if (h.t !== 'pair-hello') throw new Error('expected pair-hello');
  const e = newKeyPair(), nB = crypto.randomBytes(32);
  const commit = H('commit', me.pub, e.pub, unb64(h.pub), unb64(h.eph), nB);
  ch.send({ t: 'pair-commit', id: me.id, name: me.name, pub: b64(me.pub), eph: b64(e.pub), commit: b64(commit) });
  const n = need(await ch.recv(), 'pair-nonce');
  ch.send({ t: 'pair-nonce', n: b64(nB) });
  return finish(ch, me, e, { id: h.id, name: h.name, pub: h.pub, eph: h.eph }, unb64(n.n), nB, false, confirm);
}

async function finish(ch, me, e, peer, nA, nB, initiator, confirm) {
  const [aPub, aEph, bPub, bEph] = initiator ? [me.pub, e.pub, unb64(peer.pub), unb64(peer.eph)] : [unb64(peer.pub), unb64(peer.eph), me.pub, e.pub];
  const code = codeOf(H('code', aPub, aEph, bPub, bEph, nA, nB));
  const key = kdf(Buffer.concat([dh(e.priv, peer.eph), dh(me.priv, peer.pub)]), Buffer.concat([nA, nB]), 'svyazka-pair');
  const sc = secure(ch, key, initiator);
  const p = { id: String(peer.id || '').slice(0, 64), name: String(peer.name || '').slice(0, 80), pub: peer.pub };
  // человек сверяет код на своём экране; ответ другой стороны — по зашифрованному каналу (сходится только при одном ключе)
  const mine = await confirm(code, p).catch(() => false);
  sc.send({ t: 'pair-ok', ok: !!mine });
  let theirs;
  try { theirs = await sc.recv(); } catch { throw new Error('peer channel failed (different codes?)'); }
  if (!mine) throw new Error('not confirmed here');
  if (theirs?.t !== 'pair-ok' || !theirs.ok) throw new Error('not confirmed on the other device');
  return { peer: p, code, ch: sc };
}

// Сеанс между уже связанными: known(id) → постоянный открытый ключ (base64) или null — чужих не принимаем
export async function syncInitiator(ch, me, known) {
  const e = newKeyPair();
  ch.send({ t: 'sync-hello', id: me.id, eph: b64(e.pub) });
  const r = need(await ch.recv(), 'sync-hello');
  return session(ch, me, e, r, known, true);
}
export async function syncResponder(ch, me, known, first = null) {
  const r = first || need(await ch.recv(), 'sync-hello');
  const e = newKeyPair();
  ch.send({ t: 'sync-hello', id: me.id, eph: b64(e.pub) });
  return session(ch, me, e, r, known, false);
}
async function session(ch, me, e, r, known, initiator) {
  const peerPub = known(r.id);
  if (!peerPub) { ch.close?.(); throw new Error('unknown device'); }
  const [ea, eb] = initiator ? [e.pub, unb64(r.eph)] : [unb64(r.eph), e.pub];
  // DH(разовые) — свежесть; DH(постоянные) и смешанные — только у обладателя постоянного ключа
  const ikm = Buffer.concat([dh(e.priv, r.eph), dh(me.priv, peerPub), initiator ? dh(me.priv, r.eph) : dh(e.priv, peerPub), initiator ? dh(e.priv, peerPub) : dh(me.priv, r.eph)]);
  const sc = secure(ch, kdf(ikm, Buffer.concat([ea, eb]), 'svyazka-sync'), initiator);
  sc.send({ t: 'sync-ok' });
  need(await sc.recv(), 'sync-ok'); // не расшифровалось — у той стороны другой ключ: не наше устройство
  return { peer: { id: r.id, pub: peerPub }, ch: sc };
}

// Пара каналов в памяти — для проверок
export function memoryPair() {
  const mk = () => ({ q: [], w: [] });
  const a = mk(), b = mk();
  const end = (from, to) => ({
    send: (m) => { const c = JSON.parse(JSON.stringify(m)); const w = to.w.shift(); if (w) w(c); else to.q.push(c); },
    recv: () => from.q.length ? Promise.resolve(from.q.shift()) : new Promise((res) => from.w.push(res)),
    close: () => {},
  });
  return [end(a, b), end(b, a)];
}
