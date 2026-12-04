// node --test — синхронизация «рядом»: два агента Связки на одном компьютере (127.0.0.1 вместо сети).
// Связывание через окно приложения: одинаковый код, подтверждение на обоих, выбор мастер-пароля, слияние;
// дальше новый ключ переходит сам. Агент (команда svyazka) связывать не может.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli', 'svyazka.mjs');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function device(name, pw, port, peerPort) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-dev-'));
  const env = { ...process.env, SVYAZKA_HOME: home, SVYAZKA_TEST: '1', SVYAZKA_TEST_PASSWORD: pw, SVYAZKA_TEST_CONFIRM: '1', SVYAZKA_TEST_PEER: 'app',
    SVYAZKA_LANG: 'en', SVYAZKA_DEVICE_NAME: name, SVYAZKA_NEAR_PORT: String(port), SVYAZKA_TEST_NEAR_TO: String(peerPort), SVYAZKA_AGENT_CWD: '' };
  delete env.CLAUDECODE;
  const run = (args, input) => spawnSync(process.execPath, [CLI, ...args], { env, encoding: 'utf8', input });
  const d = { home, run, name, async window() {
    const url = new URL(run(['ui', '--print']).stdout.trim());
    const r = await fetch(new URL('/api/session', url), { method: 'POST', headers: { 'X-Svyazka-Boot': url.searchParams.get('t') } });
    const tok = (await r.json()).session;
    d.pair = async (a) => { const x = await fetch(new URL('/api/pair', url), { method: 'POST', headers: { 'X-Svyazka-Token': tok }, body: JSON.stringify(a) }); return x.json(); };
  } };
  d.stop = () => { run(['stop']); fs.rmSync(home, { recursive: true, force: true }); };
  return d;
}
async function until(fn, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) throw new Error('timeout'); await sleep(250); }
}

test('связать два устройства: один код, подтверждение на обоих, ключи объединились, дальше — сами', { skip: process.platform === 'win32' && 'проверяется на macOS и Linux' }, async (t) => {
  const A = device('MacBook', 'pass-aaa-111', 47911, 47912), B = device('Laptop', 'pass-bbb-222', 47912, 47911);
  t.after(() => { A.stop(); B.stop(); });
  for (const [d, item] of [[A, 'Alpha'], [B, 'Beta']]) {
    assert.equal(d.run(['init']).status, 0);
    assert.equal(d.run(['add', 'password', item, '--login', 'u', '--password', 'gen']).status, 0);
    await d.window();
  }
  // B держит окно открытым (окно опрашивает агента) — только тогда он виден для связывания
  let poll = true;
  const bLoop = (async () => { while (poll) { await B.pair({ action: 'state' }); await sleep(300); } })();
  t.after(() => { poll = false; });

  let s = await A.pair({ action: 'start' });
  assert.equal(s.pairing.stage, 'seek');
  s = await until(async () => { const x = await A.pair({ action: 'state' }); return x.pairing.found.length && x; });
  assert.deepEqual(s.pairing.found.map((x) => x.name), ['Laptop']);
  await A.pair({ action: 'connect', id: s.pairing.found[0].id });
  const [ca, cb] = await Promise.all([A, B].map((d) => until(async () => { const x = await d.pair({ action: 'state' }); return x.pairing?.stage === 'code' && x.pairing; })));
  assert.match(ca.code, /^\d{6}$/);
  assert.equal(ca.code, cb.code, 'разные коды на экранах');
  assert.equal(ca.peer.name, 'Laptop');
  assert.equal(cb.peer.name, 'MacBook');
  await Promise.all([A.pair({ action: 'confirm', ok: true }), B.pair({ action: 'confirm', ok: true })]);
  // на обоих есть ключи — человек у инициатора выбирает, чей мастер-пароль остаётся
  await until(async () => (await A.pair({ action: 'state' })).pairing.stage === 'choose');
  await A.pair({ action: 'choose', keeper: 'me' });
  const [da, db] = await Promise.all([A, B].map((d) => until(async () => { const x = await d.pair({ action: 'state' }); return ['done', 'error'].includes(x.pairing?.stage) && x; })));
  assert.equal(da.pairing.stage, 'done', da.pairing.error);
  assert.equal(db.pairing.stage, 'done', db.pairing.error);
  assert.equal(db.pairing.keeperIsMe, false);
  poll = false; await bLoop;

  // одно хранилище: та же соль (мастер-пароль A), на обоих — оба ключа; у B прежний файл — копией
  const salt = (d) => JSON.parse(fs.readFileSync(path.join(d.home, 'vault.json'), 'utf8')).salt;
  assert.equal(salt(A), salt(B));
  assert.ok(fs.readdirSync(B.home).some((f) => f.startsWith('vault.json.before-pair-')));
  for (const d of [A, B]) {
    const ls = d.run(['find', '']).stdout;
    assert.match(ls, /Alpha/); assert.match(ls, /Beta/);
  }
  assert.deepEqual(da.devices.map((x) => x.name), ['Laptop']);

  // дальше само: новый ключ на B через несколько секунд есть на A
  assert.equal(B.run(['add', 'token', 'Gamma', '--value', 'gen']).status, 0);
  try { await until(() => /Gamma/.test(A.run(['find', 'Gamma']).stdout), 15000); } catch (e) { for (const d of [A, B]) { try { console.log(d.name, fs.readFileSync(path.join(d.home, 'near.log'), 'utf8').split('\n').slice(-25).join('\n')); } catch {} } throw e; }
  assert.match(fs.readFileSync(path.join(A.home, 'audit.log'), 'utf8'), /Laptop \(nearby\) \|.*sync/);

  // отвязать: обмен прекращается
  await A.pair({ action: 'unpair', id: da.devices[0].id });
  assert.equal(B.run(['add', 'token', 'Delta', '--value', 'gen']).status, 0);
  await sleep(3000);
  assert.doesNotMatch(A.run(['find', 'Delta']).stdout, /Delta/);
});

test('агент не может связать устройство: у команды svyazka такого нет, окно — только у приложения', () => {
  const D = device('X', 'pass-xxx-111', 47921, 47922);
  try {
    D.run(['init']);
    const r = D.run(['pair']);
    assert.notEqual(r.status, 0);
    assert.match(D.run(['help']).stdout, /^(?![\s\S]*\bpair\b)/);
  } finally { D.stop(); }
});
