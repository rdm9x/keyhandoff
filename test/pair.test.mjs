// node --test — связывание устройств: одинаковый код у честной пары, подмена посередине даёт разные коды,
// без подтверждения на обоих не связываются, чужое устройство не принимается при обмене.
import test from 'node:test';
import assert from 'node:assert/strict';
import { newKeyPair, pairInitiator, pairResponder, syncInitiator, syncResponder, memoryPair, b64, codeOf } from '../cli/pair.mjs';
import crypto from 'node:crypto';

const dev = (id, name) => ({ id, name, ...newKeyPair() });

test('честная пара: один и тот же код, общий зашифрованный канал', async () => {
  const A = dev('devA', 'MacBook'), B = dev('devB', 'Ноутбук');
  const [ca, cb] = memoryPair();
  const seen = {};
  const [ra, rb] = await Promise.all([
    pairInitiator(ca, A, async (code, peer) => { seen.a = [code, peer.name]; return true; }),
    pairResponder(cb, B, async (code, peer) => { seen.b = [code, peer.name]; return true; }),
  ]);
  assert.match(seen.a[0], /^\d{6}$/);
  assert.equal(seen.a[0], seen.b[0]);
  assert.deepEqual([seen.a[1], seen.b[1]], ['Ноутбук', 'MacBook']);
  assert.equal(ra.peer.pub, b64(B.pub));
  assert.equal(rb.peer.pub, b64(A.pub));
  ra.ch.send({ t: 'x', v: 'секрет' });
  assert.deepEqual(await rb.ch.recv(), { t: 'x', v: 'секрет' });
});

test('подмена посередине: коды на экранах разные, связывание не проходит', async () => {
  const A = dev('devA', 'A'), B = dev('devB', 'B'), M1 = dev('devB', 'B'), M2 = dev('devA', 'A');
  // M: для A притворяется B, для B — A (свои ключи), пересылая между двумя честными протоколами
  const [ca, cma] = memoryPair(), [cmb, cb] = memoryPair();
  const codes = {};
  const res = await Promise.allSettled([
    pairInitiator(ca, A, async (c) => { codes.a = c; return true; }),
    pairResponder(cma, M1, async (c) => { codes.ma = c; return true; }),
    pairInitiator(cmb, M2, async (c) => { codes.mb = c; return true; }),
    pairResponder(cb, B, async (c) => { codes.b = c; return true; }),
  ]);
  // у человека перед A и B — разные коды (человек увидит и не подтвердит)
  assert.notEqual(codes.a, codes.b);
  // и даже если бы человек не сверил: A запомнил бы ключ M, а не B — с настоящим B обмена не будет
  if (res[0].status === 'fulfilled') assert.notEqual(res[0].value.peer.pub, b64(B.pub));
  if (res[3].status === 'fulfilled') assert.notEqual(res[3].value.peer.pub, b64(A.pub));
});

test('обязательство ответчика проверяется: ответчик не может подогнать nB под nA', async () => {
  const A = dev('devA', 'A');
  const [ca, cb] = memoryPair();
  const p = pairInitiator(ca, A, async () => true);
  const hello = await cb.recv();
  const e = newKeyPair(), B = dev('devB', 'B');
  cb.send({ t: 'pair-commit', id: 'devB', name: 'B', pub: b64(B.pub), eph: b64(e.pub), commit: b64(crypto.randomBytes(32)) });
  await cb.recv(); // nA
  cb.send({ t: 'pair-nonce', n: b64(crypto.randomBytes(32)) });
  await assert.rejects(p, /commitment/);
  assert.ok(hello.eph);
});

test('без «Код совпадает» на любом из двух устройств — не связываются', async () => {
  for (const [ya, yb] of [[true, false], [false, true], [false, false]]) {
    const [ca, cb] = memoryPair();
    const r = await Promise.allSettled([pairInitiator(ca, dev('a1', 'A'), async () => ya), pairResponder(cb, dev('b1', 'B'), async () => yb)]);
    assert.ok(r.every((x) => x.status === 'rejected'), JSON.stringify([ya, yb]));
  }
});

test('обмен: только связанное устройство; подделавший id без постоянного ключа не проходит', async () => {
  const A = dev('devA', 'A'), B = dev('devB', 'B'), X = dev('devB', 'B'); // X выдаёт себя за B
  const knownA = (id) => (id === 'devB' ? b64(B.pub) : null), knownB = (id) => (id === 'devA' ? b64(A.pub) : null);
  let [ca, cb] = memoryPair();
  const [sa, sb] = await Promise.all([syncInitiator(ca, A, knownA), syncResponder(cb, B, knownB)]);
  sb.ch.send({ t: 'vault', v: 1 });
  assert.deepEqual(await sa.ch.recv(), { t: 'vault', v: 1 });
  // неизвестный id — отказ сразу
  [ca, cb] = memoryPair();
  await assert.rejects(Promise.all([syncInitiator(ca, A, knownA), syncResponder(cb, dev('devZ', 'Z'), () => b64(A.pub))]), /unknown device/);
  // тот же id, но другой ключ — ключ сеанса не сходится, расшифровать не выходит
  [ca, cb] = memoryPair();
  const r = await Promise.race([
    Promise.allSettled([syncInitiator(ca, A, knownA), syncResponder(cb, X, knownB)]),
    new Promise((res) => setTimeout(() => res('hang'), 500)),
  ]);
  assert.notEqual(r, 'hang');
  assert.equal(r[0].status, 'rejected');
});

test('код: 6 цифр', () => {
  assert.equal(codeOf(Buffer.alloc(32)), '000000');
  assert.match(codeOf(crypto.randomBytes(32)), /^\d{6}$/);
});
