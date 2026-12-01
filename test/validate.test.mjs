// node --test — недоверенные данные из чужих файлов: слияние, iter, normalize(), история значений.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from '../core.js';

const DAY = 864e5;
const vault = () => {
  const d = c.newVault();
  d.shelves.push({ id: 'shelf1', name: 'S', created: 1 });
  return d;
};
const note = (id, title, updated) => ({ id, shelfId: 'shelf1', type: 'note', title, f: { text: title }, created: 1, updated });

test('слияние: метка времени из будущего не побеждает (ни сейчас, ни при следующих sync)', () => {
  const now = Date.now();
  const mk = () => {
    const a = vault(), b = vault();
    a.items.push(note('item01', 'моё', now - 1000), note('item02', 'тоже моё', now - 1000));
    b.items.push(note('item01', 'чужое', 9e15), note('item03', 'новое чужое', 9e15));
    b.deleted.push({ kind: 'item', id: 'item02', at: 9e15 });
    return [a, b];
  };
  for (const applyDeletes of [false, true]) {
    const { data, stats } = c.mergeData(...mk(), { now, applyDeletes });
    assert.equal(data.items.find((i) => i.id === 'item01').title, 'моё');
    assert.ok(data.items.some((i) => i.id === 'item02'), 'надгробие из будущего не удаляет');
    assert.ok(data.items.find((i) => i.id === 'item03').updated <= now, 'новая запись добавлена без метки из будущего');
    assert.deepEqual(stats.pendingDeletes, []);
    assert.ok(data.deleted.every((x) => x.at <= now + DAY));
  }
});

test('слияние: чужие надгробия не удаляют молча — pendingDeletes, применяются только с applyDeletes', () => {
  const now = Date.now();
  const mk = () => {
    const a = vault(), b = vault();
    a.shelves.push({ id: 'shelf2', name: 'Вторая', created: 1 });
    a.items.push(note('item01', 'нужная', now - DAY));
    b.deleted.push({ kind: 'item', id: 'item01', at: now }, { kind: 'shelf', id: 'shelf2', at: now });
    return [a, b];
  };
  const { data, stats } = c.mergeData(...mk(), { now });
  assert.ok(data.items.some((i) => i.id === 'item01'), 'запись осталась');
  assert.ok(data.shelves.some((s) => s.id === 'shelf2'), 'полка осталась');
  assert.equal(stats.removed, 0);
  assert.deepEqual(stats.pendingDeletes, [{ kind: 'shelf', id: 'shelf2', title: 'Вторая' }, { kind: 'item', id: 'item01', title: 'нужная' }]);
  assert.ok(!data.deleted.some((x) => x.id === 'item01' || x.id === 'shelf2'), 'отложенное надгробие не сохранено как своё');
  // повторное слияние того же результата с пустым файлом ничего не удаляет
  assert.equal(c.mergeData(data, c.newVault(), { now }).data.items.length, 1);

  const r = c.mergeData(...mk(), { now, applyDeletes: true });
  assert.ok(!r.data.items.some((i) => i.id === 'item01'));
  assert.ok(!r.data.shelves.some((s) => s.id === 'shelf2'));
  assert.equal(r.stats.removed, 1);
  assert.deepEqual(r.stats.pendingDeletes, []);
  assert.ok(r.data.deleted.some((x) => x.id === 'item01'), 'применённое удаление сохранено');
});

test('слияние: свои надгробия применяются, чужое удалённое не добавляется', () => {
  const now = Date.now();
  const a = vault(), b = vault();
  a.deleted.push({ kind: 'item', id: 'item01', at: now });
  b.items.push(note('item01', 'старая', now - DAY), note('item02', 'удалена там', now - DAY));
  b.deleted.push({ kind: 'item', id: 'item02', at: now });
  const { data, stats } = c.mergeData(a, b, { now });
  assert.deepEqual(data.items, []);
  assert.deepEqual(stats.pendingDeletes, []);
});

test('iter: выше 10 000 000 и ниже 100 000 не принимается', async () => {
  const blob = { app: 'svyazka', v: 2, kdf: 'PBKDF2-SHA256', salt: 'AAAAAAAAAAAAAAAAAAAAAA==', iv: 'AAAAAAAAAAAAAAAA', ct: 'AAAA' };
  for (const iter of [1e12, 10000001, 99999, 1e5 + 0.5, '600000']) {
    await assert.rejects(c.openVault({ ...blob, iter }, 'pw'), /параметры/, `iter ${iter}`);
    await assert.rejects(c.decryptWith({ ...blob, iter }, null), /параметры/, `iter ${iter}`);
  }
  await assert.rejects(c.deriveRaw('pw', c.rand(16), 1e12), /параметры/);
  await assert.rejects(c.deriveKey('pw', c.rand(16), 1e12), /параметры/);
});

test('normalize: type "__proto__"/"constructor"/"toString" не роняет импорт и отбрасывается', () => {
  for (const type of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
    assert.equal(c.itemFromImport({ type, title: 'x', text: 'y' }, 'shelf1'), null);
    const d = c.normalize({ items: [{ id: 'item01', type, title: 'x', f: { text: 'y' } }] });
    assert.deepEqual(d.items, []);
  }
  const r = c.planPlainImport(c.newVault(), { format: 'svyazka-import', shelves: [{ name: 'A', items: [{ type: 'constructor', title: 'x' }] }] });
  assert.equal(r.skipped, 1);
});

test('normalize: id с HTML заменяются, ссылки на полку остаются согласованными', () => {
  const evil = '"><button data-act="wipe">';
  const d = c.normalize({
    shelves: [{ id: evil, name: 'Полка', color: 'red;background:url(x)' }, { id: 'shelf1', name: 'Дубль-1' }, { id: 'shelf1', name: 'Дубль-2' }],
    items: [
      { id: evil, shelfId: evil, type: 'note', title: 'a', f: { text: 'a' } },
      { id: 'item01', shelfId: 'nope-shelf', type: 'note', title: 'b', f: {} },
      { id: 'item01', shelfId: 'shelf1', type: 'note', title: 'c', f: {} },
    ],
  });
  for (const x of [...d.shelves, ...d.items]) assert.ok(c.isId(x.id), `id ${x.id}`);
  assert.equal(new Set(d.items.map((i) => i.id)).size, 3, 'повтор id получил новый');
  assert.equal(new Set(d.shelves.map((s) => s.id)).size, d.shelves.length);
  const ids = new Set(d.shelves.map((s) => s.id));
  assert.ok(d.items.every((i) => ids.has(i.shelfId)), 'shelfId указывает на существующую полку');
  assert.equal(d.items[0].shelfId, d.shelves[0].id, 'запись осталась на своей полке после смены id');
  assert.equal(d.shelves.find((s) => s.id === d.items[1].shelfId).name, 'Разное', 'запись без полки — на «Разное»');
  assert.equal(d.shelves[0].color, '#a3aec2');
});

test('normalize: поля — строки (у оплат — числа и да/нет), approvals и settings проверяются', () => {
  const d = c.normalize({
    shelves: [{ id: 'shelf1', name: { x: 1 } }],
    items: [
      { id: 'item01', shelfId: 'shelf1', type: 'password', title: ['x'], f: { login: { toString: 1 }, password: 42, url: 'https://ok', note: null, __proto__x: 'k' } },
      { id: 'item02', shelfId: 'shelf1', type: 'payment', title: 'VPS', f: { amount: '5', period: '12', remind: 'x', autoRenew: 'true', done: {}, history: [{ date: '2026-01-01', amount: 5 }, 'мусор'], anchor: 31 } },
      { id: 'item03', shelfId: 'shelf1', type: 'token', title: 'T', f: { value: 'v', past: [{ k: 'value', v: 'old', at: 1 }, { k: 'value', v: {}, at: 2 }, null] } },
    ],
    approvals: [
      { item: 'item01', programs: 'curl', at: 1 },
      { item: '"><b>', programs: 'curl', at: 1 },
      { item: 'item01', programs: 'x'.repeat(2001), at: 1 },
      { item: 'item01', programs: 'curl', at: 9e15 },
      { item: 'item01', programs: ['curl'], at: 1 },
    ],
    deleted: [{ kind: 'item', id: 'item09', at: 1 }, { kind: 'x', id: 'item09', at: 1 }, { kind: 'item', id: '<b>', at: 1 }],
    settings: { autoLock: 'x', currency: '<b>', runApproval: 'sometimes', evil: 1 },
  });
  const [pw, pay, tok] = d.items;
  assert.equal(d.shelves[0].name, 'Разное');
  assert.equal(pw.title, '');
  assert.deepEqual(pw.f, { password: '42', url: 'https://ok', __proto__x: 'k' });
  assert.deepEqual(pay.f, { amount: '5', period: 12, autoRenew: true, done: false, history: [{ date: '2026-01-01', amount: '5' }], anchor: 31 });
  assert.deepEqual(tok.f.past, [{ k: 'value', v: 'old', at: 1 }]);
  assert.deepEqual(d.approvals, [{ item: 'item01', programs: 'curl', at: 1 }]);
  assert.deepEqual(d.deleted, [{ kind: 'item', id: 'item09', at: 1 }]);
  assert.deepEqual(d.settings, { autoLock: 5, currency: 'RUB' });
  assert.deepEqual(c.normalize({ settings: { autoLock: 15, currency: 'EUR', runApproval: 'always' } }).settings, { autoLock: 15, currency: 'EUR', runApproval: 'always' });
});

test('история значений: серия set не вытесняет значение, стоявшее до неё', () => {
  const t0 = Date.now() - 10 * DAY;
  const it = { type: 'token', f: { value: 'ORIGINAL' } };
  const set = (v, at) => { c.rememberPast(it, { value: v }, at); it.f.value = v; };
  for (let i = 1; i <= 20; i++) set('evil' + i, t0 + i * 1000); // 20 замен за 20 секунд
  const kept = c.prunePast(it.f.past, t0 + DAY).map((p) => p.v);
  assert.ok(kept.includes('ORIGINAL'), 'исходное значение на месте');
  assert.deepEqual(kept, ['evil19', 'evil18', 'ORIGINAL'], '2 последних + исходное');

  // замены с перерывом больше часа — каждая «стоявшая» версия остаётся
  const it2 = { type: 'token', f: { value: 'v0' } };
  for (let i = 1; i <= 5; i++) { c.rememberPast(it2, { value: 'v' + i }, t0 + i * 2 * 3600e3); it2.f.value = 'v' + i; }
  assert.deepEqual(c.prunePast(it2.f.past, t0 + DAY).map((p) => p.v), ['v4', 'v3', 'v2', 'v1', 'v0']);
  // старше 90 дней — уходят
  assert.deepEqual(c.prunePast(it2.f.past, t0 + 100 * DAY), []);
});
