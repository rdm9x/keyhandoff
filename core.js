// Ядро Связки: формат хранилища, шифрование и слияние.
// Один и тот же файл работает в браузере (телефон, веб-интерфейс) и в Node 20+ (svyazka на Mac).

import { makeT } from './i18n.js';
import EN from './lang/en-cli.js';

// Видимые человеку строки ядра (ошибки, названия по умолчанию). Язык общий с окном и svyazka.
const t = makeT({ en: EN });

export const ITER = 600000;
const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64e(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
export function b64d(s) {
  const b = atob(s), u = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
  return u;
}
export const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
export const uid = () => b64e(rand(9)).replace(/[+/=]/g, (c) => ({ '+': '-', '/': '_', '=': '' }[c]));

/* ───────── шифрование ───────── */

export async function deriveKey(pw, salt, iter = ITER) {
  checkIter(iter);
  const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}

// Формат файла (v2): { app, v, kdf, iter, salt, iv, ct }.
// Заголовок (метка 'svyazka', v, kdf, iter, salt) входит в AAD шифра: подменить параметры незаметно нельзя — расшифровка не пройдёт.
export const FORMAT = 2;
// iter из заголовка чужого файла: снизу — чтобы не ослабили, сверху — чтобы файл не подвесил процессор на часы
const MIN_ITER = 100000, MAX_ITER = 10000000;
const iterOk = (n) => Number.isSafeInteger(n) && n >= MIN_ITER && n <= MAX_ITER;
function checkIter(n) { if (!iterOk(n)) throw new Error(t('Неподдерживаемые параметры шифрования')); }
const aad = (h) => enc.encode(JSON.stringify(['svyazka', h.v, h.kdf, h.iter, h.salt]));

// Ключ в «сыром» виде (32 байта) — для разблокировки по Touch ID / Windows Hello. Тот же ключ, что deriveKey.
export async function deriveRaw(pw, salt, iter = ITER) {
  checkIter(iter);
  const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, 256));
}
export const importRaw = (raw) => crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

// sess = { key, salt, iter, data }
export async function seal(sess) {
  const iv = rand(12);
  const head = { app: 'svyazka', v: FORMAT, kdf: 'PBKDF2-SHA256', iter: sess.iter, salt: b64e(sess.salt) };
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(head) }, sess.key, enc.encode(JSON.stringify(sess.data)));
  return { ...head, iv: b64e(iv), ct: b64e(new Uint8Array(ct)) };
}

export async function openVault(blob, pw) {
  checkBlob(blob);
  const salt = b64d(blob.salt);
  const key = await deriveKey(pw, salt, blob.iter);
  const data = await decryptWith(blob, key);
  return { key, salt, iter: blob.iter, data };
}

// Расшифровать уже известным ключом (соль блока должна совпадать с солью ключа).
export async function decryptWith(blob, key) {
  checkBlob(blob);
  const params = { name: 'AES-GCM', iv: b64d(blob.iv) };
  if (blob.v >= 2) params.additionalData = aad(blob);
  const pt = await crypto.subtle.decrypt(params, key, b64d(blob.ct));
  return normalize(JSON.parse(dec.decode(pt)));
}

function checkBlob(b) {
  if (!isVaultBlob(b)) throw new Error(t('Это не файл Связки'));
  if (b.v > FORMAT) throw new Error(t('Файл из более новой версии Связки — обновите программу'));
  if (b.kdf !== 'PBKDF2-SHA256' || !iterOk(b.iter)) throw new Error(t('Неподдерживаемые параметры шифрования'));
}

export const isVaultBlob = (b) => !!(b && b.app === 'svyazka' && b.ct && b.salt && b.iv);
export const isPlainImport = (b) => !!(b && b.format === 'svyazka-import');

/* ───────── данные ───────── */

// Сумма из ввода: «1 990,50», «1,200» (тысячи), «4.51», «1.200,50» → строка с точкой
export function normAmount(v) {
  let x = String(v ?? '').replace(/[\s\u00a0']/g, '');
  if (x.includes(',') && x.includes('.')) x = x.lastIndexOf(',') > x.lastIndexOf('.') ? x.replace(/\./g, '').replace(',', '.') : x.replace(/,/g, '');
  else if (/,\d{3}$/.test(x) && !/,\d{1,2}$/.test(x)) x = x.replace(/,/g, '');
  else x = x.replace(',', '.');
  return x.replace(/[^\d.]/g, '');
}

/* ───────── проверка данных из файла ───────── */

// Данные могли прийти из чужого бэкапа или синхронизации — normalize() приводит их к ожидаемому виду.
// id попадают в HTML окна и в адреса: только /^[A-Za-z0-9_-]{6,32}$/ (uid() даёт 12 таких символов).
export const isId = (x) => typeof x === 'string' && /^[A-Za-z0-9_-]{6,32}$/.test(x);
const isObj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const objs = (x) => (Array.isArray(x) ? x.filter(isObj) : []);
const fin = (x) => (Number.isFinite(x) ? x : undefined);
const isTime = (x) => Number.isFinite(x) && x >= 0 && x <= 8.64e15; // иначе new Date(x).toISOString() бросает
const str = (x) => (typeof x === 'string' ? x : Number.isFinite(x) ? String(x) : undefined); // число → строка, объект → нет
const defined = (o) => { for (const k of Object.keys(o)) if (o[k] === undefined) delete o[k]; return o; };

// Поля записи — строки; у оплат period/anchor/remind — числа, autoRenew/done — да/нет, history — список оплат;
// past — прошлые значения секретов.
const NUM_F = new Set(['period', 'anchor', 'remind']), BOOL_F = new Set(['autoRenew', 'done']);
function cleanFields(f) {
  const out = {};
  for (const [k, v] of Object.entries(isObj(f) ? f : {})) {
    if (k === '__proto__') continue;
    if (k === 'past') out.past = objs(v).filter((p) => typeof p.k === 'string' && typeof p.v === 'string' && Number.isFinite(p.at)).map((p) => ({ k: p.k, v: p.v, at: p.at }));
    else if (k === 'history') out.history = objs(v).map((h) => defined({ date: str(h.date), amount: str(h.amount), currency: str(h.currency), due: str(h.due) }));
    else if (NUM_F.has(k)) { const n = typeof v === 'string' && v.trim() ? +v : v; if (Number.isFinite(n)) out[k] = n; }
    else if (BOOL_F.has(k)) out[k] = v === true || v === 1 || v === 'true';
    else if (str(v) !== undefined) out[k] = str(v);
  }
  return out;
}

// Настройки — только известные ключи с допустимыми значениями
const SETTINGS = {
  autoLock: (v) => Number.isFinite(v) && v > 0 && v <= 1440,
  currency: (v) => typeof v === 'string' && /^[A-Z]{3}$/i.test(v),
  runApproval: (v) => ['off', 'new', 'always'].includes(v),
};

// Полка «Разное» для записей без полки (имя полки — данные; новая полка получает имя на языке интерфейса)
function miscShelf(shelves) {
  let s = shelves.find((x) => x.name === 'Разное' || x.name === t('Разное'));
  if (!s) shelves.push(s = { id: uid(), name: t('Разное'), color: '#a3aec2', created: Date.now() });
  return s;
}

export const newVault = (currency = 'RUB') => normalize({ v: 1, shelves: [], items: [], deleted: [], settings: { autoLock: 5, currency }, meta: { created: Date.now(), lastBackup: 0 } });

export function normalize(d) {
  // неправильный id или повтор → новый; старый id полки запоминаем, чтобы перевесить на новый записи этой полки
  const fixId = (id, seen, map) => {
    if (isId(id) && !seen.has(id)) { seen.add(id); return id; }
    const nu = uid();
    seen.add(nu);
    if (map && !isId(id) && !map.has(id)) map.set(id, nu);
    return nu;
  };
  const seenS = new Set(), seenI = new Set(), remap = new Map();
  d.shelves = objs(d.shelves).map((sh) => defined({
    id: fixId(sh.id, seenS, remap),
    name: str(sh.name) ?? t('Разное'),
    // цвет полки идёт в style — только #rrggbb
    color: typeof sh.color === 'string' && /^#[0-9a-f]{6}$/i.test(sh.color) ? sh.color : '#a3aec2',
    // пространства (следующая версия): не теряем раскладку полок, если хранилище открыла эта версия
    spaces: Array.isArray(sh.spaces) ? sh.spaces.filter((x) => typeof x === 'string' && /^[A-Za-z0-9_-]{1,32}$/.test(x)) : undefined,
    created: fin(sh.created), updated: fin(sh.updated),
  }));
  // type — только из FIELDS (не '__proto__', 'constructor', …); запись неизвестного типа отбрасывается
  d.items = objs(d.items).filter((it) => typeof it.type === 'string' && Object.hasOwn(FIELDS, it.type)).map((it) => {
    let shelfId = remap.has(it.shelfId) ? remap.get(it.shelfId) : it.shelfId;
    if (!seenS.has(shelfId)) shelfId = miscShelf(d.shelves).id, seenS.add(shelfId);
    return defined({ id: fixId(it.id, seenI), shelfId, type: it.type, title: str(it.title) ?? '', f: cleanFields(it.f), created: fin(it.created), updated: fin(it.updated) });
  });
  // одобренные человеком пары «запись + программа» для run (см. cli/approval.mjs)
  d.approvals = objs(d.approvals).filter((a) => isId(a.item) && typeof a.programs === 'string' && a.programs.length <= 2000 && isTime(a.at))
    .map((a) => ({ item: a.item, programs: a.programs, at: a.at }));
  // связанные устройства (синхронизация «рядом»): id, имя и открытый ключ X25519; секретов здесь нет
  d.devices = objs(d.devices).filter((x) => isId(x.id) && typeof x.pub === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(x.pub))
    .map((x) => ({ id: x.id, name: str(x.name)?.slice(0, 80) || '?', pub: x.pub, at: fin(x.at) ?? 0 }));
  d.deleted = objs(d.deleted).filter((x) => ['item', 'shelf', 'space', 'device'].includes(x.kind) && isId(x.id) && Number.isFinite(x.at))
    .map((x) => ({ kind: x.kind, id: x.id, at: x.at }));
  const s = isObj(d.settings) ? d.settings : {};
  d.settings = { autoLock: 5, currency: 'RUB' };
  for (const [k, ok] of Object.entries(SETTINGS)) if (ok(s[k])) d.settings[k] = s[k];
  const m = isObj(d.meta) ? d.meta : {};
  d.meta = { created: fin(m.created) ?? Date.now(), lastBackup: fin(m.lastBackup) ?? 0 };
  return d;
}

const stamp = (x) => x.updated || x.created || 0;

export function tombstone(d, kind, id) {
  d.deleted.push({ kind, id, at: Date.now() });
}

// Слияние двух хранилищ: по каждой записи побеждает более свежая версия. Полки с одинаковым именем, но разными id, склеиваются.
//   mergeData(local, incoming, { applyDeletes = false, now = Date.now() }) → { data, stats }
//   stats = { added, updated, removed, pendingDeletes: [{ kind: 'item' | 'shelf', id, title }] }
// Входящему файлу (чужой бэкап, папка sync) доверяем не во всём:
//  - метки времени больше чем на сутки вперёд считаем нулевыми (самыми старыми): иначе такая версия (или удаление)
//    побеждала бы всегда — даже «прижатая к сейчас», она снова выигрывала бы у ваших правок при каждом sync;
//  - его удаления (надгробия) локальных записей и полок без applyDeletes не применяются, а возвращаются в pendingDeletes:
//    их показывают человеку и, если он согласен, повторяют слияние с { applyDeletes: true }.
//    Свои надгробия (local.deleted) применяются всегда; удалённое в файле, но отсутствующее у нас, просто не добавляется.
export function mergeData(local, incoming, { applyDeletes = false, now = Date.now() } = {}) {
  normalize(local);
  normalize(incoming);
  const stats = { added: 0, updated: 0, removed: 0, pendingDeletes: [] };
  const clamp = (x) => (x > now + 864e5 ? 0 : x);
  const fix = (x) => defined({ ...x, created: clamp(x.created), updated: clamp(x.updated) });

  const tombs = (list) => {
    const m = new Map();
    for (const x of list) { const k = x.kind + ':' + x.id; if (!m.has(k) || m.get(k).at < x.at) m.set(k, x); }
    return m;
  };
  const myTombs = tombs(local.deleted);
  const theirTombs = tombs(incoming.deleted.map((x) => ({ ...x, at: clamp(x.at) })));
  const had = new Set([...local.shelves.map((s) => 'shelf:' + s.id), ...local.items.map((i) => 'item:' + i.id)]);
  const pending = new Set();
  // удалить ли полку или запись x: true — удалить, false — оставить (возможно, отложив чужое удаление)
  const gone = (kind, x) => {
    const k = kind + ':' + x.id, a = myTombs.get(k), b = theirTombs.get(k);
    if (a && a.at >= stamp(x)) return true;
    if (!b || b.at < stamp(x)) return false;
    if (applyDeletes || !had.has(k)) return true;
    pending.add(k);
    stats.pendingDeletes.push({ kind, id: x.id, title: kind === 'shelf' ? x.name : x.title });
    return false;
  };

  // связанные устройства: объединение; отвязанное (надгробие с любой стороны) больше не возвращается
  const devices = new Map();
  for (const x of [...local.devices, ...incoming.devices]) { const m = devices.get(x.id); if (!m || (x.at || 0) > (m.at || 0)) devices.set(x.id, x); }
  for (const [id, x] of devices) { const k = 'device:' + id, a = myTombs.get(k), b = theirTombs.get(k); if ((a && a.at >= x.at) || (b && b.at >= x.at)) devices.delete(id); }

  // полки
  const shelves = new Map(local.shelves.map((s) => [s.id, s]));
  const remap = new Map();
  for (const s of incoming.shelves.map(fix)) {
    const mine = shelves.get(s.id);
    if (mine) { if (stamp(s) > stamp(mine)) shelves.set(s.id, s); continue; }
    const twin = [...shelves.values()].find((x) => x.name.trim().toLowerCase() === s.name.trim().toLowerCase());
    if (twin) remap.set(s.id, twin.id);
    else shelves.set(s.id, s);
  }

  // записи
  const items = new Map(local.items.map((i) => [i.id, i]));
  for (const raw of incoming.items.map(fix)) {
    const i = remap.has(raw.shelfId) ? { ...raw, shelfId: remap.get(raw.shelfId) } : raw;
    const mine = items.get(i.id);
    if (!mine) { items.set(i.id, i); stats.added++; }
    else if (stamp(i) > stamp(mine)) { items.set(i.id, i); stats.updated++; }
  }

  for (const [id, x] of shelves) if (gone('shelf', x)) shelves.delete(id);
  for (const [id, x] of items) if (gone('item', x)) { items.delete(id); stats.removed++; }

  // записи без полки — на «Разное»
  const shelfList = [...shelves.values()];
  for (const i of items.values()) if (!shelves.has(i.shelfId)) i.shelfId = miscShelf(shelfList).id;

  // отложенные чужие удаления не сохраняем — иначе при следующем слиянии они сработали бы как свои
  const deleted = new Map(theirTombs);
  for (const k of pending) deleted.delete(k);
  for (const [k, x] of myTombs) if (!deleted.has(k) || deleted.get(k).at < x.at) deleted.set(k, x);
  const halfYear = now - 180 * 864e5;
  // поля, которых эта версия не знает (например, пространства из другой сборки), — как есть: ничего не теряется
  const extra = {};
  for (const k of Object.keys(incoming)) if (!(k in local)) extra[k] = incoming[k];
  const data = {
    ...extra,
    ...local,
    devices: [...devices.values()],
    shelves: shelfList,
    items: [...items.values()],
    deleted: [...deleted.values()].filter((x) => x.at > halfYear),
    meta: { ...local.meta, lastBackup: Math.max(local.meta.lastBackup || 0, incoming.meta.lastBackup || 0) },
  };
  return { data, stats };
}

/* ───────── типы записей (общие для телефона и Mac) ───────── */

// k — поле, secret — секрет (не показывается без подтверждения), date — дата YYYY-MM-DD
export const FIELDS = {
  // totp — секрет для кодов 2FA; hidden — скрытые заметки (видны только после Touch ID, агентам — никогда)
  password: [{ k: 'login' }, { k: 'password', secret: 1 }, { k: 'url' }, { k: 'totp', secret: 1 }, { k: 'note' }, { k: 'hidden', secret: 1 }],
  ssh: [{ k: 'host' }, { k: 'user' }, { k: 'port' }, { k: 'privateKey', secret: 1 }, { k: 'publicKey' }, { k: 'passphrase', secret: 1 }, { k: 'note' }, { k: 'hidden', secret: 1 }],
  token: [{ k: 'value', secret: 1 }, { k: 'usage' }, { k: 'expires', date: 1 }, { k: 'note' }, { k: 'hidden', secret: 1 }],
  payment: [{ k: 'amount' }, { k: 'currency' }, { k: 'period' }, { k: 'nextDate', date: 1 }, { k: 'remind' }, { k: 'autoRenew' }, { k: 'method' }, { k: 'url' }, { k: 'note' }],
  note: [{ k: 'text' }, { k: 'hidden', secret: 1 }],
};
export const SECRET_FIELDS = Object.fromEntries(Object.entries(FIELDS).map(([t, fs]) => [t, fs.filter((f) => f.secret).map((f) => f.k)]));

// Прошлые значения секретов (it.f.past = [{ k, v, at }], at — когда значение заменили), не старше 90 дней.
// Видны только человеку в приложении — агентам (CLI, MCP, run) не отдаются никогда.
// Что храним по каждому полю: 2 последних значения + первое значение каждой «серии» замен
// (серия — замены, идущие с промежутками меньше часа). Значение, которое стояло до серии быстрых set,
// записывается первым в этой серии — поэтому сколько бы set ни сделали подряд, оно не вытесняется
// (уходит только через 90 дней). Промежуточные значения внутри серии, кроме 2 последних, отбрасываются.
export const PAST_KEEP = 2, PAST_DAYS = 90, PAST_GAP = 3600e3;
export function prunePast(past, now = Date.now()) {
  const fresh = (past || []).filter((p) => p && p.v && now - (p.at || 0) < PAST_DAYS * 864e5).sort((a, b) => b.at - a.at);
  return fresh.filter((p) => {
    const same = fresh.filter((x) => x.k === p.k); // от новых к старым
    const i = same.indexOf(p), older = same[i + 1];
    return i < PAST_KEEP || !older || p.at - older.at >= PAST_GAP;
  });
}
// Перед заменой секретных полей: старые значения — в историю записи
export function rememberPast(it, next, now = Date.now()) {
  const old = it.f || {};
  const add = (SECRET_FIELDS[it.type] || []).filter((k) => old[k] && next[k] !== undefined && next[k] !== old[k]).map((k) => ({ k, v: old[k], at: now }));
  if (add.length || old.past) {
    const past = prunePast([...add, ...(old.past || [])], now);
    if (past.length) it.f.past = past; else delete it.f.past;
  }
}
export const PERIOD_MONTHS = [1, 3, 6, 12, 24, 36, 0];
export const COLORS = ['#7aa2ff', '#5fe0a8', '#ffc266', '#ff7eb6', '#b18cff', '#5ad1f0', '#ff8a5c', '#a3aec2'];

export function addMonths(iso, n, anchor) {
  const [y, m, d] = iso.split('-').map(Number);
  const t = new Date(Date.UTC(y, m - 1 + n, 1));
  const last = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)).getUTCDate();
  t.setUTCDate(Math.min(anchor || d, last));
  return t.toISOString().slice(0, 10);
}

export function todayISO() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

// Отметить оплату: сдвинуть дату на период, записать в историю.
export function markPaid(it) {
  const f = it.f;
  const t = todayISO();
  f.history = [{ date: t, amount: f.amount, currency: f.currency, due: f.nextDate }, ...(f.history || [])].slice(0, 36);
  f.lastPaid = t;
  if (+f.period && f.nextDate) f.nextDate = addMonths(f.nextDate, +f.period, f.anchor);
  else f.done = true;
  it.updated = Date.now();
}

// Название записи по умолчанию — функцией: язык выбирается уже после загрузки модуля
const label = (type) => ({ password: t('Пароль'), ssh: 'SSH', token: t('Токен'), payment: t('Оплата'), note: t('Заметка') })[type];

// Запись из открытого JSON импорта (формат IMPORT.md). null — если пустая или неизвестного типа.
export function itemFromImport(raw, shelfId, defaultCurrency = 'RUB') {
  if (!raw || typeof raw !== 'object' || typeof raw.type !== 'string' || !Object.hasOwn(FIELDS, raw.type)) return null;
  const type = raw.type;
  const s = (v) => (v == null ? '' : String(v).replace(/\r\n/g, '\n').trim());
  const iso = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(s(v)) ? s(v) : '');
  const f = {};
  if (type === 'payment') {
    const p = +raw.period;
    f.amount = normAmount(raw.amount);
    f.currency = s(raw.currency).toUpperCase() || defaultCurrency;
    f.period = PERIOD_MONTHS.includes(p) ? p : 1;
    f.nextDate = iso(raw.nextDate);
    if (f.nextDate) f.anchor = +f.nextDate.slice(8, 10);
    f.remind = raw.remind == null || raw.remind === '' ? 7 : Math.max(0, parseInt(raw.remind, 10) || 0);
    f.autoRenew = !!raw.autoRenew;
    for (const k of ['method', 'url', 'note']) if (s(raw[k])) f[k] = s(raw[k]);
  } else {
    for (const fd of FIELDS[type]) {
      const v = fd.date ? iso(raw[fd.k]) : s(raw[fd.k]);
      if (v) f[fd.k] = v;
    }
  }
  const hasData = Object.entries(f).some(([k, v]) => !['currency', 'period', 'remind', 'autoRenew'].includes(k) && v !== '');
  if (!hasData) return null;
  const title = s(raw.title)
    || (type === 'ssh' && f.host ? `${f.user || 'root'}@${f.host}` : '')
    || (type === 'password' && f.url ? f.url.replace(/^https?:\/\//, '').split('/')[0] : '')
    || label(type);
  const now = Date.now();
  return { id: uid(), shelfId, type, title, f, created: now, updated: now };
}

// Применить открытый импорт к данным (без подтверждения). Возвращает новые полки/записи и счётчики.
export function planPlainImport(data, src) {
  const shelves = [...data.shelves];
  const items = [];
  let newShelves = 0, skipped = 0;
  for (const sh of Array.isArray(src.shelves) ? src.shelves : []) {
    const name = String(sh?.name ?? '').trim() || t('Разное');
    let target = shelves.find((x) => x.name.toLowerCase() === name.toLowerCase());
    if (!target) {
      target = { id: uid(), name, color: COLORS.includes(sh.color) ? sh.color : COLORS[shelves.length % COLORS.length], created: Date.now(), updated: Date.now() };
      shelves.push(target);
      newShelves++;
    }
    for (const raw of Array.isArray(sh?.items) ? sh.items : []) {
      const it = itemFromImport(raw, target.id, data.settings?.currency);
      if (!it) { skipped++; continue; }
      const dup = [...data.items, ...items].some((x) => x.shelfId === target.id && x.type === it.type && x.title.toLowerCase() === it.title.toLowerCase());
      if (dup) { skipped++; continue; }
      items.push(it);
    }
  }
  return { shelves, items, newShelves, skipped };
}
