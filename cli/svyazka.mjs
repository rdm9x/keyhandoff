#!/usr/bin/env node
// svyazka — Связка: локальная ключница для людей и ИИ-агентов (macOS, Windows, Linux).
// Агент держит ключ в памяти (как ssh-agent). Команды пользуются секретами, не показывая их;
// показать значение можно только после Touch ID / Windows Hello. Всё пишется в журнал ~/.svyazka/audit.log.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import { spawn, spawnSync } from 'node:child_process';
import { AsyncLocalStorage } from 'node:async_hooks';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import * as core from '../core.js';
import * as foreign from '../importers.js';
import { Redactor, BROKEN } from './redact.mjs';
import { analyze, cleanEnv, programNames } from './approval.mjs';
import zlib from 'node:zlib';
import * as sys from './platform.mjs';
import { deviceSync } from './devices.mjs';
import * as i18n from '../i18n.js';
import EN from '../lang/en-cli.js';

const HOME = os.homedir();
const DIR = process.env.SVYAZKA_HOME || path.join(HOME, '.svyazka');
const VAULT = path.join(DIR, 'vault.json');
// Связь с агентом: Unix-сокет (macOS, Linux) или локальный порт + ключ доступа в файле профиля (Windows)
const AGENT_FILE = path.join(DIR, 'agent.json');
const SOCK = (() => {
  const p = path.join(DIR, 'agent.sock');
  if (Buffer.byteLength(p) < 100) return p;
  let h = 0; for (const ch of DIR) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return path.join(os.tmpdir(), `svyazka-${h.toString(36)}.sock`);
})();
// Тестовый режим (ответы вместо окон) — только для временных папок, никогда для настоящего ~/.svyazka.
// Тестовый режим (ответы из переменных вместо окон и Touch ID): только в копии из git (рядом есть папка test/ — в архив
// релиза она не входит, pack.sh) и только для хранилища во временной папке.
const TEST = process.env.SVYAZKA_TEST === '1' && sys.testDirAllowed(DIR)
  && fs.existsSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'test', 'cli.test.mjs'));
const LOG = path.join(DIR, 'audit.log');
const STATE = path.join(DIR, 'state.json');
const TOUCHID = path.join(DIR, 'bin', 'svyazka-touchid');
const CONFIG = path.join(DIR, 'config.json');
// Папка для бэкапа и обмена между компьютерами: настройка → переменная → iCloud Drive / OneDrive → Документы
const syncDir = () => readJSON(CONFIG).syncDir || process.env.SVYAZKA_SYNC_DIR || sys.defaultSyncDir(HOME);
const HOST = os.hostname().replace(/\.local$/, '').replace(/[^\w.-]+/g, '-') || 'mac';
const SCRIPT = fs.realpathSync(fileURLToPath(import.meta.url));
const WEBROOT = path.resolve(path.dirname(SCRIPT), '..');
const IDLE_MIN = +process.env.SVYAZKA_IDLE_MIN || 30;
const MAX_HOURS = 8;
const SSH_KEY_TTL = 900; // секунд ключ живёт в ssh-agent

// Подписи — функциями: язык выбирается при запуске и на каждый запрос к агенту
const typeLabel = (k) => ({ password: t('пароль'), ssh: 'ssh', token: t('токен'), payment: t('оплата'), note: t('заметка') })[k];
const nItems = (n) => i18n.plural(n, ['запись', 'записи', 'записей'], ['item', 'items']);
const periodLabel = (n) => ({ 1: t('мес'), 3: t('квартал'), 6: t('полгода'), 12: t('год'), 24: t('2 года'), 36: t('3 года'), 0: t('разово') })[n];

class UserError extends Error {
  constructor(m, code, extra) { super(m); this.code = code; this.extra = extra; }
}
const fail = (m, code, extra) => { throw new UserError(m, code, extra); };

// Ответы, которые клиент передал из терминала (когда окон macOS нет: вход по SSH и т. п.)
const answers = new AsyncLocalStorage();

// Быстрая разблокировка (Touch ID / Windows Hello): ключ хранилища в связке ключей / DPAPI.
// id записи зависит от папки и соли хранилища — после смены пароля старый ключ просто не найдётся.
const quickId = (saltB64) => 'vault-' + createHash('sha256').update(DIR + '|' + saltB64).digest('hex').slice(0, 16);
const quickEnabled = () => readJSON(CONFIG).quickUnlock !== false && (sys.QUICK || TEST);
const QOPT = { touchid: TOUCHID, dir: DIR };
const QTEST = () => path.join(DIR, 'quick-test.json');
function qStore(id, raw) {
  if (TEST) { writeJSON(QTEST(), { id, raw }); return true; }
  return sys.quickStore(id, raw, QOPT);
}
function qLoad(id, reason) {
  if (TEST) {
    fs.appendFileSync(path.join(DIR, 'test-unlock.log'), reason + '\n'); // причина окна Touch ID — для проверки
    if (process.env.SVYAZKA_TEST_QUICK === '0') return { status: 'denied' };
    const q = readJSON(QTEST());
    return process.env.SVYAZKA_TEST_QUICK === '1' && q.id === id ? { raw: q.raw } : { status: 'none' };
  }
  return sys.quickLoad(id, reason, QOPT);
}
// Подтвердить, что за компьютером владелец (для окна приложения при уже открытом агенте)
function qVerify(reason) {
  if (TEST) return { '1': 'ok', '0': 'denied' }[process.env.SVYAZKA_TEST_QUICK] || 'unavailable';
  return sys.verifyUser(reason, TOUCHID);
}
function qDelete(id) { if (TEST) fs.rmSync(QTEST(), { force: true }); else sys.quickDelete(id, QOPT); }
const GUI = sys.GUI;

// Язык сообщений: svyazka config lang → SVYAZKA_LANG → язык системы. Читается заново при каждом запросе.
const t = i18n.makeT({ en: EN });
// pref — язык клиента (агент получает его с каждым запросом): config.lang всё равно главнее
function applyLang(pref) {
  const c = readJSON(CONFIG).lang, e = process.env.SVYAZKA_LANG;
  return i18n.setLang(i18n.LANGS.includes(c) ? c : i18n.LANGS.includes(pref) ? pref : i18n.LANGS.includes(e) ? e : i18n.langFromTag(e || sys.systemLang()));
}

// Спросить у человека: тест → ответ из терминала → окно macOS → попросить клиента спросить в терминале
function prompt(kind, text) {
  if (TEST && process.env.SVYAZKA_TEST_PASSWORD != null) return process.env.SVYAZKA_TEST_PASSWORD || null;
  const ans = answers.getStore();
  if (ans && kind in ans) { const v = ans[kind]; delete ans[kind]; return v === '' || v == null ? null : v; }
  if (!GUI) fail(t('Нужен ввод в терминале'), 'NEED_INPUT', { kind, text });
  return sys.dialogInput(text);
}

/* ═════════════════════════ агент ═════════════════════════ */

const AGENT_TOKEN = core.b64e(core.rand(24));

// Один агент на папку хранилища. Замок agent.lock с pid: живой агент отвечает — новый выходит;
// замок от упавшего процесса (или pid занят чужой программой дольше секунды) — забираем.
const LOCK = path.join(DIR, 'agent.lock');
async function agentLock() {
  for (let i = 0; i < 60; i++) {
    try { fs.writeFileSync(LOCK, String(process.pid), { flag: 'wx', mode: 0o600 }); return true; }
    catch (e) { if (e.code !== 'EEXIST') throw e; }
    let pid = 0;
    try { pid = parseInt(fs.readFileSync(LOCK, 'utf8'), 10) || 0; } catch { continue; }
    let alive = false;
    try { process.kill(pid, 0); alive = pid > 0; } catch (e) { alive = e.code === 'EPERM'; }
    if (alive) {
      try { (await connect()).destroy(); return false; } catch {}
      if (i < 20) { await new Promise((r) => setTimeout(r, 50)); continue; } // только что запустился — ждём до секунды
    }
    try { if (fs.readFileSync(LOCK, 'utf8') === String(pid)) fs.unlinkSync(LOCK); } catch {}
  }
  return false;
}

async function runAgent() {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  if (!(await agentLock())) process.exit(0);
  if (!sys.WIN) { fs.chmodSync(DIR, 0o700); try { fs.unlinkSync(SOCK); } catch {} }

  const st = { key: null, salt: null, saltB64: null, iter: null, data: null, fileText: null, unlockedAt: 0, lastUse: 0 };
  let unlocking = null;
  let ui = null;
  let clipTimer = null;

  const lockNow = () => { Object.assign(st, { key: null, raw: null, salt: null, saltB64: null, data: null, fileText: null, unlockedAt: 0 }); };
  setInterval(() => {
    if (st.key && (Date.now() - st.lastUse > IDLE_MIN * 60000 || Date.now() - st.unlockedAt > MAX_HOURS * 3600000)) lockNow();
  }, 15000).unref();

  const readVault = () => { try { return fs.readFileSync(VAULT, 'utf8'); } catch { return null; } };
  const writeText = (file, text) => {
    const tmp = file + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, text, { mode: 0o600 });
    fs.renameSync(tmp, file);
  };

  // Подтянуть изменения файла (их мог сделать веб-интерфейс или sync).
  async function reload() {
    const text = readVault();
    if (!text) { lockNow(); fail(t('Хранилища нет. Создайте: svyazka init')); }
    if (text === st.fileText) return;
    const blob = JSON.parse(text);
    if (blob.salt !== st.saltB64) { lockNow(); fail(t('Мастер-пароль сменился — откройте заново: svyazka unlock')); }
    st.data = await core.decryptWith(blob, st.key);
    st.fileText = text;
  }

  async function persist() {
    const text = readVault();
    if (text && text !== st.fileText) {
      const blob = JSON.parse(text);
      if (blob.salt === st.saltB64) st.data = core.mergeData(st.data, await core.decryptWith(blob, st.key), { applyDeletes: true }).data;
    }
    const out = JSON.stringify(await core.seal(st));
    writeText(VAULT, out);
    st.fileText = out;
    devices?.changed(); // связанным устройствам рядом — сразу
  }

  /* ── синхронизация «рядом» со связанными устройствами (cli/devices.mjs) ── */
  const deviceName = () => {
    if (sys.MAC) { const n = spawnSync('scutil', ['--get', 'ComputerName'], { encoding: 'utf8' }).stdout?.trim(); if (n) return n; }
    return os.hostname().replace(/\.local$/, '');
  };
  let devices = null;
  const devCtx = {
    dir: DIR, name: process.env.SVYAZKA_DEVICE_NAME || deviceName(), uid: core.uid, t, confirm: (what) => confirmSecret(what),
    audit: (who, op, what, extra) => audit(who, op, what, extra),
    unlocked: () => !!st.key, vaultText: readVault, items: () => st.data?.items.length || 0, raw: () => core.b64e(st.raw),
    devices: () => st.data?.devices || [],
    // файл другого устройства (тот же ключ) → слить; свои надгробия у своих устройств применяются
    async merge(text) {
      const blob = JSON.parse(text);
      if (blob.salt !== st.saltB64) fail(t('На другом устройстве другое хранилище — свяжите их заново'));
      const before = JSON.stringify(st.data);
      const r = core.mergeData(st.data, await core.decryptWith(blob, st.key), { applyDeletes: true });
      st.data = r.data;
      if (JSON.stringify(st.data) !== before) await persist();
      return r.stats;
    },
    // связывание: принять хранилище и ключ другого устройства, влив в него свои ключи; прежний файл — копией рядом
    async adopt(text, rawB64) {
      const blob = JSON.parse(text);
      const raw = core.b64d(rawB64), key = await core.importRaw(raw);
      const theirs = await core.decryptWith(blob, key);
      const old = readVault();
      if (old) fs.writeFileSync(VAULT + '.before-pair-' + Date.now(), old, { mode: 0o600 });
      const oldId = st.saltB64 && quickId(st.saltB64);
      const merged = core.mergeData(theirs, st.data, { applyDeletes: false }).data;
      Object.assign(st, { key, raw, salt: core.b64d(blob.salt), saltB64: blob.salt, iter: blob.iter, data: merged, fileText: null });
      await persist();
      if (oldId) qDelete(oldId);
      if (quickEnabled() && (GUI || TEST)) qStore(quickId(st.saltB64), core.b64e(raw));
    },
    async setDevices(list) {
      const now = Date.now();
      for (const d of list) {
        const i = st.data.devices.findIndex((x) => x.id === d.id);
        if (i >= 0) st.data.devices[i] = { ...d, at: now }; else st.data.devices.push({ ...d, at: now });
        st.data.deleted = st.data.deleted.filter((x) => !(x.kind === 'device' && x.id === d.id));
      }
      await persist();
    },
    async unpair(id) {
      st.data.devices = st.data.devices.filter((x) => x.id !== id);
      core.tombstone(st.data, 'device', id);
      await persist();
    },
    loopback: TEST && process.env.SVYAZKA_TEST_NEAR_TO ? process.env.SVYAZKA_TEST_NEAR_TO.split(',').map(Number) : null,
    beaconMs: TEST ? 700 : 15000,
    debug: TEST,
  };
  devices = deviceSync(devCtx);
  devices.start();

  // opts: { password } — пароль уже известен (окно приложения); { passwordFallback: false } — только отпечаток
  async function ensureUnlocked(reason, opts = {}) {
    if (st.key) { await reload(); st.lastUse = Date.now(); return false; }
    // уже открывают (окно Touch ID для другого запроса) — дождаться; не вышло — своя попытка со своими условиями
    while (unlocking) { try { await unlocking; } catch {} }
    if (st.key) { st.lastUse = Date.now(); return false; }
    const text = readVault();
    if (!text) fail(t('Хранилища нет. Создайте: svyazka init (или svyazka import <бэкап>)'));
    unlocking = (async () => {
      const blob = JSON.parse(text);
      const id = quickId(blob.salt);
      const open = async (raw) => {
        const key = await core.importRaw(raw);
        const data = await core.decryptWith(blob, key);
        Object.assign(st, { key, raw, salt: core.b64d(blob.salt), saltB64: blob.salt, iter: blob.iter, data, fileText: text, unlockedAt: Date.now(), lastUse: Date.now() });
      };
      // 1. отпечаток
      if (opts.password == null && quickEnabled() && (GUI || TEST)) {
        // macOS: «Связка пытается открыть Связку [для Claude Code]» — помощник показывает это как есть, только если его
        // запустил агент Связки (cli/touchid.swift); окно приложения и человек в терминале — просто «открыть Связку»
        const agentName = ({ Claude: 'Claude Code', Codex: 'Codex' })[opts.by] || (String(opts.by || '').startsWith('MCP: ') ? String(opts.by).slice(5) : null);
        const q = qLoad(id, agentName ? t('открыть Связку для {0}', agentName) : t('открыть Связку'));
        if (q.raw) {
          try { await open(core.b64d(q.raw)); return; } catch { qDelete(id); } // ключ устарел — пароль сменили
        }
        if (q.status === 'denied' && opts.passwordFallback === false) fail(t('Не подтверждено'), 'DENIED');
      }
      if (opts.passwordFallback === false) fail(t('Нужен мастер-пароль'), 'NEED_PASSWORD');
      // 2. мастер-пароль
      for (let attempt = 0; attempt < 3; attempt++) {
        const pw = opts.password ?? prompt('password', reason + '\n\n' + (attempt ? t('Введите мастер-пароль (неверный, ещё раз):') : t('Введите мастер-пароль:')));
        if (pw == null) fail(t('Отменено: хранилище не открыто'));
        try {
          await open(await core.deriveRaw(pw, core.b64d(blob.salt), blob.iter));
          if (quickEnabled() && (GUI || TEST)) qStore(id, core.b64e(st.raw));
          return;
        } catch {}
        if (opts.password != null || !GUI || TEST) break; // одна попытка за запрос, повторит клиент
      }
      fail(t('Неверный мастер-пароль'), 'BAD_PASSWORD');
    })().finally(() => { unlocking = null; });
    await unlocking;
    await devices?.onUnlock().catch(() => {}); // принятое от связанных, пока было закрыто
    return true; // открыто этим запросом (с его паролем / отпечатком)
  }

  // ask — простое окно запроса на Mac (кто просит; крупно — запись и полка; одной строкой — для чего; what — под «Подробнее»),
  // в окне Touch ID тогда — короткая причина ask.reason. Без ask — как раньше: весь what в окне Touch ID.
  const confirmSecret = async (what, ask = null) => {
    // текст окна — из названий записей и команд агента: без управляющих символов, bidi и длинных строк
    what = String(what).split('\n').map((l) => oneLine(l, 400)).join('\n').slice(0, 1200);
    if (ask) ask = { head: oneLine(ask.head, 120), title: oneLine(ask.title, 300), sub: oneLine(ask.sub, 160), line: oneLine(ask.line, 200), details: what, reason: oneLine(ask.reason, 120) };
    if (TEST && process.env.SVYAZKA_TEST_CONFIRM != null) {
      fs.appendFileSync(path.join(DIR, 'test-confirm.log'), what + '\n---\n'); // текст окна — для проверки
      if (ask) fs.appendFileSync(path.join(DIR, 'test-ask.log'), JSON.stringify(ask) + '\n');
      if (process.env.SVYAZKA_TEST_CONFIRM === '1') return;
      fail(t('Не подтверждено'));
    }
    if (GUI) {
      const v = ask && sys.MAC ? sys.verifyUser(ask.reason, TOUCHID, ask) : sys.verifyUser(what, TOUCHID);
      if (v === 'ok') return;
      if (v === 'denied') fail(t('Не подтверждено ({0})', sys.verifyName()));
      if (!sys.dialogConfirm(what)) fail(t('Не подтверждено'));
      return;
    }
    // без окон: подтверждение мастер-паролем в терминале
    const pw = prompt('confirm', t('Подтвердите мастер-паролем: {0}', what));
    if (pw == null) fail(t('Не подтверждено'));
    try { await core.decryptWith(JSON.parse(st.fileText), await core.deriveKey(pw, st.salt, st.iter)); }
    catch { fail(t('Неверный мастер-пароль — не подтверждено')); }
  };

  const shelfName = (id) => st.data.shelves.find((s) => s.id === id)?.name || '—';

  function resolve(ref) {
    const items = st.data.items;
    const exact = items.find((i) => i.id === ref);
    if (exact) return exact;
    const q = ref.trim().toLowerCase();
    let pool = items;
    let title = q;
    if (q.includes('/')) {
      const [sh, ...rest] = q.split('/');
      const shelves = st.data.shelves.filter((s) => s.name.toLowerCase().includes(sh.trim()));
      if (shelves.length) { pool = items.filter((i) => shelves.some((s) => s.id === i.shelfId)); title = rest.join('/').trim(); }
    }
    let hits = pool.filter((i) => i.title.toLowerCase() === title);
    if (!hits.length) hits = pool.filter((i) => i.title.toLowerCase().includes(title));
    if (!hits.length && pool !== items) hits = pool; // «Полка/» — все записи полки
    if (!hits.length) fail(t('Не нашёл запись «{0}». Посмотрите: svyazka ls', ref));
    if (hits.length > 1) fail(t('«{0}» подходит к нескольким записям — уточните как «Полка/Название»:', ref) + '\n' + hits.map((i) => `  ${shelfName(i.shelfId)}/${i.title}`).join('\n'));
    return hits[0];
  }

  function redact(it) {
    const secrets = core.SECRET_FIELDS[it.type] || [];
    const fields = {};
    for (const [k, v] of Object.entries(it.f || {})) {
      if (secrets.includes(k) || k === 'history' || k === 'anchor' || k === 'past' || v === '' || v == null) continue;
      fields[k] = v;
    }
    return {
      id: it.id, shelf: shelfName(it.shelfId), type: it.type, title: it.title, fields,
      secrets: secrets.filter((k) => it.f?.[k]),
      history: it.type === 'payment' ? (it.f.history || []).slice(0, 5) : undefined,
      updated: new Date(it.updated || it.created || 0).toISOString().slice(0, 10),
    };
  }

  function findShelf(name, create) {
    const s = st.data.shelves.find((x) => x.name.toLowerCase() === name.trim().toLowerCase());
    if (s || !create) return s;
    const n = { id: core.uid(), name: name.trim(), color: core.COLORS[st.data.shelves.length % core.COLORS.length], created: Date.now(), updated: Date.now() };
    st.data.shelves.push(n);
    return n;
  }

  // Значения полей из запроса: обычные строки, {ask:1} — спросить в окне, {gen:N} — сгенерировать.
  // Человеческие названия полей для окна ввода
  const fieldLabel = (k) => ({ value: t('значение токена (ключ, токен, ссылку или содержимое .env)'), password: t('пароль'), privateKey: t('приватный SSH-ключ'),
    passphrase: t('пароль (passphrase) от SSH-ключа'), login: t('логин'), text: t('текст заметки'), url: t('адрес'),
    totp: t('секрет 2FA (TOTP) — строку otpauth:// или ключ из настроек 2FA'), hidden: t('скрытую заметку') })[k];

  function materialize(type, title, fields, ctx = {}) {
    const out = {};
    for (const [k, v] of Object.entries(fields || {})) {
      if (v && typeof v === 'object' && v.ask) {
        const by = ctx.who || t('Агент');
        const x = prompt('field:' + k, (ctx.shelf ? t('{0} сохраняет в Связку запись «{1}» (полка «{2}»).', by, title, ctx.shelf) : t('{0} сохраняет в Связку запись «{1}».', by, title))
          + '\n\n' + t('Вставьте сюда {0}. Агент значение не увидит — оно сразу шифруется.', fieldLabel(k) || k));
        if (x == null) fail(t('Отменено'));
        out[k] = x;
      } else if (v && typeof v === 'object' && 'gen' in v) out[k] = genPassword(v.gen);
      else out[k] = v;
    }
    if (type === 'payment') {
      if (out.amount != null) out.amount = core.normAmount(out.amount);
      if (out.currency) out.currency = String(out.currency).toUpperCase();
      if (out.period != null) {
        // агенты пишут «month» / «yearly» — понимаем слова, иначе ошибка (раньше NaN молча выпадал из сумм)
        const w = String(out.period).trim().toLowerCase();
        const p = { month: 1, monthly: 1, мес: 1, месяц: 1, quarter: 3, quarterly: 3, квартал: 3, halfyear: 6, полгода: 6,
          year: 12, yearly: 12, annual: 12, annually: 12, год: 12, once: 0, разово: 0 }[w] ?? (w === '' ? NaN : +w);
        if (!core.PERIOD_MONTHS.includes(p)) fail(t('Период оплаты — число месяцев: 1, 3, 6, 12, 24, 36 или 0 (разово); можно month / year'));
        out.period = p;
      }
      if (out.remind != null) out.remind = +out.remind;
      if (out.autoRenew != null) out.autoRenew = /^(1|true|да|yes)$/i.test(String(out.autoRenew));
      if (out.nextDate) out.anchor = +out.nextDate.slice(8, 10);
    }
    return out;
  }

  // Слить чужой файл (бэкап, другой компьютер): удаления из него — только после подтверждения человеком
  async function mergeIn(theirs, src, c) {
    let { data, stats } = core.mergeData(st.data, theirs);
    if (stats.pendingDeletes.length) {
      const list = stats.pendingDeletes.slice(0, 8).map((d) => d.title).join(', ') + (stats.pendingDeletes.length > 8 ? '…' : '');
      try {
        await confirmSecret(t('удалить записей и полок: {0} — так в файле {1}: {2} ({3})', stats.pendingDeletes.length, src, list, who(c)));
        ({ data, stats } = core.mergeData(st.data, theirs, { applyDeletes: true }));
      } catch {}
    }
    st.data = data;
    return stats;
  }

  // Одобрение команд с секретами (run-approval: off | new | always; по умолчанию new).
  // Агент впервые запускает программу с секретами записи → Touch ID / Windows Hello; ответ запоминается для пары
  // «запись + программы» (в самом хранилище — агент не может подделать). Человек в своём терминале не спрашивается.
  // an — разбор команды (cli/approval.mjs): программы (настоящие пути), ключ одобрения или null — «спрашивать всегда».
  async function approveRun(its, an, cmdText, c, conn) {
    const mode = st.data.settings.runApproval || 'new';
    if (mode === 'off' || !conn?.isAgent) return;
    const key = an.key;
    const need = mode === 'always' || !key ? its : its.filter((it) => !st.data.approvals.some((a) => a.item === it.id && a.programs === key));
    if (!need.length) return;
    const names = programNames(an.programs) || t('команду');
    const note = an.unknown ? t('Команду не разобрать заранее — спрошу каждый раз.') : an.exact ? t('Одобряется только эта команда целиком.') : t('Программы: {0}', an.programs.join(', '));
    const titles = need.map((it) => it.title).join(', ');
    await confirmSecret(t('{0} запускает {1} с секретами {2}', who(c), names, need.map(label).join(', ')) + '\n' + note + '\n' + t('Команда: {0}', oneLine(cmdText, 300)), {
      head: need.length > 1 ? t('{0} просит ключи', who(c)) : t('{0} просит ключ', who(c)),
      title: titles,
      sub: [...new Set(need.map((it) => shelfName(it.shelfId)))].join(' · '),
      line: t('для {0}: {1}', names, oneLine(cmdText, 120)),
      reason: t('разрешить {0} ключ «{1}»', who(c), oneLine(titles, 60)),
    });
    audit(c, 'approve', need.map(label).join(', '), key ? names : t('{0} (разово)', names));
    if (mode === 'new' && key) {
      st.data.approvals.push(...need.map((it) => ({ item: it.id, programs: key, at: Date.now() })));
      await persist();
    }
  }

  // Скрытые заметки и секрет 2FA в команды не отдаются: их видит только человек (svyazka get после Touch ID)
  const noCmdField = (field) => {
    if (field === 'hidden' || field === 'totp' || field === 'past') fail(t('Поле {0} не передаётся в команды — его видит только человек: svyazka get', field));
  };

  function secretEnv(it, envmap) {
    const f = it.f, env = {};
    const put = (k, v) => { if (v != null && v !== '') env[k] = String(v); };
    if (it.type === 'password') { put('SVYAZKA_LOGIN', f.login); put('SVYAZKA_PASSWORD', f.password); put('SVYAZKA_URL', f.url); }
    if (it.type === 'token') {
      put('SVYAZKA_TOKEN', f.value);
      for (const line of String(f.value || '').split('\n')) {
        const m = line.match(/^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)$/);
        if (m) env[m[1]] = m[2].trim().replace(/^(['"])(.*)\1$/, '$2');
      }
    }
    if (it.type === 'ssh') { put('SVYAZKA_HOST', f.host); put('SVYAZKA_USER', f.user); put('SVYAZKA_PORT', f.port); put('SVYAZKA_PASSPHRASE', f.passphrase); }
    if (it.type === 'note') put('SVYAZKA_TEXT', f.text);
    for (const [name, field] of Object.entries(envmap || {})) {
      noCmdField(field);
      if (!(field in f)) fail(t('В «{0}» нет поля {1}. Поля: {2}', it.title, field, Object.keys(f).join(', ')));
      put(name, f[field]);
    }
    return env;
  }

  const secretValues = (its) => its.flatMap((it) => (core.SECRET_FIELDS[it.type] || []).map((k) => it.f[k]).concat((it.f.past || []).map((p) => p.v)))
    .concat(its.filter((i) => i.type === 'token').flatMap((i) => String(i.f.value || '').split('\n').flatMap((l) => {
      // значение строки KEY=VAL — и как есть, и без кавычек (в окружение команды оно попадает без них)
      const v = l.split('=').slice(1).join('=').trim();
      return [v, v.replace(/^(['"])(.*)\1$/, '$2')];
    })))
    .filter((v) => v && String(v).length >= 4)
    .flatMap((v) => [String(v), ...String(v).split('\n').map((l) => l.trim()).filter((l) => l.length >= 8)])
    .sort((a, b) => b.length - a.length);

  function sshAdd(it, sock) {
    if (!it.f.privateKey) return false;
    if (!sock && !sys.WIN) fail(t('Нет SSH_AUTH_SOCK — ssh-agent не запущен'));
    const key = it.f.privateKey.endsWith('\n') ? it.f.privateKey : it.f.privateKey + '\n';
    const env = sock ? { ...process.env, SSH_AUTH_SOCK: sock } : { ...process.env };
    if (sys.WIN) return sshAddWindows(it, key, env);
    if (it.f.passphrase) {
      // ssh-add спрашивает passphrase через SSH_ASKPASS — отдаём её из памяти агента
      // своя новая папка (mkdtemp) и файл, которого ещё нет (wx): заранее подложить свой нельзя
      const tmp = fs.mkdtempSync(path.join(DIR, 'askpass-'));
      const ask = path.join(tmp, 'askpass.sh');
      fs.writeFileSync(ask, '#!/bin/sh\nprintf "%s" "$SVYAZKA_PP"\n', { mode: 0o700, flag: 'wx' });
      Object.assign(env, { SSH_ASKPASS: ask, SSH_ASKPASS_REQUIRE: 'force', DISPLAY: ':0', SVYAZKA_PP: it.f.passphrase });
      const r = spawnSync('ssh-add', ['-t', String(SSH_KEY_TTL), '-'], { input: key, env, encoding: 'utf8' });
      fs.rmSync(tmp, { recursive: true, force: true });
      if (r.status !== 0) fail(t('ssh-add не принял ключ: {0}', (r.stderr || '').trim()));
    } else {
      const r = spawnSync('ssh-add', ['-t', String(SSH_KEY_TTL), '-'], { input: key, env, encoding: 'utf8' });
      if (r.status !== 0) fail(t('ssh-add не принял ключ: {0}', (r.stderr || '').trim()));
    }
    return true;
  }

  // Windows: агент OpenSSH (служба ssh-agent). Срок жизни ключа он может не поддерживать — тогда убираем ключ сами.
  function sshAddWindows(it, key, env) {
    if (it.f.passphrase) fail(t('Ключи с passphrase на Windows пока не поддерживаются — уберите passphrase или используйте ключ без неё'));
    let r = spawnSync('ssh-add', ['-t', String(SSH_KEY_TTL), '-'], { input: key, env, encoding: 'utf8', windowsHide: true });
    if (r.status !== 0 && /agent|connect|pipe/i.test(r.stderr || '') && !/lifetime|constrain/i.test(r.stderr || '')) {
      fail(t('Не запущена служба ssh-agent. В PowerShell от администратора: {0}', 'Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent'));
    }
    if (r.status !== 0) {
      r = spawnSync('ssh-add', ['-'], { input: key, env, encoding: 'utf8', windowsHide: true });
      if (r.status !== 0) fail(t('ssh-add не принял ключ: {0}', (r.stderr || '').trim()));
      if (it.f.publicKey) {
        setTimeout(() => {
          let tmp;
          try {
            tmp = fs.mkdtempSync(path.join(DIR, 'pub-'));
            const pub = path.join(tmp, 'key.pub');
            fs.writeFileSync(pub, it.f.publicKey + '\n', { flag: 'wx' });
            spawnSync('ssh-add', ['-d', pub], { env, windowsHide: true });
          } catch {}
          if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
        }, SSH_KEY_TTL * 1000).unref();
      }
    }
    return true;
  }

  const audit = (caller, op, what = '', extra = '') => {
    const ts = new Date().toLocaleString('sv-SE').slice(0, 16);
    fs.appendFileSync(LOG, `${ts} | ${caller} | ${op}${what ? ' | ' + what : ''}${extra ? ' | ' + extra : ''}\n`, { mode: 0o600 });
  };
  const label = (it) => `${shelfName(it.shelfId)}/${it.title}`;
  const who = (c) => ({ Claude: 'Claude Code', Codex: 'Codex' })[c] || (String(c).startsWith('MCP: ') ? String(c).slice(5) : t('Терминал'));

  async function openForeign(blob, purpose) {
    if (st.key && blob.salt === st.saltB64) return core.decryptWith(blob, st.key);
    for (let a = 0; a < 3; a++) {
      const pw = prompt('file', purpose + '\n\n' + (a ? t('Этот файл зашифрован другим паролем (или другим хранилищем). Введите его мастер-пароль (неверный, ещё раз):')
        : t('Этот файл зашифрован другим паролем (или другим хранилищем). Введите его мастер-пароль:')));
      if (pw == null) fail(t('Отменено'));
      try { return (await core.openVault(blob, pw)).data; } catch {}
      if (!GUI || TEST) break;
    }
    fail(t('Неверный пароль файла'));
  }

  /* ── операции ── */
  const ops = {
    async status() {
      const exists = !!readVault();
      return {
        exists, unlocked: !!st.key,
        items: st.data?.items.length, shelves: st.data?.shelves.length,
        lockInMin: st.key ? Math.max(0, Math.round((IDLE_MIN * 60000 - (Date.now() - st.lastUse)) / 60000)) : null,
        ui: ui?.url || null, vault: VAULT,
      };
    },
    async lock(a, c) { lockNow(); audit(c, 'lock'); return t('Связка заблокирована'); },
    async stop(a, c) { lockNow(); audit(c, 'stop'); setTimeout(cleanupExit, 50); return t('Агент остановлен'); },
    async unlock(a, c) {
      await ensureUnlocked(t('{0} просит открыть Связку.', who(c)), { by: c });
      audit(c, 'unlock');
      return t('Открыто: {0}, автоблокировка через {1} мин без использования', nItems(st.data.items.length), IDLE_MIN);
    },

    async init(a, c) {
      if (readVault()) fail(t('Хранилище уже есть: {0}', VAULT));
      const p1 = prompt('new', t('Новое хранилище на этом компьютере.\n\nПридумайте мастер-пароль (не короче 8 символов; восстановить его нельзя):'));
      if (p1 == null) fail(t('Отменено'));
      if (p1.length < 8) fail(t('Минимум 8 символов'));
      const p2 = prompt('new2', t('Повторите мастер-пароль:'));
      if (p1 !== p2) fail(t('Пароли не совпадают'));
      const salt = core.rand(16);
      const raw = await core.deriveRaw(p1, salt);
      Object.assign(st, { key: await core.importRaw(raw), raw, salt, iter: core.ITER, data: core.newVault(i18n.lang() === 'en' ? 'USD' : 'RUB'), unlockedAt: Date.now(), lastUse: Date.now() });
      st.saltB64 = core.b64e(salt);
      await persist();
      if (quickEnabled() && (GUI || TEST)) qStore(quickId(st.saltB64), core.b64e(raw));
      audit(c, 'init');
      return t('Хранилище создано: {0}', VAULT);
    },

    async list({ shelf }, c) {
      await ensureUnlocked(t('{0} просит список записей.', who(c)), { by: c });
      if (shelf) {
        const s = st.data.shelves.find((x) => x.name.toLowerCase().includes(shelf.toLowerCase()));
        if (!s) fail(t('Нет полки «{0}»', shelf));
        return { shelf: s.name, items: st.data.items.filter((i) => i.shelfId === s.id).map(redact) };
      }
      return {
        shelves: st.data.shelves.map((s) => ({ name: s.name, count: st.data.items.filter((i) => i.shelfId === s.id).length }))
          .sort((x, y) => x.name.localeCompare(y.name, i18n.locale())),
      };
    },
    async find({ q }, c) {
      await ensureUnlocked(t('{0} ищет в Связке «{1}».', who(c), q), { by: c });
      const needle = q.toLowerCase();
      return st.data.items.filter((it) => {
        const r = redact(it);
        return [r.title, r.shelf, ...Object.values(r.fields)].join(' ').toLowerCase().includes(needle);
      }).map(redact);
    },
    async show({ ref }, c) {
      await ensureUnlocked(t('{0} смотрит запись «{1}».', who(c), ref), { by: c });
      const it = resolve(ref);
      audit(c, 'show', label(it));
      return redact(it);
    },

    async add({ type, title, shelf, fields }, c) {
      await ensureUnlocked(t('{0} добавляет запись «{1}».', who(c), title), { by: c });
      if (!core.FIELDS[type]) fail(t('Тип: password, ssh, token, payment или note'));
      if (!title) fail(t('Нужно название'));
      const s = findShelf(shelf || t('Разное'), true);
      if (st.data.items.some((i) => i.shelfId === s.id && i.type === type && i.title.toLowerCase() === title.toLowerCase())) {
        fail(t('На полке «{0}» уже есть «{1}». Изменить: svyazka set "{0}/{1}" …', s.name, title));
      }
      const f = materialize(type, title, fields, { who: who(c), shelf: s.name });
      if (type === 'payment') Object.assign(f, { currency: f.currency || st.data.settings.currency, period: f.period ?? 1, remind: f.remind ?? 7 });
      const now = Date.now();
      const it = { id: core.uid(), shelfId: s.id, type, title, f, created: now, updated: now };
      st.data.items.push(it);
      await persist();
      audit(c, 'add', label(it), t('поля: {0}', Object.keys(f).join(',')));
      return redact(it);
    },
    async set({ ref, fields, title, shelf }, c) {
      await ensureUnlocked(t('{0} меняет запись «{1}».', who(c), ref), { by: c });
      const it = resolve(ref);
      const next = materialize(it.type, it.title, fields, { who: who(c), shelf: shelfName(it.shelfId) });
      if ('past' in next) fail(t('Прошлые значения меняются только в приложении'));
      core.rememberPast(it, next); // старое значение секрета — в историю записи (90 дней; см. core.prunePast)
      Object.assign(it.f, next);
      if (title) it.title = title;
      if (shelf) it.shelfId = findShelf(shelf, true).id;
      it.updated = Date.now();
      await persist();
      audit(c, 'set', label(it), t('поля: {0}', Object.keys(fields || {}).join(',')));
      return redact(it);
    },
    async rm({ ref }, c) {
      await ensureUnlocked(t('{0} удаляет запись «{1}».', who(c), ref), { by: c });
      const it = resolve(ref);
      await confirmSecret(t('удалить «{0}» из Связки ({1})', it.title, who(c)), {
        head: t('{0} хочет удалить запись', who(c)), title: it.title, sub: shelfName(it.shelfId), reason: t('удалить «{0}»', oneLine(it.title, 60)),
      });
      st.data.items = st.data.items.filter((i) => i.id !== it.id);
      core.tombstone(st.data, 'item', it.id);
      await persist();
      audit(c, 'rm', label(it));
      return t('Удалено: {0}', label(it));
    },

    async get({ ref, field }, c) {
      if (field === 'past') fail(t('Прошлые значения видно только в приложении Связки'));
      await ensureUnlocked(t('{0} хочет прочитать секрет «{1}».', who(c), ref), { by: c });
      const it = resolve(ref);
      const k = field || (core.SECRET_FIELDS[it.type] || []).find((x) => it.f[x]) || Object.keys(it.f)[0];
      if (!(k in it.f)) fail(t('В «{0}» нет поля {1}', it.title, k));
      await confirmSecret(t('показать «{0}» → {1} ({2})', it.title, k, who(c)), {
        head: t('{0} хочет посмотреть секрет', who(c)), title: it.title, sub: `${shelfName(it.shelfId)} · ${k}`, reason: t('показать «{0}»', oneLine(it.title, 60)),
      });
      audit(c, 'get', label(it), k);
      return { value: it.f[k] };
    },
    async copy({ ref, field }, c) {
      if (field === 'past') fail(t('Прошлые значения видно только в приложении Связки'));
      await ensureUnlocked(t('{0} копирует секрет «{1}».', who(c), ref), { by: c });
      const it = resolve(ref);
      const k = field || (core.SECRET_FIELDS[it.type] || []).find((x) => it.f[x]) || Object.keys(it.f)[0];
      if (!(k in it.f)) fail(t('В «{0}» нет поля {1}', it.title, k));
      await confirmSecret(t('скопировать «{0}» → {1} ({2})', it.title, k, who(c)), {
        head: t('{0} хочет скопировать секрет', who(c)), title: it.title, sub: `${shelfName(it.shelfId)} · ${k}`, reason: t('скопировать «{0}»', oneLine(it.title, 60)),
      });
      if (!sys.clipboardSet(String(it.f[k]))) fail(sys.LINUX ? t('Буфер обмена недоступен (нужен wl-copy или xclip)') : t('Буфер обмена недоступен'));
      clearTimeout(clipTimer);
      clipTimer = setTimeout(() => sys.clipboardSet(''), 30000);
      audit(c, 'copy', label(it), k);
      return t('Скопировано в буфер: {0} → {1}. Очистится через 30 с.', label(it), k);
    },

    async sshadd({ ref, sock }, c, conn) {
      await ensureUnlocked(t('{0} подключается по SSH: «{1}».', who(c), ref), { by: c });
      const it = resolve(ref);
      if (it.type !== 'ssh') fail(t('«{0}» — не SSH-запись', it.title));
      await approveRun([it], { programs: ['ssh'], key: 'ssh' }, 'ssh ' + (it.f.user ? it.f.user + '@' : '') + (it.f.host || ''), c, conn);
      const added = sshAdd(it, sock);
      audit(c, 'ssh', label(it), added ? t('ключ в ssh-agent на 15 мин') : t('без ключа'));
      return { host: it.f.host || '', user: it.f.user || '', port: it.f.port || '', keyAdded: added, title: it.title };
    },

    // shell: cmd — одна строка для оболочки (sh -c / cmd.exe /c — Node сам правильно экранирует для Windows)
    async run({ refs, envmap, cmd, cwd, env, sock, shell, stdin }, c, conn) {
      await ensureUnlocked(t('{0} запускает команду с секретами: {1}.', who(c), cmd[0]), { by: c });
      const its = refs.map(resolve);
      // окружение команды — от клиента, но без переменных, через которые оболочка или программа выполнит чужой код
      env = cleanEnv(env);
      const an = analyze(cmd, shell, { env, cwd });
      await approveRun(its, an, shell ? cmd[0] : cmd.join(' '), c, conn);
      const senv = {};
      for (const it of its) {
        Object.assign(senv, secretEnv(it, {}));
        if (it.type === 'ssh') sshAdd(it, sock);
      }
      for (const [name, field] of Object.entries(envmap || {})) {
        noCmdField(field);
        const it = its.find((x) => x.f[field] != null && x.f[field] !== '');
        if (!it) fail(t('Ни в одной записи нет поля {0}', field));
        senv[name] = String(it.f[field]);
      }
      audit(c, 'run', its.map(label).join(', '), t('команда: {0}', path.basename(shell ? String(cmd[0]).trim().split(/\s+/)[0] : cmd[0])));
      const secrets = secretValues(its);
      return await new Promise((res) => {
        const fullEnv = { ...env, ...senv };
        if (sock || env.SSH_AUTH_SOCK) fullEnv.SSH_AUTH_SOCK = sock || env.SSH_AUTH_SOCK;
        // запускается именно тот файл, что одобрен (имя для программы — прежнее)
        const exe = !shell && !sys.WIN && an.programs.length === 1 && !an.programs[0].startsWith('?') && an.programs[0];
        const [bin, argv, extra] = shell ? [String(cmd[0]), [], { shell: true }]
          : exe && path.basename(exe) !== 'env' && !an.exact ? [exe, cmd.slice(1), { argv0: cmd[0] }] : sys.resolveSpawn(cmd[0], cmd.slice(1), fullEnv);
        // своя группа процессов (Windows — дерево): клиент пропал (Ctrl+C, закрыли терминал, MCP-клиент вышел) — гасим всё
        const child = spawn(bin, argv, { cwd, env: fullEnv, stdio: [stdin ? 'pipe' : 'ignore', 'pipe', 'pipe'], windowsHide: true, detached: !sys.WIN, ...extra });
        // ввод клиента (не TTY: cat dump.sql | keyhandoff run DB -- psql) — построчными сообщениями по тому же соединению
        if (stdin) {
          child.stdin.on('error', () => {});
          conn.onInput = (m) => {
            if (m.type === 'in') child.stdin.write(Buffer.from(m.data, 'base64'));
            else if (m.type === 'in-end') child.stdin.end();
          };
          send(conn, { type: 'want-input' });
        }
        let finished = false;
        const killTree = (now) => {
          if (finished || !child.pid) return;
          const kill = (sig) => {
            try {
              if (sys.WIN) spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
              else process.kill(-child.pid, sig);
            } catch {}
          };
          if (now === true) return kill('SIGKILL');
          kill('SIGTERM');
          setTimeout(() => { if (!finished) kill('SIGKILL'); }, 3000).unref();
        };
        conn.once('close', killTree);
        running.add(killTree); // svyazka stop / выход агента гасит и запущенные команды
        // вывод — через Redactor: значения и их кодировки → •••, хвост придерживается до следующей порции
        const pipe = (stream, type) => {
          const r = new Redactor(secrets);
          stream.setEncoding('utf8');
          let timer = null;
          const emit = (out) => {
            if (out === BROKEN) out = '\n' + t('[Связка: дальнейший вывод скрыт — сбой очистки от секретов]') + '\n';
            if (out) send(conn, { type, data: out });
          };
          stream.on('data', (d) => { emit(r.push(d)); clearTimeout(timer); timer = setTimeout(() => emit(r.idle()), 300); });
          stream.on('end', () => { clearTimeout(timer); emit(r.end()); });
        };
        pipe(child.stdout, 'out');
        pipe(child.stderr, 'err');
        child.on('error', (e) => res({ code: 127, error: t('Не удалось запустить {0}: {1}', cmd[0], e.message) }));
        child.on('close', (code) => { finished = true; running.delete(killTree); conn.off('close', killTree); setTimeout(() => res({ code: code ?? 1 }), 20); });
      });
    },

    async approvals(a, c) {
      await ensureUnlocked(t('{0} смотрит одобренные команды.', who(c)), { by: c });
      return {
        mode: st.data.settings.runApproval || 'new',
        list: st.data.approvals.map((x) => ({ ref: (() => { const it = st.data.items.find((i) => i.id === x.item); return it ? label(it) : '—'; })(), programs: x.programs, at: new Date(x.at).toISOString().slice(0, 10) })),
      };
    },
    async approvalsRevoke({ ref, programs, all }, c) {
      await ensureUnlocked(t('{0} отзывает одобрения команд.', who(c)), { by: c });
      const before = st.data.approvals.length;
      const it = all ? null : resolve(ref);
      st.data.approvals = all ? [] : st.data.approvals.filter((x) => !(x.item === it.id && (!programs || x.programs === programs)));
      await persist();
      audit(c, 'revoke', all ? '*' : label(it), programs || '');
      return t('Отозвано одобрений: {0}', before - st.data.approvals.length);
    },
    // ослабить защиту (always → new → off) — только после Touch ID: агент сам себе спрашивать не отключит
    async approvalMode({ mode }, c) {
      await ensureUnlocked(t('{0} меняет режим одобрения команд.', who(c)), { by: c });
      const rank = { off: 0, new: 1, always: 2 };
      if (!(mode in rank)) fail('keyhandoff config run-approval off|new|always');
      const cur = st.data.settings.runApproval || 'new';
      if (rank[mode] < rank[cur]) await confirmSecret(t('ослабить одобрение команд с секретами: {0} → {1} ({2})', cur, mode, who(c)));
      st.data.settings.runApproval = mode;
      await persist();
      audit(c, 'run-approval', '', `${cur} → ${mode}`);
      return mode;
    },

    async pay(a, c) {
      await ensureUnlocked(t('{0} смотрит платежи.', who(c)), { by: c });
      return st.data.items.filter((i) => i.type === 'payment').map((i) => ({
        ref: label(i), amount: i.f.amount, currency: i.f.currency, period: periodLabel(+i.f.period) || '',
        nextDate: i.f.done ? null : i.f.nextDate || null, done: !!i.f.done,
        days: i.f.nextDate && !i.f.done ? Math.round((Date.parse(i.f.nextDate) - Date.parse(core.todayISO())) / 864e5) : null,
      })).sort((x, y) => (x.nextDate || '9') < (y.nextDate || '9') ? -1 : 1);
    },
    async paid({ ref }, c) {
      await ensureUnlocked(t('{0} отмечает оплату «{1}».', who(c), ref), { by: c });
      const it = resolve(ref);
      if (it.type !== 'payment') fail(t('«{0}» — не оплата', it.title));
      core.markPaid(it);
      await persist();
      audit(c, 'paid', label(it));
      return it.f.done ? t('Отмечено: {0} оплачено', label(it)) : t('Отмечено. Следующий платёж: {0}', it.f.nextDate);
    },

    async import({ text, name }, c) {
      let src;
      try { src = JSON.parse(text); } catch { fail(t('Файл — не JSON')); }
      if (!readVault() && core.isVaultBlob(src)) {
        // первое хранилище — прямо из бэкапа (тот же пароль и соль: дальше sync без лишних вопросов)
        writeText(VAULT, text);
        await ensureUnlocked(t('Открываю хранилище из бэкапа.'));
        audit(c, 'import', name, t('новое хранилище из бэкапа'));
        return t('Хранилище создано из бэкапа: {0}', nItems(st.data.items.length));
      }
      await ensureUnlocked(t('{0} импортирует файл {1}.', who(c), name), { by: c });
      if (core.isPlainImport(src)) {
        const { shelves, items, newShelves, skipped } = core.planPlainImport(st.data, src);
        st.data.shelves = shelves;
        st.data.items.push(...items);
        await persist();
        audit(c, 'import', name, t('открытый JSON: +{0}', items.length));
        return t('Добавлено записей: {0}, новых полок: {1}, пропущено (дубли/пустые): {2}.', items.length, newShelves, skipped)
          + '\n' + t('⚠ Файл {0} не зашифрован — удалите его.', name);
      }
      if (!core.isVaultBlob(src)) fail(t('Это не файл Связки'));
      const theirs = await openForeign(src, t('Импорт бэкапа {0}.', name));
      const stats = await mergeIn(theirs, name, c);
      await persist();
      audit(c, 'import', name, t('слияние: +{0} ~{1} -{2}', stats.added, stats.updated, stats.removed));
      return t('Объединено: новых {0}, обновлено {1}, удалено {2}', stats.added, stats.updated, stats.removed);
    },

    // Выгрузка для другого менеджера паролей: открытый файл, поэтому только после Touch ID / Windows Hello
    async export({ file, format }, c) {
      await ensureUnlocked(t('{0} выгружает Связку в файл.', who(c)), { by: c });
      if (!['csv', 'bitwarden'].includes(format)) fail(t('Формат: csv или bitwarden'));
      if (!path.isAbsolute(file)) fail(t('Нужен полный путь к файлу'));
      await confirmSecret(t('выгрузить ВСЕ записи без шифрования в {0} ({1})', path.basename(file), who(c)));
      const text = format === 'csv' ? foreign.toCSV(st.data) : foreign.toBitwarden(st.data);
      fs.writeFileSync(file, text, { mode: 0o600, flag: 'wx' });
      audit(c, 'export', path.basename(file), format);
      const n = format === 'csv' ? st.data.items.filter((i) => i.type === 'password').length : st.data.items.length;
      return t('Выгружено записей: {0} → {1}', n, file) + '\n' + t('⚠ Файл не зашифрован: импортируйте его и сразу удалите.');
    },

    async sync(a, c) {
      await ensureUnlocked(t('{0} делает бэкап Связки.', who(c)), { by: c });
      const DIRS = syncDir();
      const mine = `svyazka-${HOST}.json`;
      fs.mkdirSync(DIRS, { recursive: true });
      const state = readJSON(STATE);
      const last = state.lastSync || 0;
      const lines = [];
      const files = fs.readdirSync(DIRS).filter((f) => f.endsWith('.json') && f !== mine);
      for (const f of files) {
        const p = path.join(DIRS, f);
        if (fs.statSync(p).mtimeMs <= last) continue;
        // один плохой файл (чужой пароль, испорчен, отказ) не срывает весь sync
        try {
          const blob = JSON.parse(fs.readFileSync(p, 'utf8'));
          if (!core.isVaultBlob(blob)) continue;
          const theirs = await openForeign(blob, t('Синхронизация: файл {0}.', f));
          const stats = await mergeIn(theirs, f, c);
          lines.push(t('← {0}: новых {1}, обновлено {2}, удалено {3}', f, stats.added, stats.updated, stats.removed)
            + (stats.pendingDeletes.length ? ' ' + t('(не удалено без подтверждения: {0})', stats.pendingDeletes.length) : ''));
        } catch (e) { lines.push(t('⚠ {0} пропущен: {1}', f, e.message)); }
      }
      const placeholders = fs.readdirSync(DIRS).filter((f) => f.endsWith('.json.icloud'));
      if (placeholders.length) lines.push(t('⚠ Ещё не скачаны из iCloud: {0} — откройте папку в Finder и повторите', placeholders.join(', ')));
      st.data.meta.lastBackup = Date.now();
      await persist();
      fs.copyFileSync(VAULT, path.join(DIRS, mine));
      writeJSON(STATE, { ...state, lastSync: Date.now() });
      lines.push(t('→ {0} ({1}, зашифровано)', path.join(DIRS, mine), nItems(st.data.items.length)));
      audit(c, 'sync', '', t('{0} с других компьютеров', i18n.plural(lines.length - 1, ['файл', 'файла', 'файлов'], ['file', 'files'])));
      return lines.join('\n') + '\n' + t('На другом компьютере с той же папкой: svyazka sync — изменения сольются.');
    },

    // Адрес окна с одноразовым кодом получает только приложение Связки (Mac); остальным агент сам открывает окно в браузере —
    // так код не попадает в руки агента-нейросети, а использованный код больше не действует.
    async ui(a, c, conn) {
      if (!ui) ui = await startUI();
      const url = ui.issue() + '&lang=' + i18n.lang();
      if (a.print) {
        if (!conn?.peer?.app) fail(t('Адрес окна выдаётся только приложению Связки. Открыть окно: svyazka ui'));
        audit(c, 'ui');
        return { url };
      }
      audit(c, 'ui');
      // тестовый режим: окно не открываем, адрес — в файл для проверки
      if (TEST) fs.writeFileSync(path.join(DIR, 'test-opened-url'), url); else sys.openUrl(url);
      return { opened: true };
    },
    async log({ n }) {
      try { return fs.readFileSync(LOG, 'utf8').trim().split('\n').slice(-(n || 30)).join('\n'); } catch { return t('Журнал пуст'); }
    },
  };

  // Окно: адрес с одноразовым кодом (2 минуты) → POST /api/session меняет его на ключ сеанса. Ключи сеансов живут, пока
  // работает агент. /api/unlock отдаёт ключ хранилища только после Touch ID / пароля; неверные пароли — с растущей паузой.
  function startUI() {
    const code = () => core.b64e(core.rand(24)).replace(/[+/=]/g, '');
    const boots = new Map(), sessions = new Set();
    let fails = 0, blockedUntil = 0;
    const authed = (req) => sessions.has(req.headers['x-svyazka-token']);
    const SEC = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "frame-ancestors 'none'",
      'Cross-Origin-Resource-Policy': 'same-origin', 'Referrer-Policy': 'no-referrer' };
    const allow = new Set(['/index.html', '/app.js', '/core.js', '/i18n.js', '/importers.js', '/lang/en-app.js', '/lang/en-cli.js', '/styles.css', '/icons/icon.svg', '/icons/icon-512.png']);
    const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png' };
    return new Promise((res, rej) => {
      const srv = http.createServer((req, rsp) => {
        for (const [k, v] of Object.entries(SEC)) rsp.setHeader(k, v);
        const host = req.headers.host || '';
        if (host !== `127.0.0.1:${srv.address().port}`) { rsp.writeHead(403); return rsp.end(); }
        // запросы с чужих сайтов (браузер помечает их сам) — отказ
        const site = req.headers['sec-fetch-site'];
        if (site && site !== 'same-origin' && site !== 'none') { rsp.writeHead(403); return rsp.end(); }
        const url = new URL(req.url, 'http://x');
        applyLang();
        if (url.pathname === '/api/session') {
          const b = req.headers['x-svyazka-boot'], exp = boots.get(b);
          boots.delete(b);
          if (req.method !== 'POST' || !exp || exp < Date.now()) { rsp.writeHead(403); return rsp.end(); }
          const s = code();
          sessions.add(s);
          rsp.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
          return rsp.end(JSON.stringify({ session: s }));
        }
        // язык из настроек окна: { lang: 'ru' | 'en' } → config.json (тот же, что svyazka config lang)
        // связать устройство (только из окна: агентам нельзя) — шаги и состояние
        if (url.pathname === '/api/pair') {
          if (!authed(req) || req.method !== 'POST') { rsp.writeHead(403); return rsp.end(); }
          let body = '';
          req.setEncoding('utf8');
          req.on('data', (d) => { body += d; if (body.length > 4096) req.destroy(); });
          req.on('end', async () => {
            let a = {};
            try { a = JSON.parse(body || '{}'); } catch {}
            const json = (code, v) => { rsp.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); rsp.end(JSON.stringify(v)); };
            try { json(200, await devices.ui(a)); } catch (e) { json(400, { error: e.message }); }
          });
          return;
        }
        if (url.pathname === '/api/lang') {
          if (!authed(req) || req.method !== 'POST') { rsp.writeHead(403); return rsp.end(); }
          let body = '';
          req.setEncoding('utf8');
          req.on('data', (d) => { body += d; if (body.length > 256) req.destroy(); });
          req.on('end', () => {
            let l = null;
            try { l = JSON.parse(body).lang; } catch {}
            if (!i18n.LANGS.includes(l)) { rsp.writeHead(400); return rsp.end(); }
            writeJSON(CONFIG, { ...readJSON(CONFIG), lang: l });
            applyLang();
            rsp.writeHead(204); rsp.end();
          });
          return;
        }
        if (url.pathname === '/api/unlock' || url.pathname === '/api/lock') {
          if (!authed(req) || req.method !== 'POST') { rsp.writeHead(403); return rsp.end(); }
          if (url.pathname === '/api/lock') { lockNow(); audit(t('приложение'), 'lock'); rsp.writeHead(204); return rsp.end(); }
          let body = '';
          req.setEncoding('utf8');
          req.on('data', (d) => { body += d; if (body.length > 4096) req.destroy(); });
          req.on('end', async () => {
            let a = {};
            try { a = JSON.parse(body || '{}'); } catch {}
            const json = (code, v) => { rsp.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); rsp.end(JSON.stringify(v)); };
            // Окно приложения всегда требует владельца: отпечаток или верный мастер-пароль — даже если агент уже открыт.
            try {
              const byPassword = typeof a.password === 'string';
              if (byPassword && Date.now() < blockedUntil) fail(t('Слишком много неверных паролей — подождите {0} с', Math.ceil((blockedUntil - Date.now()) / 1000)), 'RATE');
              if (st.key) {
                await reload();
                if (byPassword) {
                  const raw = await core.deriveRaw(a.password, st.salt, st.iter);
                  if (raw.length !== st.raw.length || !raw.every((b, i) => b === st.raw[i])) fail(t('Неверный мастер-пароль'), 'BAD_PASSWORD');
                  if (quickEnabled() && (GUI || TEST)) qStore(quickId(st.saltB64), core.b64e(st.raw));
                } else {
                  if (!quickEnabled() || !(GUI || TEST)) fail(t('Нужен мастер-пароль'), 'NEED_PASSWORD');
                  const v = qVerify(t('открыть Связку'));
                  if (v === 'denied') fail(t('Не подтверждено'), 'DENIED');
                  if (v !== 'ok') fail(t('Нужен мастер-пароль'), 'NEED_PASSWORD');
                }
                st.lastUse = Date.now();
              } else {
                const own = await ensureUnlocked(t('Связка'), byPassword ? { password: a.password } : { passwordFallback: false });
                // открыл кто-то другой, пока ждали, — пароль окна всё равно должен быть верным
                if (!own && byPassword) {
                  const raw = await core.deriveRaw(a.password, st.salt, st.iter);
                  if (raw.length !== st.raw.length || !raw.every((b, i) => b === st.raw[i])) fail(t('Неверный мастер-пароль'), 'BAD_PASSWORD');
                }
              }
              fails = 0;
              audit(t('приложение'), 'unlock', '', byPassword ? t('паролем') : sys.verifyName());
              json(200, { raw: core.b64e(st.raw), salt: st.saltB64, iter: st.iter, verify: sys.verifyName() });
            } catch (e) {
              // после 5 неверных паролей — пауза 30 с, дальше вдвое дольше (до 15 минут)
              if (e.code === 'BAD_PASSWORD' && ++fails >= 5) blockedUntil = Date.now() + Math.min(30e3 * 2 ** (fails - 5), 15 * 60e3);
              json(401, { code: e.code || 'ERROR', error: e.message });
            }
          });
          return;
        }
        if (url.pathname === '/api/vault') {
          if (!authed(req)) { rsp.writeHead(403); return rsp.end(); }
          if (req.method === 'GET') {
            const text = readVault();
            rsp.writeHead(text ? 200 : 204, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            return rsp.end(text || undefined);
          }
          if (req.method === 'PUT') {
            let body = '';
            req.setEncoding('utf8');
            req.on('data', (d) => { body += d; if (body.length > 16e6) req.destroy(); });
            req.on('end', () => {
              try { if (!core.isVaultBlob(JSON.parse(body))) throw 0; } catch { rsp.writeHead(400); return rsp.end(); }
              // прежняя версия файла — рядом (vault.json.bak): одна ошибка окна не теряет хранилище
              try { if (fs.existsSync(VAULT)) fs.copyFileSync(VAULT, VAULT + '.bak'); } catch {}
              writeText(VAULT, body);
              rsp.writeHead(204); rsp.end();
            });
            return;
          }
          if (req.method === 'DELETE') {
            if (fs.existsSync(VAULT)) fs.renameSync(VAULT, VAULT + '.deleted-' + Date.now());
            lockNow();
            rsp.writeHead(204); return rsp.end();
          }
          rsp.writeHead(405); return rsp.end();
        }
        const p = url.pathname === '/' ? '/index.html' : url.pathname;
        if (!allow.has(p)) { rsp.writeHead(404); return rsp.end(); }
        fs.readFile(path.join(WEBROOT, p), (e, buf) => {
          if (e) { rsp.writeHead(404); return rsp.end(); }
          rsp.writeHead(200, { 'Content-Type': types[path.extname(p)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
          rsp.end(buf);
        });
      });
      const saved = +readJSON(STATE).uiPort || 0;
      const done = () => {
        const port = srv.address().port;
        if (port !== saved) writeJSON(STATE, { ...readJSON(STATE), uiPort: port });
        res({
          issue() {
            const now = Date.now();
            for (const [k, v] of boots) if (v < now) boots.delete(k);
            const b = code();
            boots.set(b, now + 120e3);
            return `http://127.0.0.1:${port}/?t=${b}`;
          },
        });
      };
      srv.once('error', (e) => {
        if (saved && e.code === 'EADDRINUSE') { srv.once('error', rej); srv.listen(0, '127.0.0.1', done); }
        else rej(e);
      });
      srv.listen(saved, '127.0.0.1', done);
    });
  }

  // Окно Связки на Mac — ему (и только ему) агент отдаёт адрес интерфейса по `ui --print`
  // (Keyhandoff.app в /Applications или ~/Applications; до 2.5 — ~/Applications/Связка.app)
  const APP_EXE = sys.MAC ? ['/Applications', path.join(HOME, 'Applications')].flatMap((d) => ['Keyhandoff.app', 'Связка.app']
    .map((a) => path.join(d, a, 'Contents', 'MacOS', 'Svyazka'))) : null;
  async function peerOf(conn) {
    // тестовый режим (не входит в релиз): кем считать собеседника — задаёт проверка
    if (TEST && process.env.SVYAZKA_TEST_PEER) {
      const kind = process.env.SVYAZKA_TEST_PEER;
      return { pid: 0, kind: kind === 'app' ? 'unknown' : kind, agent: kind === 'agent' ? 'Claude' : null, app: kind === 'app', chain: [] };
    }
    try { return await sys.identifyPeer(conn, { appExe: APP_EXE }); } catch { return null; }
  }

  const running = new Set(); // запущенные команды run: функции, гасящие их группу процессов
  const server = net.createServer((conn) => {
    let buf = '';
    conn.setEncoding('utf8');
    conn.on('error', () => {});
    let started = false;
    conn.on('data', async (d) => {
      buf += d;
      // после запроса по тому же соединению идёт только ввод для run (stdin): {type:'in'} / {type:'in-end'}
      if (started) {
        let j;
        while ((j = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, j); buf = buf.slice(j + 1); try { conn.onInput?.(JSON.parse(l)); } catch {} }
        return;
      }
      const i = buf.indexOf('\n');
      if (i < 0) return;
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      started = true;
      let req;
      try { req = JSON.parse(line); } catch { return conn.end(); }
      if (sys.WIN && req.token !== AGENT_TOKEN) return conn.destroy();
      applyLang(req.lang);
      const op = ops[req.op];
      try {
        if (!op) fail(t('Неизвестная операция {0}', req.op));
        // Кто спрашивает — решает агент Связки по процессу на том конце сокета (ядро называет его PID), не по словам клиента.
        // Человек — процесс в окне терминала без программы агента среди предков; всё остальное (и Windows, где процесс
        // не определить) — агент: для него действуют одобрение программ и Touch ID.
        conn.peer = await peerOf(conn);
        const mcp = typeof req.caller === 'string' && /^MCP: [\p{L}\p{N} ._-]{1,40}$/u.test(req.caller) ? req.caller : null;
        const human = conn.peer?.kind === 'human';
        // название — для журнала и окон; «терминал» пишется только для проверенного человека
        const who = human ? t('терминал') : mcp || conn.peer?.agent
          || (!conn.peer && ['Claude', 'Codex'].includes(req.caller) ? req.caller : t('программа'));
        conn.isAgent = !human;
        const result = await answers.run({ ...(req.answers || {}) }, () => op(req.args || {}, who, conn));
        send(conn, { type: 'done', ok: true, result });
      } catch (e) {
        send(conn, { type: 'done', ok: false, error: e instanceof UserError ? e.message : t('Ошибка агента: {0}', e.message), code: e.code, extra: e.extra });
      }
      conn.end();
    });
  });
  if (sys.WIN) {
    server.listen(0, '127.0.0.1', () => writeJSON(AGENT_FILE, { port: server.address().port, token: AGENT_TOKEN, pid: process.pid }));
  } else {
    server.listen(SOCK, () => fs.chmodSync(SOCK, 0o600));
  }
  function cleanupExit() {
    try { sys.WIN ? fs.unlinkSync(AGENT_FILE) : fs.unlinkSync(SOCK); } catch {}
    for (const k of running) k(true);
    process.exit(0);
  }
  process.on('exit', () => { try { if (fs.readFileSync(LOCK, 'utf8') === String(process.pid)) fs.unlinkSync(LOCK); } catch {} });
  process.on('SIGTERM', cleanupExit);
  process.on('SIGINT', cleanupExit);
}

// Одна строка для окна подтверждения: без переводов строк, управляющих и невидимых символов (bidi), не длиннее max
function oneLine(s, max = 300) {
  const v = String(s ?? '').replace(/\r?\n/g, ' ⏎ ').replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, ' ').replace(/\s{2,}/g, ' ').trim();
  return v.length > max ? v.slice(0, max - 1) + '…' : v;
}

// выйти, когда весь вывод дошёл до получателя (process.exit сразу обрезал бы вывод в трубу на ~64 КБ)
function exitFlushed(code) {
  process.exitCode = code;
  process.stdout.write('', () => process.stderr.write('', () => process.exit(code)));
}

function send(conn, msg) { if (!conn.destroyed) conn.write(JSON.stringify(msg) + '\n'); }

function genPassword(n = 24) {
  const cs = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+?';
  const max = 256 - (256 % cs.length);
  let out = '';
  while (out.length < n) for (const x of core.rand(n * 2)) if (x < max && out.length < n) out += cs[x % cs.length];
  return out;
}

const readJSON = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return {}; } };
const writeJSON = (p, v) => fs.writeFileSync(p, JSON.stringify(v, null, 1), { mode: 0o600 });

/* ═════════════════════════ клиент ═════════════════════════ */

// Кто вызвал: Claude Code, Codex или человек в терминале — для окон подтверждения и журнала.
let caller = (() => {
  if (process.env.CLAUDECODE) return 'Claude';
  if (Object.keys(process.env).some((k) => k.startsWith('CODEX_'))) return 'Codex';
  for (const name of sys.parentNames()) {
    if (name.includes('codex')) return 'Codex';
    if (name === 'claude' || name.includes('claude code')) return 'Claude';
  }
  return 'терминал';
})();

function connect() {
  return new Promise((res, rej) => {
    let c;
    if (sys.WIN) {
      const a = readJSON(AGENT_FILE);
      if (!a.port) return rej(new Error(t('агент не запущен')));
      c = net.createConnection({ port: a.port, host: '127.0.0.1' });
      c.token = a.token;
    } else c = net.createConnection(SOCK);
    c.once('connect', () => res(c));
    c.once('error', rej);
  });
}
async function ensureAgent() {
  try { return await connect(); } catch {}
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const child = spawn(process.execPath, [SCRIPT, '__agent'], { detached: true, stdio: 'ignore', windowsHide: true, env: Object.fromEntries(Object.entries(process.env).filter(([k]) => k !== 'CLAUDECODE' && !k.startsWith('CODEX_'))) });
  child.unref();
  for (let i = 0; i < 100; i++) {
    await new Promise((r) => setTimeout(r, 50));
    try { return await connect(); } catch {}
  }
  throw new UserError(t('Агент Связки не запустился'));
}
function ttyAsk(question) {
  return new Promise((res) => {
    process.stderr.write(question);
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr, terminal: true });
    rl._writeToOutput = () => {};
    rl.on('line', (l) => { rl.close(); process.stderr.write('\n'); res(l); });
    rl.on('SIGINT', () => { rl.close(); process.stderr.write('\n'); res(null); });
  });
}

// sink — куда идёт вывод run (по умолчанию в терминал; MCP-сервер собирает его в ответ)
async function callOnce(op, args, ans, sink) {
  const c = await ensureAgent();
  return new Promise((res, rej) => {
    let buf = '';
    c.setEncoding('utf8');
    c.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const m = JSON.parse(buf.slice(0, i));
        buf = buf.slice(i + 1);
        if (m.type === 'out') sink ? sink.out(m.data) : process.stdout.write(m.data);
        else if (m.type === 'err') sink ? sink.err(m.data) : process.stderr.write(m.data);
        else if (m.type === 'want-input' && !sink) {
          // команда ждёт ввод: отдаём свой stdin (только не терминал — интерактивного TTY у run нет)
          if (process.stdin.isTTY) { c.write(JSON.stringify({ type: 'in-end' }) + '\n'); continue; }
          process.stdin.on('data', (b) => c.write(JSON.stringify({ type: 'in', data: Buffer.from(b).toString('base64') }) + '\n'));
          process.stdin.on('end', () => c.write(JSON.stringify({ type: 'in-end' }) + '\n'));
        }
        else if (m.type === 'done') m.ok ? res(m.result) : rej(new UserError(m.error, m.code, m.extra));
      }
    });
    c.on('error', rej);
    c.on('close', () => rej(new UserError(t('Агент оборвал соединение'))));
    c.write(JSON.stringify({ op, args, caller, answers: ans, token: c.token, lang: i18n.lang(), tty: !sink && !!process.stdin.isTTY }) + '\n');
  });
}

// Окон нет (SSH, сервер) — агент просит ввод, спрашиваем в терминале и повторяем запрос.
async function call(op, args = {}, sink) {
  const ans = {};
  for (let tries = 0; ; tries++) {
    try { return await callOnce(op, args, ans, sink); }
    catch (e) {
      const retry = e.code === 'NEED_INPUT' || (e.code === 'BAD_PASSWORD' && 'password' in ans);
      if (!retry || tries > 6) throw e;
      if (!process.stdin.isTTY) {
        throw new UserError(t('Связка ждёт ввода пароля, а окна недоступны и терминала нет.') + '\n'
          + t('Откройте её сами в терминале: svyazka unlock — и повторите команду.'));
      }
      if (e.code === 'BAD_PASSWORD') { delete ans.password; process.stderr.write(t('Неверный мастер-пароль.') + '\n'); }
      const { kind, text } = e.extra || { kind: 'password', text: t('Мастер-пароль:') };
      const v = await ttyAsk(text.replace(/\n\n/g, '\n') + ' ');
      if (v == null) throw new UserError(t('Отменено'));
      ans[kind] = v;
    }
  }
}

// --login x --private-key @~/.ssh/id --password gen --value - --passphrase ask
function parseFields(type, argv) {
  const fields = {};
  const rest = {};
  const known = new Set((core.FIELDS[type] || []).map((f) => f.k));
  const secrets = new Set(core.SECRET_FIELDS[type] || []);
  const camel = (s) => s.replace(/-([a-z])/g, (_, x) => x.toUpperCase());
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) fail(t('Непонятный аргумент: {0}', a));
    let [k, v] = a.slice(2).split(/=(.*)/s);
    if (v === undefined) v = argv[++i];
    if (v === undefined) fail(t('Нет значения для {0}', a));
    k = camel(k);
    if (['shelf', 'title', 'json'].includes(k)) { rest[k] = v; continue; }
    if (!known.has(k)) fail(t('У типа {0} нет поля {1}. Поля: {2}', type, k, [...known].join(', ')));
    if (v === 'ask') fields[k] = { ask: 1 };
    else if (/^gen(:\d+)?$/.test(v)) {
      const n = +(v.split(':')[1] || 24);
      if (n < 8 || n > 256) fail(t('Длина gen — от 8 до 256 символов'));
      fields[k] = { gen: n };
    }
    else if (v === '-') fields[k] = fs.readFileSync(0, 'utf8').replace(/\n$/, '');
    else if (v.startsWith('@')) {
      const p = v.slice(1).replace(/^~(?=\/)/, HOME);
      fields[k] = fs.readFileSync(p, 'utf8').replace(/\n$/, '');
      if (k === 'privateKey' && !fields.publicKey && fs.existsSync(p + '.pub')) fields.publicKey = fs.readFileSync(p + '.pub', 'utf8').trim();
    } else if (secrets.has(k)) {
      fail(t('Секрет {0} не передаётся текстом в командной строке (останется в истории). Используйте {1} @файл, - (из stdin), ask (ввести в окне) или gen (сгенерировать).', k, a.split('=')[0]));
    } else fields[k] = v;
  }
  return { fields, rest };
}

function printItem(r) {
  console.log(`${r.shelf} / ${r.title}  [${typeLabel(r.type) || r.type}]`);
  for (const [k, v] of Object.entries(r.fields)) {
    const s = String(v);
    console.log(`  ${k}: ${s.includes('\n') ? '\n    ' + s.split('\n').join('\n    ') : s}`);
  }
  if (r.secrets.length) console.log('  ' + t('секреты (скрыты): {0}', r.secrets.join(', ')));
  if (r.history?.length) console.log('  ' + t('оплаты: {0}', r.history.map((h) => h.date).join(', ')));
  console.log('  ' + t('изменено: {0}', r.updated));
}
const subtitle = (r) => {
  const f = r.fields;
  return ({
    password: f.login || f.url, ssh: f.host ? `${f.user ? f.user + '@' : ''}${f.host}${f.port ? ':' + f.port : ''}` : '',
    token: f.usage, payment: f.amount ? `${f.amount} ${f.currency} / ${periodLabel(+f.period) || ''}${f.nextDate ? ', ' + t('след. {0}', f.nextDate) : ''}` : (f.nextDate || ''),
    note: (f.text || '').split('\n')[0],
  })[r.type] || '';
};

// Справка — по строке: каждая переводится целиком (вместе с выравниванием колонок)
const appVersion = () => { try { return JSON.parse(fs.readFileSync(path.join(WEBROOT, 'package.json'), 'utf8')).version; } catch { return '0.0.0'; } };
// подсказка в status: последняя проверка нашла новую версию
function updateHint() {
  const u = readJSON(STATE).update;
  const cur = appVersion();
  const nv = (a, b) => { const x = a.split('.').map(Number), y = b.split('.').map(Number); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };
  return u?.latest && nv(u.latest, cur) ? '\n' + t('Доступна версия {0}: svyazka update', u.latest) : '';
}

const help = () => [
  t('svyazka — Связка: ключница для людей и ИИ-агентов (секреты не показываются без Touch ID / Windows Hello)'),
  t('  (та же команда: keyhandoff, kh)'),
  '',
  t('  svyazka status | unlock | lock | stop   состояние, открыть (окно с паролем), закрыть, остановить агент'),
  t('  svyazka init                            создать пустое хранилище на этом компьютере'),
  t('  svyazka import <файл>                   бэкап Связки, svyazka-import.json, Bitwarden, 1Password, KeePassXC, браузеры'),
  t('  svyazka export <файл> [--format csv|bitwarden]  выгрузить для другого менеджера (после Touch ID; файл открытый)'),
  t('  svyazka ls [полка]                      полки / записи полки (без секретов)'),
  t('  svyazka find <текст>                    поиск по названиям и открытым полям'),
  t('  svyazka show <запись>                   открытые поля и какие секреты есть'),
  t('  svyazka add <тип> <название> --shelf П [--поле значение]...'),
  t('        типы: password ssh token payment note'),
  t('        секреты: --password gen | --private-key @~/.ssh/key | --value - (stdin) | --passphrase ask (окно)'),
  t('  svyazka set <запись> [--поле значение]... [--title Н] [--shelf П]'),
  t('  svyazka rm <запись>                     удалить (Touch ID / Windows Hello)'),
  t('  svyazka run <запись> [--ref <ещё>]... [--env ИМЯ=поле]... -- команда ...'),
  t('        секреты попадают в переменные окружения команды; в выводе они заменяются на •••'),
  t('        по умолчанию: SVYAZKA_LOGIN/PASSWORD/URL, SVYAZKA_TOKEN (+ строки KEY=VAL из токена),'),
  t('        SVYAZKA_HOST/USER/PORT; ssh-ключи — в ssh-agent на 15 мин'),
  t('  svyazka ssh <запись> [-- аргументы ssh]  подключиться ключом из Связки (ключ не пишется на диск)'),
  t('  svyazka ssh-add <запись>                ключ в ssh-agent на 15 мин (для scp, rsync, git)'),
  t('  svyazka get <запись> [поле]             показать секрет (Touch ID / Windows Hello)'),
  t('  svyazka copy <запись> [поле]            в буфер обмена на 30 с (Touch ID / Windows Hello)'),
  t('  svyazka pay | paid <запись>             платежи / отметить оплату'),
  t('  svyazka sync                            бэкап и обмен между компьютерами через папку (iCloud Drive, OneDrive…)'),
  t('  svyazka config [sync-dir <папка>]       настройки: где лежат файлы, папка для sync'),
  t('  svyazka config quick-unlock on|off      открывать Связку по Touch ID / Windows Hello (по умолчанию включено)'),
  t('  svyazka config lang ru|en|auto          язык сообщений (auto — как в системе)'),
  t('  svyazka ui                              открыть интерфейс Связки в браузере'),
  t('  svyazka approvals [revoke <запись> | --all]  какие программы агентам разрешено запускать с секретами'),
  t('  svyazka config run-approval off|new|always   спрашивать ли человека (по умолчанию — для новых программ)'),
  t('  svyazka update [--check]                обновиться до последнего релиза (подпись автора проверяется)'),
  t('  svyazka mcp [config]                    MCP-сервер для Cursor, Claude Desktop, Gemini CLI; config — строка для их настроек'),
  t('  svyazka log [N]                         журнал действий'),
  '',
  t('  <запись> — название, часть названия или «Полка/Название». --json — вывод в JSON.'),
].join('\n');

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  applyLang();
  if (cmd === '__agent') return runAgent();
  const json = argv.includes('--json');
  const args = argv.slice(1).filter((a) => a !== '--json');
  const out = (v, human) => (json ? console.log(JSON.stringify(v, null, 1)) : human(v));

  switch (cmd) {
    case undefined: case 'help': case '-h': case '--help':
      return console.log(help());
    case 'status': return out(await call('status'), (s) => console.log((
      !s.exists ? t('Хранилища нет ({0}). Создать: svyazka init или svyazka import <бэкап>', s.vault)
        : s.unlocked ? t('Открыто: {0} на {1}, заблокируется через {2} мин без использования', nItems(s.items),
          i18n.plural(s.shelves, ['полке', 'полках', 'полках'], ['shelf', 'shelves']), s.lockInMin) + (s.ui ? '\n' + t('Интерфейс: открыт') : '')
          : t('Заблокировано. Откроется само при первой команде (окно с паролем) или: svyazka unlock'))
        + updateHint()));
    case 'stop':
      try { await connect().then((c) => c.destroy()); } catch { return console.log(t('Агент не запущен')); }
      return console.log(await call('stop'));
    case 'unlock': case 'lock': case 'init':
      return console.log(await call(cmd));
    case 'ls': return out(await call('list', { shelf: args.join(' ') || null }), (r) => {
      if (r.shelves) {
        if (!r.shelves.length) return console.log(t('Пусто'));
        for (const s of r.shelves) console.log(`${s.name}  (${s.count})`);
      } else {
        console.log(`${r.shelf}:`);
        for (const i of r.items) console.log(`  [${typeLabel(i.type)}] ${i.title}${subtitle(i) ? ' — ' + subtitle(i) : ''}${i.secrets.length ? '  🔒' + i.secrets.join(',') : ''}`);
      }
    });
    case 'find': return out(await call('find', { q: args.join(' ') }), (r) => {
      if (!r.length) return console.log(t('Ничего не найдено'));
      for (const i of r) console.log(`${i.shelf}/${i.title}  [${typeLabel(i.type)}]${subtitle(i) ? ' — ' + subtitle(i) : ''}`);
    });
    case 'show': return out(await call('show', { ref: args.join(' ') }), printItem);
    case 'add': {
      const [type, title, ...rest] = args;
      if (!type || !title) fail(t('svyazka add <тип> <название> --shelf Полка [--поле значение]...'));
      const { fields, rest: o } = parseFields(type, rest);
      return out(await call('add', { type, title, shelf: o.shelf, fields }), (r) => { console.log(t('Добавлено:')); printItem(r); });
    }
    case 'set': {
      const [ref, ...rest] = args;
      if (!ref) fail(t('svyazka set <запись> --поле значение ...'));
      const shown = await call('show', { ref });
      const { fields, rest: o } = parseFields(shown.type, rest);
      return out(await call('set', { ref: shown.id, fields, title: o.title, shelf: o.shelf }), (r) => { console.log(t('Изменено:')); printItem(r); });
    }
    case 'rm': return console.log(await call('rm', { ref: args.join(' ') }));
    case 'get': {
      const [ref, field] = args;
      const r = await call('get', { ref, field });
      return process.stdout.write(String(r.value) + (process.stdout.isTTY ? '\n' : ''));
    }
    case 'copy': { const [ref, field] = args; return console.log(await call('copy', { ref, field })); }
    case 'ssh-add': {
      const r = await call('sshadd', { ref: args.join(' '), sock: process.env.SSH_AUTH_SOCK });
      return console.log(r.keyAdded ? t('Ключ «{0}» в ssh-agent на 15 мин', r.title) : t('У «{0}» нет ключа', r.title));
    }
    case 'ssh': {
      const dd = args.indexOf('--');
      const ref = (dd < 0 ? args : args.slice(0, dd)).join(' ');
      const extra = dd < 0 ? [] : args.slice(dd + 1);
      const r = await call('sshadd', { ref, sock: process.env.SSH_AUTH_SOCK });
      if (!r.host) fail(t('У «{0}» не указан хост', r.title));
      const target = (r.user ? r.user + '@' : '') + r.host;
      const sshArgs = [...(r.port ? ['-p', r.port] : []), target, ...extra];
      const p = spawnSync('ssh', sshArgs, { stdio: 'inherit' });
      return process.exit(p.status ?? 1);
    }
    case 'run': {
      const dd = args.indexOf('--');
      if (dd < 0 || dd === args.length - 1) fail(t('svyazka run <запись> [--env ИМЯ=поле] -- команда ...'));
      const head = args.slice(0, dd);
      const command = args.slice(dd + 1);
      const refs = [];
      const envmap = {};
      for (let i = 0; i < head.length; i++) {
        if (head[i] === '--env') { const [n, f] = (head[++i] || '').split('='); if (!n || !f) fail(t('--env ИМЯ=поле')); envmap[n] = f; }
        else if (head[i] === '--ref') refs.push(head[++i]);
        else refs.push(head[i]);
      }
      if (!refs.length) fail(t('Укажите запись'));
      const r = await call('run', { refs: refs.length > 1 ? refs : [refs.join(' ')], envmap, cmd: command, cwd: process.cwd(), env: process.env, sock: process.env.SSH_AUTH_SOCK, stdin: !process.stdin.isTTY });
      if (r.error) console.error(r.error);
      return exitFlushed(r.code);
    }
    case 'approvals': {
      if (args[0] === 'revoke') {
        const all = args.includes('--all');
        const rest = args.slice(1).filter((x) => x !== '--all');
        const pi = rest.indexOf('--program');
        const programs = pi >= 0 ? rest[pi + 1] : null;
        const ref = rest.filter((x, i) => pi < 0 || (i !== pi && i !== pi + 1)).join(' ');
        if (!all && !ref) fail(t('keyhandoff approvals revoke <запись> [--program P] | --all'));
        return console.log(await call('approvalsRevoke', { ref, programs, all }));
      }
      return out(await call('approvals'), (r) => {
        console.log(t('Одобрение команд агентов: {0}', { off: t('не спрашивать'), new: t('спрашивать для новых программ'), always: t('спрашивать каждый раз') }[r.mode]));
        if (!r.list.length) return console.log(t('Одобренных команд пока нет'));
        for (const a of r.list) console.log(`  ${a.ref}  ← ${a.programs}  (${a.at})`);
      });
    }
    case 'pay': return out(await call('pay'), (r) => {
      if (!r.length) return console.log(t('Платежей нет'));
      const days = (n) => i18n.plural(n, ['дн.', 'дн.', 'дн.'], ['day', 'days']);
      for (const p of r) {
        const when = p.done ? t('оплачено') : p.nextDate ? `${p.nextDate} (${p.days < 0 ? t('просрочено {0}', days(-p.days)) : p.days === 0 ? t('сегодня') : t('через {0}', days(p.days))})` : t('дата не указана');
        console.log(`${p.ref}: ${p.amount || '?'} ${p.currency || ''} / ${p.period} — ${when}`);
      }
    });
    case 'paid': return console.log(await call('paid', { ref: args.join(' ') }));
    case 'import': {
      const file = args.join(' ').replace(/^~(?=\/)/, HOME);
      if (!file) fail(t('svyazka import <файл>'));
      const bytes = fs.readFileSync(file);
      let text = bytes.toString('utf8').replace(/^\uFEFF/, ''); // JSON из Блокнота Windows — с BOM
      // не файл Связки — пробуем Bitwarden, 1Password, KeePassXC, браузеры; в агент уходит открытый формат импорта
      let isOurs = false;
      try { const j = JSON.parse(text); isOurs = core.isVaultBlob(j) || core.isPlainImport(j); } catch {}
      if (!isOurs) {
        let conv;
        try { conv = await foreign.convertForeign(new Uint8Array(bytes), path.basename(file), { inflateRaw: (u8, o) => zlib.inflateRawSync(u8, o), browserName: t('Браузер') }); }
        catch (e) { fail(e.message === 'BW_ENCRYPTED' ? t('Это зашифрованный экспорт Bitwarden — выгрузите заново в формате «.json» без пароля') : t('Не удалось прочитать файл: {0}', e.message)); }
        if (!conv) fail(t('Не узнаю формат. Поддерживаются: бэкап Связки, IMPORT.md, Bitwarden (.json, .csv), 1Password (.1pux, .csv), KeePassXC (.csv), Chrome / Edge / Firefox / Safari (.csv)'));
        text = JSON.stringify(conv.data);
        const sk = Object.values(conv.skipped).reduce((a, b) => a + b, 0);
        console.log(t('Формат: {0}', conv.source) + (sk ? ' · ' + t('не переносятся (карты, документы и т. п.): {0}', sk) : ''));
      }
      return console.log(await call('import', { text, name: path.basename(file) }));
    }
    case 'export': {
      const fmtArg = args.indexOf('--format');
      const format0 = fmtArg >= 0 ? args[fmtArg + 1] : null;
      const rest = args.filter((a, i) => i !== fmtArg && i !== fmtArg + 1 || fmtArg < 0);
      const file = rest.join(' ').replace(/^~(?=\/)/, HOME);
      if (!file) fail(t('svyazka export <файл.csv | файл.json> [--format csv|bitwarden]'));
      const abs = path.resolve(file);
      if (fs.existsSync(abs)) fail(t('Файл уже есть: {0}', abs));
      const format = format0 || (/\.csv$/i.test(abs) ? 'csv' : 'bitwarden');
      return console.log(await call('export', { file: abs, format }));
    }
    case 'sync': return console.log(await call('sync'));
    case 'config': {
      if (args[0] === 'sync-dir') {
        const dir = path.resolve(args.slice(1).join(' ').replace(/^~(?=\/|$)/, HOME));
        if (!args[1]) fail(t('svyazka config sync-dir <папка>'));
        fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
        writeJSON(CONFIG, { ...readJSON(CONFIG), syncDir: dir });
        return console.log(t('Папка для sync: {0}', dir));
      }
      if (args[0] === 'quick-unlock') {
        const on = { on: true, off: false }[args[1]];
        if (on === undefined) fail('svyazka config quick-unlock on|off');
        fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
        writeJSON(CONFIG, { ...readJSON(CONFIG), quickUnlock: on });
        if (!on) {
          try { const salt = JSON.parse(fs.readFileSync(VAULT, 'utf8')).salt; if (TEST) fs.rmSync(path.join(DIR, 'quick-test.json'), { force: true }); else sys.quickDelete(quickId(salt), { touchid: TOUCHID, dir: DIR }); } catch {}
        }
        return console.log(on ? t('Открытие по {0}: включено (сработает после следующего ввода пароля)', sys.verifyName()) : t('Открытие по {0}: выключено, сохранённый ключ удалён', sys.verifyName()));
      }
      if (args[0] === 'run-approval') {
        if (!['off', 'new', 'always'].includes(args[1])) fail('keyhandoff config run-approval off|new|always');
        const m = await call('approvalMode', { mode: args[1] });
        return console.log(t('Одобрение команд агентов: {0}', { off: t('не спрашивать'), new: t('спрашивать для новых программ'), always: t('спрашивать каждый раз') }[m]));
      }
      if (args[0] === 'update-check') {
        const on = { on: true, off: false }[args[1]];
        if (on === undefined) fail('svyazka config update-check on|off');
        fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
        writeJSON(CONFIG, { ...readJSON(CONFIG), updateCheck: on });
        return console.log(on ? t('Проверка обновлений: раз в день (значок в строке меню)') : t('Проверка обновлений выключена'));
      }
      if (args[0] === 'lang') {
        const l = args[1];
        if (![...i18n.LANGS, 'auto'].includes(l)) fail('svyazka config lang ru|en|auto');
        const cfg = readJSON(CONFIG);
        // --if-unset: установщик при обновлении сохраняет прежний (русский) язык, если его ещё не выбирали
        if (args.includes('--if-unset') && cfg.lang) return;
        fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
        if (l === 'auto') delete cfg.lang; else cfg.lang = l;
        writeJSON(CONFIG, cfg);
        return console.log(t('Язык: {0}', applyLang() === 'en' ? 'English' : 'русский'));
      }
      if (args[0]) fail(t('svyazka config [sync-dir <папка> | quick-unlock on|off | lang ru|en|auto | update-check on|off]'));
      const quick = readJSON(CONFIG).quickUnlock !== false && sys.QUICK;
      return out({ vault: VAULT, syncDir: syncDir(), log: LOG, app: WEBROOT, quickUnlock: quick }, (c) =>
        console.log(t('хранилище: {0}\nпапка sync: {1}\nжурнал:     {2}\nпрограмма:  {3}\nоткрытие по {4}: {5}', c.vault, c.syncDir, c.log, c.app, sys.verifyName(),
          sys.QUICK ? (c.quickUnlock ? t('включено') : t('выключено')) : t('недоступно на этой системе'))));
    }
    case 'ui': {
      const r = await call('ui', { print: args.includes('--print') });
      if (r.url) return console.log(r.url);
      return console.log(t('Интерфейс открыт в браузере (адрес работает только на этом компьютере, пока запущен агент)'));
    }
    case 'update': {
      const up = await import('./update.mjs');
      const version = appVersion();
      const auto = args.includes('--auto'); // проверка по расписанию из значка в строке меню
      if (auto && readJSON(CONFIG).updateCheck === false) return out({ current: version, disabled: true }, () => console.log(t('Проверка обновлений выключена')));
      // адрес релизов и ключ меняются только в тестовом режиме (проверка на временной папке)
      const opts = TEST && process.env.SVYAZKA_RELEASE_URL ? { base: process.env.SVYAZKA_RELEASE_URL, pubkey: process.env.SVYAZKA_UPDATE_PUBKEY } : {};
      let rel;
      try { rel = await up.latest({ ...opts, t }); }
      catch (e) { fail(e.code === 'SIGNATURE' ? t('Подпись релиза не сходится — обновление отклонено. Сообщите автору Связки.') : t('Не удалось проверить обновления: {0}', e.message)); }
      const available = up.newer(rel.version, version);
      fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
      writeJSON(STATE, { ...readJSON(STATE), update: { checked: Date.now(), latest: rel.version } });
      if (args.includes('--check')) {
        return out({ current: version, latest: rel.version, available }, () => console.log(available
          ? t('Доступна версия {0} (у вас {1}). Обновить: svyazka update', rel.version, version)
          : t('Установлена последняя версия: {0}', version)));
      }
      if (!available) return console.log(t('Установлена последняя версия: {0}', version));
      // тестовый адрес релизов ставит только во временную «домашнюю» папку — не поверх настоящей установки
      if (opts.base && !sys.testDirAllowed(HOME)) fail('test release: HOME must be a temporary folder');
      if (path.resolve(WEBROOT) !== path.join(HOME, '.svyazka', 'app') && !TEST) {
        fail(t('Связка установлена из клона git ({0}) — обновите её через git pull', WEBROOT));
      }
      console.log(t('Обновляю {0} → {1} (подпись релиза проверена)…', version, rel.version));
      try { await up.install(rel, { lang: i18n.lang(), t }); } catch (e) { fail(e.message); }
      return console.log(t('Готово: Связка {0}', rel.version));
    }
    case 'mcp': {
      const mcp = await import('./mcp.mjs');
      if (args[0] === 'config') return console.log(JSON.stringify(mcp.clientConfig(SCRIPT), null, 2));
      if (args[0]) fail(t('svyazka mcp [config]'));
      const version = JSON.parse(fs.readFileSync(path.join(WEBROOT, 'package.json'), 'utf8')).version;
      return mcp.serveMcp({ call, core, t, version, setCaller: (c) => { caller = c; } });
    }
    case 'log': return console.log(await call('log', { n: +args[0] || 30 }));
    default:
      fail(t('Неизвестная команда «{0}». Справка: svyazka help', cmd));
  }
}

main().catch((e) => {
  console.error(e instanceof UserError ? e.message : (e.code === 'ENOENT' ? t('Файл не найден: {0}', e.path) : e.stack || String(e)));
  process.exit(1);
});
