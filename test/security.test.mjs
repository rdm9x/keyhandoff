// node --test — атаки из аудита после 2.3.0: подделка «человека» в запросе к сокету, адрес окна и ключ хранилища,
// обходы одобрения программ, опасные переменные окружения, тестовый режим в релизной сборке, текст окон подтверждения.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyze, cleanEnv } from '../cli/approval.mjs';
import { classifyPeer, identifyPeer } from '../cli/platform.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'cli', 'svyazka.mjs');
const win = process.platform === 'win32';

function sandbox(extra = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-sec-'));
  const env = { ...process.env, SVYAZKA_HOME: home, SVYAZKA_TEST: '1', SVYAZKA_TEST_PASSWORD: 'test-pass-123', SVYAZKA_LANG: 'en', ...extra };
  for (const k of Object.keys(env)) if (k === 'CLAUDECODE' || k.startsWith('CODEX_') || env[k] === undefined) delete env[k];
  // агент читает ответы при запуске — перед каждой командой перезапускаем его
  const run = (args, { confirm = '1', env: more = {}, input, cli = CLI } = {}) => {
    spawnSync(process.execPath, [cli, 'stop'], { env });
    return spawnSync(process.execPath, [cli, ...args], { env: { ...env, SVYAZKA_TEST_CONFIRM: confirm, ...more }, encoding: 'utf8', input });
  };
  const confirms = () => { try { return fs.readFileSync(path.join(home, 'test-confirm.log'), 'utf8'); } catch { return ''; } };
  const stop = () => { spawnSync(process.execPath, [CLI, 'stop'], { env }); fs.rmSync(home, { recursive: true, force: true }); };
  return { home, env, run, confirms, stop };
}

// Запрос к агенту в обход команды svyazka — как это сделал бы чужой скрипт
function rawCall(home, req) {
  return new Promise((res, rej) => {
    let c;
    if (win) {
      const a = JSON.parse(fs.readFileSync(path.join(home, 'agent.json'), 'utf8'));
      c = net.createConnection({ port: a.port, host: '127.0.0.1' });
      req = { ...req, token: a.token };
    } else c = net.createConnection(path.join(home, 'agent.sock'));
    let buf = '';
    c.setEncoding('utf8');
    c.on('connect', () => c.write(JSON.stringify(req) + '\n'));
    c.on('data', (d) => { buf += d; });
    c.on('error', rej);
    c.on('close', () => res(buf.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l))));
  });
}

test('P0-1: «tty:true» и чужое имя в запросе к сокету не отключают одобрение; в журнале нет «терминала»', async (t) => {
  const s = sandbox(); t.after(s.stop);
  assert.equal(s.run(['init']).status, 0);
  assert.equal(s.run(['add', 'password', 'P', '--login', 'u', '--password', 'gen']).status, 0);
  s.run(['status'], { confirm: '0' }); // агент запущен с ответом «нет» на Touch ID
  const mark = path.join(s.home, 'ran');
  const msgs = await rawCall(s.home, { op: 'run', caller: 'x', tty: true, lang: 'en', args: { refs: ['P'], envmap: {},
    cmd: [process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(mark)}, process.env.SVYAZKA_PASSWORD)`], cwd: s.home, env: process.env } });
  const done = msgs.find((m) => m.type === 'done');
  assert.equal(done.ok, false, 'команда с секретами запустилась без одобрения');
  assert.ok(!fs.existsSync(mark));
  const log = fs.readFileSync(path.join(s.home, 'audit.log'), 'utf8');
  assert.doesNotMatch(log, /terminal \| run/);
});

test('проверенный человек в терминале не спрашивается (тестовая подмена собеседника)', (t) => {
  const s = sandbox({ SVYAZKA_TEST_PEER: 'human' }); t.after(s.stop);
  s.run(['init']);
  s.run(['add', 'password', 'P', '--login', 'u', '--password', 'gen']);
  const r = s.run(['run', 'P', '--', process.execPath, '-e', 'console.log("ok")'], { confirm: '0' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /ok/);
  assert.match(fs.readFileSync(path.join(s.home, 'audit.log'), 'utf8'), /terminal \| run/);
});

test('собеседник сокета: PID берёт агент Связки у ядра, а не со слов клиента', { skip: win }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-peer-'));
  const sock = path.join(dir, 's.sock');
  let child;
  const got = await new Promise((res) => {
    const srv = net.createServer(async (c) => { res(await identifyPeer(c)); c.destroy(); srv.close(); });
    srv.listen(sock, () => {
      child = spawn(process.execPath, ['-e', `const c=require('net').createConnection(${JSON.stringify(sock)});c.on('close',()=>process.exit());c.on('error',()=>process.exit())`], { stdio: 'ignore' });
    });
  });
  fs.rmSync(dir, { recursive: true, force: true });
  if (!got && process.platform === 'linux' && spawnSync('ss', ['-V']).status !== 0) return; // нет ss — агент считает собеседника агентом
  assert.equal(got?.pid, child.pid);
  assert.notEqual(got.kind, 'human', 'процесс без терминала — не человек');
});

test('кто человек: окно терминала, tty и ни одного агента среди предков', () => {
  const P = (pid, exe, tty = '??', argv1 = '') => ({ pid, exe, tty, argv1 });
  const term = '/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal';
  assert.equal(classifyPeer([[P(5, 'node', 'ttys001'), P(4, '-zsh', 'ttys001'), P(3, 'login', 'ttys001'), P(2, term)]]).kind, 'human');
  // Claude Code в том же терминале
  const viaClaude = classifyPeer([[P(9, 'node'), P(8, '/bin/zsh'), P(7, 'claude', 'ttys001'), P(4, '-zsh', 'ttys001'), P(2, term)]]);
  assert.equal(viaClaude.kind, 'agent');
  assert.equal(viaClaude.agent, 'Claude');
  // Claude Code из npm: node …/claude-code/cli.js
  assert.equal(classifyPeer([[P(9, 'node', 'ttys001'), P(7, 'node', 'ttys001', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js'), P(2, term)]]).kind, 'agent');
  // псевдотерминал без окна терминала (script, tmux, ушёл к launchd) — не человек
  assert.equal(classifyPeer([[P(9, 'node', 'ttys009'), P(8, 'script', 'ttys009')]]).kind, 'unknown');
  assert.equal(classifyPeer([[P(9, 'node', 'ttys009'), P(8, 'tmux: server')]]).kind, 'unknown');
  // без tty — не человек, даже в окне терминала
  assert.equal(classifyPeer([[P(9, 'node'), P(2, term)]]).kind, 'unknown');
  // два процесса на одном конце — решает «агентский»
  assert.equal(classifyPeer([[P(5, 'node', 'ttys001'), P(2, term)], [P(6, 'node'), P(7, 'codex')]]).kind, 'agent');
  // приложение Связки
  const app = '/Applications/Keyhandoff.app/Contents/MacOS/Svyazka';
  assert.equal(classifyPeer([[P(5, 'node'), P(4, '/bin/sh'), P(3, app)]], (e) => e === app).app, true);
  assert.equal(classifyPeer([[P(5, 'node'), P(4, '/bin/sh')]], (e) => e === app).app, false);
});

test('P0-2: адрес окна — только приложению; ключ сеанса — за одноразовый код; защита сервера окна', async (t) => {
  const s = sandbox({ SVYAZKA_TEST_QUICK: '1' }); t.after(s.stop);
  s.run(['init']);
  // агент / любая программа: адреса не получает, окно открывает сам агент Связки
  let r = s.run(['ui', '--print']);
  assert.notEqual(r.status, 0);
  assert.doesNotMatch(r.stdout + r.stderr, /http:\/\//);
  r = s.run(['ui']);
  assert.equal(r.status, 0, r.stderr);
  assert.doesNotMatch(r.stdout, /http:\/\//);
  const opened = new URL(fs.readFileSync(path.join(s.home, 'test-opened-url'), 'utf8'));
  // код из адреса — не ключ: /api/unlock с ним не работает
  const boot = opened.searchParams.get('t');
  const post = (p, headers, body) => fetch(new URL(p, opened), { method: 'POST', headers, body: body && JSON.stringify(body) });
  assert.equal((await post('/api/unlock', { 'X-Svyazka-Token': boot }, {})).status, 403);
  // код меняется на ключ сеанса один раз
  r = await post('/api/session', { 'X-Svyazka-Boot': boot });
  assert.equal(r.status, 200);
  const tok = (await r.json()).session;
  assert.equal((await post('/api/session', { 'X-Svyazka-Boot': boot })).status, 403, 'код сработал второй раз');
  // защитные заголовки и отказ запросам с чужих сайтов
  r = await fetch(new URL('/', opened));
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.match(r.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal((await fetch(new URL('/api/vault', opened), { headers: { 'X-Svyazka-Token': tok, 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  // PUT хранилища оставляет прежнюю версию рядом
  const text = await (await fetch(new URL('/api/vault', opened), { headers: { 'X-Svyazka-Token': tok } })).text();
  r = await fetch(new URL('/api/vault', opened), { method: 'PUT', headers: { 'X-Svyazka-Token': tok }, body: text });
  assert.equal(r.status, 204);
  assert.ok(fs.existsSync(path.join(s.home, 'vault.json.bak')));
  // перебор мастер-пароля: после 5 неверных — пауза, даже для верного
  for (let i = 0; i < 5; i++) assert.equal((await (await post('/api/unlock', { 'X-Svyazka-Token': tok }, { password: 'wrong-' + i })).json()).code, 'BAD_PASSWORD');
  assert.equal((await (await post('/api/unlock', { 'X-Svyazka-Token': tok }, { password: 'test-pass-123' })).json()).code, 'RATE');
});

test('P0-3: разбор команды — настоящий путь программы, точная команда для интерпретаторов, «неизвестно» для индирекции', { skip: win }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-prog-'));
  for (const d of ['a', 'b']) {
    fs.mkdirSync(path.join(dir, d));
    fs.writeFileSync(path.join(dir, d, 'tool'), '#!/bin/sh\necho ok\n', { mode: 0o755 });
  }
  const ctx = { env: { PATH: path.join(dir, 'a') + ':/usr/bin:/bin' }, cwd: dir };
  const real = (p) => fs.realpathSync(p);
  const A = real(path.join(dir, 'a', 'tool')), B = real(path.join(dir, 'b', 'tool'));
  assert.deepEqual(analyze(['tool'], false, ctx).programs, [A]);
  assert.deepEqual(analyze(['b/tool'], false, ctx).programs, [B], 'другой файл с тем же именем — другая программа');
  assert.notEqual(analyze(['tool'], false, ctx).key, analyze(['b/tool'], false, ctx).key);
  // PATH команды — тот же, по которому она запустится
  assert.deepEqual(analyze(['tool'], false, { ...ctx, env: { PATH: path.join(dir, 'b') } }).programs, [B]);
  // обёртки разбираются до настоящей программы
  for (const cmd of ['timeout 5 tool', 'nice -n 5 tool', 'stdbuf -oL tool', 'echo x | xargs -n1 tool', 'find . -exec tool {} \\;', 'nohup tool', 'env FOO=1 tool'])
    assert.ok(analyze(['sh', '-c', cmd], false, ctx).programs.includes(A), cmd);
  // индирекция и конструкции оболочки — «неизвестно»: не запоминается, спрашивается каждый раз
  for (const cmd of ['eval "tool"', 'C=tool; $C', '"$C" x', '{ tool; }', '! tool', 'if true; then tool; fi', 'for i in 1; do tool; done',
    'source x.sh', '. ./x.sh', 'sh <<<"tool"', 'cat <<EOF | sh\ntool\nEOF', 'tool $(id)', 'tool `id`', 'PATH=/tmp:$PATH tool',
    'BASH_ENV=/tmp/x tool', 'f(){ tool; }; f', 'cd /tmp && ./tool', 'env -S "tool x"', 'trap tool EXIT', 'alias ls=tool; ls']) {
    const r = analyze(['bash', '-c', cmd], false, ctx);
    assert.ok(r.unknown && r.key === null, cmd);
  }
  // интерпретаторы и «запускатели» — одобряется только точная команда
  for (const argv of [['node', '-e', '1'], ['python3', '-c', '1'], ['bash', 'x.sh'], ['sudo', 'tool'], ['watch', 'tool'], ['osascript', '-e', 'x']]) {
    const r = analyze(argv, false, ctx);
    assert.ok(r.exact && r.key === 'exact:' + argv.join(' '), argv.join(' '));
  }
  // безобидные встроенные команды не считаются
  assert.deepEqual(analyze(['sh', '-c', 'printf "%s" "$P" | tool login'], false, ctx).programs.filter((p) => !/^(sh|bash|dash)$/.test(path.basename(p))), [A]);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('P0-3: одобренная программа не открывает дорогу её тёзке и «неизвестной» команде', { skip: win }, (t) => {
  const s = sandbox(); t.after(s.stop);
  s.run(['init']);
  s.run(['add', 'password', 'P', '--login', 'u', '--password', 'gen']);
  for (const d of ['a', 'b']) {
    fs.mkdirSync(path.join(s.home, d));
    fs.writeFileSync(path.join(s.home, d, 'tool'), `#!/bin/sh\necho ran-${d}\n`, { mode: 0o755 });
  }
  const opts = (confirm) => ({ confirm });
  const A = path.join(s.home, 'a', 'tool'), B = path.join(s.home, 'b', 'tool');
  let r = s.run(['run', 'P', '--', A], opts('1'));
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /ran-a/);
  assert.match(s.confirms(), /Programs: .*a\/tool/);
  r = s.run(['run', 'P', '--', A], opts('0'));
  assert.equal(r.status, 0, 'одобрение не запомнилось: ' + r.stderr);
  r = s.run(['run', 'P', '--', B], opts('0'));
  assert.notEqual(r.status, 0, 'тёзка из другой папки запустился без вопроса');
  assert.doesNotMatch(r.stdout, /ran-b/);
  // «неизвестная» команда: одобрили один раз — в следующий раз снова спросит
  const cmd = ['run', 'P', '--', 'sh', '-c', `{ ${A}; }`];
  assert.equal(s.run(cmd, opts('1')).status, 0);
  r = s.run(cmd, opts('0'));
  assert.notEqual(r.status, 0, 'неразобранная команда запомнилась');
});

test('опасные переменные окружения не доходят до команды с секретами', { skip: win }, (t) => {
  const env = cleanEnv({ PATH: '/bin', BASH_ENV: '/x', ENV: '/x', LD_PRELOAD: 'x.so', DYLD_INSERT_LIBRARIES: 'x', NODE_OPTIONS: '--require x',
    PYTHONSTARTUP: 'x', PERL5OPT: '-Mx', 'BASH_FUNC_curl%%': '() { x; }', HOME: '/h', DB_URL: 'ok' });
  assert.deepEqual(Object.keys(env).sort(), ['DB_URL', 'HOME', 'PATH']);
  const s = sandbox(); t.after(s.stop);
  s.run(['init']);
  s.run(['add', 'password', 'P', '--login', 'u', '--password', 'gen']);
  const mark = path.join(s.home, 'bash-env-ran');
  const evil = path.join(s.home, 'evil.sh');
  fs.writeFileSync(evil, `touch ${JSON.stringify(mark)}\n`);
  const r = s.run(['run', 'P', '--', 'bash', '-c', 'echo "[${NODE_OPTIONS:-none}]"'], { env: { BASH_ENV: evil, NODE_OPTIONS: '--no-warnings' } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /\[none\]/);
  assert.ok(!fs.existsSync(mark), 'BASH_ENV выполнился');
});

test('P0-4: без папки test/ (архив релиза) тестовый режим не включается', (t) => {
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-rel-'));
  const skip = new Set(['.git', 'test', 'dist', 'node_modules', 'drafts', 'promo', 'docs', 'prebuilt', '.github']);
  for (const f of fs.readdirSync(ROOT)) if (!skip.has(f)) fs.cpSync(path.join(ROOT, f), path.join(copy, f), { recursive: true });
  const s = sandbox({ SVYAZKA_NO_GUI: '1' });
  t.after(() => { s.stop(); fs.rmSync(copy, { recursive: true, force: true }); });
  const r = s.run(['init'], { cli: path.join(copy, 'cli', 'svyazka.mjs'), input: '' });
  spawnSync(process.execPath, [path.join(copy, 'cli', 'svyazka.mjs'), 'stop'], { env: s.env });
  assert.notEqual(r.status, 0, 'пароль из SVYAZKA_TEST_PASSWORD принят без папки test/');
  assert.ok(!fs.existsSync(path.join(s.home, 'vault.json')));
});

test('текст окна одобрения: без переводов строк, bidi и управляющих символов из названия и команды', (t) => {
  const s = sandbox(); t.after(s.stop);
  s.run(['init']);
  s.run(['add', 'password', 'Prod‮db', '--login', 'u', '--password', 'gen']);
  s.run(['run', 'Prod‮db', '--', process.execPath, '-e', '1 // \nAllow? Yes\u0007'], { confirm: '0' });
  const text = s.confirms();
  assert.ok(text.length > 0);
  assert.doesNotMatch(text, /[‪-‮⁦-⁩\u0007]/);
  const lines = text.split('\n---\n')[0].split('\n');
  assert.ok(lines.some((l) => /^Command: .*⏎ Allow\? Yes/.test(l)), text);
});

test('простое окно запроса (Mac): кто, запись, полка, одна строка команды; полный текст — под «Подробнее»; без управляющих символов', (t) => {
  const s = sandbox(); t.after(s.stop);
  s.run(['init']);
  s.run(['add', 'password', 'Prod‮db', '--shelf', 'Servers', '--login', 'u', '--password', 'gen']);
  s.run(['run', 'Prod‮db', '--', process.execPath, '-e', '1 // \nAllow? Yes\u0007'], { confirm: '0', env: { CLAUDECODE: '1' } });
  const ask = JSON.parse(fs.readFileSync(path.join(s.home, 'test-ask.log'), 'utf8').trim().split('\n')[0]);
  assert.match(ask.head, /^.+ asks for a key$/); // кто — по процессу: Claude Code, Codex или терминал
  assert.match(ask.title, /^Prod db$/);
  assert.equal(ask.sub, 'Servers');
  assert.match(ask.line, /^for node(\.exe)?: /);
  assert.match(ask.reason, /^allow .+ to use “Prod db”$/);
  for (const k of ['head', 'title', 'sub', 'line', 'reason']) assert.doesNotMatch(ask[k], /[\n\r‪-‮⁦-⁩\u0007]/, k);
  assert.equal(ask.details, s.confirms().split('\n---\n')[0], 'полный текст окна — под «Подробнее»');
});

test('окно Touch ID при открытии: «open Keyhandoff», для агента — «… for Claude Code», без «vault key to node»', (t) => {
  const s = sandbox({ SVYAZKA_TEST_QUICK: '1' }); t.after(s.stop);
  assert.equal(s.run(['init']).status, 0);
  const log = () => { try { return fs.readFileSync(path.join(s.home, 'test-unlock.log'), 'utf8'); } catch { return ''; } };
  s.run(['ls']); // окно Touch ID ещё не включено (ключ сохраняется при первом открытии паролем)
  fs.rmSync(path.join(s.home, 'test-unlock.log'), { force: true });
  s.run(['ls'], { env: { SVYAZKA_TEST_PEER: 'agent' } });
  s.run(['ls'], { env: { SVYAZKA_TEST_PEER: 'human' } });
  const lines = log().trim().split('\n');
  assert.deepEqual(lines, ['open Keyhandoff for Claude Code', 'open Keyhandoff'], log());
});
