// node --test — одобрение команд с секретами, история значений при set, stdin для run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyze } from '../cli/approval.mjs';
import { prunePast, rememberPast } from '../core.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli', 'svyazka.mjs');
const win = process.platform === 'win32';

function sandbox() {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-appr-'));
  const env = { ...process.env, SVYAZKA_HOME: home, SVYAZKA_TEST: '1', SVYAZKA_TEST_PASSWORD: 'test-pass-123', SVYAZKA_LANG: 'en' };
  delete env.CLAUDECODE;
  for (const k of Object.keys(env)) if (k.startsWith('CODEX_')) delete env[k];
  // confirm: ответ на Touch ID агента; '1' — да, '0' — нет. Агент читает его при запуске — перезапускаем
  const run = (args, { confirm = '1', agent = true, input } = {}) => {
    spawnSync(process.execPath, [CLI, 'stop'], { env });
    return spawnSync(process.execPath, [CLI, ...args], { env: { ...env, SVYAZKA_TEST_CONFIRM: confirm, ...(agent ? { CLAUDECODE: '1' } : {}) }, encoding: 'utf8', input });
  };
  return { home, run, stop: () => { spawnSync(process.execPath, [CLI, 'stop'], { env }); fs.rmSync(home, { recursive: true, force: true }); } };
}

test('программы команды: sh -c смотрит внутрь, безобидные не считаются', { skip: win && 'разбор оболочки — macOS и Linux' }, () => {
  const names = (cmd, shell) => analyze(cmd, shell, { env: { PATH: '/usr/bin:/bin' }, cwd: '/' }).programs.map((p) => path.basename(p).replace(/^\?/, ''));
  assert.deepEqual(names(['docker', 'compose', 'up']), ['docker']);
  assert.deepEqual(names(['sh', '-c', 'printf "%s" "$P" | docker login --password-stdin']).filter((n) => n !== 'sh' && n !== 'bash' && n !== 'dash'), ['docker']);
  assert.ok(names(['bash', '-c', 'curl -u "$A:$B" x && ssh h uptime']).includes('curl'));
  assert.equal(names(['psql -h db && echo ok'], true).length, 1); // psql (на Ubuntu — настоящий файл pg_wrapper); echo не считается
  assert.equal(analyze(['sh', '-c', '$CMD --x']).key, null);
  assert.ok(analyze(['powershell', '-Command', '$env:P | docker login --password-stdin']).exact);
});

test('одобрение: агент без разрешения не запускает; разрешение запоминается для записи и программы', (t) => {
  const s = sandbox(); t.after(s.stop);
  assert.equal(s.run(['init']).status, 0);
  assert.equal(s.run(['add', 'password', 'P', '--login', 'u', '--password', 'gen']).status, 0);
  const mark = path.join(s.home, 'ran');
  const cmd = ['run', 'P', '--', process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(mark)}, 'x')`];

  let r = s.run(cmd, { confirm: '0' });
  assert.notEqual(r.status, 0);
  assert.ok(!fs.existsSync(mark), 'команда запустилась без одобрения');

  r = s.run(cmd, { confirm: '1' });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(mark));
  fs.rmSync(mark);

  r = s.run(cmd, { confirm: '0' }); // запомнено: «P + node» — без вопроса
  assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(mark));

  r = s.run(['run', 'P', '--', 'sh', '-c', 'ls >/dev/null'], { confirm: '0' }); // новая программа — снова спросит
  assert.notEqual(r.status, 0);

  assert.match(s.run(['approvals']).stdout, /P\s+← .*node/);
  assert.match(s.run(['log']).stdout, /approve \| .*P \| node/);

  r = s.run(['approvals', 'revoke', 'P']);
  assert.match(r.stdout, /revoked: 1/);
  r = s.run(cmd, { confirm: '0' });
  assert.notEqual(r.status, 0);

  // ослабить режим — только с подтверждением; усилить — без
  assert.notEqual(s.run(['config', 'run-approval', 'off'], { confirm: '0' }).status, 0);
  assert.equal(s.run(['config', 'run-approval', 'always'], { confirm: '0' }).status, 0);
  assert.equal(s.run(['config', 'run-approval', 'off'], { confirm: '1' }).status, 0);
  r = s.run(cmd, { confirm: '0' });
  assert.equal(r.status, 0, r.stderr);
});

test('история при set: старое значение запомнено, агентам не отдаётся, в выводе скрыто', (t) => {
  const s = sandbox(); t.after(s.stop);
  assert.equal(s.run(['init']).status, 0);
  assert.equal(s.run(['add', 'token', 'T', '--value', '-'], { input: 'old-secret-value-111' }).status, 0);
  assert.equal(s.run(['set', 'T', '--value', '-'], { input: 'new-secret-value-222' }).status, 0);
  const show = s.run(['show', 'T', '--json']).stdout;
  assert.doesNotMatch(show, /old-secret|past/);
  assert.notEqual(s.run(['get', 'T', 'past']).status, 0);
  assert.notEqual(s.run(['run', 'T', '--env', 'X=past', '--', process.execPath, '-e', '1']).status, 0);
  const r = s.run(['run', 'T', '--', process.execPath, '-e', 'console.log("old-secret-value-111")']);
  assert.match(r.stdout, /•••/);
  assert.doesNotMatch(r.stdout, /old-secret-value-111/);
});

test('история: серия set не вытесняет исходное значение, не старше 90 дней', () => {
  const now = Date.now();
  const it = { type: 'password', f: { password: 'a' } };
  for (const v of ['b', 'c', 'd', 'e']) { rememberPast(it, { password: v }, now); it.f.password = v; }
  const kept = it.f.past.map((p) => p.v);
  assert.ok(kept.includes('a') && kept.includes('d'), kept.join());
  assert.deepEqual(prunePast([{ k: 'password', v: 'x', at: now - 91 * 864e5 }], now), []);
});

test('stdin: ввод передаётся команде (без TTY), секрет в выводе скрыт', { skip: win && 'sh есть только на macOS и Linux' }, (t) => {
  const s = sandbox(); t.after(s.stop);
  assert.equal(s.run(['init']).status, 0);
  assert.equal(s.run(['add', 'password', 'P', '--login', 'u', '--password', 'gen']).status, 0);
  const r = s.run(['run', 'P', '--', 'sh', '-c', 'cat; echo; echo "$SVYAZKA_PASSWORD"'], { input: 'line from stdin' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /line from stdin/);
  assert.match(r.stdout, /•••/);
});
