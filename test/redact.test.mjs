// node --test — очистка вывода run: пробы из внешнего разбора (спасибо @sfrangulov), разрезы порций, Ctrl+C.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Redactor, MASK } from '../cli/redact.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli', 'svyazka.mjs');
const P = 'p@ss w/rd"Zq9!';
const all = (r, chunks) => chunks.map((c) => r.push(c)).join('') + r.end();
const b64 = (s) => Buffer.from(s).toString('base64');

test('пробы: echo, base64, URL, JSON, Basic, hex — значение не видно', () => {
  const cases = {
    echo: `pw: ${P}\n`,
    base64: `${b64(P)}\n`,
    base64url: `${Buffer.from(P).toString('base64url')}\n`,
    url: `postgres://app:${encodeURIComponent(P)}@db/app\n`,
    urlLower: `x=${encodeURIComponent(P).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())}\n`,
    form: `q=${encodeURIComponent(P).replace(/%20/g, '+')}&a=1\n`,
    json: `${JSON.stringify({ password: P })}\n`,
    basic: `Authorization: Basic ${b64('app:' + P)}\n`,
    basicOtherUser: `Authorization: Basic ${b64('someone-else:' + P)}\n`,
    hex: `${Buffer.from(P).toString('hex')}\n`,
  };
  for (const [name, text] of Object.entries(cases)) {
    const out = all(new Redactor([P]), [text]);
    assert.ok(out.includes(MASK), `${name}: ${out}`);
    for (const leak of [P, b64(P), encodeURIComponent(P), JSON.stringify(P).slice(1, -1), Buffer.from(P).toString('hex')]) {
      assert.ok(!out.includes(leak), `${name} leaked: ${out}`);
    }
  }
  // обычный текст не трогаем
  assert.equal(all(new Redactor([P]), ['deploy ok: 3 containers\n']), 'deploy ok: 3 containers\n');
});

test('граница порций: секрет и его base64, разрезанные в любом месте, скрыты', () => {
  for (const text of [`a ${P} b\n`, `x ${b64(P)} y\n`]) {
    for (let i = 1; i < text.length; i++) {
      const r = new Redactor([P]);
      let out = r.push(text.slice(0, i));
      out += r.idle(); // пауза между половинками
      out += r.push(text.slice(i)) + r.end();
      assert.ok(!out.includes(P) && !out.includes(b64(P)) && out.includes(MASK), `split ${i}: ${out}`);
    }
  }
});

test('пауза: обычная строка показывается сразу, начало секрета — придерживается', () => {
  const r = new Redactor([P]);
  assert.equal(r.push('server started on :3000\n') + r.idle(), 'server started on :3000\n');
  assert.equal(r.push('half: p@ss') + r.idle(), 'half: ');
  assert.equal(r.push(' w/rd"Zq9! done\n') + r.end(), `${MASK} done\n`);
});

test('известная граница: намеренное преобразование (rev) не ловится', () => {
  const out = all(new Redactor([P]), [[...P].reverse().join('') + '\n']);
  assert.ok(!out.includes(MASK)); // так и описано в SECURITY.md
});

test('Ctrl+C у клиента: команда и её дочерние процессы останавливаются', { skip: process.platform === 'win32' && 'на Windows проверяется taskkill, без сигналов' }, async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-int-'));
  const env = { ...process.env, SVYAZKA_HOME: home, SVYAZKA_TEST: '1', SVYAZKA_TEST_PASSWORD: 'test-pass-123', SVYAZKA_TEST_CONFIRM: '1' };
  delete env.CLAUDECODE;
  t.after(() => { spawnSync(process.execPath, [CLI, 'stop'], { env }); fs.rmSync(home, { recursive: true, force: true }); });
  spawnSync(process.execPath, [CLI, 'init'], { env });
  spawnSync(process.execPath, [CLI, 'add', 'password', 'P', '--login', 'u', '--password', 'gen'], { env });
  const mark = String(30 + Math.random()).slice(0, 8);
  const c = spawn(process.execPath, [CLI, 'run', 'P', '--', 'sh', '-c', `echo started; sleep ${mark}; echo never`], { env });
  await new Promise((res) => c.stdout.on('data', (d) => String(d).includes('started') && res()));
  const alive = () => spawnSync('pgrep', ['-f', `sleep ${mark}`]).status === 0;
  assert.ok(alive());
  c.kill('SIGINT');
  await new Promise((res) => c.on('close', res));
  for (let i = 0; i < 40 && alive(); i++) await new Promise((r) => setTimeout(r, 100));
  assert.ok(!alive(), 'дочерний процесс остался работать');
});
