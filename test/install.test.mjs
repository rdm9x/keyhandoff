// node --test — cli/install.sh: обёртка ~/.local/bin/svyazka (macOS, Linux). Всё во временной «домашней» папке.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

test('install.sh: старая ссылка заменяется обёрткой, файл по ссылке не портится', { skip: process.platform === 'win32' && 'только macOS и Linux' }, (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-inst-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const bin = path.join(home, '.local', 'bin');
  fs.mkdirSync(bin, { recursive: true });
  // как в 1.4.x: ссылка на скрипт; здесь — на подставной файл, чтобы проверить, что запись не идёт через ссылку
  const target = path.join(home, 'target.mjs');
  fs.writeFileSync(target, 'original');
  fs.symlinkSync(target, path.join(bin, 'svyazka'));

  const env = { ...process.env, HOME: home, SVYAZKA_HOME: path.join(home, '.svyazka'), SVYAZKA_NODE_BIN: process.execPath };
  const r = spawnSync('sh', [path.join(ROOT, 'cli', 'install.sh')], { env, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);

  assert.equal(fs.readFileSync(target, 'utf8'), 'original');
  const w = path.join(bin, 'svyazka');
  assert.ok(!fs.lstatSync(w).isSymbolicLink());
  assert.ok(fs.statSync(w).mode & 0o100);
  assert.match(fs.readFileSync(w, 'utf8'), new RegExp(process.execPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));

  // обёртка запускается без node в PATH
  const h = spawnSync(w, ['help'], { env: { HOME: home, PATH: '/usr/bin:/bin', SVYAZKA_HOME: path.join(home, '.svyazka') }, encoding: 'utf8' });
  assert.equal(h.status, 0, h.stderr);
  assert.match(h.stdout, /svyazka/);
  assert.ok(fs.existsSync(path.join(home, '.claude', 'skills', 'svyazka', 'SKILL.md')));
});

test('установщики: вшитый ключ подписи — тот же, что cli/release-key.pub', () => {
  const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8').replace(/\r\n/g, '\n'); // git на Windows может отдать CRLF
  const pub = read('cli', 'release-key.pub').trim();
  assert.ok(read('install.sh').includes(pub), 'install.sh');
  assert.ok(read('install.ps1').includes(pub), 'install.ps1');
});

test('curl | sh: подпись SHA256SUMS.txt проверяется до запуска чего-либо из архива', { skip: (process.platform === 'win32' || spawnSync('zip', ['-v']).status !== 0) && 'нужны sh и zip' }, async (t) => {
  const crypto = await import('node:crypto');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-boot-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const rel = path.join(dir, 'rel'), home = path.join(dir, 'home'), mark = path.join(dir, 'ran');
  fs.mkdirSync(path.join(rel, 'svyazka'), { recursive: true });
  fs.mkdirSync(home);
  // «релиз»: его install.sh только оставляет метку
  fs.writeFileSync(path.join(rel, 'svyazka', 'install.sh'), `touch ${JSON.stringify(mark)}\n`);
  assert.equal(spawnSync('zip', ['-qr', 'svyazka-9.9.9.zip', 'svyazka'], { cwd: rel }).status, 0);
  const zip = fs.readFileSync(path.join(rel, 'svyazka-9.9.9.zip'));
  const sums = crypto.createHash('sha256').update(zip).digest('hex') + '  svyazka-9.9.9.zip\n';
  fs.writeFileSync(path.join(rel, 'SHA256SUMS.txt'), sums);
  const key = crypto.generateKeyPairSync('ed25519');
  const sign = (k) => fs.writeFileSync(path.join(rel, 'SHA256SUMS.txt.sig'), crypto.sign(null, Buffer.from(sums), k).toString('base64') + '\n');
  const boot = (extra = {}) => spawnSync('sh', [], { input: fs.readFileSync(path.join(ROOT, 'install.sh')), cwd: home, encoding: 'utf8',
    env: { ...process.env, HOME: home, SVYAZKA_LANG: 'en', SVYAZKA_RELEASE_URL: 'file://' + rel, ...extra } });
  const pub = key.publicKey.export({ type: 'spki', format: 'pem' });

  sign(key.privateKey);
  let r = boot(); // без своего ключа — проверка вшитым ключом автора: чужая подпись не проходит
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /signature does not match/);
  assert.ok(!fs.existsSync(mark));

  r = boot({ SVYAZKA_RELEASE_PUBKEY: pub });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /release signature verified/);
  assert.ok(fs.existsSync(mark));
  fs.rmSync(mark);

  sign(crypto.generateKeyPairSync('ed25519').privateKey); // подписано не тем ключом
  r = boot({ SVYAZKA_RELEASE_PUBKEY: pub });
  assert.notEqual(r.status, 0);
  assert.ok(!fs.existsSync(mark));

  fs.rmSync(path.join(rel, 'SHA256SUMS.txt.sig')); // подписи нет
  r = boot({ SVYAZKA_RELEASE_PUBKEY: pub });
  assert.notEqual(r.status, 0);
  assert.ok(!fs.existsSync(mark));
});

test('приложение на Mac: в «Программы» (или ~/Applications), прежняя Связка.app убирается, вход в систему — на новый путь', { skip: process.platform !== 'darwin' && 'только macOS' }, (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-app-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const apps = path.join(home, 'SysApps'), src = path.join(home, 'build', 'Keyhandoff.app');
  for (const d of [path.join(src, 'Contents', 'MacOS'), path.join(home, 'Applications', 'Связка.app', 'Contents'), apps, path.join(home, 'Library', 'LaunchAgents')]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(src, 'Contents', 'MacOS', 'Svyazka'), 'new');
  const plist = path.join(home, 'Library', 'LaunchAgents', 'local.svyazka.menubar.plist');
  spawnSync('plutil', ['-create', 'xml1', plist]);
  spawnSync('/usr/libexec/PlistBuddy', ['-c', 'Add :Label string local.svyazka.menubar', '-c', 'Add :ProgramArguments array', '-c', `Add :ProgramArguments:0 string ${home}/Applications/Связка.app`, plist]);
  const run = () => spawnSync('sh', [path.join(ROOT, 'cli', 'place-app.sh'), src], { env: { ...process.env, HOME: home, SVYAZKA_APPS_DIR: apps }, encoding: 'utf8' });
  let r = run();
  assert.equal(r.status, 0, r.stderr);
  const app = path.join(apps, 'Keyhandoff.app');
  assert.equal(r.stdout.trim(), app);
  assert.equal(fs.readFileSync(path.join(app, 'Contents', 'MacOS', 'Svyazka'), 'utf8'), 'new');
  assert.ok(!fs.existsSync(path.join(home, 'Applications', 'Связка.app')), 'старая копия осталась');
  assert.match(fs.readFileSync(plist, 'utf8'), new RegExp(app.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  // ключевые слова для поиска
  // проверочная копия не регистрируется в LaunchServices / Spotlight (не откроется вместо настоящей)
  const kw = spawnSync('xattr', ['-p', 'com.apple.metadata:kMDItemKeywords', app], { encoding: 'utf8' });
  assert.notEqual(kw.status, 0);
  // повторная установка заменяет, «Программы» закрыты на запись — в ~/Applications, а копия в «Программах» убирается
  fs.chmodSync(apps, 0o555);
  try {
    r = run();
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trim(), path.join(home, 'Applications', 'Keyhandoff.app'));
  } finally { fs.chmodSync(apps, 0o755); }
});
