// Всё, что зависит от системы: окна ввода и подтверждения, проверка пользователя (Touch ID / Windows Hello),
// буфер обмена, открытие интерфейса, поиск исполняемого файла. macOS, Windows, Linux.

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn, spawnSync, execFile } from 'node:child_process';
import { makeT, lang as curLang } from '../i18n.js';
import EN from '../lang/en-cli.js';

// Тот же язык, что у svyazka (i18n.js — один модуль на процесс)
const t = makeT({ en: EN });

export const WIN = process.platform === 'win32';
export const MAC = process.platform === 'darwin';
export const LINUX = process.platform === 'linux';
export const OS_NAME = MAC ? 'macOS' : WIN ? 'Windows' : 'Linux';
// Название проверки владельца — функцией: язык выбирается уже после загрузки модуля
export const verifyName = () => (MAC ? 'Touch ID' : WIN ? 'Windows Hello' : t('подтверждение'));

const has = (cmd) => {
  const r = spawnSync(WIN ? 'where' : 'which', [cmd], { stdio: 'ignore' });
  return r.status === 0;
};

// Есть ли графический сеанс, где можно показать окно
export const GUI = !process.env.SVYAZKA_NO_GUI && (() => {
  if (MAC) {
    try { return spawnSync('launchctl', ['managername'], { encoding: 'utf8' }).stdout.trim() === 'Aqua'; } catch { return false; }
  }
  if (WIN) return !process.env.SSH_CONNECTION && !process.env.SSH_CLIENT;
  return !!(process.env.DISPLAY || process.env.WAYLAND_DISPLAY) && has('zenity');
})();

/* ── PowerShell (Windows) ── */

function ps(script, { env = {}, input, timeout = 180000 } = {}) {
  const pre = '[Console]::OutputEncoding=[Text.Encoding]::UTF8; [Console]::InputEncoding=[Text.Encoding]::UTF8;\n';
  const enc = Buffer.from(pre + script, 'utf16le').toString('base64');
  return spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', enc],
    { env: { ...process.env, ...env }, input, encoding: 'utf8', timeout, windowsHide: true });
}

const PS_INPUT = `
Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$f = New-Object Windows.Forms.Form
$f.Text = $env:SV_TITLE; $f.ClientSize = New-Object Drawing.Size(460, 190); $f.StartPosition = 'CenterScreen'
$f.TopMost = $true; $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
$f.Font = New-Object Drawing.Font('Segoe UI', 10)
$l = New-Object Windows.Forms.Label; $l.Text = $env:SV_TEXT; $l.SetBounds(16, 14, 428, 84)
$t = New-Object Windows.Forms.TextBox; $t.UseSystemPasswordChar = $true; $t.SetBounds(16, 104, 428, 28)
$ok = New-Object Windows.Forms.Button; $ok.Text = 'OK'; $ok.SetBounds(254, 146, 92, 30); $ok.DialogResult = 'OK'
$c = New-Object Windows.Forms.Button; $c.Text = $env:SV_CANCEL; $c.SetBounds(352, 146, 92, 30); $c.DialogResult = 'Cancel'
$f.AcceptButton = $ok; $f.CancelButton = $c; $f.Controls.AddRange(@($l, $t, $ok, $c))
$f.Add_Shown({ $f.Activate(); $t.Focus() })
if ($f.ShowDialog() -eq 'OK') { [Console]::Out.Write($t.Text) } else { exit 1 }`;

const PS_CONFIRM = `
Add-Type -AssemblyName System.Windows.Forms
$r = [Windows.Forms.MessageBox]::Show($env:SV_TEXT, $env:SV_TITLE, 'YesNo', 'Warning', 'Button2', 'DefaultDesktopOnly')
if ($r -eq 'Yes') { exit 0 } else { exit 1 }`;

// Windows Hello через WinRT UserConsentVerifier. 0 — подтверждено, 1 — отказ, 2 — недоступно.
const PS_HELLO = `
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $null = [Windows.Security.Credentials.UI.UserConsentVerifier, Windows.Security.Credentials.UI, ContentType = WindowsRuntime]
  $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation\`1' })[0]
  function Await($op, [Type]$t) { $task = $asTask.MakeGenericMethod($t).Invoke($null, @($op)); $null = $task.Wait(-1); $task.Result }
  $a = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
  if ($a -ne 'Available') { exit 2 }
  $r = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($env:SV_TEXT)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
  if ($r -eq 'Verified') { exit 0 } else { exit 1 }
} catch { exit 2 }`;

/* ── окна ── */

const asq = (s) => '"' + String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';

// Скрытый ввод (пароль). null — отмена.
export function dialogInput(text, title = t('Связка')) {
  let r;
  if (MAC) {
    const cancel = asq(t('Отмена'));
    const script = `text returned of (display dialog ${asq(text)} with title ${asq(title)} default answer "" with hidden answer buttons {${cancel}, "OK"} default button "OK" cancel button ${cancel} with icon caution giving up after 180)`;
    r = spawnSync('osascript', ['-e', script], { encoding: 'utf8' });
  } else if (WIN) {
    r = ps(PS_INPUT, { env: { SV_TEXT: text, SV_TITLE: title, SV_CANCEL: t('Отмена') } });
  } else {
    r = spawnSync('zenity', ['--entry', '--hide-text', '--title', title, '--text', text], { encoding: 'utf8', timeout: 180000 });
  }
  if (r.status !== 0) return null;
  const v = String(r.stdout || '').replace(/\r?\n$/, '');
  return v === '' ? null : v;
}

export function dialogConfirm(text) {
  const q = t('Разрешить: {0}?', text), title = t('Связка');
  if (MAC) {
    const allow = t('Разрешить'), deny = asq(t('Запретить'));
    const script = `button returned of (display dialog ${asq(q)} with title ${asq(title)} buttons {${deny}, ${asq(allow)}} default button ${deny} cancel button ${deny} with icon caution giving up after 120)`;
    const r = spawnSync('osascript', ['-e', script], { encoding: 'utf8' });
    return r.status === 0 && r.stdout.trim() === allow;
  }
  if (WIN) return ps(PS_CONFIRM, { env: { SV_TEXT: q, SV_TITLE: title }, timeout: 120000 }).status === 0;
  return spawnSync('zenity', ['--question', '--title', title, '--text', q], { timeout: 120000 }).status === 0;
}

// Кнопка «ввести пароль» в окне Touch ID — на языке Связки (помощник читает переменную)
const helperEnv = () => ({ ...process.env, SVYAZKA_CANCEL_TITLE: t('Ввести пароль'), SVYAZKA_HELPER_LANG: curLang() });

// Проверка, что за компьютером владелец: 'ok' | 'denied' | 'unavailable'
// ask (macOS) — простое окно перед Touch ID: { head, title, sub, line, details } (см. cli/touchid.swift)
export function verifyUser(reason, touchidHelper, ask = null) {
  if (MAC && touchidHelper && fs.existsSync(touchidHelper)) {
    const env = helperEnv();
    if (ask) env.SVYAZKA_ASK = JSON.stringify({ ...ask, allow: t('Разрешить…'), deny: t('Запретить'), more: t('Подробнее'), touch: t('Приложите палец, чтобы разрешить') });
    const r = spawnSync(touchidHelper, [reason], { stdio: 'ignore', env });
    return r.status === 0 ? 'ok' : r.status === 2 ? 'unavailable' : 'denied';
  }
  if (WIN) {
    const r = ps(PS_HELLO, { env: { SV_TEXT: reason }, timeout: 120000 });
    return r.status === 0 ? 'ok' : r.status === 1 ? 'denied' : 'unavailable';
  }
  return 'unavailable';
}

/* ── быстрая разблокировка: ключ хранилища за Touch ID / Windows Hello ── */
// macOS: связка ключей через помощник svyazka-touchid. Windows: файл, зашифрованный DPAPI (только этот пользователь),
// расшифровка — после Windows Hello. Linux: нет.

export const QUICK = MAC || WIN;

const PS_QUICK_STORE = `
Add-Type -AssemblyName System.Security
$raw = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())
$enc = [Security.Cryptography.ProtectedData]::Protect($raw, [Text.Encoding]::UTF8.GetBytes('svyazka'), 'CurrentUser')
[IO.File]::WriteAllBytes($env:SV_FILE, $enc)`;

const PS_QUICK_LOAD = PS_HELLO.replace("if ($r -eq 'Verified') { exit 0 } else { exit 1 }", `if ($r -ne 'Verified') { exit 1 }
  Add-Type -AssemblyName System.Security
  $raw = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($env:SV_FILE), [Text.Encoding]::UTF8.GetBytes('svyazka'), 'CurrentUser')
  [Console]::Out.Write([Convert]::ToBase64String($raw)); exit 0`);

// raw — base64 ключа. true, если сохранено.
export function quickStore(id, raw, { touchid, dir }) {
  if (MAC) return !!touchid && fs.existsSync(touchid) && spawnSync(touchid, ['--store', id], { input: raw }).status === 0;
  if (WIN) return ps(PS_QUICK_STORE, { env: { SV_FILE: path.join(dir, `quick-${id}.bin`) }, input: raw, timeout: 20000 }).status === 0;
  return false;
}
// { raw } | { status: 'denied' | 'unavailable' | 'none' }
export function quickLoad(id, reason, { touchid, dir }) {
  let r;
  if (MAC) {
    if (!touchid || !fs.existsSync(touchid)) return { status: 'unavailable' };
    r = spawnSync(touchid, ['--load', id, reason], { encoding: 'utf8', env: helperEnv() });
  } else if (WIN) {
    const file = path.join(dir, `quick-${id}.bin`);
    if (!fs.existsSync(file)) return { status: 'none' };
    r = ps(PS_QUICK_LOAD, { env: { SV_TEXT: reason, SV_FILE: file }, timeout: 120000 });
  } else return { status: 'unavailable' };
  if (r.status === 0 && r.stdout) return { raw: String(r.stdout).trim() };
  return { status: r.status === 1 ? 'denied' : r.status === 3 ? 'none' : 'unavailable' };
}
export function quickDelete(id, { touchid, dir }) {
  if (MAC && touchid && fs.existsSync(touchid)) spawnSync(touchid, ['--delete', id]);
  if (WIN) fs.rmSync(path.join(dir, `quick-${id}.bin`), { force: true });
}

/* ── буфер обмена ── */

export function clipboardSet(text) {
  if (MAC) return spawnSync('pbcopy', { input: text }).status === 0;
  if (WIN) {
    const script = text === ''
      ? 'Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.Clipboard]::Clear()'
      : 'Set-Clipboard -Value ([Console]::In.ReadToEnd())';
    return ps(script, { input: text, timeout: 15000 }).status === 0;
  }
  if (process.env.WAYLAND_DISPLAY && has('wl-copy')) {
    return (text === '' ? spawnSync('wl-copy', ['--clear']) : spawnSync('wl-copy', { input: text })).status === 0;
  }
  if (has('xclip')) return spawnSync('xclip', ['-selection', 'clipboard'], { input: text }).status === 0;
  return false;
}

/* ── интерфейс ── */

// Windows: Edge в режиме приложения (отдельное окно без вкладок), иначе браузер по умолчанию
export function openUrl(url) {
  if (MAC) return spawnSync('open', [url]);
  if (WIN) {
    const edge = ['ProgramFiles(x86)', 'ProgramFiles', 'LOCALAPPDATA']
      .map((k) => process.env[k] && path.join(process.env[k], 'Microsoft', 'Edge', 'Application', 'msedge.exe'))
      .find((p) => p && fs.existsSync(p));
    if (edge) { spawn(edge, [`--app=${url}`], { detached: true, stdio: 'ignore' }).unref(); return; }
    spawn('cmd.exe', ['/c', 'start', '""', url], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    return;
  }
  spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
}

/* ── запуск команд ── */

// Windows: найти программу по PATH/PATHEXT. .cmd/.bat запускаются через cmd.exe (иначе Node их не запустит).
export function resolveSpawn(cmd, args, env) {
  if (!WIN || path.isAbsolute(cmd) && path.extname(cmd)) return [cmd, args, {}];
  const exts = (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').map((e) => e.toLowerCase());
  const dirs = [process.cwd(), ...(env.PATH || env.Path || '').split(';')].filter(Boolean);
  let found = null;
  outer: for (const d of dirs) {
    for (const e of path.extname(cmd) ? [''] : exts) {
      const p = path.join(d, cmd + e);
      if (fs.existsSync(p)) { found = p; break outer; }
    }
  }
  if (!found) return [cmd, args, {}];
  if (/\.(cmd|bat)$/i.test(found)) {
    const q = (s) => (/[\s"&|<>^]/.test(s) ? '"' + String(s).replace(/"/g, '""') + '"' : s);
    return ['cmd.exe', ['/d', '/s', '/c', '"' + [found, ...args].map(q).join(' ') + '"'], { windowsVerbatimArguments: true }];
  }
  return [found, args, {}];
}

/* ── кто на том конце сокета агента ── */
// Решение «агент или человек» принимает агент Связки сам, по процессу-собеседнику сокета (его сообщает ядро), а не по словам
// клиента. macOS: lsof сопоставляет адреса двух концов unix-сокета; Linux: ss -xp. Windows: не определяется (null).

// UTF-8 в выводе: иначе ps на macOS экранирует кириллицу в путях (Связка.app)
const run = (cmd, args) => new Promise((res) => {
  execFile(cmd, args, { encoding: 'utf8', timeout: 5000, maxBuffer: 32 << 20, env: { ...process.env, LC_ALL: MAC ? 'en_US.UTF-8' : 'C.UTF-8' } },
    (e, out) => res(e && !out ? '' : String(out || '')));
});

// PID процессов, у которых открыт другой конец принятого соединения (обычно один)
export async function peerPids(conn) {
  const fd = conn?._handle?.fd;
  if (WIN || !(fd >= 0)) return [];
  if (MAC) {
    const recs = [];
    let pid, cur = {};
    for (const l of (await run('lsof', ['-nPU', '-F', 'pfdn'])).split('\n')) {
      const k = l[0], v = l.slice(1);
      if (k === 'p') pid = +v;
      else if (k === 'f') { cur = { pid, f: v }; recs.push(cur); } else if (k) cur[k] = v;
    }
    const mine = recs.find((r) => r.pid === process.pid && r.f === String(fd));
    if (!mine?.d) return [];
    return [...new Set(recs.filter((r) => r.n === '->' + mine.d && r.pid !== process.pid).map((r) => r.pid))];
  }
  let ino;
  try { ino = fs.readlinkSync(`/proc/self/fd/${fd}`).match(/socket:\[(\d+)\]/)?.[1]; } catch {}
  if (!ino) return [];
  const pids = new Set();
  for (const l of (await run('ss', ['-xpnH'])).split('\n')) {
    const c = l.trim().split(/\s+/);
    // u_str ESTAB recv send ЛОКАЛЬНЫЙ ИНОД ЧУЖОЙ ИНОД users:(("x",pid=N,fd=M))
    if (c[5] !== ino && c[7] === ino) for (const m of l.matchAll(/pid=(\d+)/g)) if (+m[1] !== process.pid) pids.add(+m[1]);
  }
  return [...pids];
}

// Таблица процессов: pid → { ppid, tty, exe, argv1 }
async function processTable() {
  const map = new Map();
  for (const r of (await run('ps', ['-axo', 'pid=,ppid=,tty=,comm='])).split('\n')) {
    const m = r.trim().match(/^(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/);
    if (m) map.set(+m[1], { pid: +m[1], ppid: +m[2], tty: m[3], exe: m[4], argv1: '' });
  }
  for (const r of (await run('ps', ['-axo', 'pid=,args='])).split('\n')) {
    const m = r.trim().match(/^(\d+)\s+\S+\s+(\S+)/);
    if (m && map.has(+m[1])) map.get(+m[1]).argv1 = m[2];
  }
  if (LINUX) for (const p of map.values()) { try { p.exe = fs.readlinkSync(`/proc/${p.pid}/exe`); } catch {} }
  return map;
}

// Программы агентов: имя файла процесса или его скрипта (node …/claude-code/cli.js)
const AGENTS = [[/claude/, 'Claude'], [/codex/, 'Codex'], [/cursor/, 'Cursor'], [/gemini/, 'Gemini'], [/copilot/, 'Copilot'],
  [/windsurf/, 'Windsurf'], [/aider/, 'Aider'], [/opencode/, 'opencode'], [/goose/, 'Goose'], [/^amp$/, 'Amp'], [/^kiro/, 'Kiro'], [/^qwen/, 'Qwen'], [/^cline/, 'Cline']];
// Окна терминалов, в которых работает человек. Редакторы (VS Code, JetBrains), tmux/screen и sshd сюда не входят:
// в них же команды запускают агенты — там Связка спрашивает, как у агента.
const TERMINALS = new Set(['terminal', 'iterm2', 'ghostty', 'kitty', 'alacritty', 'wezterm-gui', 'hyper', 'tabby', 'gnome-terminal-server',
  'konsole', 'xterm', 'uxterm', 'urxvt', 'rxvt', 'xfce4-terminal', 'mate-terminal', 'tilix', 'terminator', 'foot', 'qterminal', 'lxterminal', 'kgx', 'ptyxis']);
const nameOf = (p) => path.basename(String(p || '')).replace(/^-/, '').toLowerCase();
const agentOf = (p) => {
  for (const [re, name] of AGENTS) if (re.test(nameOf(p.exe)) || (String(p.argv1 || '').includes('/') && re.test(p.argv1.toLowerCase()))) return name;
  return null;
};

// Кто вызвал: { pid, kind: 'human' | 'agent' | 'unknown', agent, chain: [{pid, exe}], app }.
// human — процесс с терминалом (tty), среди предков есть окно терминала и нет программы агента.
// app — среди предков программа appExe (окно Связки на Mac; путь или список путей). Ничего не удалось узнать — null.
export async function identifyPeer(conn, { appExe } = {}) {
  const pids = await peerPids(conn);
  if (!pids.length) return null;
  const procs = await processTable();
  const chains = pids.map((pid) => {
    const chain = [];
    for (let p = procs.get(pid), i = 0; p && i < 40; p = procs.get(p.ppid), i++) { chain.push(p); if (p.ppid <= 1) break; }
    return chain;
  }).filter((c) => c.length);
  const real = (x) => { try { return fs.realpathSync(x); } catch { return x; } };
  // appExe — путь или список путей (приложение могло стоять в /Applications или ~/Applications)
  const apps = (Array.isArray(appExe) ? appExe : appExe ? [appExe] : []).map(real);
  return classifyPeer(chains, apps.length ? (exe) => apps.includes(real(exe)) : null);
}

// chains — цепочки «процесс → родитель → …» ({ pid, tty, exe, argv1 }) для каждого процесса-собеседника
export function classifyPeer(chains, isApp) {
  let res = null;
  for (const chain of chains) {
    const agent = chain.map(agentOf).find(Boolean) || null;
    const tty = !/^(\?+|-|)$/.test(chain[0].tty || '');
    const term = chain.some((p) => TERMINALS.has(nameOf(p.exe)) || /\/Warp\.app\//.test(p.exe));
    const app = !!isApp && chain.some((p) => p.exe && isApp(p.exe));
    const kind = agent ? 'agent' : tty && term ? 'human' : 'unknown';
    const r = { pid: chain[0].pid, kind, agent, app, chain: chain.map((p) => ({ pid: p.pid, exe: p.exe })) };
    // несколько процессов держат один конец — решает самый «агентский»
    if (!res || (kind !== 'human' && res.kind === 'human') || (kind === 'agent' && res.kind !== 'agent')) res = r;
  }
  return res;
}

// Рабочая папка процесса (для пространств): macOS — lsof, Linux — /proc
export async function processCwd(pid) {
  if (LINUX) { try { return fs.readlinkSync(`/proc/${pid}/cwd`); } catch { return null; } }
  if (!MAC) return null;
  const m = (await run('lsof', ['-a', '-p', String(pid), '-d', 'cwd', '-Fn'])).match(/^n(.+)$/m);
  return m ? m[1] : null;
}

// Имена родительских процессов (для пометки «Claude» / «Codex» в журнале). На Windows — пусто.
export function parentNames(limit = 12) {
  if (WIN) return [];
  try {
    const rows = spawnSync('ps', ['-A', '-o', 'pid=,ppid=,comm='], { encoding: 'utf8' }).stdout.trim().split('\n');
    const procs = new Map(rows.map((r) => { const m = r.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/); return m ? [+m[1], { ppid: +m[2], comm: m[3] }] : [0, null]; }));
    const out = [];
    for (let pid = process.ppid, i = 0; pid > 1 && i < limit; i++) {
      const pr = procs.get(pid);
      if (!pr) break;
      out.push(path.basename(pr.comm).toLowerCase());
      pid = pr.ppid;
    }
    return out;
  } catch { return []; }
}

// Папка по умолчанию для sync: iCloud Drive (Mac), OneDrive (Windows), иначе Документы
export function defaultSyncDir(home) {
  const icloud = path.join(home, 'Library/Mobile Documents/com~apple~CloudDocs');
  if (MAC && fs.existsSync(icloud)) return path.join(icloud, 'Связка');
  if (WIN && process.env.OneDrive && fs.existsSync(process.env.OneDrive)) return path.join(process.env.OneDrive, 'Связка');
  return path.join(home, 'Documents', 'Svyazka');
}

// Язык системы (тег вроде «ru-RU» / «en-AM»): macOS — первый язык из настроек, Windows — локаль пользователя, Linux — LANG
let sysLang = null;
export function systemLang() {
  return (sysLang ??= detectSystemLang()); // один раз на процесс: defaults — это отдельный процесс
}
function detectSystemLang() {
  if (MAC) {
    try {
      const m = spawnSync('defaults', ['read', '-g', 'AppleLanguages'], { encoding: 'utf8', timeout: 3000 }).stdout.match(/[A-Za-z]{2,3}(?:-[A-Za-z0-9]+)*/);
      if (m) return m[0];
    } catch {}
  }
  if (!WIN) { const e = process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG; if (e && e !== 'C' && e !== 'POSIX') return e; }
  return Intl.DateTimeFormat().resolvedOptions().locale;
}

// Тестовый режим (ответы из переменных вместо окон и Touch ID) — только для папки внутри системной временной папки.
// Корни заданы жёстко, не по TMPDIR/TEMP (их задаёт вызывающий); пути сравниваются после realpath — слэш в конце, «/.»,
// ссылки не помогают. Настоящая ~/.svyazka (и всё внутри неё) не годится никогда.
export function testDirAllowed(dir, realHome = os.userInfo().homedir) {
  // realpath ближайшей существующей папки + остаток пути (папки хранилища может ещё не быть)
  const real = (p) => {
    let cur = path.resolve(p), rest = [];
    for (;;) {
      try { return path.join(fs.realpathSync.native(cur), ...rest.reverse()); } catch {}
      const up = path.dirname(cur);
      if (up === cur) return path.resolve(p);
      rest.push(path.basename(cur)); cur = up;
    }
  };
  const inside = (p, root) => { const rel = path.relative(root, p); return !!rel && !rel.startsWith('..') && !path.isAbsolute(rel); };
  const d = real(dir);
  // временные папки — всегда от настоящего профиля (realHome задаёт только, где лежит хранилище)
  const roots = (WIN ? [path.join(os.userInfo().homedir, 'AppData', 'Local', 'Temp'), path.join(process.env.SystemRoot || 'C:\\Windows', 'Temp')]
    : MAC ? ['/private/tmp', '/private/var/folders'] : ['/tmp', '/var/tmp']).map(real);
  const vault = real(path.join(realHome, '.svyazka'));
  if (d === vault || inside(d, vault) || inside(vault, d)) return false;
  return roots.some((r) => inside(d, r));
}

export const tmpdir = os.tmpdir();
