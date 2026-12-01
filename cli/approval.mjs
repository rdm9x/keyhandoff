// Одобрение команд с секретами: какие программы на самом деле запустит команда.
//
// Ключ одобрения — «запись + программы», где программа — настоящий путь файла (realpath по PATH команды), а не имя:
// /tmp/evil/curl ≠ /usr/bin/curl. Для интерпретаторов и «запускателей» (node -e, python, sudo, watch, …) ключ — точный
// текст команды: одобрить «node» значило бы одобрить любой код. Всё, что заранее не разобрать (подстановки $(…) и `…`,
// $CMD на месте команды, eval/source, if/for/{…}, here-doc, PATH=… перед командой), — «неизвестно»: такая команда
// не запоминается, Связка спрашивает каждый раз и показывает её целиком.
import fs from 'node:fs';
import path from 'node:path';

const WIN = process.platform === 'win32';
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'mksh', 'yash', 'fish']);
// выполняют код из аргументов, stdin или файлов — одобряется только точная команда
const INTERP = /^(node|nodejs|deno|bun|bunx|npx|pnpx|uvx|pipx|python[\d.]*|pypy[\d.]*|perl[\d.]*|ruby|irb|php|lua|luajit|rscript|osascript|awk|gawk|mawk|nawk|sed|gsed|tclsh|wish|expect|pwsh|powershell|cmd|cscript|wscript|mshta|sudo|doas|su|watch|parallel|script|tmux|screen|nsenter|chroot|busybox|xonsh|nu|elvish|java|jshell|groovy|scala|kotlin|swift|dotnet|R)$/i;
// встроенные команды оболочки, которые ничего не запускают
const BUILTIN = new Set(['echo', 'printf', 'true', 'false', 'test', '[', ':', 'export', 'set', 'read', 'pwd', 'shift', 'unset', 'local',
  'return', 'exit', 'wait', 'ulimit', 'umask', 'getopts', 'readonly', 'let', 'cd', 'pushd', 'popd']);
// встроенные команды, которые выполняют произвольный код или меняют поиск программ — «неизвестно»
const EVAL = new Set(['eval', 'source', '.', 'trap', 'alias', 'unalias', 'hash', 'enable', 'declare', 'typeset', 'function', 'coproc',
  'if', 'then', 'else', 'elif', 'fi', 'while', 'until', 'do', 'done', 'for', 'case', 'esac', 'select', '{', '}', '!', '[[', ']]', '((', '))', 'fc', 'history']);
// внешние, но безобидные программы — не считаются, только если это системный файл
const SAFE = new Set(['echo', 'printf', 'true', 'false', 'test', '[', 'cat', 'wc', 'tr', 'head', 'tail', 'sleep', 'sort', 'uniq', 'cut', 'date', 'base64']);
const SYS_DIRS = WIN ? [path.join(process.env.SystemRoot || 'C:\\Windows', 'System32').toLowerCase()] : ['/bin', '/usr/bin', '/sbin', '/usr/sbin'];
// переменные окружения, через которые программа или оболочка выполнит чужой код, — убираются из окружения команды
export const DANGEROUS_ENV = /^(BASH_ENV|ENV|ZDOTDIR|SHELLOPTS|BASHOPTS|PS4|PROMPT_COMMAND|IFS|CDPATH|GLOBIGNORE|LD_\w+|DYLD_\w+|NODE_OPTIONS|NODE_PATH|PYTHONSTARTUP|PYTHONPATH|PYTHONHOME|PYTHONINSPECT|PYTHONUSERBASE|PERL5OPT|PERL5LIB|PERLLIB|PERL5DB|RUBYOPT|RUBYLIB|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|BASH_FUNC_.*|BASH_LOADABLES_PATH)$/;

export function cleanEnv(env) {
  const out = {};
  for (const [k, v] of Object.entries(env || {})) if (!DANGEROUS_ENV.test(k.toUpperCase())) out[k] = v;
  return out;
}

const base = (w) => path.basename(String(w)).toLowerCase().replace(/\.(exe|cmd|bat|com|ps1)$/, '');

// Разбор строки оболочки с учётом кавычек: звенья (|, ;, &&, ||, &, перевод строки, ( )) → слова.
// Возвращает null, если в строке есть то, что заранее не разобрать.
export function segments(script) {
  const str = String(script);
  if (/\$\(|`|<\(|>\(|<<|\(\s*\)/.test(str.replace(/'[^']*'/g, "''"))) return null;
  const segs = [];
  let words = [], word = '', q = null, quoted = false;
  const endWord = () => { if (word || quoted) words.push({ w: word, quoted }); word = ''; quoted = false; };
  const endSeg = () => { endWord(); if (words.length) segs.push(words); words = []; };
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (q) { if (ch === q) q = null; else if (ch === '\\' && q === '"' && i + 1 < str.length) word += str[++i]; else word += ch; continue; }
    if (ch === "'" || ch === '"') { q = ch; quoted = true; continue; }
    if (ch === '\\' && i + 1 < str.length) { if (str[i + 1] !== '\n') word += str[i + 1]; i++; continue; }
    if (ch === '#' && !word && !quoted) { while (i < str.length && str[i] !== '\n') i++; endSeg(); continue; }
    if (ch === ' ' || ch === '\t' || ch === '\r') { endWord(); continue; }
    if ('|;&\n()'.includes(ch)) { endSeg(); continue; }
    word += ch;
  }
  if (q) return null;
  endSeg();
  return segs;
}

// Найти программу так же, как её найдёт запуск: путь — от папки команды, имя — по PATH команды. → настоящий путь или null.
export function locate(name, { env = {}, cwd = process.cwd() } = {}) {
  const home = env.HOME || env.USERPROFILE || '';
  const n = String(name).replace(/^~(?=[/\\])/, home);
  const real = (p) => { try { return fs.realpathSync.native(p); } catch { return null; } };
  const isExec = (p) => {
    try { const s = fs.statSync(p); if (!s.isFile()) return false; if (!WIN) fs.accessSync(p, fs.constants.X_OK); return true; } catch { return false; }
  };
  const exts = WIN ? ['', ...(env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').map((e) => e.toLowerCase())] : [''];
  if (/[/\\]/.test(n)) {
    for (const e of exts) { const p = path.resolve(cwd, n + e); if (isExec(p)) return real(p); }
    return null;
  }
  const dirs = (env.PATH || env.Path || '').split(WIN ? ';' : ':').filter(Boolean);
  if (WIN) dirs.unshift(cwd);
  for (const d of dirs) for (const e of path.extname(n) ? [''] : exts) { const p = path.resolve(cwd, d, n + e); if (isExec(p)) return real(p); }
  return null;
}

const inSys = (p) => !!p && SYS_DIRS.some((d) => path.dirname(p).toLowerCase() === d);

// Слова одного звена → { programs: [...], exact, unknown }; inShell — встроенные команды оболочки на месте
function analyzeWords(words, ctx, inShell, st) {
  let i = 0;
  const w = (k) => words[k]?.w;
  const unknown = () => { st.unknown = true; };
  // присваивания и перенаправления перед командой
  for (;;) {
    if (i >= words.length) return;
    const x = w(i);
    if (!words[i].quoted && /^[A-Za-z_]\w*=/.test(x)) {
      const name = x.slice(0, x.indexOf('='));
      if (/^(PATH|Path)$/.test(name) || DANGEROUS_ENV.test(name.toUpperCase())) return unknown();
      i++; continue;
    }
    if (!words[i].quoted && /^\d*[<>]/.test(x)) { i += /^\d*[<>]+&?$/.test(x) ? 2 : 1; continue; }
    break;
  }
  const word = words[i];
  const name = word.w;
  // $CMD, "$CMD", glob на месте команды — заранее не узнать, что запустится
  if (inShell && /[$*?[{`%]/.test(name)) return unknown();
  if (!name) return unknown();
  const b = base(name);
  if (inShell && EVAL.has(name)) return unknown();
  if (inShell && BUILTIN.has(name)) { if (name === 'cd' || name === 'pushd' || name === 'popd') st.cd = true; return; }
  const rest = words.slice(i + 1);
  const opt = (k) => rest[k] && /^-/.test(rest[k].w);
  // обёртки: смотрим на команду после них
  if (b === 'nohup') pushProgram(name, ctx, st);
  if ((b === 'exec' || b === 'builtin') && inShell || b === 'nohup') return analyzeWords(rest, ctx, inShell, st);
  if (b === 'command' && inShell) {
    if (rest[0] && /^-/.test(rest[0].w)) return /^-[vV]+$/.test(rest[0].w) ? undefined : unknown();
    return analyzeWords(rest, ctx, inShell, st);
  }
  const skipOpts = (withArg, k = 0) => {
    while (rest[k] && /^-/.test(rest[k].w) && rest[k].w !== '--') { k += withArg.test(rest[k].w) ? 2 : 1; }
    if (rest[k]?.w === '--') k++;
    return k;
  };
  if (['env', 'nohup', 'time', 'nice', 'timeout', 'stdbuf', 'ionice', 'caffeinate', 'xargs', 'find'].includes(b)) {
    // сама обёртка — тоже программа (подменённый «/tmp/x/env» не пройдёт)
    pushProgram(name, ctx, st);
  }
  if (b === 'env') {
    let k = 0;
    for (; rest[k]; k++) {
      const x = rest[k].w;
      if (x === '-S' || x.startsWith('--split-string') || x === '-P' || /^-\w*[SP]/.test(x)) return unknown();
      if (x === '-u' || x === '-C' || x === '--unset' || x === '--chdir') { if (x === '-C' || x === '--chdir') st.cd = true; k++; continue; }
      if (/^-/.test(x)) continue;
      if (/^[A-Za-z_]\w*=/.test(x)) { const nm = x.slice(0, x.indexOf('=')); if (/^(PATH|Path)$/.test(nm) || DANGEROUS_ENV.test(nm.toUpperCase())) return unknown(); continue; }
      break;
    }
    return rest[k] ? analyzeWords(rest.slice(k), ctx, false, st) : undefined;
  }
  if (b === 'time') return analyzeWords(rest.slice(skipOpts(/^-o$/)), ctx, inShell, st);
  if (b === 'nice') return analyzeWords(rest.slice(skipOpts(/^-n$/)), ctx, false, st);
  if (b === 'ionice') return analyzeWords(rest.slice(skipOpts(/^-[cnp]$/)), ctx, false, st);
  if (b === 'caffeinate') return analyzeWords(rest.slice(skipOpts(/^-[tw]$/)), ctx, false, st);
  if (b === 'stdbuf') return analyzeWords(rest.slice(skipOpts(/^-[ioe]$/)), ctx, false, st);
  if (b === 'timeout') { const k = skipOpts(/^-[sk]$/); return analyzeWords(rest.slice(k + 1), ctx, false, st); }
  if (b === 'xargs') {
    const k = skipOpts(/^-[IiEeLlnPsdaR]$/);
    return rest[k] ? analyzeWords(rest.slice(k), ctx, false, st) : undefined;
  }
  if (b === 'find') {
    for (let k = 0; k < rest.length; k++) {
      if (/^-(exec|execdir|ok|okdir)$/.test(rest[k].w)) {
        let e = k + 1;
        while (e < rest.length && rest[e].w !== ';' && rest[e].w !== '+') e++;
        if (e === k + 1) return unknown();
        analyzeWords(rest.slice(k + 1, e), ctx, false, st);
        k = e;
      }
    }
    return;
  }
  // оболочка с -c 'скрипт' — разбираем скрипт; иначе (файл скрипта, stdin) — точная команда
  if (SHELLS.has(b)) {
    pushProgram(name, ctx, st);
    let k = 0;
    while (rest[k] && /^-/.test(rest[k].w) && !/^-\w*c\w*$/.test(rest[k].w)) k++;
    if (rest[k] && /^-\w*c\w*$/.test(rest[k].w) && rest[k + 1]) {
      if (b === 'fish') { st.exact = true; return; }
      return analyzeScript(rest[k + 1].w, ctx, st);
    }
    st.exact = true;
    return;
  }
  if (INTERP.test(b)) { pushProgram(name, ctx, st); st.exact = true; return; }
  if (/[/\\]/.test(name) && !path.isAbsolute(name) && st.cd) return unknown(); // ./x после cd — не та папка
  const p = locate(name, ctx);
  if (SAFE.has(b) && inSys(p)) return;
  pushProgram(name, ctx, st, p);
}

function pushProgram(name, ctx, st, p = locate(name, ctx)) {
  st.programs.push(p || '?' + name);
}

function analyzeScript(script, ctx, st) {
  if (st.depth++ > 4) return (st.unknown = true);
  const segs = segments(script);
  if (!segs) return (st.unknown = true);
  for (const words of segs) analyzeWords(words, ctx, true, st);
}

// cmd — argv или [строка оболочки] (shell = true); ctx — { env, cwd } команды.
// → { programs: [пути], key: строка для одобрения или null (спрашивать всегда), exact, unknown }
export function analyze(cmd, shell = false, ctx = {}) {
  const st = { programs: [], exact: false, unknown: false, cd: false, depth: 0 };
  const text = shell ? String(cmd[0]) : cmd.join(' ');
  if (shell) {
    // cmd.exe и PowerShell по-своему разбирают строку — на Windows только точная команда
    if (WIN) { st.exact = true; st.programs.push('cmd'); } else analyzeScript(cmd[0], ctx, st);
  } else analyzeWords(cmd.map((w) => ({ w: String(w), quoted: true })), ctx, false, st);
  const programs = [...new Set(st.programs)].sort();
  const unknown = st.unknown || text.length > 2000;
  const key = unknown ? null : st.exact ? 'exact:' + text : programs.length ? programs.join('+') : 'exact:' + text;
  return { programs, key, exact: st.exact, unknown };
}

// Короткое название программ для окна и журнала: имена файлов
export const programNames = (programs) => [...new Set(programs.map((p) => path.basename(p.replace(/^\?/, ''))))].join(', ');
