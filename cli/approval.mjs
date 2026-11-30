// Одобрение команд с секретами: какие программы на самом деле запускает команда.
// Ключ одобрения — «запись + программы». `sh -c '…'` сам по себе не программа: смотрим, что внутри скрипта.
import path from 'node:path';

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'cmd', 'powershell', 'pwsh']);
// не запускают ничего сами (или только передают управление дальше) — программой не считаем
const HARMLESS = new Set(['printf', 'echo', 'cat', 'true', 'false', 'test', '[', 'export', 'cd', 'set', 'wc', 'tr',
  'head', 'tail', 'sleep', 'read', 'write-output', 'write-host', 'out-null']);
const PREFIX = new Set(['exec', 'command', 'builtin', 'env', 'nohup', 'time', 'nice']);

const base = (w) => path.basename(String(w).replace(/^["']|["']$/g, '')).toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, '');

// программы внутри строки оболочки: первое слово каждого звена (|, ;, &&, ||, $( ), ` `, переводы строк)
export function scriptPrograms(script) {
  const out = [];
  for (const seg of String(script).split(/\|\||&&|[|;&\n`()]|\$\(/)) {
    const words = seg.trim().split(/\s+/).filter(Boolean);
    let i = 0;
    while (i < words.length && (/^[A-Za-z_]\w*=/.test(words[i]) || PREFIX.has(base(words[i])) || /^-/.test(words[i]) && i > 0)) i++;
    if (i >= words.length) continue;
    const w = base(words[i]);
    // $env:X / $script:x — выражение PowerShell, а не запуск; $CMD в sh — запуск содержимого, его оставляем
    if (!w || HARMLESS.has(w) || /^\$\w+:/.test(w) || /^[<>{}$!]/.test(w) && !/^\$\w/.test(w)) continue;
    if (SHELLS.has(w)) {
      const c = words.findIndex((x, j) => j > i && /^(-c|-command|\/c)$/i.test(x));
      if (c > 0) { out.push(...scriptPrograms(words.slice(c + 1).join(' ').replace(/^["']|["']$/g, ''))); continue; }
    }
    out.push(w);
  }
  return out;
}

// cmd — argv или [строка] (shell = true). Возвращает отсортированный список без повторов.
export function programsOf(cmd, shell = false) {
  let list;
  if (shell) list = scriptPrograms(cmd[0]);
  else {
    const first = base(cmd[0]);
    const c = cmd.findIndex((x, j) => j > 0 && /^(-c|-command|\/c)$/i.test(x));
    list = SHELLS.has(first) && c > 0 ? scriptPrograms(cmd.slice(c + 1).join(' ')) : [first];
  }
  const uniq = [...new Set(list.filter(Boolean))].sort();
  return uniq.length ? uniq : [base(cmd[0]) || '?'];
}
