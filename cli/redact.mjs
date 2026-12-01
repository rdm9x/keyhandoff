// Очистка вывода `run`: известные значения секретов заменяются на •••, в том числе в закодированном виде.
//   — как есть и построчно (многострочные ключи);
//   — URL-кодирование: encodeURIComponent, строгий RFC 3986 (Python, curl, jq кодируют ещё ! ' ( ) *), %xx в любом регистре;
//   — JSON: обычное экранирование, \uXXXX для не-ASCII или для каждого символа; hex;
//   — HTML-сущности (&amp; &quot; &#39; &#x27; …, числовые &#NNN; &#xHH;);
//   — оболочка: printf %q (bash и zsh), $'…', set -x и ${x@Q} ('\''), shlex.quote ('"'"');
//   — секрет-URL (DATABASE_URL=postgres://user:pass@host/db?key=…): пароль, длинные логин и значения параметров —
//     отдельно, как самостоятельные секреты (со всеми их формами);
//   — base64: куски вывода, похожие на base64 (в том числе с переносами строк по 76/64 символа), раскодируются;
//     если внутри есть секрет — кусок скрывается целиком (так ловится и base64 пароля, и Basic base64(логин:пароль));
//   — граница порций вывода: хвост длиной с самую длинную форму придерживается до следующей порции или конца,
//     поэтому секрет, напечатанный половинками с паузой, склеивается и скрывается.
// Память ограничена: слишком длинный кусок без конца (строка base64 на мегабайты) режется на части с перекрытием,
// последние символы уже показанного текста остаются как контекст для поиска. Любая внутренняя ошибка — дальше
// вывод скрывается целиком (лучше потерять вывод, чем показать секрет), агент не падает.
// Это защита от случайного вывода, а не от программы, которая нарочно прячет секрет (rev, шифрование, файл) — см. SECURITY.md.

export const MASK = '•••';
export const BROKEN = '\n[Связка: дальнейший вывод скрыт — сбой очистки от секретов]\n';
const MIN = 4; // короче — не ищем (слишком много ложных совпадений)
const URL_PASS_MIN = 6, URL_PART_MIN = 8; // части секрета-URL: пароль, логин и значения параметров

// символы base64 (и base64url)
const B64 = new Uint8Array(128);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-') B64[c.charCodeAt(0)] = 1;
const isB = (c) => c < 128 && B64[c] === 1;

const lowHex = (s) => s.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
const pct = (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase();
const hex4 = (c) => c.charCodeAt(0).toString(16).padStart(4, '0');

// printf %q в bash (с экранированием ~ в начале и без — зависит от версии) и в zsh
const bashQ = (v, tilde) => v.replace(/[ \t\n!"$&'()*,;<>?[\\\]^`{|}#~]/g, (c, i) =>
  (c === '#' ? i === 0 : c === '~' ? tilde && (i === 0 || v[i - 1] === '=' || v[i - 1] === ':') : true) ? '\\' + c : c);
const zshQ = (v) => v.replace(/[ *'()$`"\\#^[\]{}|&;<>?=~]/g, (c, i) => ('=~'.includes(c) && i > 0 ? c : '\\' + c));
// тело $'…' (bash: printf %q и ${x@Q} для строк с непечатными символами; oct — не-ASCII байтами \NNN)
const CTRL = { '\x07': '\\a', '\b': '\\b', '\f': '\\f', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\v': '\\v', '\x1b': '\\E' };
const ansiC = (v, oct) => {
  let s = v.replace(/[\\']/g, '\\$&').replace(/[\x00-\x1f\x7f]/g, (c) => CTRL[c] || '\\' + c.charCodeAt(0).toString(8).padStart(3, '0'));
  if (oct) s = s.replace(/[^\x00-\x7f]/gu, (c) => [...Buffer.from(c)].map((b) => '\\' + b.toString(8)).join(''));
  return s;
};

// Все виды, в которых значение может оказаться в выводе
export function forms(v) {
  const out = new Set([v]);
  const add = (x) => { if (x && x.length >= MIN) out.add(x); };
  // URL: encodeURIComponent, encodeURI, строгий RFC 3986; «/» не кодирован, пробел как «+»; hex в обоих регистрах
  const c = encodeURIComponent(v);
  for (const u of [c, encodeURI(v), c.replace(/[!'()*]/g, pct)]) {
    for (const w of [u, u.replace(/%2F/g, '/'), u.replace(/%20/g, '+')]) { add(w); add(lowHex(w)); }
  }
  // JSON: как есть, с \/, не-ASCII как \uXXXX (Python json.dumps), каждый символ как \uXXXX
  const j = JSON.stringify(v).slice(1, -1);
  for (const x of [j, j.replace(/\//g, '\\/')]) {
    add(x); add(x.replace(/[^\x00-\x7f]/g, (ch) => '\\u' + hex4(ch))); add(x.replace(/[^\x00-\x7f]/g, (ch) => '\\u' + hex4(ch).toUpperCase()));
  }
  add(v.replace(/[^]/g, (ch) => '\\u' + hex4(ch))); add(v.replace(/[^]/g, (ch) => '\\u' + hex4(ch).toUpperCase()));
  // HTML: & < > всегда, кавычки — в любом из принятых видов; не-ASCII или все символы — числовыми сущностями
  const h = v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const num = [(n) => `&#${n};`, (n) => `&#x${n.toString(16)};`, (n) => `&#x${n.toString(16).toUpperCase()};`];
  for (const q of ['"', '&quot;', '&#34;']) for (const a of ["'", '&#39;', '&#x27;', '&apos;']) {
    const x = h.replace(/"/g, q).replace(/'/g, a);
    add(x);
    for (const f of num.slice(0, 2)) add(x.replace(/[^\x00-\x7f]/gu, (ch) => f(ch.codePointAt(0))));
  }
  for (const f of num) add([...v].map((ch) => f(ch.codePointAt(0))).join(''));
  // оболочка: set -x и ${x@Q} ('\''), shlex.quote ('"'"'), printf %q, $'…'
  add(v.replace(/'/g, "'\\''")); add(v.replace(/'/g, `'"'"'`));
  add(bashQ(v, true)); add(bashQ(v, false)); add(zshQ(v));
  add(ansiC(v, false)); add(ansiC(v, true));
  const hex = Buffer.from(v, 'utf8').toString('hex');
  if (v.length >= 6) { add(hex); add(hex.toUpperCase()); }
  return [...out];
}

// секрет — URL с паролем или параметрами: части, которые программа может вынуть и напечатать отдельно
export function urlParts(v) {
  if (v.length > 4096 || !/^[a-z][a-z0-9+.-]*:\/\/\S+$/i.test(v)) return [];
  let u;
  try { u = new URL(v); } catch { return []; }
  const dec = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
  const out = [u.password, dec(u.password)].filter((s) => s.length >= URL_PASS_MIN);
  out.push(...[u.username, dec(u.username)].filter((s) => s.length >= URL_PART_MIN));
  // значения параметров: раскодированные и как записаны в строке
  for (const p of u.search.slice(1).split('&')) {
    const raw = p.split('=').slice(1).join('=');
    out.push(...[raw, dec(raw.replace(/\+/g, ' '))].filter((s) => s.length >= URL_PART_MIN));
  }
  return out;
}

// куски, похожие на base64: [начало, конец); перевод строки между символами base64 — продолжение (MIME, openssl)
function runs(t) {
  const out = [], n = t.length;
  let i = 0;
  while (i < n) {
    if (!isB(t.charCodeAt(i))) { i++; continue; }
    const a = i;
    for (;;) {
      while (i < n && isB(t.charCodeAt(i))) i++;
      const j = t.charCodeAt(i) === 13 ? i + 1 : i;
      if (t.charCodeAt(j) === 10 && j + 1 < n && isB(t.charCodeAt(j + 1))) { i = j + 1; continue; }
      break;
    }
    let b = i;
    while (b < n && b - i < 2 && t.charCodeAt(b) === 61) b++; // «=» в конце
    if (b - a >= 8) out.push([a, b]);
    i = b;
  }
  return out;
}

export class Redactor {
  // secrets — сырые значения (и отдельные строки многострочных секретов)
  constructor(secrets) {
    this.buf = ''; this.prev = ''; this.broken = false; this.told = false;
    try {
      const base = [...new Set(secrets.filter((s) => typeof s === 'string' && s.length >= MIN))];
      this.secrets = [...new Set(base.concat(base.flatMap(urlParts)))].sort((a, b) => b.length - a.length);
      this.bytes = this.secrets.map((s) => Buffer.from(s, 'utf8'));
      this.forms = [...new Set(this.secrets.flatMap(forms))].sort((a, b) => b.length - a.length);
      this.hold = this.forms.length ? this.forms[0].length - 1 : 0;
      // перекрытие при разрезе длинного куска: самая длинная форма и base64 самого длинного секрета (с переносами)
      const maxBytes = this.bytes.reduce((m, b) => Math.max(m, b.length), 0);
      this.ov = this.hold + Math.ceil(maxBytes * 1.5) + 16;
      this.cap = Math.max(1 << 16, 4 * this.ov); // больше этого не придерживаем
      this.first = new Map(); // формы по первому символу — для проверки хвоста на паузе
      for (const f of this.forms) (this.first.get(f[0]) || this.first.set(f[0], []).get(f[0])).push(f);
    } catch { this.broken = true; this.secrets = []; }
  }

  // новая порция вывода → то, что уже можно показать
  push(chunk) { return this.safe(() => { this.buf += chunk; return this.flush('push'); }); }
  // пауза в выводе: показать всё, кроме хвоста, который может оказаться началом секрета (или его base64)
  idle() { return this.safe(() => this.flush('idle')); }
  // вывод закончился — показать остаток
  end() { return this.safe(() => this.flush('end')); }

  // сбой внутри — не падаем и не показываем сырой текст: одно уведомление, дальше тишина
  safe(fn) {
    if (!this.broken) {
      try { return fn(); } catch { this.broken = true; }
    }
    this.buf = this.prev = '';
    if (this.told) return '';
    this.told = true;
    return BROKEN;
  }

  flush(mode) {
    if (!this.secrets.length) { const t = this.buf; this.buf = ''; return t; }
    if (!this.buf) return '';
    // t = контекст (конец уже показанного) + новое; показываем t[p, e)
    const t = this.prev + this.buf, p = this.prev.length;
    const rs = runs(t), sp = this.spans(t, rs);
    let e = mode === 'end' ? t.length : mode === 'push' ? t.length - this.hold : this.idleCut(t, p, rs);
    if (mode !== 'end') {
      // ничего найденного или похожего на base64 не режем пополам: граница — до его начала
      // (идём от дальних концов к ближним — так одного прохода хватает; base64, кончающийся на границе, может продолжиться)
      const iv = sp.map(([a, b]) => [a, b - 1]).concat(rs).sort((x, y) => y[1] - x[1]);
      for (const [a, b] of iv) if (a < e && b >= e) e = a;
      // слишком длинный кусок без конца — режем; хвост длиной ov остаётся, он же будет контекстом
      if (t.length - e > this.cap) e = t.length - this.ov;
    }
    if (e <= p) return '';
    let out = '', at = p;
    for (const [a, b] of sp) {
      if (b <= at) continue;
      if (a >= e) break;
      out += t.slice(at, Math.max(a, at)) + MASK;
      at = Math.min(b, e);
    }
    out += t.slice(at, e);
    this.prev = t.slice(Math.max(0, e - this.ov), e);
    this.buf = t.slice(e);
    return out;
  }

  // где можно показать на паузе
  idleCut(t, p, rs) {
    let e = t.length;
    for (let i = Math.max(p, t.length - this.hold); i < t.length; i++) {
      const fs = this.first.get(t[i]);
      if (fs) { const tail = t.slice(i); if (fs.some((f) => f.startsWith(tail))) { e = i; break; } }
    }
    // хвост из символов base64 может продолжиться
    let j = t.length;
    while (j > p && t.length - j < 2 && t.charCodeAt(j - 1) === 61) j--;
    while (j > p && isB(t.charCodeAt(j - 1))) j--;
    if (j < t.length) e = Math.min(e, j);
    // длинная строка base64 с переводом строки в конце — может быть продолжение следующей строкой (MIME)
    const r = rs[rs.length - 1];
    if (r && t.length - r[1] <= 2 && /^\r?\n$/.test(t.slice(r[1])) && r[1] - (t.lastIndexOf('\n', r[1] - 1) + 1) >= 64) e = Math.min(e, r[0]);
    return e;
  }

  // участки текста, которые надо скрыть: [начало, конец), по порядку, без пересечений
  spans(t, rs) {
    const sp = [];
    for (const f of this.forms) for (let i = t.indexOf(f); i >= 0; i = t.indexOf(f, i + 1)) sp.push([i, i + f.length]);
    for (const r of rs) if (this.b64Has(t.slice(r[0], r[1]))) sp.push(r);
    sp.sort((a, b) => a[0] - b[0]);
    const merged = [];
    for (const s of sp) {
      const last = merged[merged.length - 1];
      if (last && s[0] <= last[1]) last[1] = Math.max(last[1], s[1]); else merged.push([...s]);
    }
    return merged;
  }

  // кусок похож на base64 и внутри — секрет (пробуем сдвиги: к base64 могли прилипнуть соседние символы)
  b64Has(run) {
    const s = run.replace(/[\r\n]/g, '');
    for (let k = 0; k < 4 && s.length - k >= 8; k++) {
      const d = Buffer.from(k ? s.slice(k) : s, 'base64');
      if (this.bytes.some((b) => d.includes(b))) return true;
    }
    return false;
  }
}
