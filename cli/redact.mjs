// Очистка вывода `run`: известные значения секретов заменяются на •••, в том числе в закодированном виде.
//   — как есть и построчно (многострочные ключи);
//   — URL-кодирование (несколько вариантов), JSON-экранирование, hex;
//   — base64: куски вывода, похожие на base64, раскодируются; если внутри есть секрет — кусок скрывается целиком
//     (так ловится и base64 пароля, и Authorization: Basic base64(логин:пароль) с любым логином);
//   — граница порций вывода: хвост длиной с самую длинную форму придерживается до следующей порции или конца,
//     поэтому секрет, напечатанный половинками с паузой, склеивается и скрывается.
// Это защита от случайного вывода, а не от программы, которая нарочно прячет секрет (rev, шифрование, файл) — см. SECURITY.md.

export const MASK = '•••';
const MIN = 4; // короче — не ищем (слишком много ложных совпадений)
const B64RUN = /[A-Za-z0-9+/_-]{8,}={0,2}/g;

const lowerHex = (s) => s.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());

// Все виды, в которых значение может оказаться в выводе
export function forms(v) {
  const out = new Set([v]);
  const add = (x) => { if (x && x.length >= MIN) out.add(x); };
  for (const u of [encodeURIComponent(v), encodeURI(v), encodeURIComponent(v).replace(/%2F/g, '/'), encodeURIComponent(v).replace(/%20/g, '+')]) {
    add(u); add(lowerHex(u));
  }
  const j = JSON.stringify(v).slice(1, -1);
  add(j); add(j.replace(/\//g, '\\/'));
  const hex = Buffer.from(v, 'utf8').toString('hex');
  if (v.length >= 6) { add(hex); add(hex.toUpperCase()); }
  return [...out];
}

export class Redactor {
  // secrets — сырые значения (и отдельные строки многострочных секретов)
  constructor(secrets) {
    this.secrets = [...new Set(secrets.filter((s) => s && s.length >= MIN))].sort((a, b) => b.length - a.length);
    this.forms = [...new Set(this.secrets.flatMap(forms))].sort((a, b) => b.length - a.length);
    this.hold = this.forms.length ? Math.max(...this.forms.map((f) => f.length)) - 1 : 0;
    this.buf = '';
  }

  // участки текста, которые надо скрыть: [начало, конец)
  spans(text) {
    const sp = [];
    for (const f of this.forms) for (let i = text.indexOf(f); i >= 0; i = text.indexOf(f, i + 1)) sp.push([i, i + f.length]);
    if (this.secrets.length) {
      for (const m of text.matchAll(B64RUN)) if (this.b64Has(m[0])) sp.push([m.index, m.index + m[0].length]);
    }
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
    for (let k = 0; k < 4 && run.length - k >= 8; k++) {
      const d = Buffer.from(run.slice(k), 'base64').toString('utf8');
      if (this.secrets.some((s) => d.includes(s))) return true;
    }
    return false;
  }

  scrub(text) {
    let out = '', at = 0;
    for (const [a, b] of this.spans(text)) { out += text.slice(at, a) + MASK; at = b; }
    return out + text.slice(at);
  }

  // новая порция вывода → то, что уже можно показать
  push(chunk) {
    this.buf += chunk;
    if (!this.secrets.length) { const t = this.buf; this.buf = ''; return t; }
    let e = this.buf.length - this.hold;
    if (e <= 0) return '';
    // ничего найденного или похожего на base64 не режем пополам: граница — до его начала
    for (const [a, b] of this.spans(this.buf)) if (a < e && b > e) e = a;
    for (const m of this.buf.matchAll(B64RUN)) if (m.index < e && m.index + m[0].length >= e) e = Math.min(e, m.index);
    const head = this.buf.slice(0, e);
    this.buf = this.buf.slice(e);
    return this.scrub(head);
  }

  // пауза в выводе: показать всё, кроме хвоста, который может оказаться началом секрета (или его base64)
  idle() {
    if (!this.buf) return '';
    let e = this.buf.length;
    for (let i = Math.max(0, this.buf.length - this.hold); i < this.buf.length; i++) {
      const tail = this.buf.slice(i);
      if (this.forms.some((f) => f.startsWith(tail))) { e = i; break; }
    }
    const m = this.buf.match(/[A-Za-z0-9+/_-]+={0,2}$/);
    if (m && m.index < e) e = m.index;
    for (const [a, b] of this.spans(this.buf)) if (a < e && b > e) e = a;
    const head = this.buf.slice(0, e);
    this.buf = this.buf.slice(e);
    return this.scrub(head);
  }

  // вывод закончился — показать остаток
  end() { const t = this.scrub(this.buf); this.buf = ''; return t; }
}
