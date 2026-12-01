// node --test — очистка вывода run: кодировки из второго разбора (P1-9) и устойчивость к длинной строке (P1-5).
import test from 'node:test';
import assert from 'node:assert/strict';
import { Redactor, MASK, BROKEN } from '../cli/redact.mjs';

const all = (r, chunks) => chunks.map((c) => r.push(c)).join('') + r.end();
const b64 = (s) => Buffer.from(s).toString('base64');
// пароль в духе gen: спецсимволы, которые encodeURIComponent не кодирует, апостроф, кириллица; 27 байт (кратно 3)
const P = "Ab3!x*Q'(z)Kk9-Пароль";
const hex = (c) => c.charCodeAt(0).toString(16).padStart(4, '0');
const strict = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const lowHex = (s) => s.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
const html = (s, apos) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, apos);

// как это печатают настоящие программы
const ATTACKS = {
  rfc3986: `curl -d pw=${strict(P)}\n`, // Python quote(safe=''), curl --data-urlencode, jq @uri
  rfc3986lower: `pw=${lowHex(strict(P))}\n`,
  rfc3986plus: `pw=${strict(P + ' x').replace(/%20/g, '+')}\n`, // quote_plus
  jsonNonAscii: `${JSON.stringify({ pw: P }).replace(/[^\x00-\x7f]/g, (c) => '\\u' + hex(c))}\n`, // Python json.dumps
  jsonEveryChar: `{"pw":"${P.replace(/[^]/g, (c) => '\\u' + hex(c))}"}\n`,
  jsonEveryCharUpper: `{"pw":"${P.replace(/[^]/g, (c) => '\\u' + hex(c).toUpperCase())}"}\n`,
  html39: `<td>${html(P, '&#39;')}</td>\n`,
  htmlX27: `<td>${html(P, '&#x27;')}</td>\n`, // Python html.escape
  htmlNumeric: `${[...P].map((c) => `&#${c.codePointAt(0)};`).join('')}\n`,
  htmlNumericHex: `${[...P].map((c) => `&#x${c.codePointAt(0).toString(16)};`).join('')}\n`,
  printfqBash: "Ab3\\!x\\*Q\\'\\(z\\)Kk9-Пароль\n", // bash 5, UTF-8
  printfqZsh: "Ab3!x\\*Q\\'\\(z\\)Kk9-Пароль\n",
  printfqAnsiC: "$'Ab3!x*Q\\'(z)Kk9-\\320\\237\\320\\260\\321\\200\\320\\276\\320\\273\\321\\214'\n", // bash 3.2 (macOS)
  setx: "+ PW='Ab3!x*Q'\\''(z)Kk9-Пароль'\n", // set -x и ${PW@Q}
  shlex: `'Ab3!x*Q'"'"'(z)Kk9-Пароль'\n`, // Python shlex.quote
};

test('P1-9: строгий RFC 3986, \\uXXXX, HTML, printf %q, set -x — значение не видно', () => {
  for (const [name, text] of Object.entries(ATTACKS)) {
    const out = all(new Redactor([P]), [text]);
    assert.ok(out.includes(MASK), `${name}: ${out}`);
    assert.ok(!out.includes('Kk9') && !out.includes('Пароль') && !out.includes('%D0%9F'), `${name} leaked: ${out}`);
  }
});

test('P1-9: base64 с переносами по 76 (base64, MIME) и 64 (openssl) символа', () => {
  const T = 'ghp_' + 'Zx9Qw7Er5Ty3Ui1Op'.repeat(6);
  for (const width of [76, 64]) {
    const enc = b64('{"token":"' + T + '"}').replace(new RegExp(`.{${width}}`, 'g'), '$&\n');
    for (const text of [`${enc}\n`, `${enc.replace(/\n/g, '\r\n')}\r\n`, `-----\n${enc}\n-----\n`]) {
      const out = all(new Redactor([T]), [text]);
      assert.ok(out.includes(MASK), out);
      for (const line of enc.split('\n').filter((l) => l.length > 20)) assert.ok(!out.includes(line), `${width}: line leaked: ${out}`);
    }
  }
});

test('P1-9: секрет-URL — пароль, логин и значение параметра скрыты и по отдельности', () => {
  const U = 'postgres://app_service_user:p@ss!w0rd*X@db.example:5432/app?sslmode=require&apikey=Sup3rS3cretKey';
  for (const text of ['p@ss!w0rd*X', encodeURIComponent('p@ss!w0rd*X'), strict('p@ss!w0rd*X'), b64('p@ss!w0rd*X'), 'app_service_user', 'Sup3rS3cretKey']) {
    const out = all(new Redactor([U]), [`value: ${text}\n`]);
    assert.equal(out, `value: ${MASK}\n`, text);
  }
  // как обычно приходит из .env: пароль уже закодирован в URL
  const out = all(new Redactor(['mysql://root:p%40ss%21word@localhost/db']), ['PGPASSWORD=p@ss!word psql\n']);
  assert.equal(out, `PGPASSWORD=${MASK} psql\n`);
  // короткие части не прячем: иначе скрылись бы обычные слова
  const plain = 'require 5432 db.example root app\n';
  assert.equal(all(new Redactor([U, 'https://root:toor@h/?a=1']), [plain]), plain);
});

test('P1-9: обычный текст с &, %, \\u, кавычками не трогается', () => {
  const plain = 'a=1&b=%20 <b>"ok"</b> \\u0041 it\'s fine $HOME (done)\n';
  assert.equal(all(new Redactor([P]), [plain]), plain);
});

test('P1-9: граница порций — новые формы, разрезанные побайтно и случайно, скрыты', () => {
  const T = 'ghp_' + 'Zx9Qw7Er5Ty3Ui1Op'.repeat(6);
  const texts = Object.values(ATTACKS).map((t) => [P, `x ${t}y\n`]).concat([[T, `z\n${b64(T).replace(/.{76}/g, '$&\n')}\nend\n`]]);
  let seed = 7;
  const rnd = (n) => (seed = (seed * 1103515245 + 12345) % 2 ** 31) % n;
  for (const [s, text] of texts) {
    const bytewise = new Redactor([s]);
    let out = [...text].map((c) => bytewise.push(c)).join('') + bytewise.end();
    assert.ok(out.includes(MASK) && !out.includes('Kk9') && !out.includes('Ty3Ui1') && !out.includes(b64(T).slice(20, 60)), `bytewise: ${out}`);
    for (let k = 0; k < 20; k++) {
      const r = new Redactor([s]);
      out = '';
      for (let i = 0; i < text.length;) { const n = 1 + rnd(12); out += r.push(text.slice(i, i + n)); if (rnd(2)) out += r.idle(); i += n; }
      out += r.end();
      assert.ok(out.includes(MASK) && !out.includes('Kk9') && !out.includes('Ty3Ui1') && !out.includes(b64(T).slice(20, 60)), `random: ${out}`);
    }
  }
});

test('P1-5: строка на 9 МБ без перевода строки — без исключения, секрет не виден', () => {
  for (const big of ['A'.repeat(9e6), 'x '.repeat(4.5e6)]) {
    for (const size of [big.length, 65536]) {
      const r = new Redactor([P]);
      let out = '';
      for (let i = 0; i < big.length; i += size) out += r.push(big.slice(i, i + size));
      out += r.end();
      assert.equal(out, big); // ничего лишнего не скрыто, всё показано
    }
  }
  // секрет в base64 посреди строки на 9 МБ, порции разного размера: base64 секрета не виден ни целиком, ни частью
  const prefix = Buffer.alloc(3e6, 7), blob = b64(Buffer.concat([prefix, Buffer.from(P), Buffer.alloc(3.7e6, 9)]));
  const enc = b64(P), at = prefix.length / 3 * 4; // P — 27 байт, кодировка выровнена
  assert.equal(blob.slice(at, at + enc.length), enc);
  for (const size of [blob.length, 65536, 1e6 + 17, 4093]) {
    const r = new Redactor([P]);
    let out = '';
    for (let i = 0; i < blob.length; i += size) out += r.push(blob.slice(i, i + size));
    out += r.end();
    assert.ok(out.includes(MASK), `size ${size}`);
    for (let i = 0; i + 12 <= enc.length; i += 4) assert.ok(!out.includes(enc.slice(i, i + 12)), `size ${size}: part leaked`);
    assert.ok(out.length < blob.length); // буфер не копит всё: вывод идёт по ходу
  }
});

test('P1-5: 10 МБ вывода обрабатываются за секунды', () => {
  const line = 'INFO request handled in 12ms user=someone path=/api/v1/items?id=12345 status=200\n';
  const big = line.repeat(Math.ceil(1e7 / line.length)) + 'QUFB'.repeat(1e6);
  const t0 = Date.now(), r = new Redactor([P, 'postgres://u:secretpass@h/db', 'k'.repeat(64)]);
  let out = '';
  for (let i = 0; i < big.length; i += 65536) out += r.push(big.slice(i, i + 65536));
  out += r.end();
  assert.equal(out, big);
  assert.ok(Date.now() - t0 < 5000, `${Date.now() - t0} ms`);
});

test('P1-5: сбой внутри очистки — уведомление вместо сырого текста, дальше тишина', () => {
  const r = new Redactor([P]);
  assert.equal(r.push('ok\n') + r.idle(), 'ok\n');
  r.spans = () => { throw new RangeError('boom'); };
  assert.equal(r.push(`pw ${P}\n`), BROKEN);
  assert.equal(r.push(`again ${P}\n`) + r.idle() + r.end(), '');
  // сбой с первой же порции
  const bad = new Redactor([P]);
  bad.flush = () => { throw new Error('x'); };
  assert.equal(bad.push(P) + bad.end(), BROKEN);
});
