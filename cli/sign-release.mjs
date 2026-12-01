#!/usr/bin/env node
// Подписать SHA256SUMS.txt релиза ключом Ed25519 (для svyazka update и установщиков). Запускает автор у себя:
//   kh run "Связка · релизы/Ключ подписи релизов (Ed25519)" -- node cli/sign-release.mjs SHA256SUMS.txt → SHA256SUMS.txt.sig
// (см. tools/sign-release.sh). Ключ — PEM из переменной RELEASE_SIGNING_KEY или из переменной записи Связки
// (SVYAZKA_TOKEN / SVYAZKA_TEXT / SVYAZKA_PASSWORD). Секретный ключ хранится только в Связке автора; открытый — cli/release-key.pub.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const file = process.argv[2];
const pem = ['RELEASE_SIGNING_KEY', 'SVYAZKA_TOKEN', 'SVYAZKA_TEXT', 'SVYAZKA_PASSWORD'].map((k) => process.env[k]).find((v) => v && v.includes('PRIVATE KEY'));
if (!file || !pem) { console.error('usage: RELEASE_SIGNING_KEY=… node cli/sign-release.mjs SHA256SUMS.txt (или через kh run с записью ключа)'); process.exit(1); }
const data = fs.readFileSync(file);
const sig = crypto.sign(null, data, crypto.createPrivateKey(pem));
const pub = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'release-key.pub'), 'utf8');
if (!crypto.verify(null, data, pub, sig)) { console.error('Ключ подписи не совпадает с cli/release-key.pub'); process.exit(1); }
fs.writeFileSync(file + '.sig', sig.toString('base64') + '\n');
console.log('signed', path.basename(file));
