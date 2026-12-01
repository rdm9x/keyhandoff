#!/usr/bin/env node
// Только для CI: подписать SHA256SUMS.txt одноразовым ключом (проверка установки одной строкой на file://-релизе).
//   node tools/test-sign.mjs SHA256SUMS.txt test-release.pub   → SHA256SUMS.txt.sig и открытый ключ в test-release.pub
import fs from 'node:fs';
import crypto from 'node:crypto';

const [file, pubOut] = process.argv.slice(2);
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
fs.writeFileSync(file + '.sig', crypto.sign(null, fs.readFileSync(file), privateKey).toString('base64') + '\n');
fs.writeFileSync(pubOut, publicKey.export({ type: 'spki', format: 'pem' }));
