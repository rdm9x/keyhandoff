// Устройства рядом в локальной сети: короткие UDP-сообщения на широковещательный адрес (кто здесь) и TCP для обмена.
// В сообщениях — только случайный id устройства, порт и отпечаток версии файла; имя — только в ответ на поиск во время
// связывания (когда человек держит открытым окно «Связать устройство»). Ключи и данные по UDP не ходят никогда.
import dgram from 'node:dgram';
import net from 'node:net';
import os from 'node:os';

export const PORT = +process.env.SVYAZKA_NEAR_PORT || 47823;
const TAG = 'svyazka-near';
const BRIDGE = +process.env.SVYAZKA_BRIDGE_PORT || 47824;

// широковещательные адреса всех IPv4-сетей этого компьютера (и 255.255.255.255)
function broadcasts() {
  const out = new Set(['255.255.255.255']);
  for (const list of Object.values(os.networkInterfaces())) for (const a of list || []) {
    if (a.family !== 'IPv4' || a.internal || !a.netmask) continue;
    const ip = a.address.split('.').map(Number), m = a.netmask.split('.').map(Number);
    out.add(ip.map((x, i) => (x & m[i]) | (~m[i] & 255)).join('.'));
  }
  return [...out];
}

// opts: { id, onMessage(msg, addr), onConnection(socket), host = '0.0.0.0', loopback = false }
// → { port, say(msg), connect(addr, port) → socket, stop() }
export async function startNearby({ id, onMessage, onConnection, host = '0.0.0.0', loopback = false }) {
  const server = net.createServer((s) => { s.on('error', () => {}); onConnection(s); });
  await new Promise((res, rej) => { server.once('error', rej); server.listen(0, host, res); });
  const port = server.address().port;
  const udp = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  udp.on('error', () => {});
  udp.on('message', (buf, rinfo) => {
    if (buf.length > 2048) return;
    let m; try { m = JSON.parse(buf.toString('utf8')); } catch { return; }
    if (m?.k !== TAG || m.id === id || typeof m.id !== 'string') return;
    onMessage(m, rinfo.address, rinfo.port);
  });
  await new Promise((res) => udp.bind(PORT, () => { try { udp.setBroadcast(true); } catch {} res(); }));
  const say = (msg) => {
    const b = Buffer.from(JSON.stringify({ k: TAG, v: 1, id, port, ...msg }));
    // проверки на одном компьютере: соседи — свои порты на 127.0.0.1
    if (loopback) for (const p of loopback) udp.send(b, p, '127.0.0.1', () => {});
    else {
      for (const a of broadcasts()) udp.send(b, PORT, a, () => {});
      // Mac ↔ Mac без общей сети: мост Multipeer в приложении Связки (cli/mac-app/nearby.swift) слушает здесь
      if (process.platform === 'darwin') udp.send(b, BRIDGE, '127.0.0.1', () => {});
    }
  };
  return {
    port, say,
    reply: (msg, addr, rport = PORT) => udp.send(Buffer.from(JSON.stringify({ k: TAG, v: 1, id, port, ...msg })), rport, addr, () => {}),
    connect: (addr, p) => new Promise((res, rej) => {
      const s = net.createConnection({ host: addr, port: p });
      s.setTimeout(15000, () => s.destroy(new Error('timeout')));
      s.once('connect', () => { s.setTimeout(0); res(s); });
      s.once('error', rej);
    }),
    stop: () => { try { udp.close(); } catch {} server.close(); },
  };
}
