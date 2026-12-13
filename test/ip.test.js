// Per-address caps (concurrent sockets, handshakes per minute) and the ping interval re-read.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startApp, setSetting, until, ORIGIN } from './helpers.js';
import { WsClient } from './client.js';

let t;
let cookie;
const clients = [];

before(async () => {
  t = await startApp({ settings: { 'ws.max_connections': 100, 'ws.ping_interval': 10_000, 'ws.max_per_ip': 2, 'ws.handshakes_per_minute': 1000 } });
  cookie = await t.login('alice');
});
after(async () => { for (const c of clients) c.destroy(); await t.stop(); });

const open = async (headers = {}) => {
  const c = await WsClient.connect(t.port, { headers: { Origin: ORIGIN, Cookie: cookie, ...headers } });
  clients.push(c);
  return c;
};
const status = async (headers) => { try { await open(headers); return 101; } catch (err) { return err.status; } };

test('concurrent sockets per address are capped and freed on close', async () => {
  const a = await open();
  await open();
  assert.equal(await status(), 429);
  assert.equal(await status({ 'X-Forwarded-For': '10.1.2.3' }), 101); // TRUST_PROXY=1: another client address
  a.destroy();
  await until(() => t.ws.count === 2, 3000, 'a socket to be gone');
  assert.equal(await status(), 101);
});

test('handshake attempts per minute are capped per address', async () => {
  await setSetting(t.db, 'ws.max_per_ip', 1000);
  await setSetting(t.db, 'ws.handshakes_per_minute', 3);
  // The limit is picked up at the next handshake/tick; spend attempts from a fresh address until it applies.
  await status({ 'X-Forwarded-For': '10.9.9.9' });
  const codes = [];
  for (let i = 0; i < 4; i++) codes.push(await status({ 'X-Forwarded-For': '10.9.9.9' }));
  assert.ok(codes.includes(429), `got ${codes}`);
  assert.equal(await status({ 'X-Forwarded-For': '10.9.9.8' }), 101);
});

test('the ping interval is re-read at each tick: a slower setting stops the pings, no stale timer remains', async () => {
  await setSetting(t.db, 'ws.ping_interval', 100);
  const c = await open({ 'X-Forwarded-For': '10.7.7.7' });
  assert.equal((await c.next(12_000)).type, 'ping'); // the old 10 s round ends, then the 100 ms rhythm starts
  assert.equal((await c.next(1000)).type, 'ping');
  await setSetting(t.db, 'ws.ping_interval', 60_000);
  await new Promise((r) => setTimeout(r, 400)); // at most one more ping while the new value is picked up
  while (await c.next(50).then(() => true, () => false)); // drain
  await assert.rejects(c.next(600)); // nothing more arrives: the single timer now waits 60 s
});
