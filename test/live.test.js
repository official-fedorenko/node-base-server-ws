// Liveness: ping/pong timeouts and re-checking the session. Short intervals are set through the settings table.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startApp, until, ORIGIN } from './helpers.js';
import { WsClient } from './client.js';

let t;
const clients = [];

before(async () => {
  t = await startApp({ settings: { 'ws.ping_interval': 100, 'ws.revalidate_interval': 100 } });
});

after(async () => {
  for (const c of clients) c.destroy();
  await t.stop();
});

async function open(cookie) {
  const c = await WsClient.connect(t.port, { headers: { Origin: ORIGIN, Cookie: cookie } });
  clients.push(c);
  return c;
}

test('the server pings; a client that answers stays connected, one that does not is dropped', async () => {
  const cookie = await t.login('alice');
  const good = await open(cookie);
  const mute = await open(cookie);
  mute.autoPong = false;
  const first = await good.next();
  assert.equal(first.type, 'ping');
  await mute.untilClosed(2000); // dropped by the pong timeout
  assert.equal(mute.closeEvent, null); // no closing handshake: the socket was simply dropped
  await new Promise((r) => setTimeout(r, 500)); // the good client lived through several rounds
  assert.equal(good.closed, false);
  assert.equal(t.ws.connections(await t.userId('alice')).length, 1);
});

test('any frame from the client counts as a sign of life', async () => {
  const cookie = await t.login('bob');
  const c = await open(cookie);
  c.autoPong = false;
  for (let i = 0; i < 8; i++) { c.text('still here'); await new Promise((r) => setTimeout(r, 70)); }
  assert.equal(c.closed, false);
});

test('a session that ended closes the connection with 1008', async () => {
  const cookie = await t.login('carol');
  const c = await open(cookie);
  await t.db.sqlite.run('DELETE FROM sessions WHERE user_id = ?', [await t.userId('carol')]);
  const e = await until(async () => { const x = await c.next(2000); return x.type === 'close' ? x : null; }, 3000, 'a close frame');
  assert.equal(e.code, 1008);
  assert.equal(e.reason, 'Session ended');
  c.close(1008);
  await c.untilClosed();
});

test('a user who got blocked is disconnected', async () => {
  const cookie = await t.login('alice');
  const c = await open(cookie);
  await t.db.sqlite.run("UPDATE users SET blocked = 1 WHERE login = 'alice'");
  const e = await until(async () => { const x = await c.next(2000); return x.type === 'close' ? x : null; }, 3000, 'a close frame');
  assert.equal(e.code, 1008);
  c.close(1008);
  await c.untilClosed();
});
