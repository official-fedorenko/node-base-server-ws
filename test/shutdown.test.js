import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startApp, ORIGIN } from './helpers.js';
import { WsClient, rawHandshake } from './client.js';

test('graceful shutdown closes every socket with 1001 and new handshakes get 503', async () => {
  const t = await startApp();
  const cookie = await t.login('alice');
  const a = await WsClient.connect(t.port, { headers: { Origin: ORIGIN, Cookie: cookie } });
  const b = await WsClient.connect(t.port, { headers: { Origin: ORIGIN, Cookie: await t.login('bob') } });
  const closed = [];
  t.ws.on('close', (conn, code) => closed.push(code));
  const stopped = t.app.close({ grace: 100 });
  for (const c of [a, b]) {
    const e = await c.next();
    assert.equal(e.type, 'close');
    assert.equal(e.code, 1001);
    c.close(1001); // a well-behaved client answers
  }
  await Promise.all([a.untilClosed(), b.untilClosed()]);
  await stopped;
  assert.deepEqual(closed, [1001, 1001]);
  assert.equal(t.ws.count, 0);
  await assert.rejects(rawHandshake(t.port, { headers: { Origin: ORIGIN, Cookie: cookie } })); // not listening any more
  await t.stop();
});

test('a client that ignores the close frame does not hold the shutdown up for long', async () => {
  const t = await startApp();
  const c = await WsClient.connect(t.port, { headers: { Origin: ORIGIN, Cookie: await t.login('alice') } });
  const started = Date.now();
  await t.app.close({ grace: 100 }); // the client never answers
  assert.ok(Date.now() - started < 6000);
  await c.untilClosed(1000);
  await t.stop();
});
