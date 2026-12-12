import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { startApp, setSetting, until, ORIGIN } from './helpers.js';
import { WsClient, rawHandshake } from './client.js';
import { OP, encodeFrame, closePayload } from '../lib/frame.js';

let t; // the test app
let cookies; // login -> Cookie header
const clients = [];
const unsubscribe = [];

before(async () => {
  t = await startApp();
  cookies = { alice: await t.login('alice'), bob: await t.login('bob'), carol: await t.login('carol') };
});

after(async () => {
  for (const c of clients) c.destroy();
  await t.stop();
});

afterEach(async () => {
  for (const c of clients.splice(0)) c.destroy();
  for (const off of unsubscribe.splice(0)) off();
  await until(() => t.ws.count === 0, 3000, 'connections to be gone');
  await setSetting(t.db, 'ws.max_connections', 5);
  await setSetting(t.db, 'ws.max_message', 1048576);
  await setSetting(t.db, 'ws.max_queue', 4194304);
});

async function open(who = 'alice', { headers = {}, ...rest } = {}) {
  const c = await WsClient.connect(t.port, { headers: { Origin: ORIGIN, ...(who ? { Cookie: cookies[who] } : {}), ...headers }, ...rest });
  clients.push(c);
  return c;
}
const refused = async (who, opts) => {
  try { await open(who, opts); } catch (err) { if (err.status) return err; throw err; }
  throw new Error('the handshake was accepted');
};
const on = (event, fn) => { unsubscribe.push(t.ws.on(event, fn)); };

// --- the interface ---------------------------------------------------------------------------------------------

test('the module is published as app.modules.api.ws', () => {
  assert.equal(t.app.modules.api.ws, t.ws);
  assert.ok(t.app.modules.loaded.includes('ws'));
  for (const f of ['on', 'off', 'send', 'broadcast', 'disconnect', 'connections', 'isOnline']) assert.equal(typeof t.ws[f], 'function');
  assert.throws(() => t.ws.on('nope', () => {}), TypeError);
});

// --- the handshake -----------------------------------------------------------------------------------------------

test('handshake: 101 with the right accept key, nothing negotiated', async () => {
  const r = await rawHandshake(t.port, {
    headers: { Origin: ORIGIN, Cookie: cookies.alice, 'Sec-WebSocket-Protocol': 'chat, superchat', 'Sec-WebSocket-Extensions': 'permessage-deflate' },
    key: 'dGhlIHNhbXBsZSBub25jZQ==',
  });
  assert.equal(r.status, 101);
  assert.equal(r.headers['sec-websocket-accept'], 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='); // the RFC 6455 example
  assert.equal(r.headers.upgrade, 'websocket');
  assert.equal(r.headers['sec-websocket-protocol'], undefined);
  assert.equal(r.headers['sec-websocket-extensions'], undefined);
  r.socket.destroy();
});

test('handshake refusals: anonymous, bad cookie, blocked user', async () => {
  assert.equal((await refused(null)).status, 401);
  assert.equal((await refused(null, { headers: { Cookie: `sid=${'A'.repeat(43)}` } })).status, 401);
  assert.equal((await refused(null, { headers: { Cookie: 'sid=garbage' } })).status, 401);
  const dave = await t.db.sqlite.run('INSERT INTO users (login, password_hash, role, created_at) VALUES (?, ?, ?, ?)', ['dave', await t.app.hashPassword('long-enough-1'), 'user', Date.now()]);
  const cookie = await t.login('dave');
  await t.db.sqlite.run('UPDATE users SET blocked = 1 WHERE id = ?', [dave.lastId]);
  assert.equal((await refused(null, { headers: { Cookie: cookie } })).status, 401);
  assert.equal(t.ws.count, 0);
});

test('handshake refusals: Origin is mandatory and must be the site', async () => {
  const base = { Cookie: cookies.alice };
  const go = (origin) => rawHandshake(t.port, { headers: origin === undefined ? base : { ...base, Origin: origin } }).then((r) => { r.socket.destroy(); return r.status; });
  assert.equal(await go(undefined), 403);
  assert.equal(await go('null'), 403);
  assert.equal(await go(''), 403);
  assert.equal(await go('http://evil.example'), 403);
  assert.equal(await go('https://localhost:1'), 403); // scheme differs
  assert.equal(await go('http://localhost:2'), 403); // port differs
  assert.equal(await go('not a url'), 403);
  // Referer alone is not enough, and Sec-Fetch-Site: cross-site loses even with a right-looking Origin
  const ref = await rawHandshake(t.port, { headers: { ...base, Referer: `${ORIGIN}/x` } });
  assert.equal(ref.status, 403);
  ref.socket.destroy();
  const cross = await rawHandshake(t.port, { headers: { ...base, Origin: ORIGIN, 'Sec-Fetch-Site': 'cross-site' } });
  assert.equal(cross.status, 403);
  cross.socket.destroy();
  assert.equal(await go(ORIGIN), 101);
});

test('handshake refusals: method, version, key, path', async () => {
  const good = { Origin: ORIGIN, Cookie: cookies.alice };
  const status = async (opts) => { const r = await rawHandshake(t.port, { headers: good, ...opts }); r.socket.destroy(); return r; };
  const v = await status({ headers: { ...good, 'Sec-WebSocket-Version': '8' } });
  assert.equal(v.status, 426);
  assert.equal(v.headers['sec-websocket-version'], '13');
  assert.equal((await status({ omit: ['Sec-WebSocket-Version'] })).status, 426);
  assert.equal((await status({ omit: ['Sec-WebSocket-Key'] })).status, 400);
  assert.equal((await status({ key: 'short' })).status, 400);
  assert.equal((await status({ key: Buffer.alloc(15).toString('base64') })).status, 400);
  assert.equal((await status({ headers: { ...good, Connection: 'keep-alive, Upgrade' } })).status, 101);
  assert.equal((await status({ headers: { ...good, Upgrade: 'h2c' } })).status, 400);
  assert.equal((await status({ path: '/other' })).status, 404);
  assert.equal((await status({ path: '/ws/extra' })).status, 404);
  assert.equal((await status({ path: '/ru/ws' })).status, 404);
  assert.equal((await status({ path: '/ws?token=1' })).status, 101); // the query is ignored
  const post = await status({ method: 'POST' });
  assert.equal(post.status, 405);
  assert.equal(post.headers.allow, 'GET');
});

test('a plain GET /ws (no upgrade) answers 426', async () => {
  const r = await t.request('/ws');
  assert.equal(r.status, 426);
  assert.equal(r.headers.upgrade, 'websocket');
});

test('a frame sent together with the handshake request is not lost', async () => {
  const extra = encodeFrame(OP.TEXT, Buffer.from('early'), { mask: true });
  const got = new Promise((resolve) => on('message', (conn, data) => resolve(data)));
  const r = await rawHandshake(t.port, { headers: { Origin: ORIGIN, Cookie: cookies.alice }, extra });
  assert.equal(r.status, 101);
  assert.equal(await got, 'early');
  r.socket.destroy();
});

// --- messages ----------------------------------------------------------------------------------------------------

test('messages both ways: text, multi-byte text, binary, JSON', async () => {
  const seen = [];
  on('message', (conn, data, binary) => {
    seen.push({ user: conn.user.login, data, binary });
    if (typeof data === 'string' && data === 'echo') conn.send('echoed');
  });
  const c = await open('alice');
  c.text('echo');
  assert.equal((await c.message()).data, 'echoed');
  c.text('h\u00e9llo \u20ac \ud83d\ude00');
  c.binary(Buffer.from([0, 1, 2, 255]));
  await until(() => seen.length === 3, 3000, 'three messages');
  assert.deepEqual(seen[1], { user: 'alice', data: 'h\u00e9llo \u20ac \ud83d\ude00', binary: false });
  assert.ok(seen[2].binary);
  assert.deepEqual([...seen[2].data], [0, 1, 2, 255]);

  const [id] = [t.ws.connections()[0].userId];
  assert.equal(t.ws.send(id, { hello: 'world', n: 1 }), 1);
  const m = await c.message();
  assert.equal(m.binary, false);
  assert.deepEqual(JSON.parse(m.data), { hello: 'world', n: 1 });
  assert.equal(t.ws.send(id, Buffer.from([9, 8, 7])), 1);
  const b = await c.message();
  assert.ok(b.binary);
  assert.deepEqual([...b.data], [9, 8, 7]);
});

test('a large message in many fragments with pings in between', async () => {
  const got = new Promise((resolve) => on('message', (conn, data) => resolve(data)));
  const c = await open('alice');
  const text = 'x'.repeat(500_000);
  const parts = [text.slice(0, 100_000), text.slice(100_000, 300_000), text.slice(300_000)];
  c.raw(encodeFrame(OP.TEXT, Buffer.from(parts[0]), { mask: true, fin: false }));
  c.ping('mid');
  c.raw(encodeFrame(OP.CONTINUATION, Buffer.from(parts[1]), { mask: true, fin: false }));
  c.raw(encodeFrame(OP.CONTINUATION, Buffer.from(parts[2]), { mask: true }));
  assert.equal(await got, text);
  const pong = await c.next();
  assert.equal(pong.type, 'pong');
  assert.equal(pong.data.toString(), 'mid');
});

test('ws.send reaches every connection of the user and nobody else; broadcast and filters', async () => {
  const a1 = await open('alice');
  const a2 = await open('alice');
  const b = await open('bob');
  const aliceId = await t.userId('alice');
  const bobId = await t.userId('bob');
  assert.equal(t.ws.send(aliceId, 'to alice'), 2);
  assert.equal(t.ws.send(String(aliceId), 'again'), 2); // the id may be a string
  assert.equal(t.ws.send(999999, 'nobody'), 0);
  assert.equal((await a1.message()).data, 'to alice');
  assert.equal((await a2.message()).data, 'to alice');
  assert.equal((await a1.message()).data, 'again');
  assert.equal((await a2.message()).data, 'again');
  assert.equal(t.ws.broadcast('all'), 3);
  assert.equal(t.ws.broadcast('only bob', (c) => c.user.login === 'bob'), 1);
  assert.equal((await b.message()).data, 'all');
  assert.equal((await b.message()).data, 'only bob');
  assert.equal((await a1.message()).data, 'all');
  assert.equal(t.ws.isOnline(bobId), true);
  assert.equal(t.ws.connections(aliceId).length, 2);
  assert.equal(t.ws.count, 3);
  assert.equal(t.ws.send(aliceId, undefined), 0); // not encodable
});

test('connection and close events', async () => {
  const log = [];
  on('connection', (conn) => log.push(['open', conn.user.login, conn.ip]));
  on('close', (conn, code, reason) => log.push(['close', conn.user.login, code, reason]));
  const c = await open('carol');
  await until(() => log.length === 1, 3000, 'the connection event');
  assert.deepEqual(log[0], ['open', 'carol', '127.0.0.1']);
  c.close(1000, 'done');
  assert.equal((await c.untilClosed()).code, 1000);
  await until(() => log.length === 2, 3000, 'the close event');
  assert.deepEqual(log[1], ['close', 'carol', 1000, 'done']);
  const d = await open('carol');
  d.destroy(); // no closing handshake
  await until(() => log.length === 4, 3000, 'the second close');
  assert.equal(log[3][2], 1006);
});

test('a failing handler does not break the connection or other handlers', async () => {
  let second = 0;
  on('message', () => { throw new Error('boom'); });
  on('message', async () => { throw new Error('async boom'); });
  on('message', () => { second++; });
  const c = await open('alice');
  c.text('1');
  c.text('2');
  await until(() => second === 2, 3000, 'both messages');
  c.ping('still alive');
  assert.equal((await c.next()).type, 'pong');
});

// --- limits ------------------------------------------------------------------------------------------------------

test('max connections per user (settings ws.max_connections)', async () => {
  await setSetting(t.db, 'ws.max_connections', 2);
  await open('alice');
  const second = await open('alice');
  assert.equal((await refused('alice')).status, 429);
  await open('bob'); // another user is not affected
  second.close(1000);
  await second.untilClosed();
  await until(async () => t.ws.connections(await t.userId('alice')).length === 1, 3000, 'the slot to be freed');
  await open('alice');
});

test('message size limit (settings ws.max_message): 1009 and the connection is closed', async () => {
  await setSetting(t.db, 'ws.max_message', 200);
  const seen = [];
  on('message', (conn, data) => seen.push(data.length));
  const c = await open('alice');
  c.text('a'.repeat(200));
  await until(() => seen.length === 1, 3000, 'the allowed message');
  c.text('a'.repeat(201));
  const close = await c.untilClosed();
  assert.equal(close.code, 1009);
  assert.deepEqual(seen, [200]);
});

test('size limit applies to fragments added together and to a huge declared length', async () => {
  await setSetting(t.db, 'ws.max_message', 1000);
  const c = await open('alice');
  c.raw(encodeFrame(OP.BINARY, Buffer.alloc(600), { mask: true, fin: false }));
  c.raw(encodeFrame(OP.CONTINUATION, Buffer.alloc(401), { mask: true }));
  assert.equal((await c.untilClosed()).code, 1009);
  const d = await open('alice');
  // a header that declares 4 GiB: refused at once, nothing is waited for
  d.raw(Buffer.from([0x82, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4]));
  assert.equal((await d.untilClosed()).code, 1009);
});

test('the default limit is 1 MiB', async () => {
  const seen = [];
  on('message', (conn, data) => seen.push(data.length));
  const c = await open('alice');
  c.binary(Buffer.alloc(1024 * 1024));
  await until(() => seen.length === 1, 5000, 'a 1 MiB message');
  c.binary(Buffer.alloc(1024 * 1024 + 1));
  assert.equal((await c.untilClosed()).code, 1009);
});

// --- protocol errors ---------------------------------------------------------------------------------------------

const violation = async (frame, code) => {
  const c = await open('alice');
  c.raw(frame);
  const close = await c.untilClosed();
  assert.equal(close.code, code);
  return close;
};

test('an unmasked client frame closes with 1002', async () => {
  await violation(encodeFrame(OP.TEXT, Buffer.from('x')), 1002);
});

test('reserved bits, unknown opcodes, bad control frames close with 1002', async () => {
  await violation(encodeFrame(OP.TEXT, Buffer.from('x'), { mask: true, rsv: 4 }), 1002);
  await violation(encodeFrame(3, Buffer.from('x'), { mask: true }), 1002);
  await violation(encodeFrame(OP.PING, Buffer.alloc(126), { mask: true }), 1002);
  await violation(encodeFrame(OP.PING, Buffer.from('x'), { mask: true, fin: false }), 1002);
  await violation(encodeFrame(OP.CONTINUATION, Buffer.from('x'), { mask: true }), 1002);
  await violation(encodeFrame(OP.CLOSE, closePayload(1005), { mask: true }), 1002);
});

test('invalid UTF-8 in a text frame closes with 1007', async () => {
  await violation(encodeFrame(OP.TEXT, Buffer.from([0xc3, 0x28]), { mask: true }), 1007);
});

test('a violation after valid messages: the earlier ones were delivered', async () => {
  const seen = [];
  on('message', (conn, data) => seen.push(data));
  const c = await open('alice');
  c.raw(Buffer.concat([encodeFrame(OP.TEXT, Buffer.from('ok'), { mask: true }), encodeFrame(OP.TEXT, Buffer.from('bad'), { mask: true, rsv: 1 })]));
  assert.equal((await c.untilClosed()).code, 1002);
  assert.deepEqual(seen, ['ok']);
});

// --- control frames and closing ---------------------------------------------------------------------------------

test('ping is answered with a pong carrying the same payload', async () => {
  const c = await open('alice');
  c.ping('hello');
  const e = await c.next();
  assert.equal(e.type, 'pong');
  assert.equal(e.data.toString(), 'hello');
  c.pong('unsolicited'); // allowed, ignored
  c.ping('');
  assert.equal((await c.next()).data.length, 0);
});

test('the client closes: the server echoes the code and ends the socket', async () => {
  const c = await open('alice');
  c.close(1001, 'leaving');
  const e = await c.untilClosed();
  assert.equal(e.code, 1001);
  await until(() => t.ws.count === 0);
  const d = await open('alice');
  d.raw(encodeFrame(OP.CLOSE, Buffer.alloc(0), { mask: true })); // a close frame without a code
  assert.ok((await d.untilClosed()).code === 1000);
});

test('the server closes (ws.disconnect): a close frame, the client answers, the socket ends', async () => {
  const closed = new Promise((resolve) => on('close', (conn, code, reason) => resolve([code, reason])));
  const c = await open('alice');
  t.ws.disconnect(await t.userId('alice'), 1008, 'blocked');
  const e = await c.next();
  assert.equal(e.type, 'close');
  assert.equal(e.code, 1008);
  assert.equal(e.reason, 'blocked');
  c.close(1008, ''); // the answer
  await c.untilClosed();
  assert.deepEqual(await closed, [1008, 'blocked']);
});

test('messages after the closing handshake started are ignored', async () => {
  const seen = [];
  on('message', (conn, data) => seen.push(data));
  const c = await open('alice');
  c.close(1000);
  c.text('late');
  await c.untilClosed();
  assert.deepEqual(seen, []);
});

// --- backpressure ------------------------------------------------------------------------------------------------

test('a slow reader: queued frames arrive in order once it reads (drain)', async () => {
  const c = await open('alice');
  const id = await t.userId('alice');
  c.socket.pause(); // the client stops reading
  const frame = 'f'.repeat(32 * 1024);
  const [conn] = t.ws.connections(id);
  let n = 0;
  while (conn.queuedBytes === 0 && n < 4000) assert.equal(t.ws.send(id, `${String(n++).padStart(4, '0')}${frame}`), 1); // until the kernel buffers are full
  assert.ok(conn.queuedBytes > 0, 'something is queued behind the socket');
  c.socket.resume();
  for (let i = 0; i < n; i++) assert.equal((await c.message()).data.slice(0, 4), String(i).padStart(4, '0'));
  await until(() => conn.queuedBytes === 0);
});

test('a reader that never reads: the connection is dropped when the queue limit is passed', async () => {
  await setSetting(t.db, 'ws.max_queue', 65536);
  const closed = new Promise((resolve) => on('close', (conn, code) => resolve(code)));
  const c = await open('alice');
  const id = await t.userId('alice');
  c.socket.pause();
  const frame = 'f'.repeat(30 * 1024);
  let accepted = 0;
  for (let i = 0; i < 200; i++) accepted += t.ws.send(id, frame);
  assert.ok(accepted < 200, `the queue is bounded (accepted ${accepted})`);
  assert.equal(await closed, 1006);
  assert.equal(t.ws.count, 0);
  assert.equal(t.ws.send(id, 'gone'), 0);
});

test('a frame larger than the queue is refused without dropping the connection', async () => {
  await setSetting(t.db, 'ws.max_queue', 65536);
  const c = await open('alice');
  const id = await t.userId('alice');
  assert.equal(t.ws.send(id, 'x'.repeat(100_000)), 0);
  assert.equal(t.ws.send(id, 'small'), 1);
  assert.equal((await c.message()).data, 'small');
});

test('another upgrade listener on a different path gets an untouched socket', async () => {
  let paused;
  const listener = (req, socket) => {
    if (req.url !== '/other-upgrade') return;
    paused = socket.isPaused();
    socket.end(['HTTP/1.1 200 OK', 'Content-Length: 0', 'Connection: close', '', ''].join('\r\n'));
  };
  t.app.server.on('upgrade', listener);
  try {
    const r = await rawHandshake(t.port, { path: '/other-upgrade', headers: { Origin: ORIGIN, Cookie: cookies.alice } });
    assert.equal(r.status, 200);
    assert.equal(paused, false);
    r.socket.destroy();
  } finally {
    t.app.server.off('upgrade', listener);
  }
});

test('many 1-byte fragments are cut off with 1009', async () => {
  const c = await open('alice');
  const parts = [];
  for (let i = 0; i < 1100; i++) parts.push(encodeFrame(i === 0 ? OP.TEXT : OP.CONTINUATION, Buffer.from('a'), { mask: true, fin: false }));
  c.raw(Buffer.concat(parts));
  assert.equal((await c.untilClosed()).code, 1009);
});

test('a peer that stops reading and then closes does not keep the socket forever', async () => {
  const c = await open('alice');
  const id = await t.userId('alice');
  const [conn] = t.ws.connections(id);
  conn.closeTimeout = 300; // the default is 5 s
  c.socket.pause();
  const frame = 'f'.repeat(32 * 1024);
  let n = 0;
  while (conn.queuedBytes === 0 && n < 4000) { t.ws.send(id, frame); n++; }
  assert.ok(conn.queuedBytes > 0, 'the connection is blocked behind the socket');
  c.close(1000); // a close frame from the peer that still does not read
  await until(() => t.ws.count === 0, 3000, 'the stuck connection to be dropped');
});
