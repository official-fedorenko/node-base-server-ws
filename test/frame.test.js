import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FrameParser, ProtocolError, OP, encodeFrame, closePayload, isValidCloseCode } from '../lib/frame.js';

const KEY = Buffer.from([0x37, 0xfa, 0x21, 0x3d]);
const masked = (op, payload, o = {}) => encodeFrame(op, Buffer.from(payload), { mask: KEY, ...o });

/** Feeds the chunks to a fresh parser; returns { events, error }. */
function run(chunks, opts = {}) {
  const events = [];
  const p = new FrameParser({ onEvent: (e) => events.push(e), ...opts });
  let error = null;
  try { for (const c of chunks) p.push(c); } catch (err) { error = err; }
  return { events, error, parser: p };
}
const bad = (chunks, code, opts) => {
  const { error } = run(Array.isArray(chunks) ? chunks : [chunks], opts);
  assert.ok(error instanceof ProtocolError, `expected a ProtocolError, got ${error}`);
  assert.equal(error.code, code, error.message);
  return error;
};
const hex = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');

test('7-bit length: masked text frame (the RFC 6455 example)', () => {
  const { events, error } = run([hex('81 85 37 fa 21 3d 7f 9f 4d 51 58')]);
  assert.equal(error, null);
  assert.deepEqual(events, [{ type: 'message', binary: false, data: 'Hello' }]);
});

test('16-bit length (126..65535) and 64-bit length (65536 and more)', () => {
  for (const n of [125, 126, 127, 1000, 65535, 65536, 70000]) {
    const payload = Buffer.alloc(n, 0x61);
    const { events, error } = run([masked(OP.BINARY, payload)]);
    assert.equal(error, null, `n=${n}`);
    assert.equal(events.length, 1);
    assert.ok(events[0].binary);
    assert.ok(events[0].data.equals(payload), `n=${n}`);
  }
  const frame = masked(OP.BINARY, Buffer.alloc(300));
  assert.equal(frame[1] & 0x7f, 126);
  assert.equal(masked(OP.BINARY, Buffer.alloc(70000))[1] & 0x7f, 127);
});

test('an empty frame', () => {
  const { events } = run([masked(OP.TEXT, '')]);
  assert.deepEqual(events, [{ type: 'message', binary: false, data: '' }]);
});

test('masking: every payload length against every key offset', () => {
  const payload = Buffer.from(Array.from({ length: 41 }, (_, i) => (i * 7) & 0xff));
  for (let n = 0; n <= payload.length; n++) {
    const { events } = run([masked(OP.BINARY, payload.subarray(0, n))]);
    assert.ok(events[0].data.equals(payload.subarray(0, n)), `n=${n}`);
  }
});

test('split across chunks at every byte, and one byte at a time', () => {
  for (const size of [5, 200, 70000]) {
    const payload = Buffer.alloc(size, 0x62);
    const wire = Buffer.concat([masked(OP.TEXT, payload), masked(OP.PING, 'hi'), masked(OP.BINARY, 'xyz')]);
    const cuts = size > 1000 ? [1, 2, 3, 9, 13, 14, 15, 1000, wire.length - 1] : Array.from({ length: wire.length - 1 }, (_, i) => i + 1);
    for (const cut of cuts) {
      const { events, error } = run([wire.subarray(0, cut), wire.subarray(cut)]);
      assert.equal(error, null, `cut=${cut}`);
      assert.deepEqual(events.map((e) => e.type), ['message', 'ping', 'message'], `cut=${cut}`);
      assert.equal(events[0].data.length, size);
    }
  }
  const wire = Buffer.concat([masked(OP.TEXT, 'one'), masked(OP.TEXT, 'two')]);
  const { events } = run(Array.from(wire, (b) => Buffer.from([b])));
  assert.deepEqual(events.map((e) => e.data), ['one', 'two']);
});

test('several frames in one chunk', () => {
  const { events } = run([Buffer.concat([masked(OP.TEXT, 'a'), masked(OP.TEXT, 'b'), masked(OP.PONG, 'c')])]);
  assert.deepEqual(events.map((e) => e.type), ['message', 'message', 'pong']);
});

test('fragmentation with a ping between the fragments', () => {
  const wire = Buffer.concat([
    masked(OP.TEXT, 'Hel', { fin: false }),
    masked(OP.PING, 'p1'),
    masked(OP.CONTINUATION, 'lo ', { fin: false }),
    masked(OP.PONG, 'p2'),
    masked(OP.CONTINUATION, 'world'),
  ]);
  const { events, error } = run([wire]);
  assert.equal(error, null);
  assert.deepEqual(events.map((e) => e.type), ['ping', 'pong', 'message']);
  assert.equal(events[2].data, 'Hello world');
  assert.equal(events[0].data.toString(), 'p1');
});

test('fragmented binary message, and an empty final continuation', () => {
  const wire = Buffer.concat([masked(OP.BINARY, 'ab', { fin: false }), masked(OP.CONTINUATION, 'cd', { fin: false }), masked(OP.CONTINUATION, '')]);
  const { events } = run([wire]);
  assert.equal(events[0].binary, true);
  assert.equal(events[0].data.toString(), 'abcd');
});

test('a multi-byte character split across fragments is decoded as a whole', () => {
  const euro = Buffer.from('\u20ac'); // e2 82 ac
  const wire = Buffer.concat([masked(OP.TEXT, euro.subarray(0, 1), { fin: false }), masked(OP.CONTINUATION, euro.subarray(1))]);
  const { events, error } = run([wire]);
  assert.equal(error, null);
  assert.equal(events[0].data, '\u20ac');
});

test('invalid UTF-8 in a text message gives 1007', () => {
  bad(masked(OP.TEXT, Buffer.from([0xc3, 0x28])), 1007);
  bad(masked(OP.TEXT, Buffer.from([0xff])), 1007);
  bad(masked(OP.TEXT, Buffer.from([0xc0, 0xaf])), 1007); // overlong
  bad(masked(OP.TEXT, Buffer.from([0xed, 0xa0, 0x80])), 1007); // a surrogate
  bad(masked(OP.TEXT, Buffer.from([0xf4, 0x90, 0x80, 0x80])), 1007); // above U+10FFFF
  bad(masked(OP.TEXT, Buffer.from([0xe2, 0x82])), 1007); // truncated
  const { error } = run([masked(OP.BINARY, Buffer.from([0xff]))]); // binary is not validated
  assert.equal(error, null);
});

test('invalid UTF-8 in a message that was fragmented', () => {
  bad([masked(OP.TEXT, Buffer.from([0xe2, 0x82]), { fin: false }), masked(OP.CONTINUATION, Buffer.from([0x28]))], 1007);
});

test('the events before a violation are still delivered', () => {
  const { events, error } = run([Buffer.concat([masked(OP.TEXT, 'ok'), masked(OP.TEXT, 'x', { rsv: 4 })])]);
  assert.equal(events.length, 1);
  assert.equal(error.code, 1002);
});

test('invalid opcodes give 1002', () => {
  for (const op of [3, 4, 5, 6, 7, 0xb, 0xc, 0xd, 0xe, 0xf]) bad(masked(op, ''), 1002);
});

test('reserved bits give 1002', () => {
  for (const rsv of [1, 2, 4, 7]) bad(masked(OP.TEXT, 'x', { rsv }), 1002);
});

test('control frames: at most 125 bytes, never fragmented', () => {
  const { error } = run([masked(OP.PING, Buffer.alloc(125))]);
  assert.equal(error, null);
  bad(masked(OP.PING, Buffer.alloc(126)), 1002);
  bad(masked(OP.CLOSE, Buffer.alloc(126)), 1002);
  bad(masked(OP.PING, 'x', { fin: false }), 1002);
  bad(masked(OP.PONG, 'x', { fin: false }), 1002);
  bad(masked(OP.CLOSE, closePayload(1000), { fin: false }), 1002);
});

test('sequence errors: a stray continuation, a new data frame inside a message', () => {
  bad(masked(OP.CONTINUATION, 'x'), 1002);
  bad([masked(OP.TEXT, 'a', { fin: false }), masked(OP.TEXT, 'b')], 1002);
  bad([masked(OP.TEXT, 'a', { fin: false }), masked(OP.BINARY, 'b')], 1002);
  bad([masked(OP.TEXT, 'a'), masked(OP.CONTINUATION, 'b')], 1002); // the message was already complete
});

test('client frames must be masked; server frames (requireMask false) must not matter', () => {
  bad(encodeFrame(OP.TEXT, Buffer.from('x')), 1002);
  const { events, error } = run([encodeFrame(OP.TEXT, Buffer.from('x'))], { requireMask: false });
  assert.equal(error, null);
  assert.equal(events[0].data, 'x');
});

test('non-minimal length encodings give 1002', () => {
  const f16 = Buffer.concat([Buffer.from([0x82, 0xfe, 0x00, 0x05]), KEY, Buffer.alloc(5)]); // 5 in 16 bits
  bad(f16, 1002);
  const f64 = Buffer.concat([Buffer.from([0x82, 0xff, 0, 0, 0, 0, 0, 0, 0x01, 0x00]), KEY, Buffer.alloc(256)]); // 256 in 64 bits
  bad(f64, 1002);
});

test('a 64-bit length with the high bit set gives 1002', () => {
  bad(Buffer.from([0x82, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, ...KEY]), 1002);
});

test('oversize messages give 1009 before the payload is read', () => {
  const opts = { maxMessage: 1000 };
  const { error: ok } = run([masked(OP.BINARY, Buffer.alloc(1000))], opts);
  assert.equal(ok, null);
  bad(masked(OP.BINARY, Buffer.alloc(1001)), 1009, opts);
  // only the header of a huge 64-bit frame: rejected without waiting for the body
  bad(Buffer.from([0x82, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, ...KEY]), 1009, opts);
  bad(Buffer.from([0x82, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, ...KEY]), 1009, opts);
  // fragments add up
  bad([masked(OP.BINARY, Buffer.alloc(600), { fin: false }), masked(OP.CONTINUATION, Buffer.alloc(401))], 1009, opts);
  const { error: fine } = run([masked(OP.BINARY, Buffer.alloc(600), { fin: false }), masked(OP.CONTINUATION, Buffer.alloc(400))], opts);
  assert.equal(fine, null);
});

test('close frames: codes, reasons, malformed payloads', () => {
  let r = run([masked(OP.CLOSE, closePayload(1000, 'bye'))]);
  assert.deepEqual(r.events, [{ type: 'close', code: 1000, reason: 'bye' }]);
  r = run([masked(OP.CLOSE, '')]);
  assert.deepEqual(r.events, [{ type: 'close', code: null, reason: '' }]);
  for (const code of [3000, 4999, 1001, 1011]) assert.equal(run([masked(OP.CLOSE, closePayload(code))]).error, null);
  for (const code of [0, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000]) bad(masked(OP.CLOSE, closePayload(code)), 1002);
  bad(masked(OP.CLOSE, Buffer.from([0x03])), 1002); // one byte
  bad(masked(OP.CLOSE, Buffer.concat([closePayload(1000), Buffer.from([0xff])])), 1007); // reason is not UTF-8
  assert.equal(isValidCloseCode(1012), true);
  assert.equal(isValidCloseCode(1005), false);
});

test('after a close frame further input is ignored; after an error the parser stays dead', () => {
  const events = [];
  const p = new FrameParser({ onEvent: (e) => events.push(e) });
  p.push(Buffer.concat([masked(OP.CLOSE, closePayload(1000)), masked(OP.TEXT, 'late')]));
  p.push(masked(OP.TEXT, 'later'));
  assert.deepEqual(events.map((e) => e.type), ['close']);

  const q = new FrameParser({ onEvent: () => {} });
  assert.throws(() => q.push(masked(OP.TEXT, 'x', { rsv: 1 })), ProtocolError);
  assert.throws(() => q.push(masked(OP.TEXT, 'fine')), ProtocolError);
});

test('encodeFrame: server frames are unmasked, lengths are minimal', () => {
  assert.deepEqual([...encodeFrame(OP.TEXT, Buffer.from('Hi'))], [0x81, 0x02, 0x48, 0x69]);
  assert.deepEqual([...encodeFrame(OP.PING)], [0x89, 0x00]);
  assert.equal(encodeFrame(OP.BINARY, Buffer.alloc(125))[1], 125);
  assert.equal(encodeFrame(OP.BINARY, Buffer.alloc(126)).readUInt16BE(2), 126);
  assert.equal(encodeFrame(OP.BINARY, Buffer.alloc(65536)).readBigUInt64BE(2), 65536n);
});

test('closePayload cuts a long reason on a character boundary', () => {
  const p = closePayload(1000, '\u00e9'.repeat(100)); // 200 bytes of UTF-8
  assert.ok(p.length <= 125);
  assert.equal(p.readUInt16BE(0), 1000);
  assert.doesNotThrow(() => new TextDecoder('utf-8', { fatal: true }).decode(p.subarray(2)));
  assert.equal(closePayload(null).length, 0);
});

test('too many tiny fragments give 1009', () => {
  const frames = [masked(OP.TEXT, 'a', { fin: false })];
  for (let i = 0; i < 1022; i++) frames.push(masked(OP.CONTINUATION, 'a', { fin: false }));
  frames.push(masked(OP.CONTINUATION, 'a')); // the 1024th fragment is the last one allowed
  const ok = run([Buffer.concat(frames)]);
  assert.equal(ok.error, null);
  assert.equal(ok.events[0].data.length, 1024);
  frames.pop();
  frames.push(masked(OP.CONTINUATION, 'a', { fin: false }), masked(OP.CONTINUATION, 'a'));
  bad(Buffer.concat(frames), 1009);
});

test('a header alone does not allocate the payload', () => {
  const p = new FrameParser({ onEvent: () => {}, maxMessage: 16 * 1024 * 1024 });
  const header = Buffer.from([0x82, 0xff, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, ...KEY]); // declares 16 MiB - 1
  p.push(header);
  assert.equal(p.frame.length, 0xffffff);
  assert.equal(p.frame.got, 0);
  assert.equal(p.frame.chunks.length, 0);
  p.push(Buffer.alloc(10));
  assert.equal(p.frame.got, 10);
});
