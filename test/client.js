// A minimal raw-socket WebSocket test client. It speaks the protocol by hand (no library) so tests can also send
// broken handshakes and broken frames.
import net from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import { FrameParser, OP, encodeFrame, closePayload } from '../lib/frame.js';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/**
 * Sends a handshake request and reads the response head.
 * Returns { status, headers, socket, rest } where rest holds bytes that followed the response head.
 */
export function rawHandshake(port, { path = '/ws', method = 'GET', headers = {}, key = randomBytes(16).toString('base64'), omit = [], extra } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    const base = { Host: `127.0.0.1:${port}`, Upgrade: 'websocket', Connection: 'Upgrade', 'Sec-WebSocket-Key': key, 'Sec-WebSocket-Version': '13' };
    const all = { ...base, ...headers };
    for (const o of omit) delete all[o];
    const head = `${method} ${path} HTTP/1.1\r\n${Object.entries(all).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`;
    socket.write(extra ? Buffer.concat([Buffer.from(head), extra]) : head); // extra: bytes sent together with the request
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end < 0) return;
      socket.off('data', onData);
      socket.pause();
      const lines = buf.subarray(0, end).toString('latin1').split('\r\n');
      const status = Number(lines[0].split(' ')[1]);
      const hdrs = {};
      for (const l of lines.slice(1)) { const i = l.indexOf(':'); hdrs[l.slice(0, i).toLowerCase()] = l.slice(i + 1).trim(); }
      resolve({ status, headers: hdrs, socket, rest: buf.subarray(end + 4), key });
    };
    socket.on('data', onData);
    socket.on('error', reject);
    socket.on('close', () => reject(new Error('closed before a response')));
  });
}

export class WsClient {
  /** Connects and checks the 101 answer. Throws a descriptive Error when the server refuses (err.status is set). */
  static async connect(port, opts = {}) {
    const r = await rawHandshake(port, opts);
    if (r.status !== 101) {
      r.socket.destroy();
      const err = new Error(`handshake refused: ${r.status}`);
      err.status = r.status;
      err.headers = r.headers;
      throw err;
    }
    const expect = createHash('sha1').update(r.key + GUID).digest('base64');
    if (r.headers['sec-websocket-accept'] !== expect) throw new Error('bad Sec-WebSocket-Accept');
    return new WsClient(r.socket, r.rest, r.headers);
  }

  constructor(socket, rest, headers) {
    this.socket = socket;
    this.headers = headers;
    this.events = []; // received, not yet consumed
    this.waiters = [];
    this.closed = false;
    this.closedAt = null;
    this.closeEvent = null;
    this.ended = new Promise((resolve) => { this.resolveEnded = resolve; });
    this.parser = new FrameParser({ requireMask: false, maxMessage: 64 * 1024 * 1024, onEvent: (e) => this.#push(e) });
    this.autoPong = true;
    socket.on('data', (c) => {
      try { this.parser.push(c); } catch (err) { this.#push({ type: 'client-error', error: err }); }
    });
    socket.on('error', () => {});
    socket.on('close', () => { this.closed = true; this.closedAt = Date.now(); this.#push({ type: 'socket-closed' }); this.resolveEnded(); });
    socket.on('end', () => socket.end());
    if (rest.length) this.parser.push(rest);
    socket.resume();
  }

  #push(e) {
    if (e.type === 'ping' && this.autoPong && !this.closed) this.socket.write(encodeFrame(OP.PONG, e.data, { mask: true }));
    if (e.type === 'close') this.closeEvent = e;
    const w = this.waiters.shift();
    if (w) w(e); else this.events.push(e);
  }

  /** The next event (message, ping, pong, close, socket-closed), or rejects after ms. */
  next(ms = 3000) {
    if (this.events.length) return Promise.resolve(this.events.shift());
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => { this.waiters = this.waiters.filter((w) => w !== done); reject(new Error('timeout waiting for a frame')); }, ms);
      const done = (e) => { clearTimeout(t); resolve(e); };
      this.waiters.push(done);
    });
  }

  /** The next data message (skips pings and pongs). */
  async message(ms) {
    for (;;) {
      const e = await this.next(ms);
      if (e.type === 'message') return e;
      if (e.type === 'close' || e.type === 'socket-closed') throw new Error(`connection ended while waiting for a message (${e.type} ${e.code ?? ''})`);
    }
  }

  /** Waits until the socket is closed; returns the close frame the server sent (or null). */
  async untilClosed(ms = 3000) {
    let t;
    await Promise.race([this.ended, new Promise((_, rej) => { t = setTimeout(() => rej(new Error('the socket did not close')), ms); })]);
    clearTimeout(t);
    return this.closeEvent;
  }

  raw(buf) { this.socket.write(buf); }
  text(s) { this.raw(encodeFrame(OP.TEXT, Buffer.from(s), { mask: true })); }
  binary(b) { this.raw(encodeFrame(OP.BINARY, Buffer.from(b), { mask: true })); }
  ping(b = '') { this.raw(encodeFrame(OP.PING, Buffer.from(b), { mask: true })); }
  pong(b = '') { this.raw(encodeFrame(OP.PONG, Buffer.from(b), { mask: true })); }
  close(code, reason) { this.raw(encodeFrame(OP.CLOSE, closePayload(code, reason), { mask: true })); }
  destroy() { this.socket.destroy(); }
}
