// One established WebSocket connection: frame I/O over the upgraded socket, the closing handshake, ping/pong state
// and a bounded send queue (backpressure).
import { randomUUID } from 'node:crypto';
import { FrameParser, ProtocolError, OP, CLOSE, encodeFrame, closePayload } from './frame.js';

const CLOSE_TIMEOUT_MS = 5000; // how long we wait for the peer to answer our close frame

/** An unmasked server frame for a message: text for a string, binary for bytes, JSON text for anything else; undefined if not encodable. */
export function encodeMessage(data) {
  if (typeof data === 'string') return encodeFrame(OP.TEXT, Buffer.from(data, 'utf8'));
  if (data instanceof Uint8Array) return encodeFrame(OP.BINARY, Buffer.from(data.buffer, data.byteOffset, data.byteLength));
  let text;
  try { text = JSON.stringify(data); } catch { return undefined; }
  return text === undefined ? undefined : encodeFrame(OP.TEXT, Buffer.from(text, 'utf8'));
}

export class Connection {
  /**
   * @param {object} o
   * @param {import('node:net').Socket} o.socket the upgraded socket (101 already written)
   * @param {{ id: number|string, login?: string, role?: string }} o.user
   * @param {string} o.ip
   * @param {string} o.cookie the Cookie header of the handshake (to re-check the session later)
   * @param {number} o.maxMessage
   * @param {number} o.maxQueue bytes allowed to wait behind a slow reader before the connection is dropped
   * @param {(conn: Connection, data: string|Buffer, binary: boolean) => void} o.onMessage
   * @param {(conn: Connection) => void} o.onClose called once, after the socket is gone
   * @param {number} [o.closeTimeout]
   */
  constructor({ socket, user, ip, cookie, maxMessage, maxQueue, onMessage, onClose, closeTimeout = CLOSE_TIMEOUT_MS }) {
    this.id = randomUUID();
    this.socket = socket;
    this.user = Object.freeze({ ...user });
    this.ip = ip;
    this.cookie = cookie;
    this.maxQueue = maxQueue;
    this.onMessage = onMessage;
    this.onClose = onClose;
    this.closeTimeout = closeTimeout;
    this.state = 'open'; // open -> closing -> closed
    this.awaitingPong = false;
    this.closeCode = null; // what the close frame said (ours or the peer's)
    this.closeReason = '';
    this.blocked = false; // socket.write returned false: wait for 'drain'
    this.queue = [];
    this.queued = 0;
    this.endWhenFlushed = false;
    this.timer = null;
    this.bytesIn = 0;
    this.parser = new FrameParser({ maxMessage, requireMask: true, onEvent: (e) => this.#event(e) });
  }

  get userId() { return this.user.id; }
  get open() { return this.state === 'open'; }
  /** Bytes waiting behind a slow reader (our own queue only). */
  get queuedBytes() { return this.queued; }

  /** Starts reading. head: bytes that arrived together with the handshake request. */
  start(head) {
    const s = this.socket;
    s.setTimeout(0);
    s.setNoDelay(true);
    s.on('data', (chunk) => this.#data(chunk));
    s.on('drain', () => this.#flush());
    s.on('end', () => { if (this.state !== 'closed') this.#endWrite(); }); // the peer half-closed without a close frame
    s.on('error', () => {}); // always followed by 'close'
    s.on('close', () => this.#finish());
    if (head?.length) this.#data(head);
    s.resume();
  }

  // --- sending -------------------------------------------------------------------------------------------------

  /** Sends a text frame for a string, a binary frame for a Buffer, JSON text for anything else. Returns false if not sent. */
  send(data) {
    return this.sendFrame(encodeMessage(data));
  }

  /** Sends a frame built by encodeMessage (lets a broadcast encode once). */
  sendFrame(frame) {
    if (this.state !== 'open' || !frame) return false;
    if (frame.length > this.maxQueue) return false; // would never fit the queue: refuse without touching the connection
    return this.#write(frame);
  }

  ping() {
    if (this.state !== 'open') return;
    this.awaitingPong = true;
    this.#write(encodeFrame(OP.PING));
  }

  /** Starts the closing handshake: our close frame now, the socket ends when the peer answers (or after a timeout). */
  close(code = CLOSE.NORMAL, reason = '') {
    if (this.state !== 'open') return;
    this.state = 'closing';
    this.closeCode = code;
    this.closeReason = reason;
    this.#write(encodeFrame(OP.CLOSE, closePayload(code, reason)));
    this.timer = setTimeout(() => this.terminate(), this.closeTimeout);
    this.timer.unref();
  }

  /** Drops the socket at once, without a closing handshake. */
  terminate() {
    if (this.state === 'closed') return;
    this.queue = [];
    this.queued = 0;
    this.socket.destroy();
  }

  // --- internals -----------------------------------------------------------------------------------------------

  /** Writes a frame, or queues it behind a slow reader; drops the connection when the queue is too long. */
  #write(frame) {
    if (this.socket.destroyed || !this.socket.writable) return false;
    if (this.blocked) {
      if (this.queued + frame.length > this.maxQueue) { this.terminate(); return false; }
      this.queue.push(frame);
      this.queued += frame.length;
      return true;
    }
    if (!this.socket.write(frame)) this.blocked = true;
    return true;
  }

  #flush() {
    this.blocked = false;
    while (this.queue.length && !this.blocked) {
      const frame = this.queue.shift();
      this.queued -= frame.length;
      if (!this.socket.write(frame)) this.blocked = true;
    }
    if (!this.blocked && this.endWhenFlushed) this.#endWrite();
  }

  /** Half-closes our side once everything queued has been written. */
  #endWrite() {
    if (!this.timer) { // armed on every path: a peer that stops reading or never closes its side must not keep the socket forever
      this.timer = setTimeout(() => this.terminate(), this.closeTimeout);
      this.timer.unref();
    }
    if (this.blocked || this.queue.length) { this.endWhenFlushed = true; return; }
    this.endWhenFlushed = false;
    if (!this.socket.writableEnded) this.socket.end();
  }

  #data(chunk) {
    if (this.state === 'closed') return;
    this.bytesIn += chunk.length;
    try {
      this.parser.push(chunk);
    } catch (err) {
      if (!(err instanceof ProtocolError)) throw err;
      this.#fail(err.code, err.message);
    }
  }

  /** A protocol violation: tell the peer why, drop whatever is still queued, and end. */
  #fail(code, message) {
    this.parser.stop();
    if (this.state === 'closed') return;
    if (this.state === 'open') {
      this.state = 'closing';
      this.closeCode = code;
      this.closeReason = message.slice(0, 100);
      this.queue = [];
      this.queued = 0;
      this.blocked = false;
      this.#write(encodeFrame(OP.CLOSE, closePayload(code, this.closeReason)));
    }
    this.#endWrite(); // the parser is stopped: whatever the peer still sends is read and dropped until it closes
  }

  #event(e) {
    if (this.state === 'closed') return;
    this.awaitingPong = false; // any frame proves the peer is alive
    switch (e.type) {
      case 'ping':
        if (this.state === 'open') this.#write(encodeFrame(OP.PONG, e.data));
        return;
      case 'pong':
        return;
      case 'message':
        if (this.state === 'open') this.onMessage(this, e.data, e.binary);
        return;
      case 'close':
        if (this.state === 'open') { // the peer started: echo its code (1000 when it sent none)
          this.state = 'closing';
          this.closeCode = e.code ?? CLOSE.NO_STATUS;
          this.closeReason = e.reason;
          this.#write(encodeFrame(OP.CLOSE, closePayload(e.code ?? CLOSE.NORMAL, '')));
        } else if (e.code !== null) { // the answer to our close frame
          this.closeReason = this.closeReason || e.reason;
        }
        this.#endWrite();
        return;
      default:
    }
  }

  #finish() {
    if (this.state === 'closed') return;
    this.state = 'closed';
    clearTimeout(this.timer);
    this.queue = [];
    this.queued = 0;
    this.onClose(this);
  }
}
