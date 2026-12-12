// WebSocket framing (RFC 6455): a streaming parser for client frames and an encoder. Pure: no sockets, no timers.
//
// The parser is fed arbitrary chunks (a frame may be split at any byte, several frames may share a chunk) and calls
// onEvent for every complete message or control frame:
//   { type: 'message', binary: boolean, data: Buffer | string }   (text is already UTF-8 validated and decoded)
//   { type: 'ping' | 'pong', data: Buffer }
//   { type: 'close', code: number | null, reason: string }
// A protocol violation throws ProtocolError (after the events before it were delivered); the parser is dead afterwards.

export const OP = { CONTINUATION: 0x0, TEXT: 0x1, BINARY: 0x2, CLOSE: 0x8, PING: 0x9, PONG: 0xa };

export const CLOSE = {
  NORMAL: 1000, GOING_AWAY: 1001, PROTOCOL: 1002, UNSUPPORTED: 1003, NO_STATUS: 1005, ABNORMAL: 1006,
  BAD_DATA: 1007, POLICY: 1008, TOO_BIG: 1009, INTERNAL: 1011, TRY_LATER: 1013,
};

export class ProtocolError extends Error {
  /** @param {number} code the close code to answer with (1002, 1007, 1009) */
  constructor(code, message) {
    super(message);
    this.name = 'ProtocolError';
    this.code = code;
  }
}

/** Whether a close code may appear on the wire (RFC 6455 section 7.4). */
export function isValidCloseCode(code) {
  return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999);
}

const MAX_FRAGMENTS = 1024; // fragments in one message (tiny fragments cost far more memory than their bytes)

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
/** Strict UTF-8 decoding; throws ProtocolError(1007) on invalid bytes (overlongs, surrogates, truncated sequences). */
function decodeUtf8(buf, what) {
  try {
    return decoder.decode(buf);
  } catch {
    throw new ProtocolError(CLOSE.BAD_DATA, `${what} is not valid UTF-8`);
  }
}

function unmask(payload, key) {
  for (let i = 0; i < payload.length; i++) payload[i] ^= key[i & 3];
}

export class FrameParser {
  /**
   * @param {object} opts
   * @param {(event: object) => void} opts.onEvent
   * @param {number} [opts.maxMessage] largest message (sum of its fragments), bytes
   * @param {boolean} [opts.requireMask] client frames must be masked (true for a server)
   */
  constructor({ onEvent, maxMessage = 1024 * 1024, requireMask = true }) {
    this.onEvent = onEvent;
    this.maxMessage = maxMessage;
    this.requireMask = requireMask;
    this.carry = null; // an incomplete frame header left over from the previous chunk
    this.frame = null; // the frame whose payload is being collected
    this.fragments = []; // payload chunks of the message being assembled
    this.fragmentBytes = 0;
    this.fragmentOpcode = 0; // TEXT or BINARY while a fragmented message is open, else 0
    this.dead = null;
    this.stopped = false;
  }

  /** Ignores all further input (after a close frame). */
  stop() { this.stopped = true; this.carry = null; this.frame = null; }

  push(chunk) {
    if (this.dead) throw this.dead;
    if (this.stopped) return;
    try {
      this.#run(this.carry ? Buffer.concat([this.carry, chunk]) : chunk);
    } catch (err) {
      if (err instanceof ProtocolError) this.dead = err;
      throw err;
    }
  }

  #run(buf) {
    this.carry = null;
    let off = 0;
    for (;;) {
      if (this.stopped) return;
      if (!this.frame) {
        const used = this.#header(buf, off);
        if (used === 0) { // not enough bytes for a header
          if (off < buf.length) this.carry = Buffer.from(buf.subarray(off));
          return;
        }
        off += used;
      }
      const f = this.frame;
      if (f.got < f.length) {
        if (off >= buf.length) return;
        const take = Math.min(f.length - f.got, buf.length - off);
        f.chunks.push(Buffer.from(buf.subarray(off, off + take))); // copied: a slice would pin the whole socket chunk
        f.got += take;
        off += take;
      }
      if (f.got === f.length) {
        this.frame = null;
        f.payload = f.chunks.length === 1 ? f.chunks[0] : Buffer.concat(f.chunks, f.length);
        if (f.mask) unmask(f.payload, f.mask);
        this.#frame(f);
      }
    }
  }

  /** Parses a header at buf[off]; returns the bytes used, or 0 if more bytes are needed. Sets this.frame. */
  #header(buf, off) {
    const avail = buf.length - off;
    if (avail < 2) return 0;
    const b0 = buf[off];
    const b1 = buf[off + 1];
    const fin = (b0 & 0x80) !== 0;
    const opcode = b0 & 0x0f;
    if ((b0 & 0x70) !== 0) throw new ProtocolError(CLOSE.PROTOCOL, 'reserved bits are set (no extension negotiated)');
    const masked = (b1 & 0x80) !== 0;
    const len7 = b1 & 0x7f;
    const control = opcode >= 0x8;
    if (!(opcode <= 0x2 || (opcode >= 0x8 && opcode <= 0xa))) throw new ProtocolError(CLOSE.PROTOCOL, `unknown opcode ${opcode}`);
    if (control && (!fin || len7 > 125)) throw new ProtocolError(CLOSE.PROTOCOL, 'control frames must not be fragmented or longer than 125 bytes');
    if (this.requireMask && !masked) throw new ProtocolError(CLOSE.PROTOCOL, 'client frames must be masked');

    let size = 2;
    let length = len7;
    if (len7 === 126) {
      if (avail < 4) return 0;
      length = buf.readUInt16BE(off + 2);
      if (length < 126) throw new ProtocolError(CLOSE.PROTOCOL, 'non-minimal payload length');
      size = 4;
    } else if (len7 === 127) {
      if (avail < 10) return 0;
      const big = buf.readBigUInt64BE(off + 2);
      if (big >> 63n) throw new ProtocolError(CLOSE.PROTOCOL, 'payload length has the most significant bit set');
      if (big < 65536n) throw new ProtocolError(CLOSE.PROTOCOL, 'non-minimal payload length');
      if (big > BigInt(this.maxMessage)) throw new ProtocolError(CLOSE.TOO_BIG, 'message too big');
      length = Number(big);
      size = 10;
    }
    if (masked) size += 4;
    if (avail < size) return 0;

    // Sequence rules and the size limit are checked before any payload memory is allocated.
    if (!control) {
      if (opcode === OP.CONTINUATION) {
        if (!this.fragmentOpcode) throw new ProtocolError(CLOSE.PROTOCOL, 'continuation frame without a message to continue');
      } else if (this.fragmentOpcode) {
        throw new ProtocolError(CLOSE.PROTOCOL, 'a new data frame while a fragmented message is open');
      }
      if (this.fragments.length >= MAX_FRAGMENTS) throw new ProtocolError(CLOSE.TOO_BIG, 'too many fragments');
      if (this.fragmentBytes + length > this.maxMessage) throw new ProtocolError(CLOSE.TOO_BIG, 'message too big');
    }
    const mask = masked ? Buffer.from(buf.subarray(off + size - 4, off + size)) : null;
    this.frame = { fin, opcode, length, mask, chunks: [], payload: null, got: 0 };
    return size;
  }

  #frame({ fin, opcode, payload }) {
    switch (opcode) {
      case OP.PING: this.onEvent({ type: 'ping', data: payload }); return;
      case OP.PONG: this.onEvent({ type: 'pong', data: payload }); return;
      case OP.CLOSE: this.#close(payload); return;
      default: break;
    }
    if (opcode !== OP.CONTINUATION) this.fragmentOpcode = opcode;
    this.fragments.push(payload);
    this.fragmentBytes += payload.length;
    if (!fin) return;
    const binary = this.fragmentOpcode === OP.BINARY;
    const whole = this.fragments.length === 1 ? this.fragments[0] : Buffer.concat(this.fragments, this.fragmentBytes);
    this.fragments = [];
    this.fragmentBytes = 0;
    this.fragmentOpcode = 0;
    this.onEvent({ type: 'message', binary, data: binary ? whole : decodeUtf8(whole, 'a text message') });
  }

  #close(payload) {
    let code = null;
    let reason = '';
    if (payload.length === 1) throw new ProtocolError(CLOSE.PROTOCOL, 'a close frame payload of one byte');
    if (payload.length >= 2) {
      code = payload.readUInt16BE(0);
      if (!isValidCloseCode(code)) throw new ProtocolError(CLOSE.PROTOCOL, `invalid close code ${code}`);
      reason = decodeUtf8(payload.subarray(2), 'the close reason');
    }
    this.stop();
    this.onEvent({ type: 'close', code, reason });
  }
}

/**
 * Builds one unfragmented frame. A server sends unmasked frames; the test client passes mask: true (or a 4-byte key).
 * @param {number} opcode
 * @param {Buffer} payload
 * @param {{ fin?: boolean, mask?: boolean | Buffer, rsv?: number }} [opts]
 */
export function encodeFrame(opcode, payload = Buffer.alloc(0), { fin = true, mask = false, rsv = 0 } = {}) {
  const len = payload.length;
  const key = mask === true ? randomKey() : mask || null;
  const headLen = (len < 126 ? 2 : len < 65536 ? 4 : 10) + (key ? 4 : 0);
  const out = Buffer.allocUnsafe(headLen + len);
  out[0] = (fin ? 0x80 : 0) | ((rsv & 7) << 4) | opcode;
  const maskBit = key ? 0x80 : 0;
  let off;
  if (len < 126) { out[1] = maskBit | len; off = 2; } else if (len < 65536) { out[1] = maskBit | 126; out.writeUInt16BE(len, 2); off = 4; } else { out[1] = maskBit | 127; out.writeBigUInt64BE(BigInt(len), 2); off = 10; }
  if (key) {
    key.copy(out, off);
    off += 4;
    for (let i = 0; i < len; i++) out[off + i] = payload[i] ^ key[i & 3];
  } else {
    payload.copy(out, off);
  }
  return out;
}

function randomKey() {
  const k = Buffer.allocUnsafe(4);
  for (let i = 0; i < 4; i++) k[i] = Math.floor(Math.random() * 256);
  return k;
}

/** The payload of a close frame: a 2-byte code and an optional UTF-8 reason (the whole payload is at most 125 bytes). */
export function closePayload(code, reason = '') {
  if (code == null) return Buffer.alloc(0);
  let text = Buffer.from(String(reason), 'utf8');
  if (text.length > 123) { // cut on a character boundary
    let end = 123;
    while (end > 0 && (text[end] & 0xc0) === 0x80) end--;
    text = text.subarray(0, end);
  }
  const out = Buffer.allocUnsafe(2 + text.length);
  out.writeUInt16BE(code, 0);
  text.copy(out, 2);
  return out;
}
