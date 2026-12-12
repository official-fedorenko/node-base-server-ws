// The server side of the opening handshake (RFC 6455 section 4.2): validation of the upgrade request, the accept key
// and the Origin rule. Pure functions; the socket work lives in index.js.
import { createHash } from 'node:crypto';
import { checkCsrf } from '../../../core/csrf.js';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const KEY_RE = /^[A-Za-z0-9+/]{22}==$/; // base64 of exactly 16 bytes

export const acceptKey = (key) => createHash('sha1').update(key + GUID).digest('base64');

const tokens = (value) => String(value ?? '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

/**
 * Checks the headers of an upgrade request. Returns { ok: true, key } or { ok: false, status, reason, headers? }.
 * Only GET, `Upgrade: websocket`, `Connection: upgrade`, version 13 and a well-formed key are accepted.
 * Subprotocols and extensions are never negotiated: the client offers are ignored and not echoed.
 */
export function validateUpgrade(req) {
  const h = req.headers;
  if (req.method !== 'GET') return { ok: false, status: 405, reason: 'GET is required', headers: { Allow: 'GET' } };
  if (!tokens(h.upgrade).includes('websocket') || !tokens(h.connection).includes('upgrade')) return { ok: false, status: 400, reason: 'Not a WebSocket handshake' };
  if (h['sec-websocket-version'] !== '13') return { ok: false, status: 426, reason: 'Unsupported WebSocket version', headers: { 'Sec-WebSocket-Version': '13' } };
  const key = h['sec-websocket-key'];
  if (typeof key !== 'string' || !KEY_RE.test(key)) return { ok: false, status: 400, reason: 'Invalid Sec-WebSocket-Key' };
  return { ok: true, key };
}

/**
 * The Origin rule: the header is mandatory (browsers always send it on a WebSocket handshake) and must be the site
 * itself. The matching logic is the CSRF check of the core (SITE_URL, and the request Host outside production), applied to
 * the Origin only: the Referer fallback of the core is switched off here.
 */
export function checkOrigin(req, config) {
  const origin = req.headers.origin;
  if (typeof origin !== 'string' || origin === '') return { ok: false, reason: 'no Origin' };
  if (String(req.headers['sec-fetch-site'] ?? '').toLowerCase() === 'cross-site') return { ok: false, reason: 'Sec-Fetch-Site: cross-site' };
  const view = { headers: { ...req.headers, 'sec-fetch-site': undefined, referer: undefined }, socket: req.socket };
  return checkCsrf(view, config);
}

const REASONS = { 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 426: 'Upgrade Required', 429: 'Too Many Requests', 503: 'Service Unavailable' };

/** Writes a plain HTTP refusal to the raw socket and closes it. */
export function refuse(socket, status, reason, headers = {}) {
  if (socket.destroyed || !socket.writable) { socket.destroy(); return; }
  const body = `${reason}\n`;
  const lines = [
    `HTTP/1.1 ${status} ${REASONS[status] ?? 'Error'}`,
    'Connection: close',
    'Content-Type: text/plain; charset=utf-8',
    `Content-Length: ${Buffer.byteLength(body)}`,
    'X-Content-Type-Options: nosniff',
    'Cache-Control: no-store',
    ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`),
    '',
    body,
  ];
  socket.end(lines.join('\r\n'));
  setTimeout(() => socket.destroy(), 2000).unref();
}

/** The 101 response (no Sec-WebSocket-Protocol and no Sec-WebSocket-Extensions: nothing is negotiated). */
export function acceptResponse(key) {
  return ['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${acceptKey(key)}`, '', ''].join('\r\n');
}
