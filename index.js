// The ws module: a dependency-free WebSocket server on /ws, attached to the http server through the 'upgrade' event.
// Only logged-in users from the site's own origin get in. Other modules use it through app.modules.api.ws
// (see README.md): ws.on(...), ws.send(userId, data), ws.broadcast(data).
import { CLOSE } from './lib/frame.js';
import { Connection, encodeMessage } from './lib/connection.js';
import { validateUpgrade, checkOrigin, refuse, acceptResponse } from './lib/handshake.js';

export const PATH = '/ws';
const EVENTS = new Set(['connection', 'message', 'close']);
const MAX_TOTAL = 10_000; // connections in all
const WINDOW_MS = 60_000; // the handshake rate window
const PRUNE_AT = 5000; // prune expired window entries on insert once the map is this big
const SHUTDOWN_WAIT_MS = 2000; // how long the shutdown hook waits for the closing handshakes

// Settings (table `settings`): key -> [default, min, max]
const LIMITS = {
  'ws.max_message': [1024 * 1024, 125, 16 * 1024 * 1024], // bytes of one message
  'ws.max_connections': [5, 1, 100], // per user
  'ws.max_queue': [4 * 1024 * 1024, 64 * 1024, 64 * 1024 * 1024], // bytes waiting behind a slow reader
  'ws.ping_interval': [30_000, 10, 3_600_000], // ms; a peer that did not answer the previous ping by the next one is dropped
  'ws.max_per_ip': [20, 1, 100_000], // concurrent sockets per client address
  'ws.handshakes_per_minute': [30, 1, 1_000_000], // handshake attempts per client address in a fixed 60 s window
  'ws.revalidate_interval': [60_000, 0, 86_400_000], // ms; 0 = never re-check sessions
};

async function readLimits(sqlite) {
  const rows = await sqlite.all("SELECT key, value FROM settings WHERE key LIKE 'ws.%'");
  const raw = new Map(rows.map((r) => [r.key, r.value]));
  const out = {};
  for (const [key, [def, min, max]] of Object.entries(LIMITS)) {
    const n = raw.has(key) ? Number(raw.get(key)) : NaN;
    out[key] = Number.isSafeInteger(n) && n >= min && n <= max ? n : def;
  }
  return out;
}

export default async function register(app) {
  const { router, log } = app;
  const sqlite = app.db.sqlite;
  const server = app.server;
  let limits = await readLimits(sqlite); // refreshed at each handshake and each ping tick

  const conns = new Set();
  const byUser = new Map(); // String(userId) -> Set<Connection>
  const listeners = new Map(); // event -> Set<function>
  const perIp = new Map(); // ip -> open sockets
  const attempts = new Map(); // ip -> { start, count } (fixed window)
  let stopped = false;
  let drained = null; // resolves when the last connection is gone (shutdown only)

  function emit(event, ...args) {
    for (const fn of [...(listeners.get(event) ?? [])]) {
      try {
        const r = fn(...args);
        if (r && typeof r.catch === 'function') r.catch((err) => log.error(`ws: a "${event}" handler failed`, err));
      } catch (err) {
        log.error(`ws: a "${event}" handler failed`, err);
      }
    }
  }

  const userConns = (userId) => byUser.get(String(userId)) ?? new Set();

  /** The interface for other modules. */
  const ws = Object.freeze({
    /** Subscribes to 'connection' (conn), 'message' (conn, data, binary) or 'close' (conn, code, reason). Returns an unsubscribe function. */
    on(event, fn) {
      if (!EVENTS.has(event)) throw new TypeError(`ws.on: unknown event "${event}" (use ${[...EVENTS].join(', ')})`);
      if (typeof fn !== 'function') throw new TypeError('ws.on: a function is required');
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(fn);
      return () => listeners.get(event)?.delete(fn);
    },
    off(event, fn) { listeners.get(event)?.delete(fn); },
    /** Sends to every connection of a user (a string as text, bytes as binary, anything else as JSON). Returns how many received it. */
    send(userId, data) {
      const frame = encodeMessage(data);
      if (!frame) return 0;
      let n = 0;
      for (const c of userConns(userId)) if (c.sendFrame(frame)) n++;
      return n;
    },
    /** Sends to all connections, or to those for which filter(conn) is true. Returns how many received it. */
    broadcast(data, filter) {
      const frame = encodeMessage(data);
      if (!frame) return 0;
      let n = 0;
      for (const c of conns) if ((!filter || filter(c)) && c.sendFrame(frame)) n++;
      return n;
    },
    /** Closes all connections of a user (for example after blocking). */
    disconnect(userId, code = CLOSE.POLICY, reason = '') {
      for (const c of [...userConns(userId)]) c.close(code, reason);
    },
    /** Open connections: of one user, or all. */
    connections(userId) { return [...(userId === undefined ? conns : userConns(userId))]; },
    isOnline(userId) { return userConns(userId).size > 0; },
    get count() { return conns.size; },
  });

  function track(conn) {
    conns.add(conn);
    if (conn.ip) perIp.set(conn.ip, (perIp.get(conn.ip) ?? 0) + 1);
    const key = String(conn.userId);
    if (!byUser.has(key)) byUser.set(key, new Set());
    byUser.get(key).add(conn);
  }

  function pruneAttempts(now = Date.now()) {
    for (const [ip, a] of attempts) if (now - a.start >= WINDOW_MS) attempts.delete(ip);
  }

  /** Counts a handshake attempt; false when the address is over its per-minute budget. */
  function allowAttempt(ip) {
    const now = Date.now();
    if (attempts.size >= PRUNE_AT) pruneAttempts(now);
    let a = attempts.get(ip);
    if (!a || now - a.start >= WINDOW_MS) { a = { start: now, count: 0 }; attempts.set(ip, a); }
    a.count++;
    return a.count <= limits['ws.handshakes_per_minute'];
  }

  function untrack(conn) {
    if (conns.delete(conn) && conn.ip) {
      const n = (perIp.get(conn.ip) ?? 1) - 1;
      if (n <= 0) perIp.delete(conn.ip); else perIp.set(conn.ip, n);
    }
    const key = String(conn.userId);
    const set = byUser.get(key);
    set?.delete(conn);
    if (set && set.size === 0) byUser.delete(key);
    if (stopped && conns.size === 0) drained?.();
  }

  // --- the handshake ------------------------------------------------------------------------------------------

  async function onUpgrade(req, socket, head) {
    const q = req.url.indexOf('?');
    const path = q < 0 ? req.url : req.url.slice(0, q);
    if (path !== PATH) {
      if (server.listenerCount('upgrade') <= 1) refuse(socket, 404, 'Not found'); // nobody else wants this upgrade
      return;
    }
    socket.on('error', () => {}); // only our own sockets are touched: other upgrade listeners keep theirs untouched
    socket.pause(); // nothing is lost while we check the user: bytes wait in the socket
    if (app.shuttingDown || stopped) return refuse(socket, 503, 'The server is shutting down');
    const ip = app.clientIp(req); // the core's rule (TRUST_PROXY aware)
    if (!allowAttempt(ip)) return refuse(socket, 429, 'Too many handshake attempts', { 'Retry-After': '60' });
    const v = validateUpgrade(req);
    if (!v.ok) return refuse(socket, v.status, v.reason, v.headers);
    const origin = checkOrigin(req, app.config);
    if (!origin.ok) { log.warn(`ws: handshake rejected (${origin.reason})`); return refuse(socket, 403, 'Forbidden'); }

    const user = await app.getUser(req);
    if (!user) return refuse(socket, 401, 'Login required');
    limits = await readLimits(sqlite);
    if (socket.destroyed) return undefined;
    if (app.shuttingDown || stopped) return refuse(socket, 503, 'The server is shutting down');
    if (conns.size >= MAX_TOTAL || userConns(user.id).size >= limits['ws.max_connections']) return refuse(socket, 429, 'Too many connections');

    if ((perIp.get(ip) ?? 0) >= limits['ws.max_per_ip']) return refuse(socket, 429, 'Too many connections from this address');

    const conn = new Connection({
      socket,
      user: { id: user.id, login: user.login, role: user.role },
      ip,
      cookie: req.headers.cookie ?? '',
      maxMessage: limits['ws.max_message'],
      maxQueue: limits['ws.max_queue'],
      onMessage: (c, data, binary) => emit('message', c, data, binary),
      onClose: (c) => {
        untrack(c);
        emit('close', c, c.closeCode ?? CLOSE.ABNORMAL, c.closeReason);
      },
    });
    track(conn);
    socket.write(acceptResponse(v.key));
    conn.start(head);
    emit('connection', conn);
    return undefined;
  }

  server.on('upgrade', (req, socket, head) => {
    onUpgrade(req, socket, head).catch((err) => {
      log.error('ws: the handshake failed', err);
      refuse(socket, 400, 'Bad Request');
    });
  });

  // A plain GET /ws (not an upgrade request) gets a clear answer instead of a 404.
  router.get(PATH, (req, res) => {
    const body = 'WebSocket endpoint: send an Upgrade request\n';
    res.writeHead(426, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': Buffer.byteLength(body), Upgrade: 'websocket', Connection: 'Upgrade' });
    res.end(req.method === 'HEAD' ? undefined : body);
  }, { lang: false, noindex: true });

  // --- liveness ------------------------------------------------------------------------------------------------

  // Every tick: a connection that did not answer the previous ping (no pong, no other frame) is dropped; the rest get a ping.
  // The interval is re-read from the settings at each tick, so a change applies from the next round; one timer is alive at a time.
  let pingTimer = null;
  const schedulePing = () => {
    if (stopped) return;
    pingTimer = setTimeout(async () => {
      pingTimer = null;
      for (const c of conns) {
        if (c.awaitingPong) { log.debug(`ws: connection ${c.id} did not answer a ping`); c.terminate(); } else c.ping();
      }
      pruneAttempts();
      try { limits = await readLimits(sqlite); } catch (err) { log.warn(`ws: reading settings failed: ${err?.message}`); }
      schedulePing();
    }, limits['ws.ping_interval']);
    pingTimer.unref();
  };
  schedulePing();

  // A session that ended (logout, expiry) or a user who got blocked must not keep a live socket.
  let revalidating = false;
  const revalidateMs = limits['ws.revalidate_interval'];
  const revalidateTimer = revalidateMs > 0 ? setInterval(async () => {
    if (revalidating) return;
    revalidating = true;
    try {
      for (const c of [...conns]) {
        if (!c.open) continue;
        let user = null;
        try { user = await app.getUser({ headers: { cookie: c.cookie }, socket: c.socket }); } catch (err) { log.warn(`ws: session check failed: ${err?.message}`); continue; }
        if (!user || String(user.id) !== String(c.userId)) c.close(CLOSE.POLICY, 'Session ended');
      }
    } finally {
      revalidating = false;
    }
  }, revalidateMs) : null;
  revalidateTimer?.unref();

  // The http server does not count upgraded sockets, so they are closed here (code 1001, going away).
  app.onShutdown(async () => {
    stopped = true;
    clearTimeout(pingTimer);
    pingTimer = null;
    clearInterval(revalidateTimer);
    if (conns.size > 0) {
      const done = new Promise((resolve) => { drained = resolve; });
      for (const c of [...conns]) c.close(CLOSE.GOING_AWAY, 'Server shutting down');
      let timer;
      await Promise.race([done, new Promise((resolve) => { timer = setTimeout(resolve, SHUTDOWN_WAIT_MS); })]);
      clearTimeout(timer);
    }
    for (const c of [...conns]) c.terminate();
  });

  // Published last: nothing below can fail. Modules loaded later find it as app.modules.api.ws.
  const shared = app.modules.api ?? (app.modules.api = {});
  shared.ws = ws;
}
