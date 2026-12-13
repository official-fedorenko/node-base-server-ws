# ws

A dependency-free WebSocket server for node-base-server (requires the `auth` module, SQLite). Endpoint: `/ws` (no language prefix).

- Handshake via `crypto` (RFC 6455, version 13). No subprotocols and no extensions (no compression) are negotiated.
- Only logged-in users get in: the session cookie is checked before the upgrade (401 otherwise, blocked users too).
- `Origin` is mandatory and must be the site (the rule of the core CSRF check: `SITE_URL`, outside production also the request Host). No `Origin`, `null` or a foreign one: 403. A `Referer` is not accepted instead.
- Frame parser with masking, fragmentation (pings may come between fragments), control frame rules, UTF-8 validation of text, a per-message size limit (checked from the frame header, before the payload is read), proper close codes (1000, 1001, 1002, 1007, 1008, 1009).
- Liveness: a ping every 30 s; a connection that did not answer the previous ping (no pong and no other frame) is dropped at the next tick. The http `requestTimeout` does not apply after the upgrade.
- Backpressure: writes honor `socket.write` / `drain`; frames wait in a bounded queue behind a slow reader, and the connection is dropped when the queue passes its limit.
- Every 60 s the session of each connection is checked again: logout, expiry or blocking closes it with 1008.
- Graceful shutdown: all sockets get a close frame with 1001, then are dropped after at most 2 s.

## API for other modules

Modules cannot assign to the shared `app`, so the interface is published on the shared object `app.modules.api`:

```js
// modules/chat/module.json: "requires": { "ws": ">=0.1.0 <1.0.0" }  (so ws is loaded first)
export default async function register(app) {
  const ws = app.modules.api.ws;
  ws.on('message', (conn, data, binary) => {
    if (!binary) ws.broadcast({ from: conn.user.login, text: data });
  });
}
```

Declare `requires` on `ws` in your manifest: modules load in dependency order, so `app.modules.api.ws` exists when your `register` runs. A module without the dependency should read `app.modules.api?.ws` at call time, not at load time.

| Call | What |
|---|---|
| `ws.on(event, fn)` | events: `connection` `(conn)`, `message` `(conn, data, binary)` (a string for text, a Buffer for binary), `close` `(conn, code, reason)` (code 1006 if the peer just vanished). Returns an unsubscribe function. A handler that throws (or rejects) is logged and does not affect the connection or other handlers |
| `ws.off(event, fn)` | unsubscribe |
| `ws.send(userId, data)` | to all connections of the user; returns how many received it |
| `ws.broadcast(data, filter?)` | to everyone, or to connections for which `filter(conn)` is true; returns the count |
| `ws.disconnect(userId, code = 1008, reason = '')` | closes all connections of the user |
| `ws.connections(userId?)`, `ws.isOnline(userId)`, `ws.count` | inspection |

`data` is sent as a text frame if it is a string, a binary frame if it is a `Buffer` or `Uint8Array`, and as JSON text for anything else. A connection `conn` has `id`, `user` (`{id, login, role}` as of the handshake), `ip`, `send(data)`, `close(code, reason)`, `ping()`, `terminate()`.

## Settings (table `settings`)

| Key | Default | Meaning |
|---|---|---|
| `ws.max_message` | 1048576 | largest message (all fragments together), bytes; 125 to 16 MiB. Read at each handshake |
| `ws.max_connections` | 5 | connections per user (1 to 100); more get 429. Read at each handshake |
| `ws.max_queue` | 4194304 | bytes that may wait behind a slow reader (64 KiB to 64 MiB). Read at each handshake |
| `ws.max_per_ip` | 20 | concurrent sockets per client address (1 to 100000); more get 429. Read at each handshake |
| `ws.handshakes_per_minute` | 30 | handshake attempts per client address in a fixed 60 s window (1 to 1000000); more get 429 with `Retry-After: 60`. Counted before authentication |
| `ws.ping_interval` | 30000 | ms between pings; re-read at every ping tick (a change applies from the next round) |
| `ws.revalidate_interval` | 60000 | ms between session re-checks, `0` = never; read once at startup |

Invalid values fall back to the default. The client address is the core's `app.clientIp(req)`, so `TRUST_PROXY` is honored exactly as elsewhere. Counters are dropped when the last socket of an address closes and expired windows are pruned. There is also a fixed ceiling of 10000 connections in all.

## Notes and limits

- Browser client: `new WebSocket(`${location.origin.replace(/^http/, 'ws')}/ws`)`. Behind a proxy it must pass `Upgrade` and `Connection` headers (nginx: `proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";`) and keep the `Origin` and `Cookie` headers.
- Everything is in one process: `ws.send` reaches only the connections of this server.
- Memory per connection is the declared size of the frame being received (up to `ws.max_message`); lower the limit if many clients may stall mid-frame.
- Messages are not authorised individually: handlers must check `conn.user` themselves.

## Tests

`node --disable-warning=ExperimentalWarning --test modules/ws/test/` from the project root. `frame.test.js` is pure byte-level tests of the parser; the others build a real app (temp root, real core) and talk to it through a hand-written raw-socket client (`test/client.js`).
