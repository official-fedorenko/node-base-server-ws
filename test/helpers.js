// Builds a real app from the template core (temp root, copied modules, linked core) with the ws module loaded.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync, rmdirSync, cpSync, readFileSync, existsSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from '../../../config.js';
import { createLogger } from '../../../core/log.js';
import { createApp } from '../../../core/app.js';
import { openDatabases } from '../../../core/db/index.js';
import { loadModules } from '../../../core/modules.js';
import { main } from '../../../core/setup/index.js';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const MODULE = join(REPO, 'modules', 'ws');
export const ORIGIN = 'http://localhost:1'; // SITE_URL of the test app

/** settings: rows for the settings table, written before the modules load (the ping timer reads them once). */
export async function startApp({ settings = {}, otherModules = [] } = {}) {
  const cap = { write: () => true };
  const root = mkdtempSync(join(tmpdir(), 'nbs-ws-'));
  for (const d of ['views', 'public', 'i18n', 'themes']) cpSync(join(REPO, d), join(root, d), { recursive: true });
  for (const m of ['auth', 'admin']) cpSync(join(REPO, 'modules', m), join(root, 'modules', m), { recursive: true });
  cpSync(MODULE, join(root, 'modules', 'ws'), { recursive: true, filter: (src) => !/[\\/]test([\\/]|$)/.test(src) });
  for (const m of otherModules) cpSync(m.from, join(root, 'modules', m.name), { recursive: true });
  cpSync(join(REPO, 'package.json'), join(root, 'package.json'));
  symlinkSync(join(REPO, 'core'), join(root, 'core'), 'junction');
  const env = { PORT: '0', SITE_URL: ORIGIN, LANGS: 'en,ru', DEFAULT_LANG: 'en', ADMIN_PASSWORD: 'admin-pass-1' };
  assert.equal(await main(['--yes'], { root, env, stdin: { isTTY: false }, stdout: cap }), 0);
  const config = loadConfig({ root, env: { ...env, TRUST_PROXY: '1' } });
  const log = createLogger({ console: Boolean(process.env.TEST_LOG) });
  const db = await openDatabases(config, log);
  for (const [key, value] of Object.entries({ 'ws.handshakes_per_minute': 100_000, ...settings })) await setSetting(db, key, value);
  const app = createApp({ config, log, db, passwordOptions: { log2N: 10 }, loginLimitOptions: { ipMax: 1000, loginFree: 1000 } });
  const modules = await loadModules(app, { dir: config.dirs.modules, coreVersion: JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version });
  assert.ok(modules.loaded.includes('ws'), `ws not loaded: ${JSON.stringify(modules.skipped)}`);
  await app.initI18n();
  const port = (await app.listen(0, '127.0.0.1')).port;
  for (const [login, role] of [['alice', 'user'], ['bob', 'user'], ['carol', 'user']]) {
    await db.sqlite.run('INSERT INTO users (login, password_hash, role, created_at) VALUES (?, ?, ?, ?)', [login, await app.hashPassword('long-enough-1'), role, Date.now()]);
  }

  const request = (path, { method = 'GET', headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const req = http.request({ port, host: '127.0.0.1', path, method, headers: { 'Sec-Fetch-Site': 'same-origin', ...headers } }, (res) => {
      const parts = [];
      res.on('data', (c) => parts.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(parts).toString('utf8') }));
    });
    req.on('error', reject);
    req.end(body);
  });
  const login = async (name, pass = name === 'admin' ? 'admin-pass-1' : 'long-enough-1') => {
    const body = new URLSearchParams({ login: name, password: pass }).toString();
    const r = await request('/login', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(body) }, body });
    const cookie = (r.headers['set-cookie'] ?? []).find((c) => c.startsWith('sid='))?.split(';')[0];
    assert.ok(cookie, `login ${name}`);
    return cookie;
  };
  const userId = async (name) => (await db.sqlite.get('SELECT id FROM users WHERE login = ?', [name])).id;
  const stop = async () => {
    await app.close({ grace: 100 });
    rmdirSync(join(root, 'core')); // removes only the link, never the real core
    rmSync(root, { recursive: true, force: true });
    assert.ok(existsSync(join(REPO, 'core', 'app.js')), 'the real core is untouched');
  };
  return { app, db, port, root, request, login, userId, stop, ws: app.modules.api.ws };
}

export const setSetting = (db, key, value) => db.sqlite.run(
  'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
  [key, String(value), Date.now()],
);

/** Polls until fn() is truthy. */
export async function until(fn, ms = 3000, what = 'condition') {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timeout waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}
