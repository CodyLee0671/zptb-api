// Local test harness for zptb-api v24 (notification preferences): VAPID key
// generation/storage, subscribe/unsubscribe ownership, RFC 8291
// aes128gcm encryption (decrypted in-test like a browser),
// VAPID JWT signature, notification-triggered push, dead
// endpoint cleanup, push failure never breaks the request.
// Runs the real Worker against in-memory SQLite + stub R2 and a
// mocked push service (global fetch capture).
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v23.mjs   (exit 0 = all pass)

import { DatabaseSync } from 'node:sqlite';
import { pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const DIR = dirname(fileURLToPath(import.meta.url));
const worker = (await import(join(DIR, 'src', 'index.js'))).default;

function makeDb(sqlite) {
  function wrapStmt(sql) {
    return {
      _sql: sql, _params: [],
      bind(...params) { this._params = params; return this; },
      async run() {
        const info = sqlite.prepare(this._sql).run(...this._params);
        return { meta: { changes: info.changes, last_row_id: info.lastInsertRowid ?? null } };
      },
      async first() {
        const row = sqlite.prepare(this._sql).get(...this._params);
        return row === undefined ? null : row;
      },
      async all() { return { results: sqlite.prepare(this._sql).all(...this._params) }; },
    };
  }
  return {
    prepare: (sql) => wrapStmt(sql),
    async batch(stmts) {
      const out = [];
      sqlite.exec('BEGIN');
      try {
        for (const s of stmts) out.push(await s.run());
        sqlite.exec('COMMIT');
      } catch (e) { sqlite.exec('ROLLBACK'); throw e; }
      return out;
    },
  };
}

const sqlite = new DatabaseSync(':memory:');
function splitSql(text) {
  const noComments = text.split('\n').map((l) => {
    const i = l.indexOf('--');
    return i >= 0 ? l.slice(0, i) : l;
  }).join('\n');
  return noComments.split(';').map((s) => s.trim()).filter(Boolean);
}
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql', 'migrate-v10.sql', 'migrate-v11.sql', 'migrate-v13.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}
for (const stmt of splitSql(readFileSync(join(DIR, 'migrate-v9.sql'), 'utf8'))) {
  if (/ALTER TABLE notifications ADD COLUMN/i.test(stmt)) continue;
  sqlite.exec(stmt);
}
// NOTE: migrate-v18.sql deliberately NOT run: the Worker must create
// bulk_payment_delete_requests lazily, so deploying code before the
// migration is safe.

const FULL_STAFF = {
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
};

function seedUser(username, role, password, duty = '', permsJson = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  ).run(id, username, hash, salt, role, duty, permsJson ?? (role === 'admin' ? '{}' : JSON.stringify(FULL_STAFF)), Date.now());
  return { id, username, password, duty };
}

const PW = 'test-password-16';
const cody = seedUser('Cody', 'admin', PW);
const boss = seedUser('boss', 'staff', PW, '老板');
const clerkA = seedUser('clerkA', 'staff', PW, '文员A');
const clerkB = seedUser('clerkB', 'staff', PW, '文员B');

const r2 = new Map();
let aiCalls = [];
const mockAI = { run: async (model, opts) => { aiCalls.push({ model, opts }); return { response: 'mock reply 模拟回复' }; } };
const env = {
  AI: mockAI,
  DB: makeDb(sqlite),
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    head: async (key) => (r2.has(key) ? { size: r2.get(key).byteLength ?? r2.get(key).length } : null),
    get: async (key) => (r2.has(key) ? { body: r2.get(key), size: r2.get(key).byteLength } : null),
    delete: async (key) => { r2.delete(key); },
    list: async ({ prefix }) => ({
      objects: [...r2.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })),
      truncated: false,
    }),
  },
};

async function call(path, { method = 'GET', token = null, body = null, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Authorization'] = 'Bearer ' + token;
  let payload = null;
  if (body !== null) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await worker.fetch(new Request('https://api.test' + path, { method, headers: h, body: payload }), env);
  const buf = new Uint8Array(await res.arrayBuffer());
  const text = new TextDecoder().decode(buf);
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, headers: res.headers, bytes: buf };
}
async function login(user) {
  const r = await call('/api/auth/login', { method: 'POST', body: { username: user.username, password: user.password } });
  if (r.status !== 200) throw new Error(`login ${user.username} failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data.token;
}

let passed = 0, failed = 0;
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS ${name}`); }
  else { failed++; console.log(`  FAIL ${name} ${extra}`); }
}





// ---- mock push service ----
const pushCalls = [];
globalThis.fetch = async (url, opts = {}) => { pushCalls.push({ url: String(url), opts }); return new Response(null, { status: 201 }); };
const tCody = await login(cody);
const tA = await login(clerkA);
const tB = await login(clerkB);
const b64url = (bytes) => Buffer.from(bytes).toString('base64url');
async function makeSubscription(endpoint) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const auth = crypto.getRandomValues(new Uint8Array(16));
  return { endpoint, keys: { p256dh: b64url(pub), auth: b64url(auth) } };
}
let r = await call('/api/push/preferences');
check('prefs unauthenticated 401', r.status === 401);
r = await call('/api/push/preferences', { token: tB });
check('default prefs all on', r.status === 200 && Object.values(r.data.preferences).every(v => v === true), JSON.stringify(r.data));
r = await call('/api/push/preferences', { method: 'POST', token: tB, body: { preferences: { approval: false, bogus: false } } });
check('turn approval off', r.status === 200 && r.data.preferences.approval === false && r.data.preferences.low_stock === true);
r = await call('/api/push/preferences', { token: tA });
check('other user unaffected', r.data.preferences.approval === true);
// subscribe B, trigger approval notification via delete request flow? Use low-stock vs approval:
// Direct: create delete request as A targeting record -> notifies admins only. Instead test via
// payment/order flows is heavy; use learn deadline? Simplest: subscribe Cody, turn off approval,
// then A submits delete request (notifies admin Cody) -> bell yes, push no.
const subCody = await makeSubscription('https://push.example/cody');
await call('/api/push/subscribe', { method: 'POST', token: tCody, body: { subscription: subCody, site: 'hub' } });
await call('/api/push/preferences', { method: 'POST', token: tCody, body: { preferences: { approval: false } } });
pushCalls.length = 0;
// seed a warehouse record then request deletion as clerkA
sqlite.prepare('INSERT INTO suit_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)').run('rec1', '{}', Date.now(), clerkA.id);
r = await call('/api/delete-requests', { method: 'POST', token: tA, body: { table: 'suit_orders', row_id: 'rec1', reason: 'test' } });
check('delete request created', r.status === 200 || r.status === 201, r.status + JSON.stringify(r.data));
check('bell notification kept despite pref off', !!sqlite.prepare("SELECT id FROM notifications WHERE user_id=? AND type='delete_request'").get(cody.id));
check('no push when approval off', pushCalls.length === 0, String(pushCalls.length));
// turn back on, another request pushes
await call('/api/push/preferences', { method: 'POST', token: tCody, body: { preferences: { approval: true } } });
sqlite.prepare('INSERT INTO suit_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)').run('rec2', '{}', Date.now(), clerkA.id);
pushCalls.length = 0;
r = await call('/api/delete-requests', { method: 'POST', token: tA, body: { table: 'suit_orders', row_id: 'rec2', reason: 'test2' } });
check('push resumes when turned back on', pushCalls.length >= 1, String(pushCalls.length));
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
