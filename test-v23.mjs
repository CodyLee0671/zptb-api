// Local test harness for zptb-api v23 (Web Push): VAPID key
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




// ---- mock push service: capture every outbound push fetch ----
const pushCalls = [];
let pushStatusByEndpoint = new Map();
let pushThrows = false;
globalThis.fetch = async (url, opts = {}) => {
  pushCalls.push({ url: String(url), opts });
  if (pushThrows) throw new Error('network down');
  const status = pushStatusByEndpoint.get(String(url)) ?? 201;
  return new Response(null, { status });
};

const tCody = await login(cody);
const tA = await login(clerkA);
const tB = await login(clerkB);

const b64url = (bytes) => Buffer.from(bytes).toString('base64url');
const fromB64url = (s) => new Uint8Array(Buffer.from(s, 'base64url'));

// A browser-like subscription: ECDH P-256 key pair + 16-byte auth.
async function makeSubscription(endpoint) {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const auth = crypto.getRandomValues(new Uint8Array(16));
  return {
    pair, auth,
    json: { endpoint, keys: { p256dh: b64url(pub), auth: b64url(auth) } },
  };
}
// RFC 8291 decryption, mirroring what a browser does.
async function decryptPush(body, sub) {
  const salt = body.slice(0, 16);
  const idlen = body[20];
  const asPublic = body.slice(21, 21 + idlen);
  const ciphertext = body.slice(21 + idlen);
  const uaPublic = fromB64url(sub.json.keys.p256dh);
  const asKey = await crypto.subtle.importKey(
    'raw', asPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: asKey }, sub.pair.privateKey, 256));
  const hmac = async (k, d) => {
    const key = await crypto.subtle.importKey('raw', k, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', key, d));
  };
  const cat = (...ps) => { const o = new Uint8Array(ps.reduce((n, p) => n + p.length, 0)); let f = 0; for (const p of ps) { o.set(p, f); f += p.length; } return o; };
  const enc = new TextEncoder();
  const prk = await hmac(sub.auth, secret);
  const ikm = await hmac(prk, cat(enc.encode('WebPush: info\0'), uaPublic, asPublic, new Uint8Array([1])));
  const prk2 = await hmac(salt, ikm);
  const cek = (await hmac(prk2, cat(enc.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk2, cat(enc.encode('Content-Encoding: nonce\0'), new Uint8Array([1])))).slice(0, 12);
  const aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['decrypt']);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce }, aesKey, ciphertext));
  if (plain[plain.length - 1] !== 2) throw new Error('bad delimiter');
  return JSON.parse(new TextDecoder().decode(plain.slice(0, -1)));
}

console.log('== 1. vapid key ==');
let r = await call('/api/push/vapid-public-key');
check('vapid key unauthenticated 401', r.status === 401);
r = await call('/api/push/vapid-public-key', { token: tB });
check('vapid key 200', r.status === 200, JSON.stringify(r.data));
const vapidPublic = r.data.public_key;
check('vapid public key is 65-byte uncompressed point',
  fromB64url(vapidPublic).length === 65 && fromB64url(vapidPublic)[0] === 4);
check('vapid response carries no private material',
  !JSON.stringify(r.data).includes('private') && !('d' in r.data));
const rAgain = await call('/api/push/vapid-public-key', { token: tA });
check('vapid key stable across calls', rAgain.data.public_key === vapidPublic);
check('vapid keys stored in settings',
  !!sqlite.prepare("SELECT value FROM settings WHERE key = 'vapid_keys'").get());
r = await call('/api/admin/backup', { token: tCody });
check('backup export excludes vapid private key',
  r.status === 200 && !(r.data.tables.settings || []).some((s) => s.key === 'vapid_keys') &&
  !JSON.stringify(r.data).includes('private_jwk'));

console.log('== 2. subscribe / unsubscribe ==');
r = await call('/api/push/subscribe', { method: 'POST', body: { subscription: {} } });
check('subscribe unauthenticated 401', r.status === 401);
const subB = await makeSubscription('https://push.example/sub-b');
r = await call('/api/push/subscribe', { method: 'POST', token: tB,
  body: { subscription: { endpoint: 'http://push.example/x', keys: subB.json.keys } } });
check('subscribe non-https endpoint 400', r.status === 400);
r = await call('/api/push/subscribe', { method: 'POST', token: tB,
  body: { subscription: { endpoint: 'https://push.example/x', keys: { p256dh: 'AA', auth: 'AA' } } } });
check('subscribe bad keys 400', r.status === 400);
r = await call('/api/push/subscribe', { method: 'POST', token: tB, body: { subscription: subB.json, site: 'hub' } });
check('subscribe ok', r.status === 200 && r.data.subscribed === true, JSON.stringify(r.data));
let row = sqlite.prepare('SELECT * FROM push_subscriptions WHERE endpoint = ?').get(subB.json.endpoint);
check('subscription row owned by clerkB', row && row.user_id === clerkB.id);
r = await call('/api/push/subscribe', { method: 'POST', token: tA, body: { subscription: subB.json, site: 'hub' } });
row = sqlite.prepare('SELECT * FROM push_subscriptions WHERE endpoint = ?').get(subB.json.endpoint);
check('same endpoint re-subscribed moves to clerkA', r.status === 200 && row.user_id === clerkA.id);
check('still one row for the endpoint',
  sqlite.prepare('SELECT COUNT(*) AS n FROM push_subscriptions WHERE endpoint = ?').get(subB.json.endpoint).n === 1);
r = await call('/api/push/unsubscribe', { method: 'POST', token: tB, body: { endpoint: subB.json.endpoint } });
check('unsubscribe by non-owner removes nothing', r.status === 200 && r.data.removed === 0);
r = await call('/api/push/unsubscribe', { method: 'POST', token: tA, body: { endpoint: subB.json.endpoint } });
check('unsubscribe by owner removes row', r.status === 200 && r.data.removed === 1);
await call('/api/push/subscribe', { method: 'POST', token: tB, body: { subscription: subB.json, site: 'hub' } });

console.log('== 3. sending: headers, vapid jwt, encryption ==');
pushCalls.length = 0;
r = await call('/api/push/test', { method: 'POST', token: tB, body: {} });
check('push test sent 1', r.status === 200 && r.data.sent === 1, JSON.stringify(r.data));
check('one outbound push fetch', pushCalls.length === 1 && pushCalls[0].url === subB.json.endpoint);
const sent = pushCalls[0];
check('content-encoding aes128gcm', sent.opts.headers['Content-Encoding'] === 'aes128gcm');
check('ttl header set', Number(sent.opts.headers.TTL) > 0);
const authz = sent.opts.headers.Authorization || '';
const m = /^vapid t=([^,]+), k=(.+)$/.exec(authz);
check('authorization vapid scheme with public key', !!m && m[2] === vapidPublic, authz);
const [jwtHead, jwtPayload, jwtSig] = m[1].split('.');
const claims = JSON.parse(Buffer.from(jwtPayload, 'base64url').toString());
check('jwt aud is push origin', claims.aud === 'https://push.example');
check('jwt exp in future, within 24h',
  claims.exp > Date.now() / 1000 && claims.exp < Date.now() / 1000 + 24 * 3600);
check('jwt sub present', typeof claims.sub === 'string' && claims.sub.length > 0);
const vapidKey = await crypto.subtle.importKey(
  'raw', fromB64url(vapidPublic), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
const sigOk = await crypto.subtle.verify(
  { name: 'ECDSA', hash: 'SHA-256' }, vapidKey,
  fromB64url(jwtSig), new TextEncoder().encode(`${jwtHead}.${jwtPayload}`));
check('jwt ES256 signature verifies', sigOk);
const payload = await decryptPush(new Uint8Array(sent.opts.body), subB);
check('payload decrypts to ZPTB test notice',
  payload.title === 'ZPTB' && /Test notification/.test(payload.body) && !!payload.url,
  JSON.stringify(payload));

console.log('== 4. notification creation triggers push ==');
const subAdmin = await makeSubscription('https://push.example/sub-admin');
await call('/api/push/subscribe', { method: 'POST', token: tCody, body: { subscription: subAdmin.json, site: 'hub' } });
sqlite.prepare('INSERT INTO suit_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run('suit-push-1', JSON.stringify({ customer_name: 'Push Test' }), Date.now(), clerkB.id);
pushCalls.length = 0;
r = await call('/api/delete-requests', { method: 'POST', token: tB,
  body: { table: 'suit_orders', row_id: 'suit-push-1', reason: 'push test' } });
check('delete request created', r.status === 201, JSON.stringify(r.data));
const adminPush = pushCalls.find((c) => c.url === subAdmin.json.endpoint);
check('admin received push for delete request', !!adminPush);
const adminPayload = await decryptPush(new Uint8Array(adminPush.opts.body), subAdmin);
check('push body carries notification title', /删除/.test(adminPayload.body), adminPayload.body);
check('bell row still created',
  sqlite.prepare("SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND type = 'delete_request'")
    .get(cody.id).n >= 1);

console.log('== 5. dead endpoints and failures ==');
pushStatusByEndpoint.set(subB.json.endpoint, 410);
r = await call('/api/push/test', { method: 'POST', token: tB, body: {} });
check('410 endpoint: sent 0', r.status === 200 && r.data.sent === 0);
check('410 endpoint subscription cleaned up',
  !sqlite.prepare('SELECT id FROM push_subscriptions WHERE endpoint = ?').get(subB.json.endpoint));
await call('/api/push/subscribe', { method: 'POST', token: tB, body: { subscription: subB.json, site: 'hub' } });
pushStatusByEndpoint.set(subB.json.endpoint, 500);
r = await call('/api/push/test', { method: 'POST', token: tB, body: {} });
check('500 endpoint: sent 0 but subscription kept',
  r.data.sent === 0 &&
  !!sqlite.prepare('SELECT id FROM push_subscriptions WHERE endpoint = ?').get(subB.json.endpoint));
pushStatusByEndpoint.delete(subB.json.endpoint);
pushThrows = true;
sqlite.prepare('INSERT INTO suit_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run('suit-push-2', JSON.stringify({ customer_name: 'Push Test 2' }), Date.now(), clerkB.id);
const before = sqlite.prepare(
  "SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND type = 'delete_request'").get(cody.id).n;
r = await call('/api/delete-requests', { method: 'POST', token: tB,
  body: { table: 'suit_orders', row_id: 'suit-push-2', reason: 'push down' } });
check('push network failure does not break request', r.status === 201, JSON.stringify(r.data));
check('bell row created despite push failure',
  sqlite.prepare("SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND type = 'delete_request'")
    .get(cody.id).n === before + 1);
pushThrows = false;

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
