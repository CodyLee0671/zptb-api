// Local test harness for zptb-api v31 (notification separation): hub (workbench) and learning
// are separate systems — push subscriptions are site-tagged,
// workbench alerts only push to hub subscriptions, learning
// alerts only to learn subscriptions, legacy untagged rows get
// no push, and the bell list/unread/mark-all scope by site.
// Runs the real Worker against in-memory SQLite + stub R2 and a
// mocked push service (global fetch capture).
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v31.mjs   (exit 0 = all pass)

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

// clerkB has one hub subscription, one learn subscription and one
// legacy untagged subscription (pre-v31 row, site NULL).
const subHub = await makeSubscription('https://push.example/sub-hub');
const subLearn = await makeSubscription('https://push.example/sub-learn');
const subLegacy = await makeSubscription('https://push.example/sub-legacy');
let r = await call('/api/push/subscribe', { method: 'POST', token: tB, body: { subscription: subHub.json, site: 'hub' } });
check('subscribe hub tagged', r.status === 200 && r.data.site === 'hub', JSON.stringify(r.data));
r = await call('/api/push/subscribe', { method: 'POST', token: tB, body: { subscription: subLearn.json, site: 'learn' } });
check('subscribe learn tagged', r.status === 200 && r.data.site === 'learn', JSON.stringify(r.data));
r = await call('/api/push/subscribe', { method: 'POST', token: tB, body: { subscription: subLegacy.json } });
check('subscribe without site stores null', r.status === 200 && r.data.site === null, JSON.stringify(r.data));
check('site column persisted',
  sqlite.prepare('SELECT site FROM push_subscriptions WHERE endpoint=?').get(subLearn.json.endpoint).site === 'learn');

console.log('== push test routes by site ==');
pushCalls.length = 0;
r = await call('/api/push/test', { method: 'POST', token: tB, body: { site: 'hub' } });
check('hub test sent 1 (hub sub only)', r.data.sent === 1 && pushCalls.length === 1 && pushCalls[0].url === subHub.json.endpoint, JSON.stringify(r.data));
pushCalls.length = 0;
r = await call('/api/push/test', { method: 'POST', token: tB, body: { site: 'learn' } });
check('learn test sent 1 (learn sub only)', r.data.sent === 1 && pushCalls.length === 1 && pushCalls[0].url === subLearn.json.endpoint, JSON.stringify(r.data));
pushCalls.length = 0;
r = await call('/api/push/test', { method: 'POST', token: tB, body: {} });
check('test without site defaults hub, legacy gets nothing', r.data.sent === 1 && pushCalls[0].url === subHub.json.endpoint);

console.log('== notification push routes by system ==');
// Seed one hub notification and one learn notification directly,
// then trigger real ones through notify paths: delete request
// (hub, to admins) is covered in v23; here use push test routing
// plus bell scoping on seeded rows, and a learn deadline alert
// via assignment + deadline check if reachable. Simplest real
// trigger: admin subscribes hub+learn, clerk files delete
// request -> only admin hub sub pops.
const subAdminHub = await makeSubscription('https://push.example/sub-admin-hub');
const subAdminLearn = await makeSubscription('https://push.example/sub-admin-learn');
await call('/api/push/subscribe', { method: 'POST', token: tCody, body: { subscription: subAdminHub.json, site: 'hub' } });
await call('/api/push/subscribe', { method: 'POST', token: tCody, body: { subscription: subAdminLearn.json, site: 'learn' } });
sqlite.prepare('INSERT INTO suit_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run('order-v31', JSON.stringify({ customer: 'V31' }), Date.now(), clerkB.id);
pushCalls.length = 0;
r = await call('/api/delete-requests', { method: 'POST', token: tB, body: { table: 'suit_orders', row_id: 'order-v31', reason: 'v31' } });
check('delete request ok', r.status === 200 || r.status === 201, `${r.status} ${JSON.stringify(r.data)}`);
check('hub alert pushed only to hub subscription',
  pushCalls.length === 1 && pushCalls[0].url === subAdminHub.json.endpoint,
  pushCalls.map((c) => c.url).join(','));

console.log('== bell scoping ==');
const now = Date.now();
const ins = sqlite.prepare('INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)');
ins.run('n-hub-1', clerkB.id, 'low_stock', 'hub1', '', 'warehouse', now);
ins.run('n-hub-2', clerkB.id, 'delete_decision', 'hub2', '', 'warehouse', now + 1);
ins.run('n-learn-1', clerkB.id, 'learn_deadline', 'learn1', '', 'learn', now + 2);
r = await call('/api/notifications?site=hub', { token: tB });
check('hub bell only hub notifications',
  r.data.notifications.every((n) => n.type !== 'learn_deadline') && r.data.notifications.length === 2 && r.data.unread_count === 2,
  JSON.stringify(r.data));
r = await call('/api/notifications?site=learn', { token: tB });
check('learn bell only learn notifications',
  r.data.notifications.length === 1 && r.data.notifications[0].type === 'learn_deadline' && r.data.unread_count === 1,
  JSON.stringify(r.data));
r = await call('/api/notifications', { token: tB });
check('no site = all (old clients)', r.data.notifications.length === 3 && r.data.unread_count === 3);
r = await call('/api/notifications/read', { method: 'POST', token: tB, body: { all: true, site: 'learn' } });
check('mark-all learn clears only learn', r.data.read === 1, JSON.stringify(r.data));
r = await call('/api/notifications?site=hub', { token: tB });
check('hub unread untouched by learn mark-all', r.data.unread_count === 2);
r = await call('/api/notifications/read', { method: 'POST', token: tB, body: { all: true, site: 'hub' } });
check('mark-all hub clears hub', r.data.read === 2, JSON.stringify(r.data));
r = await call('/api/notifications?site=learn', { token: tB });
check('learn bell empty unread after both', r.data.unread_count === 0);

console.log('== learn deadline push routes to learn subs only ==');
sqlite.prepare('INSERT INTO learn_assignments (user_id, course_id, deadline, assigned_by, created_at) VALUES (?, ?, ?, ?, ?)')
  .run(clerkB.id, 'overview', Date.now() + 24 * 3600 * 1000, cody.id, Date.now());
pushCalls.length = 0;
r = await call('/api/learn/courses', { token: tCody });
check('learn courses ok', r.status === 200, `${r.status}`);
const urls = pushCalls.map((c) => c.url).sort();
check('learn alert pushed only to learn subscriptions (learner + admin)',
  JSON.stringify(urls) === JSON.stringify([subAdminLearn.json.endpoint, subLearn.json.endpoint].sort()),
  urls.join(','));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
