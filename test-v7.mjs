// Local test harness for zptb-api v7 (warehouse.outbound permission:
// stock-out records — warehouse_sessions rows with source 'stockout' —
// need warehouse.outbound on push, new or existing; every other session
// keeps the old new -> add / existing -> edit rule. Staff default for
// outbound is true, so accounts created before this key existed (their
// stored permissions JSON has no outbound field) keep being able to
// stock out; an admin can turn it off per user in the hub).
// Runs the real Worker code (src/index.js) against a real in-memory
// SQLite database (node:sqlite) standing in for D1, plus a stub R2.
// No network, no Cloudflare credentials, no test data on the live DB.
// Usage: node test-v7.mjs   (exit 0 = all pass)

import { DatabaseSync } from 'node:sqlite';
import { pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const DIR = dirname(fileURLToPath(import.meta.url));
const worker = (await import(join(DIR, 'src', 'index.js'))).default;

// ---------- tiny D1 shim over node:sqlite ----------
function makeDb(sqlite) {
  function wrapStmt(sql) {
    return {
      _sql: sql,
      _params: [],
      bind(...params) {
        this._params = params;
        return this;
      },
      async run() {
        const info = sqlite.prepare(this._sql).run(...this._params);
        return { meta: { changes: info.changes, last_row_id: info.lastInsertRowid ?? null } };
      },
      async first() {
        const row = sqlite.prepare(this._sql).get(...this._params);
        return row === undefined ? null : row;
      },
      async all() {
        return { results: sqlite.prepare(this._sql).all(...this._params) };
      },
    };
  }
  return {
    prepare: (sql) => wrapStmt(sql),
    async batch(stmts) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
}

// ---------- setup: fresh DB, schema + v5/v6 migrations, seed users ----------
const sqlite = new DatabaseSync(':memory:');
function splitSql(text) {
  // Strip -- comments to end of line first: some comments contain ';'
  // (e.g. the duty column comment in schema.sql), which would break a
  // naive split. No string literal in these files contains '--'.
  const noComments = text
    .split('\n')
    .map((l) => {
      const i = l.indexOf('--');
      return i >= 0 ? l.slice(0, i) : l;
    })
    .join('\n');
  return noComments
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
}
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}

// Stored shape from BEFORE v7: no outbound key anywhere. An account
// seeded with this must parse to outbound: true (staff default).
const OLD_STAFF_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: false, inbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
// Same clerk shape but with outbound explicitly turned off by an admin.
const NOOUT_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: false, inbound: false, outbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
// No warehouse access at all.
const NOVIEW_PERMS = JSON.stringify({
  warehouse: { view: false, add: false, edit: false, check: false, inbound: false, outbound: false, export: false, manage: false },
  suit: { view: false, create: false, edit: false, export: false },
  procurement: { view: false, create: false, edit: false, export: false },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});

function seedUser(username, role, password, duty = '', perms = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite
    .prepare(
      'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
    )
    .run(id, username, hash, salt, role, duty, perms ?? (role === 'admin' ? '{}' : OLD_STAFF_PERMS), Date.now());
  return { id, username, password, duty };
}

const TEST_PASSWORD = 'test-password-123';
const cody = seedUser('Cody', 'admin', TEST_PASSWORD);
const wenyuan = seedUser('wenyuan', 'staff', TEST_PASSWORD, '文员'); // old shape, no outbound key
const noout = seedUser('noout', 'staff', TEST_PASSWORD, '文员', NOOUT_PERMS); // outbound: false, edit: true
const noview = seedUser('noview', 'staff', TEST_PASSWORD, '', NOVIEW_PERMS);

const env = {
  DB: makeDb(sqlite),
  PHOTOS: { put: async () => {}, get: async () => null, delete: async () => {} },
};

// ---------- HTTP driver ----------
async function call(path, { method = 'GET', token = null, body = null } = {}) {
  const headers = {};
  if (token) headers['Authorization'] = 'Bearer ' + token;
  if (body !== null) headers['Content-Type'] = 'application/json';
  const req = new Request('https://test.local' + path, {
    method,
    headers,
    body: body === null ? undefined : JSON.stringify(body),
  });
  const res = await worker.fetch(req, env);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data };
}

async function login(user) {
  const r = await call('/api/auth/login', {
    method: 'POST',
    body: { username: user.username, password: user.password },
  });
  if (r.status !== 200 || !r.data.token) throw new Error(`login failed for ${user.username}: ${r.status}`);
  return r.data.token;
}

async function push(token, changes) {
  const r = await call('/api/sync/push', { method: 'POST', token, body: { changes } });
  if (r.status !== 200) throw new Error(`push failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data;
}

async function pullSessions(token) {
  const r = await call('/api/sync/pull?since=0', { token });
  if (r.status !== 200) throw new Error(`pull failed: ${r.status} ${JSON.stringify(r.data)}`);
  const out = {};
  for (const row of r.data.rows || []) {
    if (row.table === 'warehouse_sessions' && !row.deleted) out[row.id] = row.data;
  }
  return out;
}

// ---------- assertions ----------
let passed = 0;
let failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) {
    passed++;
    console.log(`  PASS ${name}`);
  } else {
    failed++;
    failures.push(name);
    console.log(`  FAIL ${name} ${extra}`);
  }
}

// A stock-out record exactly as the warehouse site records one:
// a history entry with source 'stockout'.
function stockoutSession(id, code, qty) {
  return {
    table: 'warehouse_sessions',
    id,
    data: {
      date: '2026-12-04',
      time: '10:00',
      at: Date.now(),
      manager: 'wenyuan',
      source: 'stockout',
      fileName: '',
      remark: '出库测试',
      items: [{ code, color: '白色', size: 'M', value: qty, unit: '件', name: 'T恤', ownership: 'own', confirmed: true, photos: [] }],
    },
  };
}
function countSession(id, code, qty) {
  return {
    table: 'warehouse_sessions',
    id,
    data: {
      date: '2026-12-04',
      items: [{ code, color: '白色', size: 'M', value: qty, unit: '件', name: 'T恤', ownership: 'own' }],
    },
  };
}

// ---------- run ----------
const tCody = await login(cody);
const tWenyuan = await login(wenyuan);
const tNoout = await login(noout);
const tNoview = await login(noview);

// Seed one count session so there is stock to take out.
const S1 = randomUUID();
await push(tWenyuan, [countSession(S1, 'FG-TS-001', 100)]);

console.log('== (a) old stored shape parses outbound: true (no lock-out) ==');
let r = await call('/api/auth/me', { token: tWenyuan });
check(
  'wenyuan (stored JSON without outbound) parses warehouse.outbound true',
  r.status === 200 && r.data.user && r.data.user.permissions.warehouse.outbound === true,
  JSON.stringify(r.data),
);
r = await call('/api/auth/me', { token: tNoout });
check(
  'noout (stored outbound false) parses warehouse.outbound false',
  r.status === 200 && r.data.user && r.data.user.permissions.warehouse.outbound === false,
  JSON.stringify(r.data),
);
r = await call('/api/auth/me', { token: tCody });
check(
  'admin parses warehouse.outbound true',
  r.status === 200 && r.data.user && r.data.user.permissions.warehouse.outbound === true,
  JSON.stringify(r.data),
);

console.log('== (b) stock-out push needs warehouse.outbound ==');
const OUT1 = randomUUID();
r = await call('/api/sync/push', { method: 'POST', token: tWenyuan, body: { changes: [stockoutSession(OUT1, 'FG-TS-001', 30)] } });
check('old-shape clerk pushes stock-out 200', r.status === 200 && r.data.ok === true, JSON.stringify(r.data));
let sessions = await pullSessions(tCody);
check(
  'stock-out session stored with source stockout',
  sessions[OUT1] && sessions[OUT1].source === 'stockout',
  JSON.stringify(sessions[OUT1]),
);
const OUT2 = randomUUID();
r = await call('/api/sync/push', { method: 'POST', token: tNoout, body: { changes: [stockoutSession(OUT2, 'FG-TS-001', 5)] } });
check(
  'outbound:false clerk pushing stock-out gets 403 naming warehouse.outbound',
  r.status === 403 && r.data.error === 'forbidden' && JSON.stringify(r.data).includes('warehouse.outbound'),
  JSON.stringify(r.data),
);
sessions = await pullSessions(tCody);
check('rejected stock-out was not stored', !sessions[OUT2], JSON.stringify(Object.keys(sessions)));

console.log('== (c) outbound:false does not block other session pushes ==');
const S2 = randomUUID();
r = await call('/api/sync/push', { method: 'POST', token: tNoout, body: { changes: [countSession(S2, 'FG-TS-002', 20)] } });
check('outbound:false clerk pushes a new count session 200 (add path)', r.status === 200, JSON.stringify(r.data));
r = await call('/api/sync/push', {
  method: 'POST',
  token: tNoout,
  body: { changes: [countSession(S1, 'FG-TS-001', 90)] },
});
check('outbound:false clerk edits an existing count session 200 (edit path)', r.status === 200, JSON.stringify(r.data));

console.log('== (d) stock-out is outbound-gated even for existing rows and string data ==');
r = await call('/api/sync/push', {
  method: 'POST',
  token: tNoout,
  body: { changes: [{ table: 'warehouse_sessions', id: OUT1, data: JSON.stringify({ ...stockoutSession(OUT1, 'FG-TS-001', 30).data, remark: '改备注' }) }] },
});
check('outbound:false clerk editing an existing stock-out gets 403', r.status === 403, JSON.stringify(r.data));
const OUT3 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tNoout,
  body: { changes: [{ table: 'warehouse_sessions', id: OUT3, data: JSON.stringify(stockoutSession(OUT3, 'FG-TS-001', 1).data) }] },
});
check('stock-out pushed as a JSON string is still 403 for outbound:false', r.status === 403, JSON.stringify(r.data));
const OUT4 = randomUUID();
r = await call('/api/sync/push', { method: 'POST', token: tNoview, body: { changes: [stockoutSession(OUT4, 'FG-TS-001', 1)] } });
check('no-warehouse user pushing stock-out gets 403', r.status === 403, JSON.stringify(r.data));

console.log('== (e) admin can stock out; PATCH round-trip through the hub shape ==');
const OUT5 = randomUUID();
r = await call('/api/sync/push', { method: 'POST', token: tCody, body: { changes: [stockoutSession(OUT5, 'FG-TS-001', 2)] } });
check('admin pushes stock-out 200', r.status === 200, JSON.stringify(r.data));
// Admin turns outbound on for noout via the same PATCH the hub uses.
const permsOn = JSON.parse(NOOUT_PERMS);
permsOn.warehouse.outbound = true;
r = await call(`/api/admin/users/${noout.id}`, { method: 'PATCH', token: tCody, body: { permissions: permsOn } });
check('admin PATCH outbound:true 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/auth/me', { token: tNoout });
check(
  'noout parses outbound:true after PATCH',
  r.status === 200 && r.data.user && r.data.user.permissions.warehouse.outbound === true,
  JSON.stringify(r.data),
);
const OUT6 = randomUUID();
r = await call('/api/sync/push', { method: 'POST', token: tNoout, body: { changes: [stockoutSession(OUT6, 'FG-TS-001', 1)] } });
check('noout pushes stock-out 200 after outbound turned on', r.status === 200, JSON.stringify(r.data));
// And turning it off again blocks the push.
const permsOff = JSON.parse(NOOUT_PERMS);
r = await call(`/api/admin/users/${noout.id}`, { method: 'PATCH', token: tCody, body: { permissions: permsOff } });
check('admin PATCH outbound:false 200', r.status === 200, JSON.stringify(r.data));
const OUT7 = randomUUID();
r = await call('/api/sync/push', { method: 'POST', token: tNoout, body: { changes: [stockoutSession(OUT7, 'FG-TS-001', 1)] } });
check('noout pushing stock-out 403 again after outbound turned off', r.status === 403, JSON.stringify(r.data));

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('failures:', failures.join(', '));
  process.exit(1);
}
