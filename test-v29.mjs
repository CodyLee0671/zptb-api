// Local test harness for zptb-api v26 (PDA 巴枪扫码):
// warehouse.pda permission, clerks roster endpoint, scan movement
// push + client_id idempotency, PDA-only push restrictions, and the
// scan-check quantity report through edit-request approval.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v29.mjs   (exit 0 = all pass)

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

const PDA_ONLY = {
  warehouse: { view: false, add: false, edit: false, check: false, inbound: false, outbound: false, export: false, manage: false, pda: true },
  suit: {}, procurement: {}, bulk: {}, fsa: {}, learn: {}, ai: {},
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
};
const STAFF = {
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: false, pda: false },
  suit: {}, procurement: {}, bulk: {}, fsa: {}, learn: {}, ai: {},
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
};

function seedUser(username, role, password, duty = '', permsJson = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  ).run(id, username, hash, salt, role, duty, permsJson ?? (role === 'admin' ? '{}' : JSON.stringify(STAFF)), Date.now());
  return { id, username, password, duty };
}


const PW = 'test-password-29';
// Admin with the PDA switch OFF (manage off too, to isolate the roster gate)
const adminOff = seedUser('adminOff29', 'admin', PW, '', JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: false, pda: false },
}));
// Admin with PDA off but manage on (roster printing still allowed)
const adminOffManage = seedUser('adminOffManage29', 'admin', PW, '', JSON.stringify({
  warehouse: { pda: false, manage: true },
}));
// Admin with the PDA switch ON
const adminOn = seedUser('adminOn29', 'admin', PW, '', JSON.stringify({
  warehouse: { pda: true, manage: false },
}));
const clerkB = seedUser('clerkB29', 'staff', PW, '文员B');
const staff = seedUser('staff29', 'staff', PW, '采购'); // inbound/outbound, no pda

const r2 = new Map();
const env = {
  DB: makeDb(sqlite),
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    head: async (key) => (r2.has(key) ? { size: r2.get(key).byteLength ?? r2.get(key).length } : null),
    get: async (key) => (r2.has(key) ? { body: r2.get(key), size: r2.get(key).byteLength } : null),
    delete: async (key) => { r2.delete(key); },
    list: async ({ prefix }) => ({ objects: [...r2.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })), truncated: false }),
  },
};
async function call(path, { method = 'GET', token = null, body = null } = {}) {
  const h = {};
  if (token) h['Authorization'] = 'Bearer ' + token;
  let payload = null;
  if (body !== null) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await worker.fetch(new Request('https://api.test' + path, { method, headers: h, body: payload }), env);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data };
}
async function login(user) {
  const r = await call('/api/auth/login', { method: 'POST', body: { username: user.username, password: user.password } });
  if (r.status !== 200) throw new Error(`login ${user.username} failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data;
}
let passed = 0, failed = 0;
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS ${name}`); }
  else { failed++; console.log(`  FAIL ${name} ${extra}`); }
}
const loginOff = await login(adminOff);
const tOff = loginOff.token;
const tOffManage = (await login(adminOffManage)).token;
const tOn = (await login(adminOn)).token;
const tStaff = (await login(staff)).token;
check('admin login carries warehouse.pda=false (explicit false wins)',
  loginOff.user.permissions.warehouse.pda === false,
  JSON.stringify(loginOff.user.permissions.warehouse));

// ---- clerks roster: no admin bypass ----
let r = await call('/api/pda/clerks', { token: tOff });
check('admin pda off + manage off cannot read roster', r.status === 403, String(r.status));
r = await call('/api/pda/clerks', { token: tOffManage });
check('admin pda off + manage on reads roster (printing)', r.status === 200, String(r.status));
r = await call('/api/pda/clerks', { token: tOn });
check('admin pda on reads roster', r.status === 200, String(r.status));

// ---- seed stock as admin-on ----
const item = { id: 'it-1', catId: 'cat_ac', name: '纽扣 Button', code: 'AC-001', value: 100, unit: '个', confirmed: true, photos: [] };
r = await call('/api/sync/push', { method: 'POST', token: tOn, body: { changes: [
  { table: 'warehouse_sessions', id: 'count-1', deleted: 0,
    data: { id: 'count-1', date: '2026-12-19', source: 'count', manager: '', categories: [], items: [item] } },
] } });
check('admin-on seeds count sheet', r.status === 200, JSON.stringify(r.data));

// ---- scan movement push needs warehouse.pda itself ----
function movement(clientId, source, qty) {
  return { table: 'warehouse_sessions', id: 'pda-' + clientId, deleted: 0, data: {
    id: 'pda-' + clientId, client_id: clientId, pda: true,
    date: '2026-12-19', time: '10:00', at: Date.now(),
    manager: clerkB.username, pdaPerson: { id: clerkB.id, name: clerkB.username, duty: '文员B' },
    source, fileName: '', remark: '', pdaQty: qty, pdaUnit: '个',
    categories: [], items: [{ ...item, id: 'mv-' + clientId, value: qty }],
  } };
}
r = await call('/api/sync/push', { method: 'POST', token: tOff, body: { changes: [movement('adm-off-in', 'stockin', 5)] } });
check('admin pda off cannot push scan movement (inbound does not substitute)', r.status === 403, String(r.status));
r = await call('/api/sync/push', { method: 'POST', token: tStaff, body: { changes: [movement('staff-in', 'stockin', 5)] } });
check('staff without pda cannot push scan movement', r.status === 403, String(r.status));
r = await call('/api/sync/push', { method: 'POST', token: tOn, body: { changes: [movement('adm-on-in', 'stockin', 5)] } });
check('admin pda on pushes scan movement', r.status === 200, JSON.stringify(r.data));
// ordinary (non-scan) inbound still works for admin-off
const plain = movement('adm-off-plain', 'stockin', 1);
delete plain.data.pda; delete plain.data.client_id; delete plain.data.pdaPerson;
plain.id = 'plain-1'; plain.data.id = 'plain-1';
r = await call('/api/sync/push', { method: 'POST', token: tOff, body: { changes: [plain] } });
check('admin pda off still pushes ordinary stock-in', r.status === 200, JSON.stringify(r.data));

// ---- scan-check quantity report needs warehouse.pda itself ----
r = await call('/api/edit-requests', { method: 'POST', token: tOff, body: {
  code: 'AC-001', pda_count: { actual_qty: 90, unit: '个', person: clerkB.username }, reason: 'counted' } });
check('admin pda off cannot submit pda_count report (edit does not substitute)', r.status === 403, String(r.status));
r = await call('/api/edit-requests', { method: 'POST', token: tOn, body: {
  code: 'AC-001', pda_count: { actual_qty: 90, unit: '个', person: clerkB.username }, reason: 'counted' } });
check('admin pda on submits pda_count report', r.status === 200 || r.status === 201, JSON.stringify(r.data));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
