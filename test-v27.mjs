// Local test harness for zptb-api v27 (warehouse item delete):
// one goods row from Goods Lookup deletes through the existing
// delete-approval flow (approve.delete); approval removes the goods
// from every session holding it (old code copies included), other
// goods untouched; PDA-only cannot request; whole-sheet requests
// keep working.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v27.mjs   (exit 0 = all pass)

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

const PW = 'test-password-26';
const admin = seedUser('admin26', 'admin', PW, '老板');
const clerkA = seedUser('clerkA26', 'staff', PW, '文员A');
const clerkB = seedUser('clerkB26', 'staff', PW, '文员B');
const pda = seedUser('warehouse-pda', 'staff', PW, '', JSON.stringify(PDA_ONLY));
const staff = seedUser('staff26', 'staff', PW, '采购');
const cody = seedUser('Cody', 'admin', PW, '');
const bossAlee = seedUser('Mr alee', 'staff', PW, '老板');
const bossQiao = seedUser('Qiao', 'staff', PW, '老板');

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

const approver = seedUser('approver27', 'staff', PW, '文员A',
  JSON.stringify({ ...STAFF, approve: { delete: true, edit: false, bulk_edit: false, bulk_delete: false, payment_delete: false } }));
const tAdmin = (await login(admin)).token;
const tClerk = (await login(clerkB)).token;
const tPda = (await login(pda)).token;
const tStaff = (await login(staff)).token;
const tApprover = (await login(approver)).token;

// ---- seed sessions: same goods under an old code + new code, plus other goods ----
const CATS = [{ id: 'cat_fg', code: 'FG', kind: 'garment', zh: '成品衣服', en: 'Finished Garments',
  subs: [{ id: 'sub_ts', code: 'TS', zh: 'T恤', en: 'T-Shirt' }] }];
const goods = (id, code, value) => ({ id, catId: 'cat_fg', subId: 'sub_ts', name: 'test',
  color: '黑色', size: 'M', ownership: 'own', code, value, unit: '件', confirmed: true, photos: [] });
const other = { id: 'it-other', catId: 'cat_fg', subId: 'sub_ts', name: 'other',
  color: '白色', size: 'L', ownership: 'own', code: 'FG-TS-002', value: 7, unit: '件', confirmed: true, photos: [] };
function seedSession(id, source, items, date) {
  const data = { id, date, source, manager: '', categories: CATS, items };
  sqlite.prepare('INSERT INTO warehouse_sessions (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
    .run(id, JSON.stringify(data), Date.now(), admin.id);
}
seedSession('sess-old', 'count', [goods('it-old', 'FG-TS-009', 50), other], '2026-12-01');
seedSession('sess-new', 'stockin', [goods('it-new', 'FG-TS-001', 10)], '2026-12-10');
seedSession('sess-out', 'stockout', [goods('it-out', 'FG-TS-001', 3)], '2026-12-11');
seedSession('sess-nocode', 'count', [{ ...goods('it-nocode', '', 5), name: 'nocode' }], '2026-12-12');
for (const c of ['FG-TS-001', 'FG-TS-009', 'FG-TS-002']) {
  sqlite.prepare('INSERT INTO codes (code, item_key, session_id, updated_at) VALUES (?, ?, ?, ?)')
    .run(c, 'k-' + c, 'sess-new', Date.now());
  sqlite.prepare('INSERT INTO low_stock_alerts (code, notified, threshold, quantity, updated_at) VALUES (?, 1, 10, 5, ?)')
    .run(c, Date.now());
}
const sessItems = (id) => JSON.parse(
  sqlite.prepare('SELECT data FROM warehouse_sessions WHERE id = ?').get(id).data).items;

// ---- PDA-only account cannot request item deletion ----
let r = await call('/api/delete-requests', { method: 'POST', token: tPda, body: {
  table: 'warehouse_sessions', row_id: 'sess-new', item_code: 'FG-TS-001', item_id: 'it-new', item_name: 'test' } });
check('pda-only cannot request item delete', r.status === 403, String(r.status));

// ---- clerk requests deleting one goods (uploaded) ----
r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: {
  table: 'warehouse_sessions', row_id: 'sess-new', item_code: 'FG-TS-001',
  item_id: 'it-new', item_name: 'T恤 · test', reason: '录错了' } });
check('clerk item delete request created', r.status === 201, JSON.stringify(r.data));
const reqId = r.data.request.id;
check('request carries code + label for hub list',
  r.data.request.item_code === 'FG-TS-001' && r.data.request.code === 'FG-TS-001' &&
  /test/.test(r.data.request.label || ''), JSON.stringify(r.data.request));
check('goods still there before approval', sessItems('sess-new').length === 1);

r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: {
  table: 'warehouse_sessions', row_id: 'sess-new', item_code: 'FG-TS-001', item_id: 'it-new' } });
check('duplicate pending item request blocked', r.status === 400 && r.data.error === 'request_pending',
  JSON.stringify(r.data));

r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: {
  table: 'warehouse_sessions', row_id: 'sess-new', item_code: 'FG-TS-404', item_name: 'ghost' } });
check('item not on server -> 404', r.status === 404, String(r.status));

// ---- approval list + permission gate ----
r = await call('/api/admin/delete-requests', { token: tApprover });
check('approver lists requests with goods label',
  r.status === 200 && r.data.requests.some((x) => x.id === reqId && x.code === 'FG-TS-001'),
  JSON.stringify(r.data.requests && r.data.requests.map((x) => x.label)));
r = await call(`/api/admin/delete-requests/${reqId}/approve`, { method: 'POST', token: tStaff, body: {} });
check('non-approver cannot approve', r.status === 403, String(r.status));
check('goods still there after failed approve', sessItems('sess-new').length === 1);

// ---- approve: goods removed everywhere, other goods untouched ----
r = await call(`/api/admin/delete-requests/${reqId}/approve`, { method: 'POST', token: tApprover, body: {} });
check('approve.delete holder approves', r.status === 200 && r.data.request.status === 'approved',
  JSON.stringify(r.data));
check('new-code session emptied of the goods', sessItems('sess-new').length === 0);
check('stock-out record of the goods removed', sessItems('sess-out').length === 0);
check('old-code copy removed, other goods kept',
  sessItems('sess-old').length === 1 && sessItems('sess-old')[0].code === 'FG-TS-002',
  JSON.stringify(sessItems('sess-old')));
check('code registry cleaned for both codes, other kept',
  !sqlite.prepare("SELECT code FROM codes WHERE code IN ('FG-TS-001','FG-TS-009')").get() &&
  !!sqlite.prepare("SELECT code FROM codes WHERE code = 'FG-TS-002'").get());
check('low-stock alerts cleaned for deleted goods',
  !sqlite.prepare("SELECT code FROM low_stock_alerts WHERE code IN ('FG-TS-001','FG-TS-009')").get());
r = await call(`/api/admin/delete-requests/${reqId}/approve`, { method: 'POST', token: tApprover, body: {} });
check('double approve blocked', r.status === 400, String(r.status));

// ---- reject leaves goods; item_id-only delete works ----
r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: {
  table: 'warehouse_sessions', row_id: 'sess-old', item_code: 'FG-TS-002', item_name: 'other' } });
const rejId = r.data.request.id;
r = await call(`/api/admin/delete-requests/${rejId}/reject`, { method: 'POST', token: tApprover, body: {} });
check('reject works', r.status === 200 && r.data.request.status === 'rejected');
check('rejected goods stays', sessItems('sess-old').length === 1);

r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: {
  table: 'warehouse_sessions', row_id: 'sess-nocode', item_id: 'it-nocode', item_name: 'nocode' } });
check('no-code goods request by item_id', r.status === 201, JSON.stringify(r.data));
const ncId = r.data.request.id;
r = await call(`/api/admin/delete-requests/${ncId}/approve`, { method: 'POST', token: tAdmin, body: {} });
check('admin approves no-code delete', r.status === 200 && sessItems('sess-nocode').length === 0,
  JSON.stringify(r.data));

// ---- whole-sheet delete request regression ----
seedSession('sess-whole', 'count', [other], '2026-12-13');
r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: {
  table: 'warehouse_sessions', row_id: 'sess-whole', reason: '整表删' } });
check('whole-sheet request still created', r.status === 201, JSON.stringify(r.data));
const wholeId = r.data.request.id;
r = await call(`/api/admin/delete-requests/${wholeId}/approve`, { method: 'POST', token: tApprover, body: {} });
const whole = sqlite.prepare('SELECT deleted FROM warehouse_sessions WHERE id = ?').get('sess-whole');
check('whole-sheet approve tombstones the row', r.status === 200 && whole.deleted === 1);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
