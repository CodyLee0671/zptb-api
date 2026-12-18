// Local test harness for zptb-api v26 (PDA 巴枪扫码):
// warehouse.pda permission, clerks roster endpoint, scan movement
// push + client_id idempotency, PDA-only push restrictions, and the
// scan-check quantity report through edit-request approval.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v26.mjs   (exit 0 = all pass)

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
const tAdmin = (await login(admin)).token;
const loginPda = await login(pda);
const tPda = loginPda.token;
const tStaff = (await login(staff)).token;
check('pda login carries warehouse.pda only',
  loginPda.user.permissions.warehouse.pda === true && !loginPda.user.permissions.warehouse.view,
  JSON.stringify(loginPda.user.permissions.warehouse));

// ---- clerks roster ----
let r = await call('/api/pda/clerks', { token: tPda });
check('pda reads clerks roster', r.status === 200, JSON.stringify(r.data));
check('roster is clerk A + B + bosses + Cody',
  r.data.clerks.length === 6 &&
  ['clerkA26', 'clerkB26', 'admin26', 'Cody', 'Mr alee', 'Qiao'].every((n) => r.data.clerks.some((c) => c.username === n)) &&
  !r.data.clerks.some((c) => c.username === 'staff26' || c.username === 'warehouse-pda'),
  JSON.stringify(r.data.clerks));
r = await call('/api/pda/clerks', { token: tStaff });
check('ordinary staff cannot read roster', r.status === 403, String(r.status));
r = await call('/api/pda/clerks', { token: tAdmin });
check('admin reads roster', r.status === 200 && r.data.clerks.length === 6);

// ---- seed a count sheet as admin ----
const item = { id: 'it-1', catId: 'cat_ac', name: '纽扣 Button', code: 'AC-001', value: 100, unit: '个', confirmed: true, photos: [] };
r = await call('/api/sync/push', { method: 'POST', token: tAdmin, body: { changes: [
  { table: 'warehouse_sessions', id: 'count-1', deleted: 0,
    data: { id: 'count-1', date: '2026-12-18', source: 'count', manager: '', categories: [], items: [item] } },
] } });
check('admin seeds count sheet', r.status === 200, JSON.stringify(r.data));

// ---- pda pull sees warehouse sessions without warehouse.view ----
r = await call('/api/sync/pull?since=0', { token: tPda });
const pulled = (r.data.rows || []).filter((x) => x.table === 'warehouse_sessions');
check('pda pull includes warehouse sessions', r.status === 200 && pulled.some((x) => x.id === 'count-1'),
  JSON.stringify((r.data.rows || []).map((x) => x.table + ':' + x.id)));

// ---- pda scan movement push + idempotency ----
function movement(clientId, source, qty) {
  return { table: 'warehouse_sessions', id: 'pda-' + clientId, deleted: 0, data: {
    id: 'pda-' + clientId, client_id: clientId, pda: true,
    date: '2026-12-18', time: '10:00', at: Date.now(),
    manager: clerkA.username, pdaPerson: { id: clerkA.id, name: clerkA.username, duty: '文员A' },
    source, fileName: '', remark: '', pdaQty: qty, pdaUnit: '个',
    categories: [], items: [{ ...item, id: 'mv-' + clientId, value: qty }],
  } };
}
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [movement('client-in-1', 'stockin', 20)] } });
check('pda stock-in movement push', r.status === 200, JSON.stringify(r.data));
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [movement('client-in-1', 'stockin', 20)] } });
check('re-upload same client_id accepted', r.status === 200, JSON.stringify(r.data));
const rowCount = sqlite.prepare("SELECT COUNT(*) AS n FROM warehouse_sessions WHERE id = 'pda-client-in-1'").get().n;
check('re-upload keeps one row (no double count)', rowCount === 1, String(rowCount));
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [movement('client-out-1', 'stockout', 30)] } });
check('pda stock-out movement push', r.status === 200, JSON.stringify(r.data));

// ---- pda push restrictions ----
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [
  { table: 'warehouse_sessions', id: 'count-2', deleted: 0,
    data: { id: 'count-2', date: '2026-12-18', source: 'count', manager: '', categories: [], items: [item] } },
] } });
check('pda cannot push count sheet', r.status === 403, String(r.status));
const plain = movement('client-plain', 'stockin', 5);
delete plain.data.pda;
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [plain] } });
check('pda cannot push non-scan stock-in', r.status === 403, String(r.status));
const wrongId = movement('client-wrong', 'stockin', 5);
wrongId.id = 'something-else'; wrongId.data.id = 'something-else';
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [wrongId] } });
check('movement row id must derive from client_id', r.status === 403, String(r.status));
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [movement('client-zero', 'stockin', 0)] } });
check('zero-quantity movement rejected', r.status === 403, String(r.status));
const twoItems = movement('client-two', 'stockin', 5);
twoItems.data.items.push({ ...item, id: 'mv-extra', value: 1 });
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [twoItems] } });
check('multi-item movement rejected', r.status === 403, String(r.status));
const noPerson = movement('client-noperson', 'stockout', 5);
delete noPerson.data.pdaPerson;
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [noPerson] } });
check('movement without person rejected', r.status === 403, String(r.status));

// ---- warehouse check （查货） via pda ----
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [
  { table: 'warehouse_checks', id: 'chk-pda-1', deleted: 0,
    data: { id: 'chk-pda-1', kind: 'warehouse', date: '2026-12-18', items: [] } },
] } });
check('pda pushes warehouse check record', r.status === 200, JSON.stringify(r.data));
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [
  { table: 'warehouse_checks', id: 'chk-pda-2', deleted: 0,
    data: { id: 'chk-pda-2', kind: 'domestic', date: '2026-12-18', items: [] } },
] } });
check('pda cannot push domestic check record', r.status === 403, String(r.status));

// ---- ordinary staff regression: inbound push still works ----
const staffMove = movement('client-staff', 'stockin', 1);
delete staffMove.data.pda;
r = await call('/api/sync/push', { method: 'POST', token: tStaff, body: { changes: [staffMove] } });
check('staff inbound push unchanged', r.status === 200, JSON.stringify(r.data));

// system total now: 100 + 20 - 30 + 1 = 91
// ---- scan-check quantity report ----
r = await call('/api/edit-requests', { method: 'POST', token: tPda, body: {
  code: 'AC-001', changes: { value: 80 }, reason: 'try normal edit' } });
check('pda cannot submit normal edit request', r.status === 403, String(r.status));
r = await call('/api/edit-requests', { method: 'POST', token: tPda, body: {
  code: 'AC-001', pda_count: { actual_qty: 91, unit: '个', person: clerkB.username }, reason: 'same' } });
check('report matching system qty rejected', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tPda, body: {
  code: 'AC-001', pda_count: { actual_qty: 80, unit: '个', person: clerkB.username }, reason: 'counted 80' } });
check('pda count report submitted', r.status === 200 || r.status === 201, JSON.stringify(r.data));
const reqId = r.data.request && r.data.request.id;
check('report snapshots system qty 91',
  r.data.request && Number(r.data.request.old_values.pda_count_qty) === 91,
  JSON.stringify(r.data.request && r.data.request.old_values));
r = await call('/api/edit-requests', { method: 'POST', token: tPda, body: {
  code: 'AC-001', pda_count: { actual_qty: 79, unit: '个', person: clerkB.username }, reason: 'again' } });
check('duplicate pending report blocked', r.status === 400 || r.status === 409, String(r.status));
r = await call(`/api/edit-requests/${reqId}/approve`, { method: 'POST', token: tAdmin, body: {} });
check('admin approves count report', r.status === 200, JSON.stringify(r.data));
const adj = sqlite.prepare("SELECT data FROM warehouse_sessions WHERE id = ?").get('pda-adjust-' + reqId);
check('approval inserts adjustment movement', !!adj);
const adjData = adj ? JSON.parse(adj.data) : {};
check('adjustment is stock-out of delta 11',
  adjData.source === 'stockout' && adjData.items[0].value === 11, JSON.stringify(adjData));
r = await call(`/api/edit-requests/${reqId}/approve`, { method: 'POST', token: tAdmin, body: {} });
check('double approval blocked', r.status === 400, String(r.status));
const adjCount = sqlite.prepare("SELECT COUNT(*) AS n FROM warehouse_sessions WHERE id LIKE 'pda-adjust-%'").get().n;
check('only one adjustment row', adjCount === 1, String(adjCount));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
