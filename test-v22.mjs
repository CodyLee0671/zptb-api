// Local test harness for zptb-api v22 (approval permissions):
// approve {delete, edit, bulk_edit, bulk_delete, payment_delete}
// per-person switches, legacy derivation (admin / boss / Clerk A /
// bulk.approve holders default all on, explicit false wins), the
// five approval list/decide endpoints gated per switch, direct
// status/payment-delete actions, sync-push guards, and bell
// notification recipients per approval type.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v21.mjs   (exit 0 = all pass)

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



const bulkBase = { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true };
const withApprove = (approve, bulkExtra = {}) => JSON.stringify({ ...FULL_STAFF,
  bulk: { ...bulkBase, ...bulkExtra }, approve });
const only = (key) => ({ delete: false, edit: false, bulk_edit: false, bulk_delete: false, payment_delete: false, factory_edit: false, factory_delete: false, factory_payment_delete: false, survey_edit: false, [key]: true });

const bulkApprover = seedUser('bulkApprover', 'staff', PW, '文员B',
  JSON.stringify({ ...FULL_STAFF, bulk: { ...bulkBase, approve: true } }));
const onlyDelete = seedUser('onlyDelete', 'staff', PW, '文员B', withApprove(only('delete')));
const onlyEdit = seedUser('onlyEdit', 'staff', PW, '文员B', withApprove(only('edit')));
const onlyBulkEdit = seedUser('onlyBulkEdit', 'staff', PW, '文员B', withApprove(only('bulk_edit')));
const onlyBulkDelete = seedUser('onlyBulkDelete', 'staff', PW, '文员B', withApprove(only('bulk_delete')));
const onlyPayDel = seedUser('onlyPayDel', 'staff', PW, '文员B', withApprove(only('payment_delete')));
// bulk.approve holder with payment_delete explicitly turned off
const noPayDel = seedUser('noPayDel', 'staff', PW, '文员A',
  withApprove({ delete: true, edit: true, bulk_edit: true, bulk_delete: true, payment_delete: false },
    { approve: true }));

const tCody = await login(cody);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tBulkApprover = await login(bulkApprover);
const tOnlyDelete = await login(onlyDelete);
const tOnlyEdit = await login(onlyEdit);
const tOnlyBulkEdit = await login(onlyBulkEdit);
const tOnlyBulkDelete = await login(onlyBulkDelete);
const tOnlyPayDel = await login(onlyPayDel);
const tNoPayDel = await login(noPayDel);
const me = async (token) => (await call('/api/auth/me', { token })).data.user.permissions;
const ALL_ON = { delete: true, edit: true, bulk_edit: true, bulk_delete: true, payment_delete: true, factory_edit: true, factory_delete: true, factory_payment_delete: true, survey_edit: true };
const ALL_OFF = { delete: false, edit: false, bulk_edit: false, bulk_delete: false, payment_delete: false, factory_edit: false, factory_delete: false, factory_payment_delete: false, survey_edit: false };
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const notifCount = (userId, type) => sqlite.prepare(
  'SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND type = ?').get(userId, type).n;

console.log('== 1. derivation ==');
check('admin approve all on', eq((await me(tCody)).approve, ALL_ON));
check('boss (no approve key) derived all on', eq((await me(tBoss)).approve, ALL_ON));
check('clerkA (no approve key) derived all on', eq((await me(tA)).approve, ALL_ON));
check('clerkB (no approve key) all off', eq((await me(tB)).approve, ALL_OFF));
check('bulk.approve holder (no approve key) derived all on',
  eq((await me(tBulkApprover)).approve, ALL_ON));
check('explicit single switch only', eq((await me(tOnlyPayDel)).approve, only('payment_delete')));
check('explicit false wins over bulk.approve derivation',
  (await me(tNoPayDel)).approve.payment_delete === false &&
  (await me(tNoPayDel)).approve.bulk_edit === true);

// seed data
const insOrder = (id, o) => sqlite.prepare(
  'INSERT INTO bulk_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run(id, JSON.stringify(o), Date.now(), clerkA.id);
insOrder('ord1', { order_no: 'DH-22-1', status: 'pending', customer_name: 'Test', currency: 'K',
  deposit: 100, items: [{ style: '校服', sizes: { M: 10 }, unit_price: 100 }],
  payments: [{ id: 'pay1', amount: 100, currency: 'K', converted: 100, is_deposit: true },
             { id: 'pay2', amount: 50, currency: 'K', converted: 50 }] });
insOrder('ord2', { order_no: 'DH-22-2', status: 'pending', customer_name: 'Test2', currency: 'K',
  deposit: 0, items: [], payments: [] });
sqlite.prepare('INSERT INTO suit_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run('suit1', JSON.stringify({ customer_name: 'Suit Test' }), Date.now(), clerkA.id);
sqlite.prepare('INSERT INTO warehouse_sessions (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run('ws1', JSON.stringify({ source: 'count', items: [{ code: 'FB-22', name: '布', value: 10 }] }),
    Date.now(), clerkA.id);

console.log('== 2. delete approval (approve.delete) ==');
let r = await call('/api/delete-requests', { method: 'POST', token: tB,
  body: { table: 'suit_orders', row_id: 'suit1', reason: 'test' } });
check('clerkB files delete request', r.status === 201, JSON.stringify(r.data));
const delReqId = r.data.request.id;
check('bell: approve.delete holder notified', notifCount(onlyDelete.id, 'delete_request') === 1);
check('bell: admin notified', notifCount(cody.id, 'delete_request') === 1);
check('bell: boss (derived) notified', notifCount(boss.id, 'delete_request') === 1);
check('bell: payment_delete-only holder NOT notified', notifCount(onlyPayDel.id, 'delete_request') === 0);
r = await call('/api/admin/delete-requests', { token: tOnlyPayDel });
check('list delete approvals without approve.delete 403',
  r.status === 403 && /approve\.delete/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/admin/delete-requests', { token: tOnlyDelete });
check('list delete approvals with approve.delete 200', r.status === 200);
r = await call(`/api/admin/delete-requests/${delReqId}/approve`, { method: 'POST', token: tOnlyEdit, body: {} });
check('decide delete without approve.delete 403', r.status === 403);
r = await call(`/api/admin/delete-requests/${delReqId}/reject`, { method: 'POST', token: tOnlyDelete, body: {} });
check('decide delete with approve.delete 200', r.status === 200, JSON.stringify(r.data));

console.log('== 3. warehouse edit approval (approve.edit) ==');
r = await call('/api/edit-requests', { method: 'POST', token: tB,
  body: { code: 'FB-22', changes: { value: 12 }, reason: 'recount' } });
check('clerkB files edit request', r.status === 201, JSON.stringify(r.data));
const editReqId = r.data.request.id;
check('bell: approve.edit holder notified', notifCount(onlyEdit.id, 'edit_request') === 1);
check('bell: delete-only holder NOT notified', notifCount(onlyDelete.id, 'edit_request') === 0);
r = await call('/api/edit-requests', { token: tOnlyDelete });
check('list edit approvals without approve.edit/manage 403',
  r.status === 403 && /approve\.edit/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call(`/api/edit-requests/${editReqId}/approve`, { method: 'POST', token: tOnlyDelete, body: {} });
check('decide edit without approve.edit 403', r.status === 403);
r = await call(`/api/edit-requests/${editReqId}/approve`, { method: 'POST', token: tOnlyEdit, body: {} });
check('decide edit with approve.edit 200', r.status === 200, JSON.stringify(r.data));

console.log('== 4. bulk edit + status approval (approve.bulk_edit) ==');
r = await call('/api/bulk/ord1/status', { method: 'POST', token: tB, body: { status: 'producing' } });
check('clerkB status change files request', r.status === 201 && r.data.applied === false, JSON.stringify(r.data));
const statusReqId = r.data.request.id;
check('bell: bulk_edit holder notified (status)', notifCount(onlyBulkEdit.id, 'order_status_request') === 1);
check('bell: bulk_delete-only holder NOT notified (status)',
  notifCount(onlyBulkDelete.id, 'order_status_request') === 0);
r = await call(`/api/bulk/status-requests/${statusReqId}/approve`, { method: 'POST', token: tOnlyBulkDelete, body: {} });
check('decide status without approve.bulk_edit 403',
  r.status === 403 && /approve\.bulk_edit/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call(`/api/bulk/status-requests/${statusReqId}/approve`, { method: 'POST', token: tOnlyBulkEdit, body: {} });
check('decide status with approve.bulk_edit 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/bulk/ord1/status', { method: 'POST', token: tOnlyBulkEdit, body: { status: 'delivered' } });
check('bulk_edit holder changes status directly', r.status === 200 && r.data.applied === true);
r = await call('/api/bulk/ord1/edit-request', { method: 'POST', token: tB,
  body: { new_data: { order_no: 'DH-22-1', status: 'delivered', customer_name: 'Renamed', currency: 'K',
    deposit: 100, items: [], payments: [{ id: 'pay1', amount: 100, currency: 'K', converted: 100, is_deposit: true }] },
    changes_summary: 'rename' } });
check('clerkB files bulk edit request', r.status === 201, JSON.stringify(r.data));
const bulkEditReqId = r.data.request.id;
check('bell: bulk_edit holder notified (edit)', notifCount(onlyBulkEdit.id, 'order_edit_request') === 1);
r = await call(`/api/bulk/edit-requests/${bulkEditReqId}/approve`, { method: 'POST', token: tOnlyPayDel, body: {} });
check('decide bulk edit without approve.bulk_edit 403', r.status === 403);
r = await call(`/api/bulk/edit-requests/${bulkEditReqId}/reject`, { method: 'POST', token: tOnlyBulkEdit, body: {} });
check('decide bulk edit with approve.bulk_edit 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/bulk/edit-requests', { token: tOnlyBulkEdit });
check('bulk_edit holder lists pending (none left)', r.status === 200 && r.data.requests.length === 0);

console.log('== 5. bulk delete approval (approve.bulk_delete) ==');
r = await call('/api/delete-requests', { method: 'POST', token: tB,
  body: { table: 'bulk_orders', row_id: 'ord2', reason: 'dup' } });
check('clerkB files bulk delete request', r.status === 201, JSON.stringify(r.data));
const bulkDelReqId = r.data.request.id;
check('bell: bulk_delete holder notified', notifCount(onlyBulkDelete.id, 'delete_request') === 1);
check('bell: delete-only holder NOT notified for bulk delete',
  notifCount(onlyDelete.id, 'delete_request') === 1); // only the suit one from section 2
r = await call(`/api/bulk/delete-requests/${bulkDelReqId}/approve`, { method: 'POST', token: tOnlyBulkEdit, body: {} });
check('decide bulk delete without approve.bulk_delete 403',
  r.status === 403 && /approve\.bulk_delete/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call(`/api/bulk/delete-requests/${bulkDelReqId}/reject`, { method: 'POST', token: tOnlyBulkDelete, body: {} });
check('decide bulk delete with approve.bulk_delete 200', r.status === 200, JSON.stringify(r.data));

console.log('== 6. payment delete approval (approve.payment_delete) ==');
r = await call('/api/bulk/ord1/payments/pay2/delete-request', { method: 'POST', token: tB, body: {} });
check('clerkB files payment delete request', r.status === 201 && r.data.applied === false, JSON.stringify(r.data));
const payDelReqId = r.data.request.id;
check('bell: payment_delete holder notified', notifCount(onlyPayDel.id, 'payment_delete_request') === 1);
check('bell: explicit-off holder NOT notified', notifCount(noPayDel.id, 'payment_delete_request') === 0);
r = await call(`/api/bulk/payment-delete-requests/${payDelReqId}/approve`, { method: 'POST', token: tNoPayDel, body: {} });
check('decide payment delete with switch off 403 (even bulk.approve)',
  r.status === 403 && /approve\.payment_delete/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/bulk/payment-delete-requests', { token: tOnlyPayDel });
check('payment_delete holder lists pending', r.status === 200 && r.data.requests.length === 1);
r = await call(`/api/bulk/payment-delete-requests/${payDelReqId}/approve`, { method: 'POST', token: tOnlyPayDel, body: {} });
check('decide payment delete with switch on 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/bulk/ord1/payments/pay1/delete-request', { method: 'POST', token: tOnlyPayDel, body: {} });
check('payment_delete holder deletes directly', r.status === 200 && r.data.applied === true, JSON.stringify(r.data));
r = await call('/api/bulk/ord1/payments/pay1/delete-request', { method: 'POST', token: tNoPayDel, body: {} });
check('explicit-off holder cannot direct-delete (payment already gone -> 404, not applied)',
  r.status === 404, JSON.stringify(r.data));

console.log('== 7. sync-push guards follow switches ==');
insOrder('ord3', { order_no: 'DH-22-3', status: 'pending', customer_name: 'Guard', currency: 'K',
  deposit: 100, items: [], payments: [{ id: 'pay9', amount: 100, currency: 'K', converted: 100, is_deposit: true }] });
const push = (token, data) => call('/api/sync/push', { method: 'POST', token,
  body: { changes: [{ table: 'bulk_orders', id: 'ord3', data }] } });
const ord3 = { order_no: 'DH-22-3', status: 'pending', customer_name: 'Guard', currency: 'K',
  deposit: 100, items: [], payments: [{ id: 'pay9', amount: 100, currency: 'K', converted: 100, is_deposit: true }] };
r = await push(tOnlyPayDel, { ...ord3, status: 'producing' });
check('push status change without bulk_edit 403', r.status === 403 && /bulk_edit/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await push(tOnlyBulkEdit, { ...ord3, status: 'producing' });
check('push status change with bulk_edit 200', r.status === 200, JSON.stringify(r.data));
r = await push(tOnlyBulkEdit, { ...ord3, status: 'producing', deposit: 0, payments: [] });
check('push payment removal without payment_delete 403',
  r.status === 403 && /payment_delete/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await push(tOnlyPayDel, { ...ord3, status: 'producing', deposit: 0, payments: [] });
check('push payment removal with payment_delete 200', r.status === 200, JSON.stringify(r.data));

console.log('== 8. admin always passes ==');
r = await call('/api/admin/delete-requests', { token: tCody });
check('admin lists delete approvals', r.status === 200);
r = await call('/api/bulk/payment-delete-requests', { token: tCody });
check('admin lists payment delete approvals', r.status === 200);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
