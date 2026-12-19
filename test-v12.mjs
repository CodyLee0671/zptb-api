// Local test harness for zptb-api v12 (bulk-order delete approval
// / 大货订单删除审批）: bulk_orders delete requests notify every
// bulk.approve holder （老板 / 文员A / admin, deduped), and any of
// them may decide via GET/POST /api/bulk/delete-requests* — while
// other tables stay admin-only and the admin path keeps working.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v12.mjs   (exit 0 = all pass)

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
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql', 'migrate-v10.sql', 'migrate-v11.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}
// migrate-v9 ALTER would duplicate schema.sql's table_name; apply the rest.
for (const stmt of splitSql(readFileSync(join(DIR, 'migrate-v9.sql'), 'utf8'))) {
  if (/ALTER TABLE notifications ADD COLUMN/i.test(stmt)) continue;
  sqlite.exec(stmt);
}

// Pre-v10 stored shape: NO bulk key at all (legacy derivation applies).
const FULL_STAFF = {
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
};
const clone = (o) => JSON.parse(JSON.stringify(o));
function perms(mut) { const p = clone(FULL_STAFF); mut(p); return JSON.stringify(p); }

function seedUser(username, role, password, duty = '', permsJson = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  ).run(id, username, hash, salt, role, duty, permsJson ?? (role === 'admin' ? '{}' : JSON.stringify(FULL_STAFF)), Date.now());
  return { id, username, password, duty };
}

const PW = 'test-password-12';
const cody = seedUser('Cody', 'admin', PW);
const boss = seedUser('laoban', 'staff', PW, '老板');
const clerkA = seedUser('clerkA', 'staff', PW, '文员A');
const clerkB = seedUser('clerkB', 'staff', PW, '文员B');
const clerk = seedUser('clerk', 'staff', PW, '文员');
const viewOnly = seedUser('viewonly', 'staff', PW, '', perms((p) => {
  p.bulk = { view: true, create: false, edit: false, approve: false, export: false };
}));
const noBulk = seedUser('nobulk', 'staff', PW, '', perms((p) => {
  p.bulk = { view: false, create: false, edit: false, approve: false, export: false };
}));

const r2 = new Map();
const env = {
  DB: makeDb(sqlite),
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    get: async (key) => (r2.has(key) ? { body: r2.get(key) } : null),
    delete: async (key) => { r2.delete(key); },
    list: async ({ prefix }) => ({
      objects: [...r2.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })),
      truncated: false,
    }),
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
  return { status: res.status, data, headers: res.headers };
}
async function login(user) {
  const r = await call('/api/auth/login', { method: 'POST', body: { username: user.username, password: user.password } });
  if (r.status !== 200) throw new Error(`login ${user.username} failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data.token;
}
const push = (token, changes) => call('/api/sync/push', { method: 'POST', token, body: { changes } });
const pullRow = async (token, table, id) => {
  const r = await call('/api/sync/pull?since=0', { token });
  return r.data.rows.find((x) => x.table === table && x.id === id);
};
const pullOrder = (token, id) => pullRow(token, 'bulk_orders', id);
const notifsOf = async (token) => (await call('/api/notifications', { token })).data.notifications;

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS ${name}`); }
  else { failed++; failures.push(name); console.log(`  FAIL ${name} ${extra}`); }
}

const tCody = await login(cody);
const tBoss = await login(boss);
const tClerkA = await login(clerkA);
const tClerkB = await login(clerkB);
const tClerk = await login(clerk);
const tViewOnly = await login(viewOnly);
const tNoBulk = await login(noBulk);

const order = (no) => ({
  order_no: no, status: 'pending', taken_by: 'clerkB',
  customer: { name: 'Test Co', company: 'Test Ltd', phone: '0977000000' },
  lines: [{ style: 'T恤', color: '白色', sizes: { M: 100 }, unit_price: 50 }],
  total: 5000, deposit: 1000, currency: 'ZMW', delivery_date: '2026-12-20',
});
const delReq = (token, table, rowId, reason) => call('/api/delete-requests', {
  method: 'POST', token, body: { table, row_id: rowId, reason },
});
const countType = async (token, type) =>
  (await notifsOf(token)).filter((n) => n.type === type).length;

console.log('== 1. clerk files bulk delete request, all approvers notified once ==');
let r = await push(tClerkB, [
  { table: 'bulk_orders', id: 'ord-201', data: order('BO-201') },
  { table: 'bulk_orders', id: 'ord-202', data: order('BO-202') },
  { table: 'bulk_orders', id: 'ord-203', data: order('BO-203') },
  { table: 'bulk_orders', id: 'ord-204', data: order('BO-204') },
]);
check('seed orders via push 200', r.status === 200, JSON.stringify(r.data));
r = await delReq(tClerkB, 'bulk_orders', 'ord-201', '重复下单');
check('clerkB files bulk delete request 201 pending',
  r.status === 201 && r.data.request.status === 'pending' &&
  r.data.request.table_name === 'bulk_orders', JSON.stringify(r.data));
const reqId = r.data.request.id;
for (const [name, token] of [['boss', tBoss], ['文员A', tClerkA], ['admin', tCody]]) {
  const notifs = (await notifsOf(token)).filter((n) => n.type === 'delete_request');
  check(`${name} got exactly one delete_request (admin deduped)`,
    notifs.length === 1, JSON.stringify(notifs));
  check(`${name} delete_request body/link (order no + applicant + reason)`,
    notifs[0]?.link === 'admin-delete-requests' &&
    notifs[0].body.includes('BO-201') && notifs[0].body.includes('clerkB') &&
    notifs[0].body.includes('重复下单'), JSON.stringify(notifs[0]));
}
check('requester got no delete_request', (await countType(tClerkB, 'delete_request')) === 0);
check('other clerk got no delete_request', (await countType(tClerk, 'delete_request')) === 0);
const ordBefore = await pullOrder(tClerkB, 'ord-201');
check('order intact before approval', ordBefore.deleted === 0 && ordBefore.data.total === 5000);

console.log('== 2. list visibility + summary ==');
r = await call('/api/bulk/delete-requests', { token: tClerkA });
const listed = r.data.requests?.find((x) => x.id === reqId);
check('文员A lists pending with order_no + summary',
  r.status === 200 && listed?.order_no === 'BO-201' &&
  listed.order_summary.customer_name === 'Test Co' &&
  listed.order_summary.company === 'Test Ltd' &&
  listed.order_summary.delivery_date === '2026-12-20' &&
  listed.order_summary.total === 5000 &&
  listed.requested_by_name === 'clerkB' && listed.reason === '重复下单',
  JSON.stringify(r.data));
r = await call('/api/bulk/delete-requests', { token: tBoss });
check('boss lists pending', r.status === 200 && r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/delete-requests', { token: tClerkB });
check('requester lists own request', r.status === 200 && r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/delete-requests', { token: tClerk });
check('other clerk does not see the request',
  r.status === 200 && !r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/delete-requests', { token: tViewOnly });
check('view-only lists own (none)', r.status === 200 && r.data.requests.length === 0);
r = await call('/api/bulk/delete-requests', { token: tNoBulk });
check('no bulk.view cannot list 403', r.status === 403 && /bulk\.view/.test(r.data.detail || ''),
  JSON.stringify(r.data));

console.log('== 3. 文员A approves, order deleted ==');
r = await call(`/api/bulk/delete-requests/${reqId}/approve`, { method: 'POST', token: tClerkB });
check('clerkB cannot approve own delete request 403',
  r.status === 403 && /approve\.bulk_delete/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call(`/api/bulk/delete-requests/${reqId}/reject`, { method: 'POST', token: tClerk });
check('non-approver clerk cannot reject 403', r.status === 403, JSON.stringify(r.data));
r = await call(`/api/bulk/delete-requests/${reqId}/approve`, { method: 'POST', token: tClerkA });
check('文员A approves', r.status === 200 && r.data.request.status === 'approved' &&
  r.data.request.order_no === 'BO-201' &&
  r.data.request.order_summary.customer_name === 'Test Co', JSON.stringify(r.data));
const ordAfter = await pullOrder(tClerkB, 'ord-201');
check('order tombstoned + payload scrubbed',
  ordAfter.deleted === 1 && Object.keys(ordAfter.data).length === 0,
  JSON.stringify(ordAfter));
check('requester bell has delete_decision (link bulk, order no)',
  (await notifsOf(tClerkB)).some((n) => n.type === 'delete_decision' &&
    n.link === 'bulk' && n.title === '删除申请已通过' && n.body.includes('BO-201')));
r = await call(`/api/bulk/delete-requests/${reqId}/approve`, { method: 'POST', token: tBoss });
check('deciding twice 400 not_pending', r.status === 400, JSON.stringify(r.data));
r = await call('/api/bulk/delete-requests', { token: tClerkA });
check('approved request leaves approver pending list',
  !r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/delete-requests', { token: tClerkB });
check('requester still sees decided request (approved)',
  r.data.requests.some((x) => x.id === reqId && x.status === 'approved'));

console.log('== 4. boss rejects, order intact ==');
r = await delReq(tClerkB, 'bulk_orders', 'ord-202', '客户取消');
check('second delete request filed 201', r.status === 201, JSON.stringify(r.data));
const reqId2 = r.data.request.id;
r = await call(`/api/bulk/delete-requests/${reqId2}/reject`, { method: 'POST', token: tBoss });
check('boss rejects', r.status === 200 && r.data.request.status === 'rejected' &&
  r.data.request.order_no === 'BO-202', JSON.stringify(r.data));
const ordKept = await pullOrder(tClerkB, 'ord-202');
check('order intact after reject', ordKept.deleted === 0 && ordKept.data.total === 5000);
check('requester bell has delete_decision (rejected)',
  (await notifsOf(tClerkB)).some((n) => n.type === 'delete_decision' &&
    n.title === '删除申请被驳回' && n.body.includes('BO-202')));
r = await call('/api/bulk/delete-requests/no-such-id/approve', { method: 'POST', token: tBoss });
check('deciding missing request 404', r.status === 404, JSON.stringify(r.data));

console.log('== 5. non-bulk tables: bulk path refuses; v22 approve.delete holders notified ==');
r = await push(tClerkB, [{ table: 'suit_orders', id: 'suit-201', data: { order_no: 'SU-201' } }]);
check('seed suit order via push 200', r.status === 200, JSON.stringify(r.data));
const bossDelBefore = await countType(tBoss, 'delete_request');
const clerkADelBefore = await countType(tClerkA, 'delete_request');
const codyDelBefore = await countType(tCody, 'delete_request');
r = await delReq(tClerkB, 'suit_orders', 'suit-201', '客户取消');
check('suit delete request filed 201', r.status === 201, JSON.stringify(r.data));
const suitReqId = r.data.request.id;
// v22: boss / 文员A default approve.delete on, so they ARE notified.
check('boss notified for suit delete (v22 approve.delete)', (await countType(tBoss, 'delete_request')) === bossDelBefore + 1);
check('文员A notified for suit delete (v22 approve.delete)', (await countType(tClerkA, 'delete_request')) === clerkADelBefore + 1);
check('admin notified for suit delete', (await countType(tCody, 'delete_request')) === codyDelBefore + 1);
r = await call(`/api/bulk/delete-requests/${suitReqId}/approve`, { method: 'POST', token: tClerkA });
check('bulk approve of suit request 404', r.status === 404, JSON.stringify(r.data));
r = await call(`/api/bulk/delete-requests/${suitReqId}/reject`, { method: 'POST', token: tBoss });
check('bulk reject of suit request 404', r.status === 404, JSON.stringify(r.data));
r = await call('/api/bulk/delete-requests', { token: tClerkA });
check('suit request absent from bulk list', !r.data.requests.some((x) => x.id === suitReqId));
const suitKept = await pullRow(tClerkB, 'suit_orders', 'suit-201');
check('suit order intact after refused bulk decide', suitKept.deleted === 0);
// Admin path regression: admin list + approve still work for suit.
// v22: approve.delete holders (boss) may use the admin list too;
// a plain clerk without the switch still cannot.
r = await call('/api/admin/delete-requests', { token: tBoss });
check('boss (approve.delete) can use admin list', r.status === 200 &&
  r.data.requests.some((x) => x.id === suitReqId), JSON.stringify(r.data).slice(0, 200));
r = await call('/api/admin/delete-requests', { token: tClerk });
check('plain clerk cannot use admin list 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/admin/delete-requests', { token: tCody });
check('admin list still works', r.status === 200 &&
  r.data.requests.some((x) => x.id === suitReqId), JSON.stringify(r.data).slice(0, 200));
r = await call(`/api/admin/delete-requests/${suitReqId}/approve`, { method: 'POST', token: tClerk });
check('plain clerk cannot use admin approve 403', r.status === 403, JSON.stringify(r.data));
r = await call(`/api/admin/delete-requests/${suitReqId}/approve`, { method: 'POST', token: tCody });
check('admin approves suit delete (original path)',
  r.status === 200 && r.data.request.status === 'approved', JSON.stringify(r.data));
const suitGone = await pullRow(tClerkB, 'suit_orders', 'suit-201');
check('suit order tombstoned via admin path', suitGone.deleted === 1);
check('requester bell has suit delete_decision (link suit)',
  (await notifsOf(tClerkB)).some((n) => n.type === 'delete_decision' && n.link === 'suit'));

console.log('== 6. admin path still decides bulk orders ==');
r = await delReq(tClerk, 'bulk_orders', 'ord-203', '录错');
const reqId3 = r.data.request.id;
r = await call(`/api/admin/delete-requests/${reqId3}/approve`, { method: 'POST', token: tCody });
check('admin approves bulk delete via admin path',
  r.status === 200 && r.data.request.status === 'approved', JSON.stringify(r.data));
check('ord-203 tombstoned', (await pullOrder(tClerk, 'ord-203')).deleted === 1);
r = await delReq(tClerk, 'bulk_orders', 'ord-204', '录错');
const reqId4 = r.data.request.id;
r = await call(`/api/admin/delete-requests/${reqId4}/reject`, { method: 'POST', token: tCody });
check('admin rejects bulk delete via admin path',
  r.status === 200 && r.data.request.status === 'rejected', JSON.stringify(r.data));
check('ord-204 intact', (await pullOrder(tClerk, 'ord-204')).deleted === 0);
check('clerk bell has bulk delete_decision with order no',
  (await notifsOf(tClerk)).some((n) => n.type === 'delete_decision' &&
    n.link === 'bulk' && n.body.includes('BO-203')));

console.log('== 7. audit ==');
const auditActions = sqlite.prepare(
  "SELECT action FROM audit_log WHERE action LIKE 'delete_request%'").all().map((x) => x.action);
check('audit has delete_request_create/approve/reject',
  auditActions.includes('delete_request_create') &&
  auditActions.includes('delete_request_approve') &&
  auditActions.includes('delete_request_reject'), auditActions.join(','));

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length) console.log('failures:', failures.join(', '));
process.exit(failed ? 1 : 0);
