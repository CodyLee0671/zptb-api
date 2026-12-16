// Local test harness for zptb-api v11 (bulk-order data-edit approval
// / 大货订单编辑审批）: POST /api/bulk/:id/edit-request,
// GET /api/bulk/edit-requests, approve/reject, protected identity
// fields on approve, notifications, clear scope 'bulk'.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v11.mjs   (exit 0 = all pass)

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

const PW = 'test-password-11';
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
const pullOrder = async (token, id) => {
  const r = await call('/api/sync/pull?since=0', { token });
  return r.data.rows.find((x) => x.table === 'bulk_orders' && x.id === id);
};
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

const ORDER = {
  order_no: 'BO-101', orderNo: 'BO-101', status: 'producing',
  taken_by: 'clerkB', takenBy: 'clerkB',
  created_at: 1796000000000, createdAt: 1796000000000,
  customer: { name: 'Test Co', company: 'Test Ltd', phone: '0977000000' },
  lines: [{ style: 'T恤', color: '白色', sizes: { M: 100 }, unit_price: 50 }],
  total: 5000, deposit: 1000, delivery_date: '2026-12-20',
};

console.log('== 1. submit edit request ==');
let r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-101', data: ORDER }]);
check('seed order via push 200', r.status === 200, JSON.stringify(r.data));
// Permission + validation failures.
r = await call('/api/bulk/ord-101/edit-request', { method: 'POST', token: tViewOnly, body: { new_data: { ...ORDER, total: 1 } } });
check('view-only cannot file edit request 403', r.status === 403 && /bulk\.edit/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/bulk/ord-101/edit-request', { method: 'POST', token: tNoBulk, body: { new_data: { ...ORDER, total: 1 } } });
check('no bulk permission cannot file edit request 403', r.status === 403, JSON.stringify(r.data));
for (const bad of [{}, { new_data: null }, { new_data: 'x' }, { new_data: [1, 2] },
                   { new_data: { ...ORDER }, changes_summary: 42 },
                   { new_data: { ...ORDER }, changes_summary: 'x'.repeat(2001) }]) {
  r = await call('/api/bulk/ord-101/edit-request', { method: 'POST', token: tClerkB, body: bad });
  check(`invalid body ${JSON.stringify(bad).slice(0, 40)} 400`, r.status === 400, JSON.stringify(r.data));
}
r = await call('/api/bulk/no-such-order/edit-request', { method: 'POST', token: tClerkB, body: { new_data: { ...ORDER } } });
check('missing order 404', r.status === 404, JSON.stringify(r.data));
// Happy path: clerk edits total/deposit/delivery date and tries to
// tamper with every protected field at the same time.
const proposed = {
  ...ORDER,
  order_no: 'HACKED', orderNo: 'HACKED', status: 'delivered',
  taken_by: 'someone-else', takenBy: 'someone-else',
  created_at: 1, createdAt: 1,
  customer: { name: 'Test Co', company: 'Test Ltd', phone: '0977111111' },
  total: 5500, deposit: 1500, delivery_date: '2026-12-24',
};
r = await call('/api/bulk/ord-101/edit-request', {
  method: 'POST', token: tClerkB,
  body: { new_data: proposed, changes_summary: '总价 5000→5500，交货日期改到 12-24' },
});
check('clerk files edit request 201', r.status === 201 && r.data.request.status === 'pending', JSON.stringify(r.data));
const reqId = r.data.request.id;
check('request carries order_no + summary + parsed old/new data',
  r.data.request.order_no === 'BO-101' &&
  r.data.request.changes_summary.includes('5500') &&
  r.data.request.old_data.total === 5000 &&
  r.data.request.new_data.total === 5500 &&
  r.data.request.requested_by_name === 'clerkB', JSON.stringify(r.data.request));
const ordBefore = await pullOrder(tClerkB, 'ord-101');
check('order unchanged before approval', ordBefore.data.total === 5000 && ordBefore.data.status === 'producing');
// Notifications to every approver, not to the requester / other clerks.
for (const [name, token] of [['文员A', tClerkA], ['boss', tBoss], ['admin', tCody]]) {
  const notifs = await notifsOf(token);
  check(`${name} bell has order_edit_request (link bulk, order no + applicant)`,
    notifs.some((n) => n.type === 'order_edit_request' && n.link === 'bulk' &&
      n.body.includes('BO-101') && n.body.includes('clerkB')));
}
check('requester bell has no order_edit_request',
  !(await notifsOf(tClerkB)).some((n) => n.type === 'order_edit_request'));
check('other clerk bell has no order_edit_request',
  !(await notifsOf(tClerk)).some((n) => n.type === 'order_edit_request'));
// Duplicate pending blocked.
r = await call('/api/bulk/ord-101/edit-request', { method: 'POST', token: tClerk, body: { new_data: { ...ORDER, total: 6000 } } });
check('second pending edit request for same order 409', r.status === 409, JSON.stringify(r.data));

console.log('== 2. list visibility ==');
r = await call('/api/bulk/edit-requests', { token: tClerkA });
check('approver lists all pending with parsed data',
  r.status === 200 && r.data.requests.some((x) => x.id === reqId && x.order_no === 'BO-101' &&
    x.old_data.total === 5000 && x.new_data.total === 5500), JSON.stringify(r.data));
r = await call('/api/bulk/edit-requests', { token: tClerkB });
check('requester lists own requests', r.status === 200 && r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/edit-requests', { token: tClerk });
check('other clerk does not see the request', r.status === 200 && !r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/edit-requests', { token: tNoBulk });
check('no bulk.view cannot list edit requests 403', r.status === 403);

console.log('== 3. approve applies data, protected fields preserved ==');
r = await call(`/api/bulk/edit-requests/${reqId}/approve`, { method: 'POST', token: tClerkB });
check('clerkB cannot approve own edit request 403', r.status === 403 && /approve\.bulk_edit/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call(`/api/bulk/edit-requests/${reqId}/reject`, { method: 'POST', token: tClerk });
check('non-approver clerk cannot reject 403', r.status === 403, JSON.stringify(r.data));
r = await call(`/api/bulk/edit-requests/${reqId}/approve`, { method: 'POST', token: tBoss });
check('boss approves', r.status === 200 && r.data.request.status === 'approved' && r.data.request.order_no === 'BO-101',
  JSON.stringify(r.data));
const ordAfter = await pullOrder(tClerkB, 'ord-101');
check('edited fields applied (total/deposit/delivery/phone)',
  ordAfter.data.total === 5500 && ordAfter.data.deposit === 1500 &&
  ordAfter.data.delivery_date === '2026-12-24' && ordAfter.data.customer.phone === '0977111111',
  JSON.stringify(ordAfter.data));
check('protected fields preserved (order_no/orderNo/status/taken_by/takenBy/created_at/createdAt)',
  ordAfter.data.order_no === 'BO-101' && ordAfter.data.orderNo === 'BO-101' &&
  ordAfter.data.status === 'producing' &&
  ordAfter.data.taken_by === 'clerkB' && ordAfter.data.takenBy === 'clerkB' &&
  ordAfter.data.created_at === 1796000000000 && ordAfter.data.createdAt === 1796000000000,
  JSON.stringify(ordAfter.data));
check('requester bell has order_edit_decision (approved)',
  (await notifsOf(tClerkB)).some((n) => n.type === 'order_edit_decision' && n.link === 'bulk' && n.body.includes('BO-101')));
r = await call(`/api/bulk/edit-requests/${reqId}/approve`, { method: 'POST', token: tClerkA });
check('deciding twice 400 not_pending', r.status === 400, JSON.stringify(r.data));
r = await call('/api/bulk/edit-requests', { token: tClerkA });
check('approved request leaves approver pending list', !r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/edit-requests', { token: tClerkB });
check('requester still sees decided request (approved)',
  r.data.requests.some((x) => x.id === reqId && x.status === 'approved'));

console.log('== 4. reject leaves data untouched ==');
r = await call('/api/bulk/ord-101/edit-request', {
  method: 'POST', token: tClerkB,
  body: { new_data: { ...ordAfter.data, total: 9999 } },
});
check('new request allowed after previous decided 201', r.status === 201, JSON.stringify(r.data));
const reqId2 = r.data.request.id;
check('changes_summary optional (null when omitted)', r.data.request.changes_summary === null);
r = await call(`/api/bulk/edit-requests/${reqId2}/reject`, { method: 'POST', token: tClerkA });
check('文员A rejects', r.status === 200 && r.data.request.status === 'rejected', JSON.stringify(r.data));
const ordRejected = await pullOrder(tClerkB, 'ord-101');
check('data unchanged after reject', ordRejected.data.total === 5500);
check('requester bell has order_edit_decision (rejected)',
  (await notifsOf(tClerkB)).filter((n) => n.type === 'order_edit_decision').length >= 2);
r = await call('/api/bulk/edit-requests/no-such-id/approve', { method: 'POST', token: tBoss });
check('deciding missing request 404', r.status === 404, JSON.stringify(r.data));

console.log('== 5. approve when order deleted meanwhile ==');
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-102', data: { ...ORDER, order_no: 'BO-102' } }]);
r = await call('/api/bulk/ord-102/edit-request', { method: 'POST', token: tClerkB, body: { new_data: { ...ORDER, order_no: 'BO-102', total: 1 } } });
const reqId3 = r.data.request.id;
sqlite.prepare("UPDATE bulk_orders SET data = '{}', deleted = 1 WHERE id = 'ord-102'").run();
r = await call(`/api/bulk/edit-requests/${reqId3}/approve`, { method: 'POST', token: tBoss });
check('approve with deleted order 404', r.status === 404, JSON.stringify(r.data));
r = await call(`/api/bulk/edit-requests/${reqId3}/reject`, { method: 'POST', token: tBoss });
check('reject still works for deleted order', r.status === 200 && r.data.request.status === 'rejected', JSON.stringify(r.data));

console.log('== 6. audit + clear scope bulk ==');
const auditActions = sqlite.prepare(
  "SELECT action FROM audit_log WHERE action LIKE 'order_edit%'").all().map((x) => x.action);
check('audit has order_edit_request/approve/reject',
  auditActions.includes('order_edit_request') &&
  auditActions.includes('order_edit_approve') &&
  auditActions.includes('order_edit_reject'), auditActions.join(','));
// A pending edit request exists before clear.
r = await call('/api/bulk/ord-101/edit-request', { method: 'POST', token: tClerkB, body: { new_data: { ...ordRejected.data, total: 5600 } } });
check('pre-clear pending edit request filed', r.status === 201, JSON.stringify(r.data));
r = await call('/api/admin/clear', { method: 'POST', token: tCody, body: { scope: 'bulk', confirm: true } });
check('clear scope bulk 200', r.status === 200 && r.data.scope === 'bulk', JSON.stringify(r.data));
check('clear reports bulk_edit_requests purged', r.data.cleared.bulk_edit_requests >= 1, JSON.stringify(r.data.cleared));
check('bulk_edit_requests emptied',
  sqlite.prepare('SELECT COUNT(*) n FROM bulk_edit_requests').get().n === 0);
check('order edit notifications cleared',
  !(await notifsOf(tBoss)).some((n) => n.type.startsWith('order_edit')));

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length) console.log('failures:', failures.join(', '));
process.exit(failed ? 1 : 0);
