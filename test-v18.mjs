// Local test harness for zptb-api v18 (bulk order payments / 收款记录）:
// payments in order JSON, deposit as first payment, foreign-currency
// converted amounts, sync-push guard against removing/changing an
// uploaded payment without bulk.approve, payment delete approval
// (request / approve / reject / approver direct delete), 403 gates,
// legacy orders without payments[], backup + clear scope.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v17.mjs   (exit 0 = all pass)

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
const env = {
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



const viewOnly = seedUser('viewOnly', 'staff', PW, '文员B',
  JSON.stringify({ ...FULL_STAFF, bulk: { view: true, create: false, edit: false, approve: false, export: false } }));

const tCody = await login(cody);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tView = await login(viewOnly);
const push = (token, changes) => call('/api/sync/push', { method: 'POST', token, body: { changes } });
const orderRow = (id) => {
  const r = sqlite.prepare('SELECT data, deleted FROM bulk_orders WHERE id = ?').get(id);
  return r ? { ...r, obj: JSON.parse(r.data) } : null;
};
const pay = (id, amount, currency, rate, extra = {}) => ({
  id, amount, currency, rate, converted: Math.round(amount * rate * 100) / 100,
  date: '2026-12-14', method: 'mobile', received_by: clerkB.id,
  received_by_name: 'clerkB', remark: '', receipt_key: '', receipt_name: '',
  created_at: 1765670400000, is_deposit: false, ...extra,
});

console.log('== 1. create order with deposit payment + add payments (sync) ==');
const dep = pay('pay-dep', 5000, 'ZMW', 1, { is_deposit: true, method: 'cash' });
let order = {
  order_no: 'DH-TEST-1', status: 'pending', customer_name: 'Test Co',
  currency: 'K', deposit: 5000, created_at: 1765670400000,
  items: [{ style: '校服', sizes: { M: 100 }, unit_price: 200 }],
  payments: [dep],
};
let r = await push(tB, [{ table: 'bulk_orders', id: 'ord-pay-1', data: order }]);
check('clerkB creates order with deposit payment 200', r.status === 200, JSON.stringify(r.data));
check('deposit payment stored once', orderRow('ord-pay-1').obj.payments.length === 1
  && orderRow('ord-pay-1').obj.payments[0].is_deposit === true);

// foreign currency payment: 100 USD at 25.3 = 2530 ZMW
const usd = pay('pay-usd', 100, 'USD', 25.3, { receipt_key: 'files/bulk/x/receipt.jpg', receipt_name: 'receipt.jpg' });
order = { ...order, payments: [dep, usd] };
r = await push(tB, [{ table: 'bulk_orders', id: 'ord-pay-1', data: order }]);
check('clerkB adds USD payment via sync 200', r.status === 200, JSON.stringify(r.data));
const stored = orderRow('ord-pay-1').obj;
check('converted amount stored (100 USD x 25.3 = 2530)',
  stored.payments[1].converted === 2530 && stored.payments[1].rate === 25.3);
check('paid total = deposit + converted, no double count',
  stored.payments.reduce((s, p) => s + p.converted, 0) === 7530);

console.log('== 2. sync-push guard: clerk cannot remove/change uploaded payment ==');
r = await push(tB, [{ table: 'bulk_orders', id: 'ord-pay-1', data: { ...order, payments: [dep] } }]);
check('clerkB removing payment via push 403', r.status === 403 && /payment/.test(r.data.detail || ''), JSON.stringify(r.data));
check('payment still on server after blocked push', orderRow('ord-pay-1').obj.payments.length === 2);
r = await push(tB, [{ table: 'bulk_orders', id: 'ord-pay-1',
  data: { ...order, payments: [dep, { ...usd, amount: 1, converted: 25.3 }] } }]);
check('clerkB changing payment amount via push 403', r.status === 403, JSON.stringify(r.data));
r = await push(tB, [{ table: 'bulk_orders', id: 'ord-pay-1', data: { ...order, payments: undefined } }]);
check('clerkB dropping payments field via push 403', r.status === 403, JSON.stringify(r.data));

console.log('== 3. payment delete approval flow ==');
r = await call('/api/bulk/ord-pay-1/payments/pay-usd/delete-request', { method: 'POST', token: tView, body: {} });
check('view-only delete request 403 bulk.edit', r.status === 403 && /bulk\.edit/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/bulk/ord-pay-1/payments/nope/delete-request', { method: 'POST', token: tB, body: {} });
check('unknown payment 404', r.status === 404, JSON.stringify(r.data));
r = await call('/api/bulk/ord-pay-1/payments/pay-usd/delete-request', { method: 'POST', token: tB, body: { reason: '记错金额' } });
check('clerkB files delete request 201 applied:false', r.status === 201 && r.data.applied === false
  && r.data.request.payment_id === 'pay-usd' && r.data.request.payment.amount === 100, JSON.stringify(r.data));
const req1 = r.data.request.id;
check('payment still present while pending', orderRow('ord-pay-1').obj.payments.length === 2);
r = await call('/api/bulk/ord-pay-1/payments/pay-usd/delete-request', { method: 'POST', token: tB, body: {} });
check('duplicate pending request 409', r.status === 409 && r.data.error === 'request_pending', JSON.stringify(r.data));
r = await call('/api/bulk/payment-delete-requests', { token: tA });
check('approver lists pending payment delete requests',
  r.status === 200 && r.data.requests.length === 1 && r.data.requests[0].order_no === 'DH-TEST-1', JSON.stringify(r.data));
r = await call('/api/bulk/payment-delete-requests', { token: tB });
check('requester lists own requests', r.status === 200 && r.data.requests.length === 1);
r = await call(`/api/bulk/payment-delete-requests/${req1}/approve`, { method: 'POST', token: tB, body: {} });
check('clerkB cannot approve own request 403', r.status === 403 && /approve\.payment_delete/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call(`/api/bulk/payment-delete-requests/${req1}/reject`, { method: 'POST', token: tA, body: {} });
check('clerkA rejects 200', r.status === 200 && r.data.request.status === 'rejected', JSON.stringify(r.data));
check('payment kept after reject', orderRow('ord-pay-1').obj.payments.length === 2);
r = await call(`/api/bulk/payment-delete-requests/${req1}/approve`, { method: 'POST', token: tA, body: {} });
check('deciding twice 400 not_pending', r.status === 400 && r.data.error === 'not_pending', JSON.stringify(r.data));

// file again, boss approves -> payment removed server-side
r = await call('/api/bulk/ord-pay-1/payments/pay-usd/delete-request', { method: 'POST', token: tB, body: { reason: '重复记账' } });
const req2 = r.data.request.id;
r = await call(`/api/bulk/payment-delete-requests/${req2}/approve`, { method: 'POST', token: tBoss, body: {} });
check('boss approves 200', r.status === 200 && r.data.request.status === 'approved', JSON.stringify(r.data));
check('payment removed after approve, deposit remains',
  orderRow('ord-pay-1').obj.payments.length === 1
  && orderRow('ord-pay-1').obj.payments[0].id === 'pay-dep');

console.log('== 4. approver direct delete + deposit field sync ==');
r = await call('/api/bulk/ord-pay-1/payments/pay-dep/delete-request', { method: 'POST', token: tA, body: {} });
check('clerkA direct delete applied:true', r.status === 200 && r.data.applied === true, JSON.stringify(r.data));
check('deposit payment gone and deposit field zeroed',
  orderRow('ord-pay-1').obj.payments.length === 0 && orderRow('ord-pay-1').obj.deposit === 0);
r = await call('/api/bulk/ord-pay-1/payments/pay-dep/delete-request', { method: 'POST', token: tA, body: {} });
check('deleting missing payment 404', r.status === 404, JSON.stringify(r.data));

console.log('== 5. legacy order without payments[] ==');
const legacy = {
  order_no: 'DH-LEGACY-1', status: 'pending', customer_name: 'Old Co',
  currency: 'K', deposit: 3000, created_at: 1765000000000,
  items: [{ style: '衬衫', sizes: { L: 50 }, unit_price: 100 }],
};
r = await push(tB, [{ table: 'bulk_orders', id: 'ord-legacy-1', data: legacy }]);
check('legacy order (no payments) pushes fine', r.status === 200, JSON.stringify(r.data));
// frontend materialises the deposit as first payment exactly once
const depLegacy = pay('pay-legacy-dep', 3000, 'ZMW', 1, { is_deposit: true, date: '2026-12-06' });
r = await push(tB, [{ table: 'bulk_orders', id: 'ord-legacy-1', data: { ...legacy, payments: [depLegacy] } }]);
check('materialised deposit payment pushes fine', r.status === 200, JSON.stringify(r.data));
check('legacy paid = deposit once (no double count)',
  orderRow('ord-legacy-1').obj.payments.reduce((s, p) => s + p.converted, 0) === 3000);
// approver may still push a payment removal directly (approve perm)
r = await push(tA, [{ table: 'bulk_orders', id: 'ord-legacy-1', data: { ...legacy, deposit: 0, payments: [] } }]);
check('approver push removing payment allowed', r.status === 200, JSON.stringify(r.data));

console.log('== 6. notifications + audit + backup + clear ==');
const notifs = sqlite.prepare("SELECT type FROM notifications WHERE type LIKE 'payment_delete%'").all();
check('approvers notified of request, requester of decisions',
  notifs.some((n) => n.type === 'payment_delete_request')
  && notifs.filter((n) => n.type === 'payment_delete_decision').length === 2,
  JSON.stringify(notifs));
const audits = sqlite.prepare("SELECT action FROM audit_log WHERE action LIKE 'payment_delete%'").all().map((a) => a.action);
check('audit rows for request/approve/reject/direct delete',
  audits.includes('payment_delete_request') && audits.includes('payment_delete_approve')
  && audits.includes('payment_delete_reject') && audits.includes('payment_delete'),
  JSON.stringify(audits));
r = await call('/api/admin/backup', { token: tCody });
check('backup includes bulk_payment_delete_requests',
  r.status === 200 && Array.isArray(r.data.tables?.bulk_payment_delete_requests)
  && r.data.tables.bulk_payment_delete_requests.length === 2,
  JSON.stringify(Object.keys(r.data.tables || {})));
r = await call('/api/admin/clear', { method: 'POST', token: tCody, body: { scope: 'bulk', confirm: true } });
check('clear bulk 200', r.status === 200, JSON.stringify(r.data));
check('clear bulk removes payment delete requests',
  sqlite.prepare('SELECT COUNT(*) AS n FROM bulk_payment_delete_requests').get().n === 0);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
