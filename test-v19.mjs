// Local test harness for zptb-api v19 (bulk payment permissions 查看收款/收款）:
// payments in order JSON, deposit as first payment, foreign-currency
// converted amounts, sync-push guard against removing/changing an
// uploaded payment without bulk.approve, payment delete approval
// (request / approve / reject / approver direct delete), 403 gates,
// legacy orders without payments[], backup + clear scope.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v19.mjs   (exit 0 = all pass)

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




const bulkPerms = (extra) => JSON.stringify({ ...FULL_STAFF,
  bulk: { view: true, create: true, edit: true, approve: false, export: true, ...extra } });
// explicit both off (new-account shape)
const noPay = seedUser('noPay', 'staff', PW, '文员B', bulkPerms({ payment_view: false, payment_add: false }));
// view only
const viewPay = seedUser('viewPay', 'staff', PW, '文员B', bulkPerms({ payment_view: true, payment_add: false }));
// stored complete bulk without payment keys, edit on -> derived on
const legacyEdit = seedUser('legacyEdit', 'staff', PW, '文员B', bulkPerms({}));
// approve without payment keys -> derived on; no bulk.edit (boss-like)
const bossLike = seedUser('bossLike', 'staff', PW, '老板',
  JSON.stringify({ ...FULL_STAFF, bulk: { view: true, create: false, edit: false, approve: true, export: true } }));
// view off but add on stored -> add forced off
const weird = seedUser('weird', 'staff', PW, '文员B', bulkPerms({ payment_view: false, payment_add: true }));

const tCody = await login(cody);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tNo = await login(noPay);
const tViewPay = await login(viewPay);
const tLegacy = await login(legacyEdit);
const tBossLike = await login(bossLike);
const tWeird = await login(weird);
const push = (token, changes) => call('/api/sync/push', { method: 'POST', token, body: { changes } });
const pullOrder = async (token, id) => {
  const r = await call('/api/sync/pull?since=0', { token });
  return (r.data.rows || []).find((x) => x.table === 'bulk_orders' && x.id === id);
};
const orderRow = (id) => {
  const r = sqlite.prepare('SELECT data, deleted FROM bulk_orders WHERE id = ?').get(id);
  return r ? { ...r, obj: JSON.parse(r.data) } : null;
};
const me = async (token) => (await call('/api/auth/me', { token })).data.user.permissions.bulk;
const pay = (id, amount, extra = {}) => ({
  id, amount, currency: 'ZMW', rate: 1, converted: amount,
  date: '2026-12-14', method: 'cash', received_by: '', received_by_name: 'x',
  remark: '', receipt_key: '', receipt_name: '', created_at: 1765670400000,
  is_deposit: false, ...extra,
});

console.log('== 1. derivation defaults ==');
let b = await me(tB);
check('legacy duty clerkB (no bulk key) payment_view+add derived on', b.payment_view === true && b.payment_add === true, JSON.stringify(b));
b = await me(tLegacy);
check('stored bulk without payment keys + edit -> derived on', b.payment_view === true && b.payment_add === true, JSON.stringify(b));
b = await me(tBossLike);
check('approve without payment keys -> derived on', b.payment_view === true && b.payment_add === true, JSON.stringify(b));
b = await me(tCody);
check('admin payment perms on', b.payment_view === true && b.payment_add === true, JSON.stringify(b));
b = await me(tNo);
check('explicit off stays off', b.payment_view === false && b.payment_add === false, JSON.stringify(b));
b = await me(tWeird);
check('view off forces add off', b.payment_view === false && b.payment_add === false, JSON.stringify(b));

console.log('== 2. order with payments; pull stripping ==');
const dep = pay('p-dep', 5000, { is_deposit: true });
let order = { order_no: 'DH-P19-1', status: 'pending', customer_name: 'Test', currency: 'K',
  deposit: 5000, created_at: 1765670400000,
  items: [{ style: '校服', sizes: { M: 10 }, unit_price: 1000 }], payments: [dep] };
let r = await push(tB, [{ table: 'bulk_orders', id: 'ord19', data: order }]);
check('derived clerk creates order with deposit payment', r.status === 200, JSON.stringify(r.data));
let pulled = await pullOrder(tNo, 'ord19');
check('no payment_view pull: payments stripped + hidden flag + deposit 0',
  pulled && pulled.data.payments === undefined && pulled.data.payments_hidden === true && pulled.data.deposit === 0,
  JSON.stringify(pulled?.data));
pulled = await pullOrder(tViewPay, 'ord19');
check('payment_view pull: payments present', pulled && pulled.data.payments.length === 1 && pulled.data.deposit === 5000);

console.log('== 3. no-view push merge preserves server payments ==');
const stripped = { ...order, customer_name: 'Renamed', deposit: 0, payments_hidden: true };
delete stripped.payments;
r = await push(tNo, [{ table: 'bulk_orders', id: 'ord19', data: stripped }]);
check('no-view clerk pushes edit of stripped order 200', r.status === 200, JSON.stringify(r.data));
let stored = orderRow('ord19').obj;
check('server payments + deposit preserved, edit applied, no hidden flag stored',
  stored.payments.length === 1 && stored.deposit === 5000 && stored.customer_name === 'Renamed'
  && !('payments_hidden' in stored), JSON.stringify(stored));
order = { ...order, customer_name: 'Renamed' };

console.log('== 4. payment_add gate on push ==');
const p2 = pay('p-2', 1000);
r = await push(tViewPay, [{ table: 'bulk_orders', id: 'ord19', data: { ...order, payments: [dep, p2] } }]);
check('view-only-pay clerk adding payment 403 payment_add',
  r.status === 403 && /payment_add/.test(r.data.detail || ''), JSON.stringify(r.data));
check('payment not added', orderRow('ord19').obj.payments.length === 1);
r = await push(tNo, [{ table: 'bulk_orders', id: 'ord19-new', data: { ...order, order_no: 'DH-P19-2' } }]);
check('no-pay clerk creating order with deposit payment 403', r.status === 403 && /payment_add/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await push(tNo, [{ table: 'bulk_orders', id: 'ord19-new2',
  data: { ...order, order_no: 'DH-P19-3', deposit: 0, payments: [] } }]);
check('no-pay clerk creating order without deposit 200', r.status === 200, JSON.stringify(r.data));
r = await push(tViewPay, [{ table: 'bulk_orders', id: 'ord19', data: { ...order, deposit: 6000 } }]);
check('view-only-pay changing deposit 403', r.status === 403 && /payment_add/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await push(tB, [{ table: 'bulk_orders', id: 'ord19', data: { ...order, payments: [dep, p2] } }]);
check('derived clerk adds payment 200', r.status === 200, JSON.stringify(r.data));
order = { ...order, payments: [dep, p2] };

console.log('== 5. boss-like payment_add without bulk.edit: payment-only push ==');
const p3 = pay('p-3', 2000);
r = await push(tBossLike, [{ table: 'bulk_orders', id: 'ord19', data: { ...order, payments: [dep, p2, p3] } }]);
check('bossLike adds payment without bulk.edit 200', r.status === 200, JSON.stringify(r.data));
order = { ...order, payments: [dep, p2, p3] };
r = await push(tBossLike, [{ table: 'bulk_orders', id: 'ord19', data: { ...order, customer_name: 'Sneaky' } }]);
check('bossLike non-payment edit still 403 bulk.edit', r.status === 403 && /bulk\.edit/.test(r.data.detail || ''), JSON.stringify(r.data));

console.log('== 6. delete approval unchanged + payment_view gate ==');
r = await call('/api/bulk/ord19/payments/p-2/delete-request', { method: 'POST', token: tNo, body: {} });
check('no payment_view delete request 403 payment_view', r.status === 403 && /payment_view/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/bulk/payment-delete-requests', { token: tNo });
check('no payment_view list delete requests 403', r.status === 403 && /payment_view/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/bulk/ord19/payments/p-2/delete-request', { method: 'POST', token: tViewPay, body: { reason: 'x' } });
check('viewPay files delete request 201', r.status === 201 && r.data.applied === false, JSON.stringify(r.data));
const reqId = r.data.request.id;
r = await call(`/api/bulk/payment-delete-requests/${reqId}/approve`, { method: 'POST', token: tA, body: {} });
check('clerkA approves delete 200', r.status === 200, JSON.stringify(r.data));
check('payment removed', !orderRow('ord19').obj.payments.some((x) => x.id === 'p-2'));
order = { ...order, payments: [dep, p3] };

console.log('== 7. edit-request cannot wipe/add payments without perms ==');
const strippedEdit = { ...order, customer_name: 'EditedByNoPay', deposit: 0, payments_hidden: true };
delete strippedEdit.payments;
r = await call('/api/bulk/ord19/edit-request', { method: 'POST', token: tNo,
  body: { new_data: strippedEdit, changes_summary: '改客户名' } });
check('no-view edit request 201', r.status === 201, JSON.stringify(r.data));
const editReq = r.data.request.id;
check('edit request response stripped for no-view requester',
  r.data.request.new_data.payments === undefined && r.data.request.new_data.deposit === 0,
  JSON.stringify(r.data.request.new_data));
r = await call('/api/bulk/edit-requests', { token: tNo });
check('own edit request list stripped', r.status === 200
  && r.data.requests[0].old_data.payments === undefined, JSON.stringify(r.data.requests[0]?.old_data));
r = await call(`/api/bulk/edit-requests/${editReq}/approve`, { method: 'POST', token: tA, body: {} });
check('approver approves edit 200', r.status === 200, JSON.stringify(r.data));
stored = orderRow('ord19').obj;
check('payments + deposit survive approved edit, name changed',
  stored.payments.length === 2 && stored.deposit === 5000 && stored.customer_name === 'EditedByNoPay',
  JSON.stringify(stored));
order = { ...order, customer_name: 'EditedByNoPay' };
r = await call('/api/bulk/ord19/edit-request', { method: 'POST', token: tViewPay,
  body: { new_data: { ...order, payments: [...order.payments, pay('p-9', 1)] }, changes_summary: '加付款' } });
check('view-only-pay edit request adding payment 403 payment_add',
  r.status === 403 && /payment_add/.test(r.data.detail || ''), JSON.stringify(r.data));

console.log('== 8. edit approval must not resurrect a payment deleted meanwhile ==');
// order now: payments [dep, p3], customer EditedByNoPay.
r = await call('/api/bulk/ord19/edit-request', { method: 'POST', token: tB,
  body: { new_data: { ...order, customer_name: 'EditedAgain' }, changes_summary: '改名' } });
check('edit request filed before payment delete', r.status === 201, JSON.stringify(r.data));
const editReq2 = r.data.request.id;
r = await call('/api/bulk/ord19/payments/p-3/delete-request', { method: 'POST', token: tViewPay, body: { reason: 'x' } });
check('payment delete request filed', r.status === 201, JSON.stringify(r.data));
r = await call(`/api/bulk/payment-delete-requests/${r.data.request.id}/approve`, { method: 'POST', token: tA, body: {} });
check('payment delete approved meanwhile', r.status === 200 &&
  !orderRow('ord19').obj.payments.some((x) => x.id === 'p-3'), JSON.stringify(r.data));
r = await call(`/api/bulk/edit-requests/${editReq2}/approve`, { method: 'POST', token: tA, body: {} });
check('edit approved after payment delete', r.status === 200, JSON.stringify(r.data));
stored = orderRow('ord19').obj;
check('deleted payment NOT resurrected, edit applied',
  stored.customer_name === 'EditedAgain' && stored.payments.length === 1 &&
  stored.payments[0].id === 'p-dep', JSON.stringify(stored.payments));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
