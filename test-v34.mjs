// Local test harness for zptb-api v34 (offline-queue idempotency
// for CRM / hardware / furniture):
// queued creates retried with the same client id return the
// existing customer / product / factory order / survey instead
// of duplicating (and a customer replay does not trip the
// duplicate check against itself, while a different id with the
// same phone still 409s), a payment whose id is already on the
// order is not added twice, repeated order/payment delete
// requests return the existing pending approval, deciding an
// approval again with the same decision succeeds idempotently
// while the opposite decision 409s (no self-approval kept),
// POST /api/files with a client_id returns the same key on
// re-upload, and the hub-2026-12-24-clear-fix announcement.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v34.mjs   (exit 0 = all pass)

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

// Pre-v33 stored shape: no bulk/factory/crm/approve keys at all
// (duty-based derivation must keep working, as in test-v33).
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
// Hardware only, may add payments, no approve switches.
const hwClerk = seedUser('hwClerk', 'staff', PW, '', JSON.stringify({
  bulk: { view: true },
  factory: { hardware_view: true, hardware_create: true, hardware_edit: true, payment_add: true },
  crm: { view: true },
  approve: {},
}));
const selfy = seedUser('selfy', 'staff', PW, '', JSON.stringify({
  factory: { hardware_view: true, hardware_create: true, hardware_edit: true },
  crm: { view: true, create: true },
}));
const noAccess = seedUser('noAccess', 'staff', PW, '', JSON.stringify({
  warehouse: { view: true },
}));

const r2 = new Map();
const env = {
  AI: { run: async () => ({ response: 'mock' }) },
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
function notificationsFor(userId, type) {
  return sqlite.prepare('SELECT * FROM notifications WHERE user_id = ? AND type = ?')
    .all(userId, type);
}
function pendingCount(kind, orderId) {
  return sqlite.prepare(
    "SELECT COUNT(*) AS n FROM factory_approval_requests WHERE kind = ? AND order_id = ? AND status = 'pending'",
  ).get(kind, orderId).n;
}
async function bossBootstrap() {
  const rr = await call('/api/crm/bootstrap', { token: tBoss });
  if (rr.status !== 200) throw new Error(`bootstrap failed: ${rr.status}`);
  return rr.data;
}
async function bossOrder(orderId) {
  return (await bossBootstrap()).orders.find((x) => x.id === orderId);
}

const tCody = await login(cody);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tHw = await login(hwClerk);
const tSelfy = await login(selfy);
const tNone = await login(noAccess);
void tCody;

console.log('== customer create idempotent ==');
const custPayload = {
  customer: {
    id: 'cust-client-1', name: 'John Mwanza', company: 'Mwanza Hardware Ltd',
    phone: '+260 977 123 456', area: 'Lusaka',
    interested_factories: ['hardware', 'foreign_trade'],
  },
};
let r = await call('/api/crm/customers', { method: 'POST', token: tB, body: custPayload });
check('create customer with client id',
  r.status === 201 && r.data.customer.id === 'cust-client-1' && !r.data.idempotent,
  JSON.stringify(r.data));
r = await call('/api/crm/customers', { method: 'POST', token: tB, body: custPayload });
check('retry same client id returns existing, no self-duplicate 409',
  r.status === 201 && r.data.idempotent === true &&
  r.data.customer.id === 'cust-client-1' && r.data.customer.name === 'John Mwanza',
  JSON.stringify(r.data));
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: { ...custPayload.customer, name: 'Changed Name', phone: '0966000999' } },
});
check('retry same id with changed fields returns stored customer',
  r.status === 201 && r.data.customer.name === 'John Mwanza' &&
  r.data.customer.phone === '+260 977 123 456', JSON.stringify(r.data));
check('only one customer row for the client id',
  (await bossBootstrap()).customers.filter((c) => c.id === 'cust-client-1').length === 1);
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    id: 'cust-client-2', name: 'Different Person', phone: '0977 123456',
    area: 'Kitwe', interested_factories: ['furniture'],
  } },
});
check('different id, same phone is a real duplicate 409 with duplicates',
  r.status === 409 && r.data.error === 'duplicate_customer' &&
  r.data.duplicates.some((d) => d.id === 'cust-client-1'), JSON.stringify(r.data));
r = await call('/api/crm/customers', { method: 'POST', token: tNone, body: custPayload });
check('replay still needs crm.create (no leak to no-access user)',
  r.status === 403, `${r.status}`);
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    name: 'Mary Banda', phone: '0966111222', area: 'Ndola',
    interested_factories: ['furniture'],
  } },
});
check('create without client id still works (server mints id)',
  r.status === 201 && !!r.data.customer.id && r.data.customer.id !== 'cust-client-1',
  JSON.stringify(r.data));

console.log('== product create idempotent ==');
const prodPayload = {
  product: { id: 'prod-client-1', factory: 'hardware', name: 'Hinge 4 inch', reference_price: 250 },
};
r = await call('/api/factory/products', { method: 'POST', token: tA, body: prodPayload });
check('create product with client id',
  r.status === 201 && r.data.product.id === 'prod-client-1', JSON.stringify(r.data));
r = await call('/api/factory/products', {
  method: 'POST', token: tA,
  body: { product: { ...prodPayload.product, name: 'Renamed', reference_price: 999 } },
});
check('retry same product id returns stored product',
  r.status === 201 && r.data.idempotent === true &&
  r.data.product.name === 'Hinge 4 inch' && r.data.product.reference_price === 250,
  JSON.stringify(r.data));
check('only one product row for the client id',
  (await bossBootstrap()).products.filter((p) => p.id === 'prod-client-1').length === 1);
r = await call('/api/factory/products', {
  method: 'POST', token: tA,
  body: { product: { id: 'prod-client-1', factory: 'furniture', name: 'Desk' } },
});
check('same product id under other factory 409 id_conflict',
  r.status === 409 && r.data.error === 'id_conflict', JSON.stringify(r.data));
r = await call('/api/factory/products', { method: 'POST', token: tB, body: prodPayload });
check('product replay still needs product_manage', r.status === 403, `${r.status}`);

console.log('== factory order create idempotent ==');
const orderPayload = {
  order: {
    id: 'order-client-1', factory: 'hardware', customer_id: 'cust-client-1',
    currency: 'ZMW', deposit: 500,
    items: [
      { product_id: 'prod-client-1', product_name: 'Hinge 4 inch', qty: 10, unit_price: 100, delivered_qty: 0 },
      { product_name: 'Screws box', qty: 5, unit_price: 200, delivered_qty: 0 },
    ],
  },
};
r = await call('/api/factory/orders', { method: 'POST', token: tHw, body: orderPayload });
check('create order with client id, deposit payment auto-added once',
  r.status === 201 && r.data.order.id === 'order-client-1' &&
  r.data.order.total === 2000 && r.data.order.balance === 1500 &&
  r.data.order.payments.length === 1, JSON.stringify(r.data));
const orderNo = r.data.order.order_no;
r = await call('/api/factory/orders', { method: 'POST', token: tHw, body: orderPayload });
check('retry same order id returns existing order untouched',
  r.status === 201 && r.data.idempotent === true &&
  r.data.order.id === 'order-client-1' && r.data.order.order_no === orderNo &&
  r.data.order.total === 2000 && r.data.order.balance === 1500 &&
  r.data.order.payments.length === 1, JSON.stringify(r.data));
r = await call('/api/factory/orders', {
  method: 'POST', token: tHw,
  body: { order: { ...orderPayload.order, deposit: 0, items: [
    { product_name: 'Other', qty: 1, unit_price: 1, delivered_qty: 0 },
  ] } },
});
check('retry same order id with changed items returns stored order',
  r.status === 201 && r.data.order.total === 2000 && r.data.order.payments.length === 1,
  JSON.stringify(r.data));
check('only one order row for the client id',
  (await bossBootstrap()).orders.filter((o) => o.id === 'order-client-1').length === 1);
r = await call('/api/factory/orders', {
  method: 'POST', token: tA,
  body: { order: { id: 'order-client-1', factory: 'furniture', customer_id: 'cust-client-1', items: [] } },
});
check('same order id under other factory 409 id_conflict (no leak)',
  r.status === 409 && r.data.error === 'id_conflict' && !r.data.order,
  JSON.stringify(r.data));
r = await call('/api/factory/orders', {
  method: 'POST', token: tHw,
  body: { order: { id: 'order-client-1', factory: 'furniture', customer_id: 'cust-client-1', items: [] } },
});
check('order replay still needs that factory create permission',
  r.status === 403, `${r.status}`);

console.log('== payment add idempotent ==');
const payPayload = { payment: { id: 'pay-client-1', amount: 100, currency: 'ZMW', method: 'mobile_money' } };
r = await call('/api/factory/orders/order-client-1/payments',
  { method: 'POST', token: tHw, body: payPayload });
check('add payment with client id',
  r.status === 201 && r.data.payment.id === 'pay-client-1' &&
  r.data.order.balance === 1400 && r.data.order.payments.length === 2,
  JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-1/payments',
  { method: 'POST', token: tHw, body: payPayload });
check('retry same payment id does not add it twice',
  r.status === 201 && r.data.idempotent === true &&
  r.data.payment.id === 'pay-client-1' && r.data.order.balance === 1400 &&
  r.data.order.payments.length === 2, JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-1/payments', {
  method: 'POST', token: tHw,
  body: { payment: { id: 'pay-client-1', amount: 999, currency: 'ZMW' } },
});
check('retry same payment id with changed amount returns stored payment',
  r.status === 201 && r.data.payment.amount === 100 && r.data.order.balance === 1400,
  JSON.stringify(r.data));
{
  const o = await bossOrder('order-client-1');
  check('server order still has exactly one pay-client-1, balance 1400',
    o.payments.filter((p) => p.id === 'pay-client-1').length === 1 && o.balance === 1400,
    JSON.stringify(o.payments));
}
r = await call('/api/factory/orders/order-client-1/payments', {
  method: 'POST', token: tHw, body: { payment: { amount: 50, currency: 'ZMW' } },
});
check('payment without client id still adds (server mints id)',
  r.status === 201 && !!r.data.payment.id && r.data.order.balance === 1350,
  JSON.stringify(r.data));
const anonPayId = r.data.payment.id;
r = await call('/api/factory/orders/order-client-1/payments', {
  method: 'POST', token: tHw, body: { payment: { amount: 50, currency: 'ZMW' } },
});
check('second no-id payment also adds (not deduped)',
  r.status === 201 && r.data.order.balance === 1300 && r.data.order.payments.length === 4,
  JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-1/payments', {
  method: 'POST', token: tB, body: payPayload,
});
check('payment replay still needs payment_add', r.status === 403, `${r.status}`);

console.log('== payment delete request deduped while pending ==');
r = await call('/api/factory/orders/order-client-1/payments/pay-client-1/delete-request',
  { method: 'POST', token: tHw, body: { reason: 'wrong amount' } });
check('payment delete request -> 202 approval',
  r.status === 202 && r.data.approval.kind === 'payment_delete' &&
  r.data.approval.status === 'pending', JSON.stringify(r.data));
const payDelApproval = r.data.approval.id;
const bossNotesAfterFirst = notificationsFor(boss.id, 'factory_approval').length;
r = await call('/api/factory/orders/order-client-1/payments/pay-client-1/delete-request',
  { method: 'POST', token: tHw, body: { reason: 'wrong amount' } });
check('retry payment delete request returns same pending approval',
  r.status === 202 && r.data.idempotent === true &&
  r.data.approval.id === payDelApproval, JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-1/payments/pay-client-1/delete-request',
  { method: 'POST', token: tSelfy, body: { reason: 'me too' } });
check('another clerk same payment delete also returns existing pending',
  r.status === 202 && r.data.approval.id === payDelApproval, JSON.stringify(r.data));
check('only one pending payment_delete approval, approvers not re-notified',
  pendingCount('payment_delete', 'order-client-1') === 1 &&
  notificationsFor(boss.id, 'factory_approval').length === bossNotesAfterFirst);
r = await call(`/api/factory/orders/order-client-1/payments/${anonPayId}/delete-request`,
  { method: 'POST', token: tHw, body: { reason: 'different payment' } });
check('delete request for a different payment files its own approval',
  r.status === 202 && r.data.approval.id !== payDelApproval &&
  pendingCount('payment_delete', 'order-client-1') === 2, JSON.stringify(r.data));
const otherPayDelApproval = r.data.approval.id;

console.log('== decide idempotent: same decision ok, opposite 409 ==');
r = await call(`/api/factory/approvals/${otherPayDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: false } });
check('boss rejects other payment delete', r.status === 200 &&
  r.data.approval.status === 'rejected', JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${otherPayDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: false } });
check('re-decide same (reject) succeeds idempotently',
  r.status === 200 && r.data.idempotent === true &&
  r.data.approval.status === 'rejected', JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${otherPayDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: true } });
check('opposite decision after reject 409 already_decided',
  r.status === 409 && r.data.error === 'already_decided' &&
  r.data.approval.status === 'rejected', JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${payDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: true } });
check('boss approves payment delete, balance restored to 1400',
  r.status === 200 && r.data.approval.status === 'approved' &&
  r.data.order.balance === 1400 && r.data.order.payments.length === 3,
  JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${payDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: true } });
check('re-decide same (approve) succeeds, effect not re-applied',
  r.status === 200 && r.data.idempotent === true &&
  r.data.order.balance === 1400 && r.data.order.payments.length === 3,
  JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${payDelApproval}/decide`,
  { method: 'POST', token: tA, body: { approve: true } });
check('another approver re-deciding same decision also succeeds',
  r.status === 200 && r.data.idempotent === true, JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${payDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: false } });
check('opposite decision after approve 409 already_decided',
  r.status === 409 && r.data.error === 'already_decided' &&
  r.data.approval.status === 'approved', JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${payDelApproval}/decide`,
  { method: 'POST', token: tHw, body: { approve: true } });
check('decide replay still needs approve permission', r.status === 403, `${r.status}`);
{
  const o = await bossOrder('order-client-1');
  check('payment deleted exactly once after all decide retries',
    !o.payments.some((p) => p.id === 'pay-client-1') && o.balance === 1400);
}

console.log('== survey create idempotent ==');
const surveyPayload = {
  survey: {
    id: 'survey-client-1', customer_id: 'cust-client-1',
    order_source: 'hardware', order_id: 'order-client-1', factory: 'hardware',
    contact_result: 'contacted', attempts: 1, nps: 10, reason: 'great',
  },
};
r = await call('/api/crm/surveys', { method: 'POST', token: tB, body: surveyPayload });
check('create survey with client id',
  r.status === 201 && r.data.survey.id === 'survey-client-1', JSON.stringify(r.data));
r = await call('/api/crm/surveys', { method: 'POST', token: tB, body: surveyPayload });
check('retry same survey id returns existing, no duplicate_survey 409',
  r.status === 201 && r.data.idempotent === true &&
  r.data.survey.id === 'survey-client-1' && r.data.survey.nps === 10,
  JSON.stringify(r.data));
check('only one survey row for the client id',
  (await bossBootstrap()).surveys.filter((s) => s.id === 'survey-client-1').length === 1);
r = await call('/api/crm/surveys', {
  method: 'POST', token: tB,
  body: { survey: { ...surveyPayload.survey, id: 'survey-client-2', nps: 9 } },
});
check('different survey id for same order still 409 duplicate_survey',
  r.status === 409 && r.data.error === 'duplicate_survey', JSON.stringify(r.data));

console.log('== order delete request deduped while pending ==');
r = await call('/api/factory/orders', {
  method: 'POST', token: tHw,
  body: { order: {
    id: 'order-client-2', factory: 'hardware', customer_id: 'cust-client-1',
    currency: 'ZMW',
    items: [{ product_name: 'Nails', qty: 1, unit_price: 50, delivered_qty: 0 }],
  } },
});
check('create second order', r.status === 201, JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-2/delete-request',
  { method: 'POST', token: tHw, body: { reason: 'customer cancelled' } });
check('order delete request -> 202 approval',
  r.status === 202 && r.data.approval.kind === 'order_delete', JSON.stringify(r.data));
const orderDelApproval = r.data.approval.id;
const bossNotesAfterOrderDel = notificationsFor(boss.id, 'factory_approval').length;
r = await call('/api/factory/orders/order-client-2/delete-request',
  { method: 'POST', token: tHw, body: { reason: 'customer cancelled' } });
check('retry order delete request returns same pending approval',
  r.status === 202 && r.data.idempotent === true &&
  r.data.approval.id === orderDelApproval, JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-2/delete-request',
  { method: 'POST', token: tSelfy, body: { reason: 'me too' } });
check('another clerk same order delete also returns existing pending',
  r.status === 202 && r.data.approval.id === orderDelApproval, JSON.stringify(r.data));
check('only one pending order_delete approval, approvers not re-notified',
  pendingCount('order_delete', 'order-client-2') === 1 &&
  notificationsFor(boss.id, 'factory_approval').length === bossNotesAfterOrderDel);
r = await call(`/api/factory/approvals/${orderDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: false } });
check('boss rejects order delete, order kept',
  r.status === 200 && !!(await bossOrder('order-client-2')));
r = await call(`/api/factory/approvals/${orderDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: false } });
check('re-reject succeeds idempotently',
  r.status === 200 && r.data.idempotent === true, JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${orderDelApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: true } });
check('approve after reject 409', r.status === 409 &&
  r.data.error === 'already_decided', JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-2/delete-request',
  { method: 'POST', token: tBoss, body: { reason: 'cleanup' } });
check('boss direct order delete still works after rejected request',
  r.status === 200 && r.data.deleted === true && !(await bossOrder('order-client-2')),
  JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-2/delete-request',
  { method: 'POST', token: tBoss, body: { reason: 'cleanup' } });
check('retry delete of already-deleted order succeeds idempotently',
  r.status === 200 && r.data.deleted === true && r.data.idempotent === true,
  JSON.stringify(r.data));
r = await call('/api/factory/orders/no-such-order/delete-request',
  { method: 'POST', token: tBoss, body: {} });
check('delete request for never-existing order still 404', r.status === 404, `${r.status}`);
r = await call('/api/factory/orders', {
  method: 'POST', token: tHw,
  body: { order: {
    id: 'order-client-2', factory: 'hardware', customer_id: 'cust-client-1',
    currency: 'ZMW',
    items: [{ product_name: 'Nails', qty: 1, unit_price: 50, delivered_qty: 0 }],
  } },
});
check('create replay of a deleted order does not resurrect it',
  r.status === 201 && r.data.idempotent === true && !(await bossOrder('order-client-2')),
  JSON.stringify(r.data));

console.log('== no self-approval kept (pending and decided) ==');
r = await call('/api/factory/orders', {
  method: 'POST', token: tSelfy,
  body: { order: {
    id: 'order-client-3', factory: 'hardware', customer_id: 'cust-client-1',
    currency: 'ZMW',
    items: [{ product_name: 'Lock', qty: 1, unit_price: 10, delivered_qty: 0 }],
  } },
});
check('selfy creates own order', r.status === 201, JSON.stringify(r.data));
r = await call('/api/factory/orders/order-client-3/delete-request',
  { method: 'POST', token: tSelfy, body: { reason: 'oops' } });
check('selfy delete request -> 202', r.status === 202, JSON.stringify(r.data));
const selfApproval = r.data.approval.id;
// Grant the approve switch after the request was filed.
{
  const perms = JSON.parse(sqlite.prepare('SELECT permissions FROM users WHERE id = ?')
    .get(selfy.id).permissions);
  perms.approve = { factory_delete: true };
  sqlite.prepare('UPDATE users SET permissions = ? WHERE id = ?')
    .run(JSON.stringify(perms), selfy.id);
}
r = await call(`/api/factory/approvals/${selfApproval}/decide`,
  { method: 'POST', token: tSelfy, body: { approve: true } });
check('cannot approve own pending request even with perm',
  r.status === 403, `${r.status}`);
r = await call(`/api/factory/approvals/${selfApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: true } });
check('boss approves it, order gone',
  r.status === 200 && !(await bossOrder('order-client-3')));
r = await call(`/api/factory/approvals/${selfApproval}/decide`,
  { method: 'POST', token: tSelfy, body: { approve: true } });
check('applicant re-deciding own decided request still 403 (no self-approval)',
  r.status === 403, `${r.status}`);
r = await call(`/api/factory/approvals/${selfApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: true } });
check('boss re-approve succeeds idempotently',
  r.status === 200 && r.data.idempotent === true, JSON.stringify(r.data));
r = await call(`/api/factory/approvals/${selfApproval}/decide`,
  { method: 'POST', token: tBoss, body: { approve: false } });
check('boss reject after approve 409', r.status === 409, `${r.status}`);

console.log('== file upload client_id idempotent ==');
const fileBody = (extra = {}) => ({
  site: 'factory', name: 'note.txt', content_type: 'text/plain',
  data_base64: Buffer.from('hello zptb').toString('base64'),
  ...extra,
});
r = await call('/api/files', {
  method: 'POST', token: tHw, body: fileBody({ client_id: 'file-client-1' }),
});
check('upload with client_id',
  r.status === 201 && r.data.key.startsWith('files/factory/cid-') &&
  r.data.client_id === 'file-client-1', JSON.stringify(r.data));
const fileKey = r.data.key;
r = await call('/api/files', {
  method: 'POST', token: tHw, body: fileBody({ client_id: 'file-client-1' }),
});
check('re-upload same client_id returns same key idempotently',
  r.status === 201 && r.data.key === fileKey && r.data.idempotent === true,
  JSON.stringify(r.data));
check('only one stored object + registry row for the client_id',
  [...r2.keys()].filter((k) => k.includes('/cid-')).length === 1 &&
  sqlite.prepare('SELECT COUNT(*) AS n FROM file_objects WHERE owner_id = ?')
    .get(hwClerk.id).n === 1);
r = await call('/api/files', {
  method: 'POST', token: tHw,
  body: fileBody({
    client_id: 'file-client-1', name: 'renamed.txt',
    data_base64: Buffer.from('different bytes').toString('base64'),
  }),
});
check('re-upload same client_id renamed/changed still returns original key+name',
  r.status === 201 && r.data.key === fileKey && r.data.name === 'note.txt',
  JSON.stringify(r.data));
r = await call(`/api/files/${fileKey}`, { token: tBoss });
check('download returns original content',
  r.status === 200 && new TextDecoder().decode(r.bytes) === 'hello zptb');
r = await call('/api/files', {
  method: 'POST', token: tHw, body: fileBody({ client_id: 'file-client-2' }),
});
check('different client_id gets a different key',
  r.status === 201 && r.data.key !== fileKey, JSON.stringify(r.data));
r = await call('/api/files', {
  method: 'POST', token: tA, body: fileBody({ client_id: 'file-client-1' }),
});
check('same client_id under another user gets a different key',
  r.status === 201 && r.data.key !== fileKey, JSON.stringify(r.data));
{
  const a = await call('/api/files', { method: 'POST', token: tHw, body: fileBody() });
  const b = await call('/api/files', { method: 'POST', token: tHw, body: fileBody() });
  check('uploads without client_id still mint fresh keys',
    a.status === 201 && b.status === 201 && a.data.key !== b.data.key);
}
r = await call('/api/files', {
  method: 'POST', token: tHw,
  body: fileBody({
    client_id: 'file-client-1',
    data_base64: 'A'.repeat(Math.ceil((10 * 1024 * 1024) / 3) * 4 + 5),
  }),
});
check('size limit still enforced on client_id re-upload',
  r.status === 400, `${r.status}`);
r = await call('/api/files', {
  method: 'POST', token: tHw,
  body: fileBody({ client_id: 'file-client-3', name: 'evil.html' }),
});
check('blocked file type still enforced with client_id', r.status === 400, `${r.status}`);
r = await call('/api/files', {
  method: 'POST', token: tHw, body: fileBody({ client_id: 123 }),
});
check('non-string client_id 400', r.status === 400, `${r.status}`);
r = await call('/api/files', {
  method: 'POST', token: tNone, body: fileBody({ client_id: 'file-client-1' }),
});
check('file replay still needs upload permission', r.status === 403, `${r.status}`);

console.log('== announcement ==');
r = await call('/api/announcements?site=hub', { token: tB });
{
  const ann = r.data.announcement;
  const text = JSON.stringify(ann && ann.items);
  check('hub announcement hub-2026-12-24-clear-fix bilingual offline wording',
    r.status === 200 && ann && ann.version === 'hub-2026-12-24-clear-fix' &&
    ann.items.length >= 4 && ann.items.every((i) => i.en && i.zh) &&
    /Upload to server/.test(text) && /一键上传服务器/.test(text) &&
    /Refresh \/ Pull/.test(text) && /刷新拉取/.test(text) &&
    /先存本机/.test(text) && /Zambia/.test(text) && /赞比亚/.test(text),
    JSON.stringify(ann && ann.version));
}
r = await call('/api/announcements?site=learn', { token: tB });
check('learn announcement unchanged',
  r.status === 200 && r.data.announcement.version === 'learn-2026-12-20');

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
