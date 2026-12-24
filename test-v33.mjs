// Local test harness for zptb-api v33 (CRM + hardware/furniture
// factory orders + NPS surveys + factory approvals):
// permission derivation for the new factory/crm sections and the
// four new approve switches, duplicate customers, order money /
// deposit payment / partial + full delivery, protected-edit and
// delete approval flows (incl. no self-approval), payment add /
// delete approval, surveys (low score, unreachable, duplicate,
// NPS formula per factory incl. foreign_trade), export gating and
// filters, amount masking in bootstrap, crm/factory file sites,
// and the hub-2026-12-24-clear-fix announcement.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v33.mjs   (exit 0 = all pass)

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
// NOTE: migrate-v33.sql deliberately NOT run: the Worker must create
// crm_customers / factory_products / factory_orders / crm_surveys /
// factory_approval_requests lazily (ensureAuxTables), so deploying
// code before the migration is safe.

// Pre-v33 stored shape: no bulk/factory/crm/approve keys at all.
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
// Explicit factory/crm objects are authoritative: hardware only,
// may add payments but never see amounts, crm view only.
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
  return r;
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
const dayMs = 24 * 60 * 60 * 1000;
const dateStr = (offsetDays) => new Date(Date.now() + offsetDays * dayMs).toISOString().slice(0, 10);

const loginCody = await login(cody);
const loginBoss = await login(boss);
const loginA = await login(clerkA);
const loginB = await login(clerkB);
const loginHw = await login(hwClerk);
const loginSelfy = await login(selfy);
const loginNone = await login(noAccess);
const tCody = loginCody.data.token;
const tBoss = loginBoss.data.token;
const tA = loginA.data.token;
const tB = loginB.data.token;
const tHw = loginHw.data.token;
const tSelfy = loginSelfy.data.token;
const tNone = loginNone.data.token;

console.log('== permission derivation ==');
{
  const p = loginBoss.data.user.permissions;
  check('boss factory all on', Object.values(p.factory).every(Boolean), JSON.stringify(p.factory));
  check('boss crm all on', Object.values(p.crm).every(Boolean), JSON.stringify(p.crm));
  check('boss new approve switches on',
    p.approve.factory_edit && p.approve.factory_delete &&
    p.approve.factory_payment_delete && p.approve.survey_edit);
}
{
  const p = loginA.data.user.permissions;
  check('clerkA factory+crm all on',
    Object.values(p.factory).every(Boolean) && Object.values(p.crm).every(Boolean));
  check('clerkA new approve switches on', p.approve.factory_edit && p.approve.survey_edit);
}
{
  const p = loginB.data.user.permissions;
  check('clerkB crm view/create/edit/survey on',
    p.crm.view && p.crm.create && p.crm.edit && p.crm.survey);
  check('clerkB crm amount/export off', !p.crm.amount_view && !p.crm.export);
  check('clerkB factory all off', Object.values(p.factory).every((v) => v === false),
    JSON.stringify(p.factory));
  check('clerkB new approve switches off',
    !p.approve.factory_edit && !p.approve.factory_delete &&
    !p.approve.factory_payment_delete && !p.approve.survey_edit);
}
{
  const p = loginHw.data.user.permissions;
  check('explicit factory object authoritative',
    p.factory.hardware_view && p.factory.payment_add &&
    !p.factory.furniture_view && !p.factory.payment_view && !p.factory.product_manage);
  check('explicit crm object authoritative (no derivation)',
    p.crm.view && !p.crm.create && !p.crm.survey && !p.crm.amount_view);
}
{
  const p = loginCody.data.user.permissions;
  check('admin factory+crm+approve all on',
    Object.values(p.factory).every(Boolean) && Object.values(p.crm).every(Boolean) &&
    p.approve.factory_edit && p.approve.survey_edit);
}

console.log('== bootstrap gating ==');
let r = await call('/api/crm/bootstrap', { token: tNone });
check('bootstrap 403 without crm/factory/bulk view', r.status === 403, `${r.status}`);
r = await call('/api/crm/bootstrap', { token: tB });
check('clerkB bootstrap ok, empty lists',
  r.status === 200 && r.data.ok && r.data.customers.length === 0 &&
  r.data.orders.length === 0 && r.data.products.length === 0, JSON.stringify(r.data));
check('stats factory_nps has foreign_trade null',
  r.data.stats.factory_nps.foreign_trade.nps === null &&
  r.data.stats.factory_nps.garment.count === 0 &&
  r.data.stats.pending_followups === 0 && r.data.stats.low_open === 0 &&
  Array.isArray(r.data.stats.overdue_balances));

console.log('== customers ==');
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    name: 'John Mwanza', company: 'Mwanza Hardware Ltd',
    phone: '+260 977 123 456', whatsapp: '0977123456', area: 'Lusaka',
    type: 'retail', status: 'potential', consent: true,
    interested_factories: ['hardware', 'foreign_trade'],
  } },
});
check('create customer', r.status === 201 && r.data.customer.id &&
  r.data.customer.owner === 'clerkB' && r.data.customer.created_at,
  JSON.stringify(r.data));
const custA = r.data.customer;
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    name: 'Different Person', company: 'Other Co', phone: '0977 123456',
    area: 'Kitwe', interested_factories: ['furniture'],
  } },
});
check('duplicate phone (normalized) 409',
  r.status === 409 && r.data.error === 'duplicate_customer' &&
  r.data.duplicates.some((d) => d.id === custA.id), JSON.stringify(r.data));
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    name: 'Someone Else', company: 'mwanza hardware ltd', phone: '0966000111',
    area: 'Kitwe', interested_factories: ['furniture'],
  } },
});
check('duplicate company (normalized) 409',
  r.status === 409 && r.data.error === 'duplicate_customer', JSON.stringify(r.data));
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { force: true, customer: {
    name: 'John Mwanza Branch', company: 'Mwanza Hardware Ltd',
    phone: '0977123456', area: 'Ndola', interested_factories: ['hardware'],
  } },
});
check('force creates despite duplicate', r.status === 201, JSON.stringify(r.data));
const custBranch = r.data.customer;
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: { name: 'No Area', phone: '0955000222', interested_factories: ['hardware'] } },
});
check('missing area 400', r.status === 400, `${r.status}`);
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    name: 'Mary Banda', phone: '0966111222', source: 'order', factory: 'furniture',
  } },
});
check('source=order allows blank area, defaults interested',
  r.status === 201 && r.data.customer.interested_factories.includes('furniture'),
  JSON.stringify(r.data));
const custB = r.data.customer;
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    name: 'Trade Buyer', company: 'ZamTrade Imports', phone: '0977000333',
    area: 'Copperbelt', type: 'wholesale', consent: false,
    interested_factories: ['foreign_trade'],
  } },
});
check('foreign_trade customer created', r.status === 201, JSON.stringify(r.data));
const custTrade = r.data.customer;
r = await call('/api/crm/customers', {
  method: 'POST', token: tB,
  body: { customer: {
    name: 'Do Not Call', phone: '0977000444', area: 'Lusaka', consent: true,
    do_not_contact: true, interested_factories: ['foreign_trade'],
  } },
});
check('do_not_contact customer created', r.status === 201);
// custA has a force-created branch duplicate, so patching it
// needs force too (the duplicate check excludes only itself).
r = await call(`/api/crm/customers/${custA.id}`, {
  method: 'PATCH', token: tB,
  body: { force: true, customer: { ...custA, status: 'visited' } },
});
check('patch customer status', r.status === 200 && r.data.customer.status === 'visited');
r = await call(`/api/crm/customers/${custA.id}`, {
  method: 'PATCH', token: tB,
  body: { customer: { ...custA, phone: custB.phone } },
});
check('patch into duplicate phone 409 (excluding self)',
  r.status === 409 && r.data.error === 'duplicate_customer', JSON.stringify(r.data));
r = await call('/api/crm/customers', {
  method: 'POST', token: tNone,
  body: { customer: { name: 'X', phone: '1', area: 'Lusaka', interested_factories: ['hardware'] } },
});
check('create customer needs crm.create', r.status === 403, `${r.status}`);

console.log('== products ==');
r = await call('/api/factory/products', {
  method: 'POST', token: tB,
  body: { product: { factory: 'hardware', name: 'Hinge', reference_price: 250 } },
});
check('product create needs product_manage', r.status === 403, `${r.status}`);
r = await call('/api/factory/products', {
  method: 'POST', token: tA,
  body: { product: { factory: 'hardware', name: 'Hinge 4 inch', spec: '4 inch', reference_price: 250, currency: 'ZMW' } },
});
check('create hardware product', r.status === 201 && r.data.product.active === true,
  JSON.stringify(r.data));
const prodHw = r.data.product;
r = await call('/api/factory/products', {
  method: 'POST', token: tA,
  body: { product: { factory: 'furniture', name: 'Office Desk', reference_price: 4500 } },
});
check('create furniture product', r.status === 201);
const prodFu = r.data.product;
r = await call('/api/factory/products', {
  method: 'POST', token: tA,
  body: { product: { factory: 'garment', name: 'Shirt' } },
});
check('product factory must be hardware/furniture', r.status === 400, `${r.status}`);
r = await call('/api/factory/products', {
  method: 'POST', token: tA,
  body: { product: { factory: 'foreign_trade', name: 'Container' } },
});
check('no foreign_trade product module', r.status === 400, `${r.status}`);

console.log('== factory orders: money, deposit, customer side effects ==');
r = await call('/api/factory/orders', {
  method: 'POST', token: tB,
  body: { order: { factory: 'hardware', customer_id: custA.id, items: [] } },
});
check('order create needs hardware_create', r.status === 403, `${r.status}`);
r = await call('/api/factory/orders', {
  method: 'POST', token: tHw,
  body: { order: { factory: 'hardware', items: [] } },
});
check('order customer_id required', r.status === 400, `${r.status}`);
r = await call('/api/factory/orders', {
  method: 'POST', token: tHw,
  body: { order: { factory: 'hardware', customer_id: 'no-such-customer', items: [] } },
});
check('order customer must exist', r.status === 400, `${r.status}`);
r = await call('/api/factory/orders', {
  method: 'POST', token: tHw,
  body: { order: {
    factory: 'hardware', customer_id: custA.id, currency: 'ZMW',
    status: 'producing', deposit: 500, delivery_date: dateStr(-1),
    items: [
      { product_id: prodHw.id, product_name: 'Hinge 4 inch', spec: '4 inch', qty: 10, unit_price: 100, delivered_qty: 0 },
      { product_name: 'Screws box', spec: 'M4', qty: 5, unit_price: 200, delivered_qty: 0 },
    ],
  } },
});
check('create hardware order totals',
  r.status === 201 && r.data.order.total === 2000 && r.data.order.balance === 1500 &&
  r.data.order.items[0].amount === 1000 && r.data.order.items[1].amount === 1000,
  JSON.stringify(r.data));
check('deposit auto-generates first payment',
  r.data.order.payments.length === 1 && r.data.order.payments[0].is_deposit === true &&
  r.data.order.payments[0].amount === 500 &&
  r.data.order.payments[0].amount_converted === 500);
check('order_no + owner filled', !!r.data.order.order_no && r.data.order.owner_id === hwClerk.id);
const hwOrder = r.data.order;
r = await call('/api/crm/bootstrap', { token: tBoss });
{
  const c = r.data.customers.find((x) => x.id === custA.id);
  check('customer moved to ordered after order', c && c.status === 'ordered', JSON.stringify(c));
  const overdue = r.data.stats.overdue_balances.find((o) => o.order_id === hwOrder.id);
  check('overdue balance detail for amount viewer',
    !!overdue && overdue.balance === 1500 && overdue.overdue_days >= 1 &&
    overdue.customer_name === 'John Mwanza' && overdue.factory === 'hardware',
    JSON.stringify(r.data.stats.overdue_balances));
}
r = await call('/api/factory/orders', {
  method: 'POST', token: tA,
  body: { order: {
    factory: 'furniture', customer_id: custB.id, currency: 'ZMW', deposit: 0,
    delivery_date: dateStr(7),
    items: [{ product_id: prodFu.id, product_name: 'Office Desk', qty: 2, unit_price: 4500, delivered_qty: 0 }],
  } },
});
check('create furniture order', r.status === 201 && r.data.order.total === 9000 &&
  r.data.order.balance === 9000 && r.data.order.payments.length === 0);
const fuOrder = r.data.order;
r = await call('/api/factory/orders', {
  method: 'POST', token: tA,
  body: { order: { factory: 'foreign_trade', customer_id: custTrade.id, items: [] } },
});
check('no foreign_trade order module', r.status === 400, `${r.status}`);

console.log('== bootstrap filtering + amount masking ==');
r = await call('/api/crm/bootstrap', { token: tHw });
{
  const o = r.data.orders.find((x) => x.id === hwOrder.id);
  check('hwClerk sees hardware order masked',
    !!o && o.total === null && o.deposit === null && o.balance === null &&
    Array.isArray(o.payments) && o.payments.length === 0 &&
    o.items.every((it) => it.unit_price === null && it.amount === null),
    JSON.stringify(o));
  check('hwClerk does not see furniture order',
    !r.data.orders.some((x) => x.id === fuOrder.id));
  const p = r.data.products.find((x) => x.id === prodHw.id);
  check('reference_price masked', !!p && p.reference_price === null);
  check('hwClerk does not see furniture product',
    !r.data.products.some((x) => x.id === prodFu.id));
  check('no overdue detail without amount view',
    r.data.stats.overdue_balances.length === 0);
  check('customers visible to factory viewer', r.data.customers.length >= 4);
}
r = await call('/api/crm/bootstrap', { token: tB });
check('clerkB sees customers+surveys but no factory orders/products',
  r.data.customers.length >= 4 && r.data.orders.length === 0 &&
  r.data.products.length === 0 && Array.isArray(r.data.surveys));
r = await call('/api/crm/bootstrap', { token: tBoss });
{
  const o = r.data.orders.find((x) => x.id === hwOrder.id);
  check('boss sees amounts', !!o && o.total === 2000 && o.balance === 1500 &&
    o.payments.length === 1 && o.items[0].unit_price === 100);
}

async function bossOrder(orderId) {
  const rr = await call('/api/crm/bootstrap', { token: tBoss });
  return rr.data.orders.find((x) => x.id === orderId);
}

console.log('== delivery: partial then delivered (masked payload) ==');
{
  const cur = await bossOrder(hwOrder.id);
  const maskedItems = cur.items.map((it, i) => ({
    ...it, unit_price: null, amount: null, delivered_qty: i === 0 ? 10 : 2,
  }));
  r = await call(`/api/factory/orders/${hwOrder.id}`, {
    method: 'PATCH', token: tHw,
    body: { order: { ...cur, total: null, deposit: null, payments: [], items: maskedItems, status: 'producing' } },
  });
  check('partial delivery direct, money preserved',
    r.status === 200 && r.data.order.status === 'partial' &&
    r.data.order.total === 2000 && r.data.order.balance === 1500,
    JSON.stringify(r.data));
}
{
  const cur = await bossOrder(hwOrder.id);
  const items = cur.items.map((it) => ({ ...it, delivered_qty: it.qty }));
  r = await call(`/api/factory/orders/${hwOrder.id}`, {
    method: 'PATCH', token: tHw,
    body: { order: { ...cur, items, status: 'producing', delivered_at: dateStr(0) } },
  });
  check('full delivery -> delivered + survey_due_date +2d',
    r.status === 200 && r.data.order.status === 'delivered' &&
    r.data.order.survey_due_date === dateStr(2), JSON.stringify(r.data.order));
  const notes = notificationsFor(hwClerk.id, 'crm_followup');
  check('follow-up notification to owner, link bulk',
    notes.length >= 1 && notes[0].link === 'bulk', JSON.stringify(notes));
}

console.log('== protected edit approval flow ==');
let approvalId;
{
  const cur = await bossOrder(hwOrder.id);
  const items = cur.items.map((it, i) => (i === 0 ? { ...it, unit_price: 120 } : it));
  r = await call(`/api/factory/orders/${hwOrder.id}`, {
    method: 'PATCH', token: tHw,
    body: { order: { ...cur, items }, reason: 'price correction' },
  });
  check('protected price edit -> 202 approval',
    r.status === 202 && r.data.approval_required === true &&
    r.data.approval.kind === 'order_edit' && r.data.approval.status === 'pending',
    JSON.stringify(r.data));
  approvalId = r.data.approval.id;
  const after = await bossOrder(hwOrder.id);
  check('order unchanged while approval pending', after.total === 2000);
  const notes = notificationsFor(boss.id, 'factory_approval');
  check('approvers notified factory_approval link bulk',
    notes.length >= 1 && notes[0].link === 'bulk');
}
r = await call('/api/factory/approvals', { token: tBoss });
check('approver lists pending approval',
  r.status === 200 && r.data.approvals.some((a) => a.id === approvalId) &&
  r.data.count === r.data.approvals.length);
r = await call('/api/factory/approvals', { token: tB });
check('non-approver does not see others approvals',
  r.status === 200 && !r.data.approvals.some((a) => a.id === approvalId));
r = await call(`/api/factory/approvals/${approvalId}/decide`, {
  method: 'POST', token: tHw, body: { approve: true },
});
check('applicant without approve perm cannot decide', r.status === 403, `${r.status}`);
r = await call(`/api/factory/approvals/${approvalId}/decide`, {
  method: 'POST', token: tA, body: { approve: true },
});
check('clerkA approves order edit, totals recomputed',
  r.status === 200 && r.data.approval.status === 'approved' &&
  r.data.order.total === 2200 && r.data.order.balance === 1700,
  JSON.stringify(r.data));
check('applicant notified of decision',
  notificationsFor(hwClerk.id, 'factory_approval').length >= 1);
r = await call(`/api/factory/approvals/${approvalId}/decide`, {
  method: 'POST', token: tBoss, body: { approve: true },
});
// v34: re-deciding with the SAME decision is an idempotent
// success (offline queue retry); the opposite decision 409s
// (covered in test-v34).
check('already decided same decision -> 200 idempotent',
  r.status === 200 && r.data.idempotent === true &&
  r.data.approval.status === 'approved', `${r.status} ${JSON.stringify(r.data)}`);
{
  // Reject path: delivery date change.
  const cur = await bossOrder(hwOrder.id);
  r = await call(`/api/factory/orders/${hwOrder.id}`, {
    method: 'PATCH', token: tHw,
    body: { order: { ...cur, delivery_date: dateStr(30), due_date: dateStr(30) } },
  });
  check('delivery_date edit -> 202', r.status === 202, JSON.stringify(r.data));
  const rejId = r.data.approval.id;
  r = await call(`/api/factory/approvals/${rejId}/decide`, {
    method: 'POST', token: tBoss, body: { approve: false },
  });
  check('boss rejects', r.status === 200 && r.data.approval.status === 'rejected');
  const after = await bossOrder(hwOrder.id);
  check('rejected edit not applied', after.delivery_date === dateStr(-1));
}
{
  // Approver edits protected fields directly.
  const cur = await bossOrder(fuOrder.id);
  const items = cur.items.map((it) => ({ ...it, unit_price: 4000 }));
  r = await call(`/api/factory/orders/${fuOrder.id}`, {
    method: 'PATCH', token: tA, body: { order: { ...cur, items } },
  });
  check('factory_edit holder edits directly',
    r.status === 200 && r.data.order.total === 8000, JSON.stringify(r.data));
}

console.log('== no self-approval ==');
{
  r = await call('/api/factory/orders', {
    method: 'POST', token: tSelfy,
    body: { order: {
      factory: 'hardware', customer_id: custA.id, currency: 'ZMW',
      items: [{ product_name: 'Lock', qty: 1, unit_price: 300, delivered_qty: 0 }],
    } },
  });
  const selfOrder = r.data.order;
  r = await call(`/api/factory/orders/${selfOrder.id}`, {
    method: 'PATCH', token: tSelfy,
    body: { order: { ...selfOrder, items: [{ product_name: 'Lock', qty: 1, unit_price: 350, delivered_qty: 0 }] } },
  });
  check('selfy protected edit -> 202', r.status === 202, JSON.stringify(r.data));
  const selfApprovalId = r.data.approval.id;
  // Grant the approve switch after the request was filed.
  const perms = JSON.parse(sqlite.prepare('SELECT permissions FROM users WHERE id = ?')
    .get(selfy.id).permissions);
  perms.approve = { factory_edit: true };
  sqlite.prepare('UPDATE users SET permissions = ? WHERE id = ?')
    .run(JSON.stringify(perms), selfy.id);
  r = await call(`/api/factory/approvals/${selfApprovalId}/decide`, {
    method: 'POST', token: tSelfy, body: { approve: true },
  });
  check('cannot approve own request even with perm', r.status === 403, `${r.status}`);
  r = await call(`/api/factory/approvals/${selfApprovalId}/decide`, {
    method: 'POST', token: tBoss, body: { approve: false },
  });
  check('boss can decide it', r.status === 200);
  // Clean up the extra order via direct boss delete.
  r = await call(`/api/factory/orders/${selfOrder.id}/delete-request`, {
    method: 'POST', token: tBoss, body: { reason: 'test cleanup' },
  });
  check('boss direct order delete', r.status === 200 && r.data.deleted === true);
}

console.log('== payments ==');
r = await call(`/api/factory/orders/${hwOrder.id}/payments`, {
  method: 'POST', token: tB, body: { payment: { amount: 100 } },
});
check('payment add needs payment_add', r.status === 403, `${r.status}`);
r = await call(`/api/factory/orders/${hwOrder.id}/payments`, {
  method: 'POST', token: tHw, body: { payment: { amount: 0, currency: 'ZMW' } },
});
check('payment amount must be > 0', r.status === 400, `${r.status}`);
r = await call(`/api/factory/orders/${hwOrder.id}/payments`, {
  method: 'POST', token: tHw,
  body: { payment: { amount: 100, currency: 'USD', rate: 10, method: 'mobile_money' } },
});
check('foreign currency payment converted, balance updated',
  r.status === 201 && r.data.payment.amount_converted === 1000 &&
  r.data.order.balance === 700, JSON.stringify(r.data));
const usdPayment = r.data.payment;
r = await call(`/api/factory/orders/${hwOrder.id}/payments/${usdPayment.id}/delete-request`, {
  method: 'POST', token: tHw, body: { reason: 'wrong rate' },
});
check('payment delete -> 202 approval',
  r.status === 202 && r.data.approval.kind === 'payment_delete', JSON.stringify(r.data));
const payDelApproval = r.data.approval.id;
{
  const cur = await bossOrder(hwOrder.id);
  check('payment still there while pending', cur.balance === 700);
}
r = await call(`/api/factory/approvals/${payDelApproval}/decide`, {
  method: 'POST', token: tBoss, body: { approve: true },
});
check('payment delete approved, balance restored',
  r.status === 200 && r.data.order.balance === 1700, JSON.stringify(r.data));
{
  // Direct payment delete by approve holder (furniture order).
  r = await call(`/api/factory/orders/${fuOrder.id}/payments`, {
    method: 'POST', token: tA, body: { payment: { amount: 1000, currency: 'ZMW' } },
  });
  const fuPay = r.data.payment;
  check('furniture payment added', r.status === 201 && r.data.order.balance === 7000);
  r = await call(`/api/factory/orders/${fuOrder.id}/payments/${fuPay.id}/delete-request`, {
    method: 'POST', token: tBoss, body: { reason: 'duplicate' },
  });
  check('boss direct payment delete',
    r.status === 200 && r.data.deleted === true && r.data.order.balance === 8000,
    JSON.stringify(r.data));
}

console.log('== order delete approval ==');
{
  r = await call('/api/factory/orders', {
    method: 'POST', token: tHw,
    body: { order: {
      factory: 'hardware', customer_id: custB.id, currency: 'ZMW',
      items: [{ product_name: 'Nails', qty: 1, unit_price: 50, delivered_qty: 0 }],
    } },
  });
  const delOrder = r.data.order;
  r = await call(`/api/factory/orders/${delOrder.id}/delete-request`, {
    method: 'POST', token: tHw, body: { reason: 'customer cancelled' },
  });
  check('order delete -> 202 approval',
    r.status === 202 && r.data.approval.kind === 'order_delete', JSON.stringify(r.data));
  const delApproval = r.data.approval.id;
  r = await call(`/api/factory/approvals/${delApproval}/decide`, {
    method: 'POST', token: tBoss, body: { approve: false },
  });
  check('delete rejected, order kept', r.status === 200 && !!(await bossOrder(delOrder.id)));
  r = await call(`/api/factory/orders/${delOrder.id}/delete-request`, {
    method: 'POST', token: tHw, body: { reason: 'customer cancelled again' },
  });
  const delApproval2 = r.data.approval.id;
  r = await call(`/api/factory/approvals/${delApproval2}/decide`, {
    method: 'POST', token: tA, body: { approve: true },
  });
  check('delete approved, order gone',
    r.status === 200 && !(await bossOrder(delOrder.id)));
}

console.log('== surveys + NPS ==');
r = await call('/api/crm/surveys', {
  method: 'POST', token: tNone,
  body: { survey: { customer_id: custA.id, order_source: 'hardware', order_id: hwOrder.id, factory: 'hardware', contact_result: 'contacted', nps: 10 } },
});
check('survey needs crm.survey', r.status === 403, `${r.status}`);
r = await call('/api/crm/surveys', {
  method: 'POST', token: tB,
  body: { survey: { customer_id: custA.id, order_source: 'hardware', order_id: hwOrder.id, factory: 'hardware', contact_result: 'contacted' } },
});
check('contacted without nps 400', r.status === 400, `${r.status}`);
r = await call('/api/crm/surveys', {
  method: 'POST', token: tB,
  body: { survey: {
    customer_id: custA.id, order_source: 'hardware', order_id: hwOrder.id,
    factory: 'hardware', contact_result: 'contacted', attempts: 1, nps: 10,
    reason: 'great quality', tags: ['quality'],
    ratings: { quality: 5, delivery: 5, service: 5, price: 4, after_sales: 5 },
    has_issue: false, owner_name: 'clerkB',
  } },
});
check('create contacted survey nps 10',
  r.status === 201 && r.data.survey.low_status === null, JSON.stringify(r.data));
const hwSurvey = r.data.survey;
r = await call('/api/crm/surveys', {
  method: 'POST', token: tB,
  body: { survey: { customer_id: custA.id, order_source: 'hardware', order_id: hwOrder.id, factory: 'hardware', contact_result: 'contacted', nps: 9 } },
});
check('second contacted survey same order 409',
  r.status === 409 && r.data.error === 'duplicate_survey', JSON.stringify(r.data));
r = await call('/api/crm/surveys', {
  method: 'POST', token: tB,
  body: { survey: {
    customer_id: custB.id, order_source: 'furniture', order_id: fuOrder.id,
    factory: 'furniture', contact_result: 'contacted', attempts: 2, nps: 5,
    reason: 'delivery was late', has_issue: true, issue_resolved: false,
  } },
});
check('low score survey opens low_status',
  r.status === 201 && r.data.survey.low_status === 'open', JSON.stringify(r.data));
const fuSurvey = r.data.survey;
check('low NPS notified admin + boss, link bulk',
  notificationsFor(cody.id, 'crm_low_nps').length >= 1 &&
  notificationsFor(boss.id, 'crm_low_nps').length >= 1 &&
  notificationsFor(boss.id, 'crm_low_nps')[0].link === 'bulk');
// Garment NPS set: 10, 9, 7, 6, 0 -> promoters 2, detractors 2.
for (const [i, nps] of [10, 9, 7, 6, 0].entries()) {
  r = await call('/api/crm/surveys', {
    method: 'POST', token: tB,
    body: { survey: {
      customer_id: custA.id, order_source: 'bulk', order_id: `bulk-order-${i}`,
      factory: 'garment', contact_result: 'contacted', attempts: 1, nps,
    } },
  });
  if (r.status !== 201) check(`garment survey nps ${nps}`, false, JSON.stringify(r.data));
}
r = await call('/api/crm/surveys', {
  method: 'POST', token: tB,
  body: { survey: {
    customer_id: custTrade.id, order_source: 'foreign_trade', order_id: 'ft-001',
    factory: 'foreign_trade', contact_result: 'contacted', attempts: 1, nps: 9,
    reason: 'good export service',
  } },
});
check('foreign_trade survey accepted', r.status === 201, JSON.stringify(r.data));
r = await call('/api/crm/surveys', {
  method: 'POST', token: tB,
  body: { survey: {
    customer_id: custB.id, order_source: 'suit', order_id: 'suit-unreachable',
    factory: 'garment', contact_result: 'no_answer', attempts: 3,
    next_contact_date: dateStr(3),
  } },
});
check('unreachable after 3 attempts, no nps',
  r.status === 201 && r.data.survey.unreachable === true && r.data.survey.nps === null,
  JSON.stringify(r.data));
r = await call('/api/crm/bootstrap', { token: tBoss });
{
  const nps = r.data.stats.factory_nps;
  check('garment NPS formula (2 prom, 2 det, n=5)',
    nps.garment.nps === 0 && nps.garment.count === 5 && nps.garment.average === 6.4,
    JSON.stringify(nps.garment));
  check('hardware NPS 100', nps.hardware.nps === 100 && nps.hardware.count === 1 &&
    nps.hardware.average === 10, JSON.stringify(nps.hardware));
  check('furniture NPS -100', nps.furniture.nps === -100 && nps.furniture.count === 1);
  check('foreign_trade NPS computed',
    nps.foreign_trade.nps === 100 && nps.foreign_trade.count === 1 &&
    nps.foreign_trade.average === 9, JSON.stringify(nps.foreign_trade));
  check('low_open counts open low surveys', r.data.stats.low_open >= 3,
    `${r.data.stats.low_open}`);
}

console.log('== survey low handling + protected edit ==');
r = await call(`/api/crm/surveys/${fuSurvey.id}`, {
  method: 'PATCH', token: tB,
  body: { survey: { ...fuSurvey, low_status: 'closed', low_handling: '' } },
});
check('closing low without handling 400', r.status === 400, `${r.status}`);
r = await call(`/api/crm/surveys/${fuSurvey.id}`, {
  method: 'PATCH', token: tB,
  body: { survey: { ...fuSurvey, low_status: 'closed', low_handling: 'called customer, offered discount', issue_resolved: true } },
});
check('clerk closes low with handling directly',
  r.status === 200 && r.data.survey.low_status === 'closed', JSON.stringify(r.data));
r = await call(`/api/crm/surveys/${hwSurvey.id}`, {
  method: 'PATCH', token: tB,
  body: { survey: { ...hwSurvey, nps: 8 }, reason: 'customer corrected score' },
});
check('nps edit by clerk -> 202 survey_edit approval',
  r.status === 202 && r.data.approval.kind === 'survey_edit', JSON.stringify(r.data));
const surveyApproval = r.data.approval.id;
r = await call('/api/crm/bootstrap', { token: tBoss });
check('nps unchanged while pending',
  r.data.surveys.find((s) => s.id === hwSurvey.id).nps === 10);
r = await call(`/api/factory/approvals/${surveyApproval}/decide`, {
  method: 'POST', token: tBoss, body: { approve: true },
});
check('survey edit approved',
  r.status === 200 && r.data.survey.nps === 8, JSON.stringify(r.data));
r = await call('/api/crm/bootstrap', { token: tBoss });
check('hardware NPS recomputed after edit',
  r.data.stats.factory_nps.hardware.nps === 0 &&
  r.data.stats.factory_nps.hardware.average === 8,
  JSON.stringify(r.data.stats.factory_nps.hardware));

console.log('== pending follow-ups ==');
{
  r = await call('/api/factory/orders', {
    method: 'POST', token: tHw,
    body: { order: {
      factory: 'hardware', customer_id: custB.id, currency: 'ZMW',
      delivery_date: dateStr(5), delivered_at: dateStr(-3),
      items: [{ product_name: 'Bolts', qty: 2, unit_price: 10, delivered_qty: 2 }],
    } },
  });
  check('already-delivered order survey due in past',
    r.status === 201 && r.data.order.status === 'delivered' &&
    r.data.order.survey_due_date === dateStr(-1), JSON.stringify(r.data.order));
  const followOrder = r.data.order;
  const before = (await call('/api/crm/bootstrap', { token: tBoss })).data.stats.pending_followups;
  check('pending_followups counts due unsurveyed delivery', before >= 1, `${before}`);
  r = await call('/api/crm/surveys', {
    method: 'POST', token: tB,
    body: { survey: {
      customer_id: custB.id, order_source: 'hardware', order_id: followOrder.id,
      factory: 'hardware', contact_result: 'contacted', attempts: 1, nps: 10,
    } },
  });
  check('follow-up survey recorded', r.status === 201);
  const after = (await call('/api/crm/bootstrap', { token: tBoss })).data.stats.pending_followups;
  check('pending_followups drops after survey', after === before - 1, `${before} -> ${after}`);
}

console.log('== export ==');
r = await call('/api/crm/export', { method: 'POST', token: tB, body: { filters: {} } });
check('export needs crm.export', r.status === 403, `${r.status}`);
r = await call('/api/crm/export', {
  method: 'POST', token: tBoss, body: { filters: { factory: 'foreign_trade' } },
});
{
  const names = r.data.rows.map((x) => x.name);
  check('export foreign_trade filter, do_not_contact excluded',
    r.status === 200 && names.includes('John Mwanza') && names.includes('Trade Buyer') &&
    !names.includes('Do Not Call'), JSON.stringify(names));
  const row = r.data.rows.find((x) => x.name === 'Trade Buyer');
  check('export row shape',
    row && row.company === 'ZamTrade Imports' && row.area === 'Copperbelt' &&
    row.type === 'wholesale' && row.consent === false &&
    row.interested_factories.includes('foreign_trade') &&
    'phone' in row && 'whatsapp' in row && 'contact' in row && 'status' in row);
}
r = await call('/api/crm/export', {
  method: 'POST', token: tBoss,
  body: { filters: { factory: 'foreign_trade', consent_only: true } },
});
check('export consent_only',
  r.data.rows.every((x) => x.consent === true) &&
  r.data.rows.some((x) => x.name === 'John Mwanza') &&
  !r.data.rows.some((x) => x.name === 'Trade Buyer'),
  JSON.stringify(r.data.rows.map((x) => x.name)));
r = await call('/api/crm/export', {
  method: 'POST', token: tBoss, body: { filters: { area: 'Copperbelt' } },
});
check('export area filter',
  r.data.rows.length >= 1 && r.data.rows.every((x) => x.area.includes('Copperbelt')));

{
  // Multi-category customer: custA is interested in hardware AND
  // foreign_trade; any-match filtering must find them under either
  // selection, and a multi-select filter matches on any category.
  const boot = await call('/api/crm/bootstrap', { token: tBoss });
  const a = boot.data.customers.find((x) => x.id === custA.id);
  check('customer keeps multiple categories',
    a && a.interested_factories.includes('hardware') &&
    a.interested_factories.includes('foreign_trade') &&
    a.interested_factories.length === 2, JSON.stringify(a && a.interested_factories));
  r = await call('/api/crm/export', {
    method: 'POST', token: tBoss, body: { filters: { factory: ['furniture', 'foreign_trade'] } },
  });
  {
    const names = r.data.rows.map((x) => x.name);
    check('export multi-select categories match any',
      names.includes('John Mwanza') && names.includes('Trade Buyer') &&
      names.includes('Mary Banda') && !names.includes('John Mwanza Branch'),
      JSON.stringify(names));
  }
  r = await call('/api/crm/export', {
    method: 'POST', token: tBoss, body: { filters: { factory: ['garment'] } },
  });
  check('export single category excludes multi-category customer without it',
    !r.data.rows.some((x) => x.name === 'John Mwanza'),
    JSON.stringify(r.data.rows.map((x) => x.name)));
  r = await call('/api/crm/export', {
    method: 'POST', token: tBoss,
    body: { filters: { interested_factories: ['hardware', 'garment'] } },
  });
  check('export interested_factories alias matches any',
    r.data.rows.some((x) => x.name === 'John Mwanza') &&
    !r.data.rows.some((x) => x.name === 'Trade Buyer'),
    JSON.stringify(r.data.rows.map((x) => x.name)));
}

console.log('== crm/factory files ==');
const fileBody = (site) => ({
  site, name: 'note.txt', content_type: 'text/plain',
  data_base64: Buffer.from('hello zptb').toString('base64'),
});
r = await call('/api/files', { method: 'POST', token: tHw, body: fileBody('factory') });
check('factory file upload by hardware_create',
  r.status === 201 && r.data.key.startsWith('files/factory/'), JSON.stringify(r.data));
const factoryKey = r.data.key;
r = await call('/api/files', { method: 'POST', token: tB, body: fileBody('crm') });
check('crm file upload by crm.create',
  r.status === 201 && r.data.key.startsWith('files/crm/'), JSON.stringify(r.data));
const crmKey = r.data.key;
r = await call('/api/files', { method: 'POST', token: tNone, body: fileBody('crm') });
check('crm file upload denied without perms', r.status === 403, `${r.status}`);
r = await call(`/api/files/${factoryKey}`, { token: tB });
check('factory file download with crm.view',
  r.status === 200 && new TextDecoder().decode(r.bytes) === 'hello zptb');
r = await call(`/api/files/${crmKey}`, { token: tHw });
check('crm file download with factory/crm view', r.status === 200);
r = await call(`/api/files/${factoryKey}`, { token: tNone });
check('factory file download denied without view', r.status === 403, `${r.status}`);

console.log('== announcement ==');
r = await call('/api/announcements?site=hub', { token: tB });
check('hub announcement hub-2026-12-24-clear-fix bilingual',
  r.status === 200 && r.data.announcement &&
  r.data.announcement.version === 'hub-2026-12-24-clear-fix' &&
  r.data.announcement.items.length >= 4 &&
  r.data.announcement.items.every((i) => i.en && i.zh),
  JSON.stringify(r.data.announcement && r.data.announcement.version));
check('hub items cover three factories, customers/NPS, approvals, suit move',
  /hardware/i.test(JSON.stringify(r.data.announcement.items)) &&
  /NPS/.test(JSON.stringify(r.data.announcement.items)) &&
  /Pending Approvals|待审批/.test(JSON.stringify(r.data.announcement.items)) &&
  /Garment Factory|制衣厂/.test(JSON.stringify(r.data.announcement.items)));
r = await call('/api/announcements?site=learn', { token: tB });
check('learn announcement unchanged',
  r.status === 200 && r.data.announcement.version === 'learn-2026-12-20');

console.log('== lazy tables exist ==');
for (const table of ['crm_customers', 'factory_products', 'factory_orders', 'crm_surveys', 'factory_approval_requests']) {
  const row = sqlite.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?").get(table);
  check(`table ${table} created lazily`, !!row);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
