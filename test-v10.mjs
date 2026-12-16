// Local test harness for zptb-api v10 (bulk orders / 大货订单）:
// bulk permission group (view/create/edit/approve/export) with duty
// presets + legacy derivation, bulk_orders/customers sync, order
// status approval flow, generic file upload/download, pick-list
// config, warehouse pull via bulk.view, clear scope 'bulk'.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v10.mjs   (exit 0 = all pass)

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
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql', 'migrate-v10.sql']) {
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

const PW = 'test-password-10';
const cody = seedUser('Cody', 'admin', PW);
const boss = seedUser('laoban', 'staff', PW, '老板');
const clerkA = seedUser('clerkA', 'staff', PW, '文员A');
const clerkB = seedUser('clerkB', 'staff', PW, '文员B');
const clerk = seedUser('clerk', 'staff', PW, '文员');
const caigou = seedUser('caigou', 'staff', PW, '采购');
const dev = seedUser('dev', 'staff', PW, '程序员');
const designer = seedUser('designer', 'staff', PW, '设计师');
const explicitBulk = seedUser('explicit', 'staff', PW, '文员', perms((p) => { p.bulk = { view: true }; }));
const viewOnly = seedUser('viewonly', 'staff', PW, '', perms((p) => {
  p.warehouse = { view: false, add: false, edit: false, check: false, inbound: false, outbound: false, export: false, manage: false };
  p.suit = { view: false, create: false, edit: false, export: false };
  p.procurement = { view: false, create: false, edit: false, export: false };
  p.bulk = { view: true, create: false, edit: false, approve: false, export: false, payment_view: false, payment_add: false };
}));
const createOnly = seedUser('createonly', 'staff', PW, '', perms((p) => {
  p.bulk = { view: true, create: true, edit: false, approve: false, export: false };
}));
const noBulk = seedUser('nobulk', 'staff', PW, '', perms((p) => {
  p.bulk = { view: false, create: false, edit: false, approve: false, export: false, payment_view: false, payment_add: false };
}));
const limitedAdmin = seedUser('limited', 'admin', PW, '', JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: true },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  bulk: { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true },
  admin: { users: true, permissions: true, approveDelete: true, clear: true },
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

async function call(path, { method = 'GET', token = null, body = null, raw = null, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Authorization'] = 'Bearer ' + token;
  let payload = raw;
  if (body !== null) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await worker.fetch(new Request('https://api.test' + path, { method, headers: h, body: payload }), env);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, headers: res.headers };
}
async function login(user, password = user.password) {
  const r = await call('/api/auth/login', { method: 'POST', body: { username: user.username, password } });
  if (r.status !== 200) throw new Error(`login ${user.username} failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data.token;
}
const push = (token, changes) => call('/api/sync/push', { method: 'POST', token, body: { changes } });
const pull = (token) => call('/api/sync/pull?since=0', { token });
const bulkOf = async (token) => (await call('/api/auth/me', { token })).data.user.permissions.bulk;
const orderData = (no, status = 'pending', extra = {}) => ({
  order_no: no, status, customer: { name: 'Test Co' }, lines: [], ...extra,
});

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
const tCaigou = await login(caigou);
const tDev = await login(dev);
const tDesigner = await login(designer);
const tExplicit = await login(explicitBulk);
const tViewOnly = await login(viewOnly);
const tCreateOnly = await login(createOnly);
const tNoBulk = await login(noBulk);
const tLimited = await login(limitedAdmin);

console.log('== 1. bulk duty presets + legacy derivation ==');
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
check('文员 derived view+create+edit+export, no approve',
  eq(await bulkOf(tClerk), { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true }));
check('文员B derived same as 文员',
  eq(await bulkOf(tClerkB), { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true }));
check('文员A derived with approve',
  eq(await bulkOf(tClerkA), { view: true, create: true, edit: true, approve: true, export: true, payment_view: true, payment_add: true }));
check('老板 derived all true (incl. payment perms)',
  eq(await bulkOf(tBoss), { view: true, create: true, edit: true, approve: true, export: true, payment_view: true, payment_add: true }));
check('采购 derived view+create+edit+export',
  eq(await bulkOf(tCaigou), { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true }));
check('程序员 derived view+create+edit+export',
  eq(await bulkOf(tDev), { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true }));
check('custom duty 设计师 derived all false',
  eq(await bulkOf(tDesigner), { view: false, create: false, edit: false, approve: false, export: false, payment_view: false, payment_add: false }));
check('stored bulk object is authoritative (missing sub-keys false)',
  eq(await bulkOf(tExplicit), { view: true, create: false, edit: false, approve: false, export: false, payment_view: false, payment_add: false }));
check('admin all true (incl. payment perms)',
  eq(await bulkOf(tCody), { view: true, create: true, edit: true, approve: true, export: true, payment_view: true, payment_add: true }));
check('limited admin explicit approve:false wins',
  (await bulkOf(tLimited)).approve === false);

console.log('== 2. sync push/pull permissions ==');
let r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-1', data: orderData('BO-001') }]);
check('clerk creates order (bulk.create) 200', r.status === 200, JSON.stringify(r.data));
r = await push(tClerkB, [{ table: 'customers', id: 'cus-1', data: { name: 'Test Co', phone: '0977000000' } }]);
check('clerk creates customer 200', r.status === 200, JSON.stringify(r.data));
r = await push(tViewOnly, [{ table: 'bulk_orders', id: 'ord-x', data: orderData('BO-X') }]);
check('view-only cannot create order 403', r.status === 403 && /bulk\.create/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await push(tCreateOnly, [{ table: 'bulk_orders', id: 'ord-2', data: orderData('BO-002') }]);
check('create-only creates order 200', r.status === 200, JSON.stringify(r.data));
r = await push(tCreateOnly, [{ table: 'bulk_orders', id: 'ord-2', data: orderData('BO-002', 'pending', { note: 'edit' }) }]);
check('create-only cannot edit existing order 403', r.status === 403 && /bulk\.edit/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-1', data: orderData('BO-001', 'pending', { note: 'edited' }) }]);
check('clerk edits existing order (bulk.edit) 200', r.status === 200, JSON.stringify(r.data));
r = await pull(tClerkB);
check('pull includes bulk_orders + customers for bulk.view',
  r.data.rows.some((x) => x.table === 'bulk_orders' && x.id === 'ord-1') &&
  r.data.rows.some((x) => x.table === 'customers' && x.id === 'cus-1'));
r = await pull(tNoBulk);
check('pull excludes bulk tables without bulk.view',
  !r.data.rows.some((x) => x.table === 'bulk_orders' || x.table === 'customers'));
r = await push(tNoBulk, [{ table: 'bulk_orders', id: 'ord-y', data: orderData('BO-Y') }]);
check('no bulk permission cannot push order 403', r.status === 403, JSON.stringify(r.data));

console.log('== 3. status approval flow ==');
// Approver direct change (boss via preset, clerkA via preset, admin).
r = await call('/api/bulk/ord-1/status', { method: 'POST', token: tBoss, body: { status: 'producing' } });
check('boss changes status directly', r.status === 200 && r.data.applied === true && r.data.status === 'producing', JSON.stringify(r.data));
r = await call('/api/bulk/ord-1/status', { method: 'POST', token: tClerkA, body: { status: 'pending' } });
check('文员A changes status directly', r.status === 200 && r.data.applied === true, JSON.stringify(r.data));
// Clerk without approve files a request.
r = await call('/api/bulk/ord-1/status', { method: 'POST', token: tClerkB, body: { status: 'producing' } });
check('clerkB status change becomes a request 201', r.status === 201 && r.data.applied === false && r.data.request.status === 'pending', JSON.stringify(r.data));
const reqId = r.data.request.id;
check('request carries order_no + from/to',
  r.data.request.order_no === 'BO-001' && r.data.request.from_status === 'pending' && r.data.request.to_status === 'producing');
let notifs = (await call('/api/notifications', { token: tClerkA })).data.notifications;
check('文员A bell has order_status_request with link bulk + order no',
  notifs.some((n) => n.type === 'order_status_request' && n.link === 'bulk' && n.body.includes('BO-001') && n.body.includes('生产中')));
notifs = (await call('/api/notifications', { token: tBoss })).data.notifications;
check('boss bell has order_status_request', notifs.some((n) => n.type === 'order_status_request'));
notifs = (await call('/api/notifications', { token: tCody })).data.notifications;
check('admin bell has order_status_request', notifs.some((n) => n.type === 'order_status_request'));
notifs = (await call('/api/notifications', { token: tClerkB })).data.notifications;
check('requester bell has no order_status_request', !notifs.some((n) => n.type === 'order_status_request'));
// Duplicate pending request blocked.
r = await call('/api/bulk/ord-1/status', { method: 'POST', token: tClerk, body: { status: 'delivered' } });
check('second pending request for same order 409', r.status === 409, JSON.stringify(r.data));
// Lists.
r = await call('/api/bulk/status-requests', { token: tClerkA });
check('approver lists all pending', r.status === 200 && r.data.requests.some((x) => x.id === reqId && x.order_no === 'BO-001'));
r = await call('/api/bulk/status-requests', { token: tClerkB });
check('requester lists own requests', r.status === 200 && r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/status-requests', { token: tClerk });
check('other clerk does not see the request', r.status === 200 && !r.data.requests.some((x) => x.id === reqId));
r = await call('/api/bulk/status-requests', { token: tNoBulk });
check('no bulk.view cannot list requests 403', r.status === 403);
// Non-approver cannot decide.
r = await call(`/api/bulk/status-requests/${reqId}/approve`, { method: 'POST', token: tClerkB });
check('clerkB cannot approve own request 403', r.status === 403 && /approve\.bulk_edit/.test(r.data.detail || ''), JSON.stringify(r.data));
// Approve by 文员A.
r = await call(`/api/bulk/status-requests/${reqId}/approve`, { method: 'POST', token: tClerkA });
check('文员A approves', r.status === 200 && r.data.request.status === 'approved', JSON.stringify(r.data));
r = await pull(tClerkB);
const ord1 = r.data.rows.find((x) => x.table === 'bulk_orders' && x.id === 'ord-1');
check('order status is producing after approval', ord1 && ord1.data.status === 'producing', JSON.stringify(ord1?.data));
notifs = (await call('/api/notifications', { token: tClerkB })).data.notifications;
check('requester bell has order_status_decision', notifs.some((n) => n.type === 'order_status_decision' && n.link === 'bulk'));
r = await call(`/api/bulk/status-requests/${reqId}/approve`, { method: 'POST', token: tBoss });
check('deciding twice 400 not_pending', r.status === 400, JSON.stringify(r.data));
// Reject flow.
r = await call('/api/bulk/ord-1/status', { method: 'POST', token: tClerkB, body: { status: 'delivered' } });
const reqId2 = r.data.request.id;
r = await call(`/api/bulk/status-requests/${reqId2}/reject`, { method: 'POST', token: tBoss });
check('boss rejects', r.status === 200 && r.data.request.status === 'rejected', JSON.stringify(r.data));
r = await pull(tClerkB);
check('status unchanged after reject',
  r.data.rows.find((x) => x.table === 'bulk_orders' && x.id === 'ord-1').data.status === 'producing');
// Validation + missing order.
r = await call('/api/bulk/ord-1/status', { method: 'POST', token: tClerkB, body: { status: 'shipped' } });
check('invalid status 400', r.status === 400);
r = await call('/api/bulk/no-such-order/status', { method: 'POST', token: tClerkB, body: { status: 'producing' } });
check('missing order 404', r.status === 404);
r = await call('/api/bulk/ord-1/status', { method: 'POST', token: tViewOnly, body: { status: 'delivered' } });
check('view-only cannot request status change 403', r.status === 403);
// Approve when order was deleted meanwhile -> 404.
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-3', data: orderData('BO-003') }]);
r = await call('/api/bulk/ord-3/status', { method: 'POST', token: tClerkB, body: { status: 'producing' } });
const reqId3 = r.data.request.id;
sqlite.prepare("UPDATE bulk_orders SET data = '{}', deleted = 1 WHERE id = 'ord-3'").run();
r = await call(`/api/bulk/status-requests/${reqId3}/approve`, { method: 'POST', token: tBoss });
check('approve with deleted order 404', r.status === 404, JSON.stringify(r.data));

console.log('== 4. push status bypass blocked ==');
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-1', data: orderData('BO-001', 'delivered') }]);
check('clerk push status change 403 with detail', r.status === 403 && /approve\.bulk_edit/.test(r.data.detail || ''), JSON.stringify(r.data));
const noStatus = orderData('BO-001'); delete noStatus.status;
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-1', data: noStatus }]);
check('clerk push dropping status field 403', r.status === 403, JSON.stringify(r.data));
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-1', data: orderData('BO-001', 'producing', { note: 'same status edit' }) }]);
check('clerk push same status edit 200', r.status === 200, JSON.stringify(r.data));
r = await push(tBoss, [{ table: 'bulk_orders', id: 'ord-1', data: orderData('BO-001', 'delivered') }]);
check('approver push status change 200', r.status === 200, JSON.stringify(r.data));
r = await push(tCreateOnly, [{ table: 'bulk_orders', id: 'ord-4', data: orderData('BO-004', 'pending') }]);
check('new order initial pending with create 200', r.status === 200, JSON.stringify(r.data));

console.log('== 5. generic file upload/download ==');
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
r = await call('/api/files', { method: 'POST', token: tCreateOnly, body: { name: '效果图.png', content_type: 'image/png', data_base64: b64('fake-png-bytes') } });
check('create-only uploads file 201', r.status === 201 && r.data.key.startsWith('files/bulk/') && r.data.name === '效果图.png', JSON.stringify(r.data));
const fileKey = r.data.key;
const fileRow = sqlite.prepare('SELECT site, name, size FROM file_objects WHERE key = ?').get(fileKey);
check('file_objects site=bulk registered', fileRow && fileRow.site === 'bulk' && fileRow.name === '效果图.png');
r = await call('/api/files', { method: 'POST', token: tClerkB, body: { name: '纸样.dxf', content_type: 'application/dxf', data_base64: b64('dxf-content') } });
check('edit user uploads pattern file 201', r.status === 201, JSON.stringify(r.data));
const patternKey = r.data.key;
r = await call('/api/files', { method: 'POST', token: tViewOnly, body: { name: 'a.txt', content_type: 'text/plain', data_base64: b64('x') } });
check('view-only cannot upload 403', r.status === 403, JSON.stringify(r.data));
for (const bad of ['evil.html', 'evil.htm', 'evil.js', 'evil.exe', 'evil.bat', 'evil.sh', 'evil.php', 'logo.svg']) {
  r = await call('/api/files', { method: 'POST', token: tClerkB, body: { name: bad, content_type: 'application/octet-stream', data_base64: b64('x') } });
  check(`dangerous extension ${bad} rejected 400`, r.status === 400, JSON.stringify(r.data));
}
r = await call('/api/files', { method: 'POST', token: tClerkB, body: { name: 'page.txt', content_type: 'text/html', data_base64: b64('<html>') } });
check('dangerous content_type rejected 400', r.status === 400);
r = await call('/api/files', { method: 'POST', token: tClerkB, body: { name: 'a.txt', content_type: 'text/plain', data_base64: '!!!not-base64!!!' } });
check('invalid base64 400', r.status === 400);
r = await call('/api/files', { method: 'POST', token: tClerkB, body: { name: 'a.txt', content_type: 'text/plain', data_base64: b64('hello'), size: 999 } });
check('size mismatch 400', r.status === 400);
const bigB64 = Buffer.alloc(10 * 1024 * 1024 + 1, 65).toString('base64');
r = await call('/api/files', { method: 'POST', token: tClerkB, body: { name: 'big.bin', content_type: 'application/octet-stream', data_base64: bigB64 } });
check('over 10MB rejected 400', r.status === 400, JSON.stringify(r.data));
// Download.
r = await call('/api/files/' + fileKey.split('/').map(encodeURIComponent).join('/'), { token: tViewOnly });
check('bulk.view downloads file', r.status === 200 && r.data === 'fake-png-bytes', JSON.stringify(r.data));
check('download content-type + attachment + nosniff',
  r.headers.get('content-type') === 'image/png' &&
  (r.headers.get('content-disposition') || '').includes('attachment') &&
  r.headers.get('x-content-type-options') === 'nosniff');
r = await call('/api/files/' + patternKey.split('/').map(encodeURIComponent).join('/'), { token: tNoBulk });
check('no bulk.view cannot download 403', r.status === 403);
r = await call('/api/files/files/bulk/nope/missing.txt', { token: tClerkB });
check('unregistered key 404', r.status === 404);

console.log('== 6. pick-list config ==');
r = await call('/api/bulk/config', { token: tClerkB });
check('config defaults', r.status === 200 &&
  eq(r.data.sizes, ['XS', 'S', 'M', 'L', 'XL', '2XL', '3XL', '4XL', '5XL', '6XL', '均码']) &&
  eq(r.data.styles, ['T恤 T-Shirt', 'Polo衫 Polo Shirt', '校服 School Uniform', '军装 Military Uniform', '衬衫 Shirt', '裤子 Trousers', '裙子 Skirt', '外套 Jacket']) &&
  r.data.colors.length === 12 && r.data.colors.includes('藏青色 Navy'), JSON.stringify(r.data));
r = await call('/api/bulk/config', { token: tNoBulk });
check('config GET shared: warehouse/procurement/suit view also allowed', r.status === 200);
r = await call('/api/bulk/config', { method: 'POST', token: tViewOnly, body: { sizes: ['M'] } });
check('config POST needs bulk.edit 403', r.status === 403);
r = await call('/api/bulk/config', { method: 'POST', token: tClerkB, body: { sizes: ['2XS', 'XS', 'S', 'M', 'L', 'XL', '2XL', '均码'] } });
check('config POST adds 2XS', r.status === 200 && r.data.sizes[0] === '2XS', JSON.stringify(r.data));
r = await call('/api/bulk/config', { token: tBoss });
check('config persists for others', r.data.sizes.includes('2XS') && r.data.styles.includes('Polo衫 Polo Shirt'));
for (const badBody of [{ sizes: [] }, { sizes: [''] }, { sizes: ['x'.repeat(41)] }, { sizes: Array(101).fill('M') }, { styles: 'Polo' }, {}]) {
  r = await call('/api/bulk/config', { method: 'POST', token: tClerkB, body: badBody });
  check(`config invalid ${JSON.stringify(badBody).slice(0, 40)} 400`, r.status === 400, JSON.stringify(r.data));
}

console.log('== 7. warehouse pull via bulk.view ==');
r = await push(tClerk, [{ table: 'warehouse_sessions', id: 'ws-1', data: { date: '2026-12-05', items: [{ code: 'FB-CO-001', value: 100, unit: 'kg' }] } }]);
check('seed warehouse session 200', r.status === 200, JSON.stringify(r.data));
r = await pull(tViewOnly);
check('bulk.view-only pulls warehouse_sessions',
  r.data.rows.some((x) => x.table === 'warehouse_sessions' && x.id === 'ws-1'));
check('bulk.view-only does not pull warehouse_checks/suit/procurement',
  !r.data.rows.some((x) => ['warehouse_checks', 'suit_orders', 'purchase_orders'].includes(x.table)));
r = await push(tViewOnly, [{ table: 'warehouse_sessions', id: 'ws-2', data: { date: '2026-12-05', items: [] } }]);
check('bulk.view-only cannot push warehouse 403', r.status === 403, JSON.stringify(r.data));

console.log('== 8. delete request + account admin with bulk ==');
r = await call('/api/delete-requests', { method: 'POST', token: tClerkB, body: { table: 'bulk_orders', row_id: 'ord-4', reason: 'test' } });
check('clerk files delete request for order 201', r.status === 201, JSON.stringify(r.data));
const delReqId = r.data.request.id;
r = await call(`/api/admin/delete-requests/${delReqId}/approve`, { method: 'POST', token: tCody });
check('admin approves order delete', r.status === 200, JSON.stringify(r.data));
r = await pull(tClerkB);
const ord4 = r.data.rows.find((x) => x.table === 'bulk_orders' && x.id === 'ord-4');
check('deleted order tombstone scrubbed', ord4 && ord4.deleted === 1 && eq(ord4.data, {}));
// Create account with explicit bulk, then patch approve on.
r = await call('/api/admin/users', { method: 'POST', token: tCody, body: {
  username: 'newclerk', password: 'new-password-10', role: 'staff', duty: '文员B',
  permissions: { bulk: { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true } },
} });
check('admin creates account with bulk permissions 201', r.status === 201 && r.data.user.permissions.bulk.create === true, JSON.stringify(r.data));
const newClerkId = r.data.user.id;
r = await call(`/api/admin/users/${newClerkId}`, { method: 'PATCH', token: tCody, body: { permissions: { bulk: { approve: true } } } });
check('admin patches bulk.approve on (other keys kept)',
  r.status === 200 && r.data.user.permissions.bulk.approve === true && r.data.user.permissions.bulk.create === true,
  JSON.stringify(r.data));

console.log('== 9. clear scope bulk ==');
// A pending status request + its notifications exist before clear.
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-5', data: orderData('BO-005') }]);
r = await call('/api/bulk/ord-5/status', { method: 'POST', token: tClerkB, body: { status: 'producing' } });
check('pre-clear pending request filed', r.status === 201, JSON.stringify(r.data));
const filesBefore = sqlite.prepare('SELECT COUNT(*) n FROM file_objects').get().n;
check('file_objects populated before clear', filesBefore >= 2);
r = await call('/api/admin/clear', { method: 'POST', token: tCody, body: { scope: 'bulk', confirm: true } });
check('clear scope bulk 200', r.status === 200 && r.data.scope === 'bulk', JSON.stringify(r.data));
check('clear reports bulk tables + requests + files',
  r.data.cleared.bulk_orders >= 1 && r.data.cleared.customers >= 1 &&
  r.data.cleared.order_status_requests >= 1 && r.data.files_deleted >= 2, JSON.stringify(r.data.cleared));
r = await pull(tClerkB);
check('orders tombstoned after clear',
  r.data.rows.filter((x) => x.table === 'bulk_orders').every((x) => x.deleted === 1));
check('clear_epochs.bulk delivered', typeof r.data.clear_epochs.bulk === 'number' && r.data.clear_epochs.bulk > 0,
  JSON.stringify(r.data.clear_epochs));
check('warehouse data untouched by bulk clear',
  r.data.rows.some((x) => x.table === 'warehouse_sessions' && x.id === 'ws-1' && x.deleted === 0));
check('order_status_requests emptied',
  sqlite.prepare('SELECT COUNT(*) n FROM order_status_requests').get().n === 0);
check('file_objects emptied + R2 objects deleted',
  sqlite.prepare('SELECT COUNT(*) n FROM file_objects').get().n === 0 && !r2.has(fileKey) && !r2.has(patternKey));
notifs = (await call('/api/notifications', { token: tBoss })).data.notifications;
check('order notifications cleared', !notifs.some((n) => n.type.startsWith('order_status')));
// Old phone re-push of a cleared order is skipped, not resurrected.
r = await push(tClerkB, [{ table: 'bulk_orders', id: 'ord-5', data: orderData('BO-005', 'producing') }]);
check('re-push of cleared order skipped_deleted',
  r.status === 200 && r.data.skipped_deleted.some((x) => x.id === 'ord-5'), JSON.stringify(r.data));

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length) console.log('failures:', failures.join(', '));
process.exit(failed ? 1 : 0);
