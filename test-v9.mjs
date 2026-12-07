// Local test harness for zptb-api v9 (audit fixes: PO visibility on
// push, cumulative low-stock, record-type permissions, delete-request
// business permission + rate limits, admin fine-grained permissions,
// least-privilege new accounts, optimistic locking, atomic batches,
// delete-approval scrubbing, PO stock-in existence/visibility, limits
// + photo ownership, login lockout + hash upgrade + session revoke,
// code registry normalization/warnings, strict backup manifest,
// account-list gating, case-insensitive usernames, retention cleanup).
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v9.mjs   (exit 0 = all pass)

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
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}
// migrate-v9 ALTER would duplicate schema.sql's table_name; apply the rest.
for (const stmt of splitSql(readFileSync(join(DIR, 'migrate-v9.sql'), 'utf8'))) {
  if (/ALTER TABLE notifications ADD COLUMN/i.test(stmt)) continue;
  sqlite.exec(stmt);
}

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

const PW = 'test-password-9';
const cody = seedUser('Cody', 'admin', PW);
const boss = seedUser('laoban', 'staff', PW, '老板');
const caigou = seedUser('caigou', 'staff', PW, '采购');
const clerk = seedUser('clerk', 'staff', PW, '文员');
const clerk2 = seedUser('clerk2', 'staff', PW, '文员');
const noOut = seedUser('noout', 'staff', PW, '文员', perms((p) => { p.warehouse.outbound = false; }));
const noIn = seedUser('noin', 'staff', PW, '文员', perms((p) => { p.warehouse.inbound = false; }));
const noView = seedUser('noview', 'staff', PW, '', perms((p) => {
  p.warehouse = { view: false, add: false, edit: false, check: false, inbound: false, outbound: false, export: false, manage: false };
  p.suit = { view: false, create: false, edit: false, export: false };
  p.procurement = { view: false, create: false, edit: false, export: false };
}));
const suitOnly = seedUser('suitonly', 'staff', PW, '', perms((p) => {
  p.warehouse = { view: false, add: false, edit: false, check: false, inbound: false, outbound: false, export: false, manage: false };
  p.procurement = { view: false, create: false, edit: false, export: false };
}));
const limitedAdmin = seedUser('limited', 'admin', PW, '', JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: true },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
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

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS ${name}`); }
  else { failed++; failures.push(name); console.log(`  FAIL ${name} ${extra}`); }
}

const tCody = await login(cody);
const tBoss = await login(boss);
const tCaigou = await login(caigou);
const tClerk = await login(clerk);
const tClerk2 = await login(clerk2);
const tNoOut = await login(noOut);
const tNoIn = await login(noIn);
const tNoView = await login(noView);
const tSuit = await login(suitOnly);
const tLimited = await login(limitedAdmin);

console.log('== 1. PO visibility on push; corrupt visible_to is admin-only ==');
const poSecret = randomUUID();
let r = await push(tCaigou, [{ table: 'purchase_orders', id: poSecret, data: { visible_to: [caigou.id], items: [{ name: 'secret' }] } }]);
check('create restricted PO 200', r.status === 200, JSON.stringify(r.data));
r = await push(tClerk, [{ table: 'purchase_orders', id: poSecret, data: { visible_to: ['*'], items: [] } }]);
check('invisible PO cannot be overwritten / re-audienced (403 + detail)', r.status === 403 && !!r.data.detail, JSON.stringify(r.data));
r = await push(tCaigou, [{ table: 'purchase_orders', id: randomUUID(), data: { items: [] } }]);
check('new PO without visible_to rejected 400', r.status === 400, JSON.stringify(r.data));
const poCorrupt = randomUUID();
sqlite.prepare('INSERT INTO purchase_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run(poCorrupt, JSON.stringify({ visible_to: 'everyone', items: [] }), Date.now(), caigou.id);
r = await call('/api/sync/pull?since=0', { token: tClerk });
check('corrupt visible_to PO hidden from staff pull', !r.data.rows.some((x) => x.id === poCorrupt));
r = await call('/api/sync/pull?since=0', { token: tCody });
check('corrupt visible_to PO visible to admin', r.data.rows.some((x) => x.id === poCorrupt));

console.log('== 2. low-stock cumulative replay + notified only after delivery ==');
// threshold default 10; recipients boss+caigou by duty.
const item = (code, value) => ({ code, color: '黑', size: 'M', name: 'T恤', ownership: 'own', value });
r = await push(tClerk, [
  { table: 'warehouse_sessions', id: 'ls-base', data: { date: '2026-12-01', items: [item('FG-LS-001', 100)] } },
  { table: 'warehouse_sessions', id: 'ls-out', data: { source: 'stockout', date: '2026-12-02', items: [item('FG-LS-001', 95)] } },
]);
check('count 100 then stock-out 95 -> cumulative 5 is low, boss notified',
  sqlite.prepare("SELECT COUNT(*) n FROM notifications WHERE user_id=? AND type='low_stock'").get(boss.id).n >= 1);
const alert = sqlite.prepare('SELECT * FROM low_stock_alerts WHERE code=?').get('FG-LS-001');
check('alert quantity is cumulative 5, notified=1', alert && alert.quantity === 5 && alert.notified === 1, JSON.stringify(alert));
// sole recipient is the pusher: pusher is notified too (2026-12-05)
await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_recipients: [clerk.id] } });
r = await push(tClerk, [{ table: 'warehouse_sessions', id: 'ls2-base', data: { date: '2026-12-01', items: [item('FG-LS-002', 3)] } }]);
const alert2 = sqlite.prepare('SELECT * FROM low_stock_alerts WHERE code=?').get('FG-LS-002');
check('sole recipient = pusher: pusher notified, notified=1',
  alert2 && alert2.notified === 1 &&
  sqlite.prepare("SELECT COUNT(*) n FROM notifications WHERE user_id=? AND type='low_stock'").get(clerk.id).n >= 1,
  JSON.stringify(alert2));
await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_recipients: [boss.id, caigou.id] } });
r = await push(tClerk2, [{ table: 'warehouse_sessions', id: 'ls2-touch', data: { date: '2026-12-03', items: [item('FG-LS-003', 50)] } }]);
const alert2b = sqlite.prepare('SELECT * FROM low_stock_alerts WHERE code=?').get('FG-LS-002');
check('notified stays 1 on later evaluation (no duplicate episode)', alert2b && alert2b.notified === 1, JSON.stringify(alert2b));

console.log('== 3. record-type permissions ==');
r = await push(tNoIn, [{ table: 'warehouse_sessions', id: 'tp-in', data: { source: 'stockin', items: [item('FG-TP-001', 5)] } }]);
check('new stockin without inbound 403', r.status === 403 && /inbound/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await push(tClerk, [{ table: 'warehouse_sessions', id: 'tp-out', data: { source: 'stockout', items: [item('FG-TP-002', 5)] } }]);
check('stockout created by outbound user 200', r.status === 200, JSON.stringify(r.data));
r = await push(tNoOut, [{ table: 'warehouse_sessions', id: 'tp-out', data: { items: [item('FG-TP-002', 1)] } }]);
check('relabelling stockout as count without outbound 403', r.status === 403, JSON.stringify(r.data));
r = await push(tNoOut, [{ table: 'warehouse_sessions', id: 'tp-count', data: { items: [item('FG-TP-003', 5)] } }]);
check('noout creating count sheet still 200', r.status === 200, JSON.stringify(r.data));
r = await push(tNoOut, [{ table: 'warehouse_sessions', id: 'tp-count', data: { source: 'stockout', items: [item('FG-TP-003', 5)] } }]);
check('relabelling count as stockout without outbound 403', r.status === 403, JSON.stringify(r.data));

console.log('== 4. delete-request permission + rate limit + no squatting ==');
r = await call('/api/delete-requests', { method: 'POST', token: tNoView, body: { table: 'warehouse_sessions', row_id: 'ls-base' } });
check('no-view user delete request 403 + detail', r.status === 403 && !!r.data.detail, JSON.stringify(r.data));
r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: { table: 'purchase_orders', row_id: poSecret } });
check('invisible PO delete request 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: { table: 'warehouse_sessions', row_id: 'ls-out' } });
check('clerk delete request 201', r.status === 201, JSON.stringify(r.data));
const delReq1 = r.data.request.id;
r = await call('/api/delete-requests', { method: 'POST', token: tClerk, body: { table: 'warehouse_sessions', row_id: 'ls-out' } });
check('same user duplicate 400 request_pending', r.status === 400 && r.data.error === 'request_pending', JSON.stringify(r.data));
r = await call('/api/delete-requests', { method: 'POST', token: tClerk2, body: { table: 'warehouse_sessions', row_id: 'ls-out' } });
check('another user not blocked by pending request 201', r.status === 201, JSON.stringify(r.data));

console.log('== 5/6. admin fine-grained perms + least-privilege new accounts ==');
r = await call('/api/admin/users', { token: tLimited });
check('admin with users:false cannot list accounts', r.status === 403 && /admin\.users/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/admin/backup', { token: tLimited });
check('admin with users/permissions:false cannot backup', r.status === 403, JSON.stringify(r.data));
r = await call('/api/admin/audit-log', { token: tLimited });
check('admin with users:false cannot read audit log', r.status === 403, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tLimited, body: { low_stock_threshold: 5 } });
check('admin with permissions:false cannot change settings', r.status === 403, JSON.stringify(r.data));
r = await call('/api/admin/clear', { method: 'POST', token: tLimited, body: { scope: 'suit', confirm: true } });
check('admin with clear:false cannot clear', r.status === 403, JSON.stringify(r.data));
r = await call('/api/admin/users', { method: 'POST', token: tCody, body: { username: 'newbie', password: 'long-enough-1', role: 'staff', permissions: { warehouse: { view: true, add: true, edit: true } } } });
check('create staff with partial perms 201', r.status === 201, JSON.stringify(r.data));
check('omitted outbound stored explicit false', r.data.user.permissions.warehouse.outbound === false, JSON.stringify(r.data.user.permissions));
const tNewbie = await login({ username: 'newbie', password: 'long-enough-1' });
r = await push(tNewbie, [{ table: 'warehouse_sessions', id: 'nb-out', data: { source: 'stockout', items: [item('FG-NB-001', 1)] } }]);
check('new account without outbound cannot stock out', r.status === 403, JSON.stringify(r.data));
r = await call('/api/admin/users', { method: 'POST', token: tCody, body: { username: 'NEWBIE', password: 'long-enough-1' } });
check('case-insensitive duplicate username 400', r.status === 400 && r.data.error === 'username_taken', JSON.stringify(r.data));
r = await call('/api/admin/users', { method: 'POST', token: tCody, body: { username: 'shortpw', password: 'short' } });
check('password under 8 chars 400', r.status === 400 && r.data.error === 'password_too_short', JSON.stringify(r.data));

console.log('== 7. optimistic locking + edit-approval snapshot check ==');
r = await push(tClerk, [{ table: 'warehouse_sessions', id: 'ol-1', data: { date: '2026-12-01', items: [item('FG-OL-001', 20)] } }]);
const olUpdated = sqlite.prepare('SELECT updated_at FROM warehouse_sessions WHERE id=?').get('ol-1').updated_at;
r = await push(tClerk2, [{ table: 'warehouse_sessions', id: 'ol-1', base_updated_at: olUpdated - 1000, data: { date: '2026-12-01', items: [item('FG-OL-001', 1)] } }]);
check('stale base_updated_at 409 conflict', r.status === 409 && r.data.error === 'conflict' && r.data.server_updated_at === olUpdated, JSON.stringify(r.data));
r = await push(tClerk2, [{ table: 'warehouse_sessions', id: 'ol-1', base_updated_at: olUpdated, data: { date: '2026-12-01', items: [item('FG-OL-001', 18)] } }]);
check('matching base_updated_at 200', r.status === 200, JSON.stringify(r.data));
// edit request, then underlying value changes, approval must refuse
r = await call('/api/edit-requests', { method: 'POST', token: tClerk, body: { code: 'fg-ol-001', changes: { value: 15 } } });
check('edit request with lowercase code 201, normalized', r.status === 201 && r.data.request.code === 'FG-OL-001', JSON.stringify(r.data));
const editReq = r.data.request.id;
r = await call('/api/edit-requests', { method: 'POST', token: tClerk2, body: { code: 'FG-OL-001', changes: { value: 14 } } });
check('pending match is case-normalized (duplicate blocked)', r.status === 409 && r.data.error === 'request_pending', JSON.stringify(r.data));
await push(tClerk, [{ table: 'warehouse_sessions', id: 'ol-1', data: { date: '2026-12-01', items: [item('FG-OL-001', 17)] } }]);
r = await call(`/api/edit-requests/${editReq}/approve`, { method: 'POST', token: tCody, body: {} });
check('approve after value changed 409 conflict', r.status === 409 && r.data.error === 'conflict', JSON.stringify(r.data));
r = await call(`/api/edit-requests/${editReq}/reject`, { method: 'POST', token: tCody, body: {} });
check('reject 200', r.status === 200, JSON.stringify(r.data));
r = await call(`/api/edit-requests/${editReq}/reject`, { method: 'POST', token: tCody, body: {} });
check('second reject 400 not_pending', r.status === 400 && r.data.error === 'not_pending', JSON.stringify(r.data));

console.log('== 8/9. settings validate-before-write; delete approval scrub ==');
const before = await call('/api/settings', { token: tCody });
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 3, low_stock_recipients: ['no-such-user'] } });
check('invalid recipient 400', r.status === 400, JSON.stringify(r.data));
const after = await call('/api/settings', { token: tCody });
check('threshold unchanged after failed settings write', after.data.low_stock_threshold === before.data.low_stock_threshold,
  `${before.data.low_stock_threshold} -> ${after.data.low_stock_threshold}`);
r = await call(`/api/admin/delete-requests/${delReq1}/approve`, { method: 'POST', token: tCody, body: {} });
check('approve delete 200', r.status === 200, JSON.stringify(r.data));
const tomb = sqlite.prepare('SELECT data, deleted FROM warehouse_sessions WHERE id=?').get('ls-out');
check('approved delete scrubs JSON to {}', tomb.deleted === 1 && tomb.data === '{}', JSON.stringify(tomb));
check('code registry row for deleted session removed',
  !sqlite.prepare('SELECT code FROM codes WHERE session_id=?').get('ls-out'));
r = await call('/api/sync/pull?since=0', { token: tClerk });
check('tombstone delivered on pull', r.data.rows.some((x) => x.id === 'ls-out' && x.deleted === 1));

console.log('== 10. PO stock-in existence/visibility, xls- path kept ==');
r = await call('/api/po-stock-in', { method: 'POST', token: tClerk, body: { po_id: randomUUID() } });
check('nonexistent PO stock-in 404 (no pre-claim)', r.status === 404, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tClerk, body: { po_id: poSecret } });
check('invisible PO stock-in 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tClerk, body: { po_id: 'xls-abc123' } });
check('Excel-imported xls- PO stock-in still 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tCaigou, body: { po_id: poSecret } });
check('visible PO stock-in 200', r.status === 200, JSON.stringify(r.data));

console.log('== 11. limits + photo ownership ==');
r = await push(tClerk, Array.from({ length: 501 }, (_, i) => ({ table: 'suit_orders', id: 'bulk-' + i, data: {} })));
check('push over 500 changes 400', r.status === 400, JSON.stringify(r.data));
r = await push(tClerk, [{ table: 'suit_orders', id: 'x'.repeat(129), data: {} }]);
check('id over 128 chars 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/sync/pull?since=0&limit=2', { token: tCody });
check('pull limit honoured + has_more', r.data.rows.length === 2 && r.data.has_more === true, JSON.stringify({ n: r.data.rows.length, has_more: r.data.has_more }));
const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
r = await call('/api/photos', { method: 'POST', token: tClerk, raw: png, headers: { 'X-Photo-Site': 'warehouse', 'X-Photo-Id': 'ph1', 'Content-Type': 'image/jpeg' } });
check('photo upload sniffs PNG despite jpeg claim', r.status === 200 && r.data.content_type === 'image/png' && r.data.key.startsWith('photos/warehouse/ph1/'), JSON.stringify(r.data));
const photoKey = r.data.key;
r = await call(`/api/photos/${photoKey}?site=suit`, { token: tSuit });
check('cross-site photo download 403', r.status === 403, JSON.stringify(r.data));
r = await call(`/api/photos/${photoKey}?site=warehouse`, { token: tClerk });
check('same-site photo download 200 + image/png', r.status === 200 && (r.headers.get('content-type') || '').includes('image/png'));
r = await call('/api/photos', { method: 'POST', token: tClerk, raw: new Uint8Array([1, 2, 3, 4]), headers: { 'X-Photo-Site': 'warehouse', 'X-Photo-Id': 'ph2' } });
check('non-image upload 400', r.status === 400, JSON.stringify(r.data));

console.log('== 12. login lockout, hash upgrade, session revoke, atomic code ==');
const hashBefore = sqlite.prepare('SELECT password_hash FROM users WHERE id=?').get(clerk.id).password_hash;
// Workers caps PBKDF2 at 100k, so the legacy 100k hash is already at
// the cap and stays as-is on login (no upgrade rewrite).
check('legacy 100k hash kept (Workers PBKDF2 cap)', !hashBefore.startsWith('pbkdf2-sha256$600000$'), hashBefore.slice(0, 24));
for (let i = 0; i < 10; i++) {
  await call('/api/auth/login', { method: 'POST', body: { username: 'clerk2', password: 'wrong-password' } });
}
r = await call('/api/auth/login', { method: 'POST', body: { username: 'clerk2', password: PW } });
check('login locked after 10 failures (429 even with right password)', r.status === 429 && r.data.error === 'too_many_attempts', JSON.stringify(r.data));
sqlite.prepare('DELETE FROM login_attempts').run();
const tClerk2b = await login(clerk2);
r = await call('/api/admin/users/' + clerk2.id, { method: 'PATCH', token: tCody, body: { password: 'brand-new-pass-1' } });
check('admin password reset 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/auth/me', { token: tClerk2b });
check('old session revoked after password change', r.status === 401, JSON.stringify(r.data));
r = await call('/api/auth/code', { method: 'POST', token: tClerk, body: {} });
const code = r.data.code;
const ex1 = await call('/api/auth/exchange', { method: 'POST', body: { code } });
const ex2 = await call('/api/auth/exchange', { method: 'POST', body: { code } });
check('one-time code exchanges once only', ex1.status === 200 && ex2.status === 401, `${ex1.status}/${ex2.status}`);

console.log('== 13. code registry normalization ==');
r = await push(tClerk, [{ table: 'warehouse_sessions', id: 'reg-1', data: { date: '2026-12-01', items: [item('fg-rg-001', 30)] } }]);
check('lowercase code normalized on push', r.status === 200 && Array.isArray(r.data.warnings), JSON.stringify(r.data));
check('registry stores uppercase code', !!sqlite.prepare('SELECT code FROM codes WHERE code=?').get('FG-RG-001'));

console.log('== 14/15. backup manifest, account list gating, cleanup ==');
r = await call('/api/admin/backup', { token: tCody });
check('backup has manifest counts', r.status === 200 && r.data.manifest && r.data.manifest.counts.users >= 10 &&
  r.data.manifest.counts.warehouse_sessions === r.data.tables.warehouse_sessions.length, JSON.stringify(r.data.manifest));
check('backup retention policy stated', r.data.manifest.retention_days === 90);
r = await call('/api/users', { token: tNoView });
check('account list blocked for no-permission user', r.status === 403, JSON.stringify(r.data));
r = await call('/api/users', { token: tCaigou });
check('account list allowed for procurement', r.status === 200 && r.data.users.length >= 10);
r = await call('/api/settings', { token: tClerk });
check('plain warehouse viewer gets threshold, not recipients',
  r.status === 200 && typeof r.data.low_stock_threshold === 'number' && r.data.low_stock_recipients === null, JSON.stringify(r.data));
// scheduled: old backup pruned, expired session + old notification cleaned
r2.set('backups/2020-01-01/tables.json', '{}');
sqlite.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
  .run('expired-hash', clerk.id, 1);
sqlite.prepare("INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at) VALUES (?, ?, 'x', 't', 'b', NULL, ?, ?)")
  .run(randomUUID(), clerk.id, 0, 1);
await worker.scheduled({ scheduledTime: Date.now() }, env, {});
check('scheduled prunes >90d backup', ![...r2.keys()].some((k) => k.startsWith('backups/2020-01-01')));
check('scheduled cleans expired sessions', !sqlite.prepare('SELECT token_hash FROM sessions WHERE token_hash=?').get('expired-hash'));
check('scheduled cleans old read notifications',
  sqlite.prepare('SELECT COUNT(*) n FROM notifications WHERE created_at=0').get().n === 0);
check('scheduled backup audited',
  !!sqlite.prepare("SELECT id FROM audit_log WHERE action='backup_scheduled'").get());

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length) console.log('failures:', failures.join(', '));
process.exit(failed ? 1 : 0);
