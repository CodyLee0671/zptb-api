// Local test harness for zptb-api v8 (admin one-click clear scope:
// every business row in scope is tombstoned and its JSON payload
// scrubbed — count sheets, stock-in/stock-out history and check
// records included — and the related approval queues, bell
// notifications, operation records and derived state are purged too.
// Tombstoned rows cannot be resurrected by a stale phone re-pushing
// its local copy, and pull hands phones the per-scope clear epochs.)
// Runs the real Worker code (src/index.js) against a real in-memory
// SQLite database (node:sqlite) standing in for D1, plus a stub R2.
// No network, no Cloudflare credentials, no test data on the live DB.
// Usage: node test-v8.mjs   (exit 0 = all pass)

import { DatabaseSync } from 'node:sqlite';
import { pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const DIR = dirname(fileURLToPath(import.meta.url));
const worker = (await import(join(DIR, 'src', 'index.js'))).default;

// ---------- tiny D1 shim over node:sqlite ----------
function makeDb(sqlite) {
  function wrapStmt(sql) {
    return {
      _sql: sql,
      _params: [],
      bind(...params) {
        this._params = params;
        return this;
      },
      async run() {
        const info = sqlite.prepare(this._sql).run(...this._params);
        return { meta: { changes: info.changes, last_row_id: info.lastInsertRowid ?? null } };
      },
      async first() {
        const row = sqlite.prepare(this._sql).get(...this._params);
        return row === undefined ? null : row;
      },
      async all() {
        return { results: sqlite.prepare(this._sql).all(...this._params) };
      },
    };
  }
  return {
    prepare: (sql) => wrapStmt(sql),
    async batch(stmts) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
}

// ---------- setup: fresh DB, schema + v5/v6 migrations, seed users ----------
const sqlite = new DatabaseSync(':memory:');
function splitSql(text) {
  // Strip -- comments to end of line first: some comments contain ';'
  // (e.g. the duty column comment in schema.sql), which would break a
  // naive split. No string literal in these files contains '--'.
  const noComments = text
    .split('\n')
    .map((l) => {
      const i = l.indexOf('--');
      return i >= 0 ? l.slice(0, i) : l;
    })
    .join('\n');
  return noComments
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
}
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}

// Stored shape from BEFORE v7: no outbound key anywhere. An account
// seeded with this must parse to outbound: true (staff default).
const OLD_STAFF_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: false, inbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
// Same clerk shape but with outbound explicitly turned off by an admin.
const NOOUT_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: false, inbound: false, outbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
// No warehouse access at all.
const NOVIEW_PERMS = JSON.stringify({
  warehouse: { view: false, add: false, edit: false, check: false, inbound: false, outbound: false, export: false, manage: false },
  suit: { view: false, create: false, edit: false, export: false },
  procurement: { view: false, create: false, edit: false, export: false },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});

function seedUser(username, role, password, duty = '', perms = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite
    .prepare(
      'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
    )
    .run(id, username, hash, salt, role, duty, perms ?? (role === 'admin' ? '{}' : OLD_STAFF_PERMS), Date.now());
  return { id, username, password, duty };
}

const TEST_PASSWORD = 'test-password-123';
const cody = seedUser('Cody', 'admin', TEST_PASSWORD);
const wenyuan = seedUser('wenyuan', 'staff', TEST_PASSWORD, '文员'); // old shape, no outbound key

const deletedPhotos = [];
const env = {
  DB: makeDb(sqlite),
  PHOTOS: {
    put: async () => {},
    get: async () => null,
    delete: async (key) => { deletedPhotos.push(key); },
  },
};

// ---------- HTTP driver ----------
async function call(path, { method = 'GET', token = null, body = null } = {}) {
  const headers = {};
  if (token) headers['Authorization'] = 'Bearer ' + token;
  if (body !== null) headers['Content-Type'] = 'application/json';
  const req = new Request('https://test.local' + path, {
    method,
    headers,
    body: body === null ? undefined : JSON.stringify(body),
  });
  const res = await worker.fetch(req, env);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data };
}

async function login(user) {
  const r = await call('/api/auth/login', {
    method: 'POST',
    body: { username: user.username, password: user.password },
  });
  if (r.status !== 200 || !r.data.token) throw new Error(`login failed for ${user.username}: ${r.status}`);
  return r.data.token;
}

async function push(token, changes) {
  const r = await call('/api/sync/push', { method: 'POST', token, body: { changes } });
  if (r.status !== 200) throw new Error(`push failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data;
}

async function pullSessions(token) {
  const r = await call('/api/sync/pull?since=0', { token });
  if (r.status !== 200) throw new Error(`pull failed: ${r.status} ${JSON.stringify(r.data)}`);
  const out = {};
  for (const row of r.data.rows || []) {
    if (row.table === 'warehouse_sessions' && !row.deleted) out[row.id] = row.data;
  }
  return out;
}

// ---------- assertions ----------
let passed = 0;
let failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) {
    passed++;
    console.log(`  PASS ${name}`);
  } else {
    failed++;
    failures.push(name);
    console.log(`  FAIL ${name} ${extra}`);
  }
}
function count(sql, ...params) {
  return sqlite.prepare(sql).get(...params).n;
}
function rowOf(table, id) {
  return sqlite.prepare(`SELECT * FROM ${table} WHERE id = ?`).get(id);
}

const tCody = await login(cody);
const tWenyuan = await login(wenyuan);

console.log('== clear guards ==');
let r = await call('/api/admin/clear', {
  method: 'POST',
  token: tWenyuan,
  body: { scope: 'warehouse', confirm: true },
});
check('staff cannot clear', r.status === 403, JSON.stringify(r.data));
r = await call('/api/admin/clear', {
  method: 'POST',
  token: tCody,
  body: { scope: 'warehouse' },
});
check('clear without confirm:true is 400', r.status === 400, JSON.stringify(r.data));

// ---------- seed one of everything ----------
const W_COUNT = randomUUID();
const W_IN = randomUUID();
const W_OUT = randomUUID();
const W_CHECK = randomUUID();
const SUIT = randomUUID();
const PO = randomUUID();
const item = (qty) => [
  { code: 'FG-TS-001', color: '白色', size: 'M', value: qty, unit: '件', name: 'T恤', ownership: 'own', photos: ['photos/wh1/x.jpg'] },
];
await push(tCody, [
  { table: 'warehouse_sessions', id: W_COUNT, data: { source: 'current', date: '2026-12-05', items: item(100) } },
  { table: 'warehouse_sessions', id: W_IN, data: { source: 'stockin', date: '2026-12-05', items: item(50) } },
  { table: 'warehouse_sessions', id: W_OUT, data: { source: 'stockout', date: '2026-12-05', items: item(5) } },
  { table: 'warehouse_checks', id: W_CHECK, data: { kind: 'domestic', date: '2026-12-05', items: item(50) } },
  { table: 'suit_orders', id: SUIT, data: { customer: 'A', items: [] } },
  {
    table: 'purchase_orders',
    id: PO,
    data: { transport: 'sea', shipDate: '2026-12-01', eta: '2027-01-01', visible_to: [wenyuan.id], rows: [] },
  },
]);

const now0 = Date.now();
sqlite.prepare("INSERT INTO codes (code, item_key, session_id, updated_at) VALUES ('XX-001', 'k', ?, ?)").run(W_COUNT, now0);
sqlite.prepare('INSERT INTO low_stock_alerts (code, notified, threshold, quantity, updated_at) VALUES (?, 1, 10, 5, ?)').run('FG-TS-001', now0);
sqlite.prepare('INSERT INTO po_stocked_in (po_id, stocked_in_at, stocked_in_by, session_id) VALUES (?, ?, ?, ?)').run(PO, now0, 'Cody', W_CHECK);
sqlite.prepare("INSERT INTO settings (key, value, updated_at) VALUES ('low_stock_threshold', '10', ?)").run(now0);
for (const [table, rowId] of [
  ['warehouse_sessions', W_COUNT],
  ['suit_orders', SUIT],
  ['purchase_orders', PO],
]) {
  sqlite
    .prepare(
      "INSERT INTO delete_requests (id, table_name, row_id, requested_by, requested_by_name, reason, status, created_at) VALUES (?, ?, ?, ?, 'wenyuan', '', 'pending', ?)",
    )
    .run(randomUUID(), table, rowId, wenyuan.id, now0);
}
sqlite
  .prepare(
    "INSERT INTO edit_requests (id, code, session_id, old_values, new_values, requested_by, requested_by_name, reason, status, created_at) VALUES (?, 'FG-TS-001', ?, '{}', '{}', ?, 'wenyuan', '', 'pending', ?)",
  )
  .run(randomUUID(), W_COUNT, wenyuan.id, now0);
const notifications = [
  ['edit_request', 'wenyuan 申请修改货号 FG-TS-001 的数据', 'admin-edit-requests'],
  ['edit_decision', '你申请修改货号 FG-TS-001 的数据已通过。', 'warehouse'],
  ['low_stock', '库存不足：FG-TS-001 仅剩 5 件', 'warehouse-lookup'],
  ['delete_request', 'wenyuan 申请删除仓库盘点的一行数据', 'admin-delete-requests'],
  ['delete_decision', '你申请删除仓库盘点的一行数据已通过。', 'warehouse'],
  ['po_new', '收到一张新的采购单', 'warehouse-check-domestic'],
  ['delete_request', 'wenyuan 申请删除采购单的一行数据', 'admin-delete-requests'],
  ['delete_decision', '你申请删除采购单的一行数据已通过。', 'procurement'],
  ['delete_request', 'wenyuan 申请删除西装定制的一行数据', 'admin-delete-requests'],
  ['delete_decision', '你申请删除西装定制的一行数据已通过。', 'suit'],
];
for (const [type, body, link] of notifications) {
  sqlite
    .prepare(
      'INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)',
    )
    .run(randomUUID(), cody.id, type, 't', body, link, now0);
}
const auditSeed = [
  ['settings_update', 'settings', 'low_stock_threshold=10'],
  ['po_stock_in', 'purchase_orders', PO],
  ['user_create', 'users', 'wenyuan'],
  ['clear', null, 'warehouse:{"warehouse_sessions":1}'],
  ['clear', null, 'suit:{"suit_orders":1}'],
  ['clear', null, 'procurement:{"purchase_orders":1}'],
  ['clear', null, 'all:{"warehouse_sessions":1}'],
];
for (const [action, tableName, detail] of auditSeed) {
  sqlite
    .prepare(
      'INSERT INTO audit_log (id, user_id, username, action, table_name, row_id, detail, created_at) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)',
    )
    .run(randomUUID(), cody.id, 'Cody', action, tableName, detail, now0);
}

console.log('== warehouse clear purges business + related records ==');
r = await call('/api/admin/clear', {
  method: 'POST',
  token: tCody,
  body: { scope: 'warehouse', confirm: true },
});
check('warehouse clear 200 with cleared_at', r.status === 200 && r.data.cleared_at > 0, JSON.stringify(r.data));
const clearedAt = r.data.cleared_at;
check(
  'clear counts report every purged table',
  r.data.cleared.warehouse_sessions === 3 &&
    r.data.cleared.warehouse_checks === 1 &&
    r.data.cleared.delete_requests === 1 &&
    r.data.cleared.edit_requests === 1 &&
    r.data.cleared.notifications === 5 &&
    r.data.cleared.audit_log === 8 &&
    r.data.cleared.po_stocked_in === 1,
  JSON.stringify(r.data.cleared),
);
for (const [table, id, label] of [
  ['warehouse_sessions', W_COUNT, 'count sheet'],
  ['warehouse_sessions', W_IN, 'stock-in history'],
  ['warehouse_sessions', W_OUT, 'stock-out history'],
  ['warehouse_checks', W_CHECK, 'check record'],
]) {
  const row = rowOf(table, id);
  check(`${label} tombstoned and payload scrubbed`, row.deleted === 1 && row.data === '{}' && row.updated_at === clearedAt, JSON.stringify(row));
}
check('suit order untouched by warehouse clear', rowOf('suit_orders', SUIT).deleted === 0);
check('purchase order untouched by warehouse clear', rowOf('purchase_orders', PO).deleted === 0);
check('codes / low-stock alerts / PO stock-in flags purged',
  count('SELECT COUNT(*) n FROM codes') === 0 &&
    count('SELECT COUNT(*) n FROM low_stock_alerts') === 0 &&
    count('SELECT COUNT(*) n FROM po_stocked_in') === 0);
check('low-stock settings (admin config) kept',
  sqlite.prepare("SELECT value FROM settings WHERE key = 'low_stock_threshold'").get()?.value === '10');
check('warehouse delete/edit requests purged, other scopes kept',
  count("SELECT COUNT(*) n FROM delete_requests WHERE table_name LIKE 'warehouse%'") === 0 &&
    count('SELECT COUNT(*) n FROM delete_requests') === 2 &&
    count('SELECT COUNT(*) n FROM edit_requests') === 0);
check('warehouse notifications purged, PO/suit notifications kept',
  count('SELECT COUNT(*) n FROM notifications') === 6 &&
    count("SELECT COUNT(*) n FROM notifications WHERE type = 'po_new'") === 2);
check('warehouse operation records purged',
  count("SELECT COUNT(*) n FROM audit_log WHERE table_name LIKE 'warehouse%'") === 0 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE action IN ('settings_update', 'po_stock_in', 'po_stock_in_duplicate')") === 0 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE action = 'clear' AND (detail LIKE 'warehouse:%' OR detail LIKE 'all:%')") === 1);
check('account + other-scope operation records kept',
  count("SELECT COUNT(*) n FROM audit_log WHERE action = 'user_create'") === 1 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE table_name = 'suit_orders'") === 1 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE table_name = 'purchase_orders'") === 1);
check('warehouse photos deleted from R2', deletedPhotos.includes('photos/wh1/x.jpg'), JSON.stringify(deletedPhotos));

console.log('== tombstones + clear epoch reach phones; stale push cannot resurrect ==');
r = await call(`/api/sync/pull?since=${clearedAt}`, { token: tCody });
const tombstones = (r.data.rows || []).filter((row) => row.deleted === 1);
check('pull at the clear timestamp still delivers the tombstones',
  tombstones.length === 4 && tombstones.every((row) => row.data && Object.keys(row.data).length === 0),
  JSON.stringify(r.data.rows));
check('pull carries the warehouse clear epoch', r.data.clear_epochs?.warehouse === clearedAt, JSON.stringify(r.data.clear_epochs));
const W_NEW = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCody,
  body: {
    changes: [
      { table: 'warehouse_sessions', id: W_OUT, data: { source: 'stockout', items: item(5) } },
      { table: 'warehouse_sessions', id: W_NEW, data: { source: 'current', items: item(7) } },
    ],
  },
});
check('stale re-push of a cleared row is skipped, new row still applies',
  r.status === 200 && r.data.applied === 1 &&
    r.data.skipped_deleted?.length === 1 && r.data.skipped_deleted[0].id === W_OUT,
  JSON.stringify(r.data));
check('cleared row stays tombstoned after stale push', rowOf('warehouse_sessions', W_OUT).deleted === 1);
check('new row after clear is stored live', rowOf('warehouse_sessions', W_NEW).deleted === 0);

console.log('== procurement clear ==');
r = await call('/api/po-stock-in', { method: 'POST', token: tCody, body: { po_id: PO } });
check('PO can be stocked in again after warehouse clear purged the flag', r.status === 200, JSON.stringify(r.data));
r = await call('/api/admin/clear', {
  method: 'POST',
  token: tCody,
  body: { scope: 'procurement', confirm: true },
});
check('procurement clear 200', r.status === 200, JSON.stringify(r.data));
check('PO tombstoned and payload scrubbed',
  rowOf('purchase_orders', PO).deleted === 1 && rowOf('purchase_orders', PO).data === '{}');
check('procurement requests/notifications/flags purged, suit kept',
  count('SELECT COUNT(*) n FROM po_stocked_in') === 0 &&
    count("SELECT COUNT(*) n FROM delete_requests WHERE table_name = 'purchase_orders'") === 0 &&
    count('SELECT COUNT(*) n FROM notifications') === 2 &&
    count("SELECT COUNT(*) n FROM delete_requests WHERE table_name = 'suit_orders'") === 1);
check('procurement operation records purged',
  count("SELECT COUNT(*) n FROM audit_log WHERE table_name = 'purchase_orders'") === 0 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE action LIKE 'po_stock_in%'") === 0);
r = await call('/api/po-stock-in', { method: 'POST', token: tCody, body: { po_id: PO } });
check('cleared PO cannot be stocked in again', r.status === 404, JSON.stringify(r.data));
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCody,
  body: { changes: [{ table: 'purchase_orders', id: PO, data: { rows: [] } }] },
});
check('stale re-push of cleared PO is skipped',
  r.status === 200 && r.data.applied === 0 && r.data.skipped_deleted?.length === 1,
  JSON.stringify(r.data));

console.log('== suit clear ==');
r = await call('/api/admin/clear', {
  method: 'POST',
  token: tCody,
  body: { scope: 'suit', confirm: true },
});
check('suit clear 200', r.status === 200, JSON.stringify(r.data));
check('suit order tombstoned and payload scrubbed',
  rowOf('suit_orders', SUIT).deleted === 1 && rowOf('suit_orders', SUIT).data === '{}');
check('suit requests and notifications purged',
  count('SELECT COUNT(*) n FROM delete_requests') === 0 &&
    count('SELECT COUNT(*) n FROM notifications') === 0);
check('suit operation records purged, warehouse records kept',
  count("SELECT COUNT(*) n FROM audit_log WHERE table_name = 'suit_orders'") === 0 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE table_name = 'warehouse_sessions'") === 1);

console.log('== all clear leaves accounts + config + one clear record ==');
r = await call('/api/admin/clear', {
  method: 'POST',
  token: tCody,
  body: { scope: 'all', confirm: true },
});
check('all clear 200', r.status === 200, JSON.stringify(r.data));
check('remaining live warehouse row tombstoned', rowOf('warehouse_sessions', W_NEW).deleted === 1);
check('all requests and notifications gone',
  count('SELECT COUNT(*) n FROM delete_requests') === 0 &&
    count('SELECT COUNT(*) n FROM edit_requests') === 0 &&
    count('SELECT COUNT(*) n FROM notifications') === 0);
check('business operation records gone; account record + this clear kept',
  count("SELECT COUNT(*) n FROM audit_log WHERE table_name IN ('warehouse_sessions', 'warehouse_checks', 'suit_orders', 'purchase_orders')") === 0 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE action = 'user_create'") === 1 &&
    count("SELECT COUNT(*) n FROM audit_log WHERE action = 'clear'") === 1);
check('accounts untouched', count('SELECT COUNT(*) n FROM users') === 2);
r = await call('/api/sync/pull?since=0', { token: tCody });
check('pull carries all three clear epochs',
  r.data.clear_epochs?.warehouse === r.data.clear_epochs?.suit &&
    r.data.clear_epochs?.suit === r.data.clear_epochs?.procurement &&
    r.data.clear_epochs?.warehouse > 0,
  JSON.stringify(r.data.clear_epochs));

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('failures:', failures.join(', '));
  process.exit(1);
}
