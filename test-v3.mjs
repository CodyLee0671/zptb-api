// Local test harness for zptb-api v3 (notifications).
// Runs the real Worker code (src/index.js) against a real in-memory
// SQLite database (node:sqlite) standing in for D1, plus a stub R2.
// No network, no Cloudflare credentials, no test data on the live DB.
// Usage: node test-v3.mjs   (exit 0 = all pass)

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

// ---------- setup: fresh DB, schema + v3 migration, seed users ----------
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
for (const file of ['schema.sql', 'migrate-v3.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}

const STAFF_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: false, inbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});

function seedUser(username, role, password) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite
    .prepare(
      'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
    )
    .run(id, username, hash, salt, role, '', role === 'admin' ? '{}' : STAFF_PERMS, Date.now());
  return { id, username, password };
}

const TEST_PASSWORD = 'test1234';
const cody = seedUser('Cody', 'admin', TEST_PASSWORD);
const admin2 = seedUser('Admin2', 'admin', TEST_PASSWORD);
const caigou = seedUser('caigou', 'staff', TEST_PASSWORD);
const wenyuan = seedUser('wenyuan', 'staff', TEST_PASSWORD);
const wenyuan2 = seedUser('wenyuan2', 'staff', TEST_PASSWORD);

const env = {
  DB: makeDb(sqlite),
  PHOTOS: { put: async () => {}, get: async () => null, delete: async () => {} },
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

async function listNotifs(token) {
  const r = await call('/api/notifications?limit=50&offset=0', { token });
  if (r.status !== 200) throw new Error(`list notifications failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data;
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
function hasBody(list, type, substr) {
  return list.some((n) => n.type === type && typeof n.body === 'string' && n.body.includes(substr));
}
function countType(list, type) {
  return list.filter((n) => n.type === type).length;
}

// ---------- run ----------
const tCody = await login(cody);
const tAdmin2 = await login(admin2);
const tCaigou = await login(caigou);
const tWenyuan = await login(wenyuan);
const tWenyuan2 = await login(wenyuan2);

console.log('== (a) delete request notifies all admins ==');
// wenyuan pushes a warehouse session, then files a delete request for it
const s1 = randomUUID();
let r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: { changes: [{ table: 'warehouse_sessions', id: s1, data: { title: 'test count' } }] },
});
check('push warehouse session 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/delete-requests', {
  method: 'POST',
  token: tWenyuan,
  body: { table: 'warehouse_sessions', row_id: s1, reason: '重复录入' },
});
check('create delete request 201', r.status === 201, JSON.stringify(r.data));
const reqId1 = r.data.request.id;

let nCody = await listNotifs(tCody);
let nAdmin2 = await listNotifs(tAdmin2);
let nCaigou = await listNotifs(tCaigou);
let nWenyuan = await listNotifs(tWenyuan);
check('admin Cody got 1 delete_request', countType(nCody.notifications, 'delete_request') === 1);
check(
  'delete_request body has requester + table + reason',
  hasBody(nCody.notifications, 'delete_request', 'wenyuan') &&
    hasBody(nCody.notifications, 'delete_request', '仓库盘点') &&
    hasBody(nCody.notifications, 'delete_request', '重复录入'),
);
check(
  'delete_request title/link',
  nCody.notifications.some(
    (n) => n.type === 'delete_request' && n.title === '有新的删除申请' && n.link === 'admin-delete-requests',
  ),
);
check('second admin also got it', countType(nAdmin2.notifications, 'delete_request') === 1);
check('procurement user got nothing', nCaigou.notifications.length === 0);
check('requester got nothing yet', nWenyuan.notifications.length === 0);
check('admin unread_count is 1', nCody.unread_count === 1);

console.log('== (b) new PO notifies visible_to people, not the uploader ==');
const p1 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCaigou,
  body: {
    changes: [
      {
        table: 'purchase_orders',
        id: p1,
        data: {
          transport: 'sea',
          shipDate: '2026-12-03',
          eta: '2026-12-20',
          container: 'MSKU1234567',
          rows: [{}, {}, {}],
          visible_to: ['*'],
        },
      },
    ],
  },
});
check('push new PO (visible to all) 200', r.status === 200, JSON.stringify(r.data));
nCody = await listNotifs(tCody);
nAdmin2 = await listNotifs(tAdmin2);
nCaigou = await listNotifs(tCaigou);
nWenyuan = await listNotifs(tWenyuan);
let nWenyuan2 = await listNotifs(tWenyuan2);
const po1 = nWenyuan.notifications.find((n) => n.type === 'po_new');
check('clerk got po_new', !!po1);
check(
  'po_new body has date/sea/eta/count/container',
  po1 &&
    po1.body.includes('2026-12-03') &&
    po1.body.includes('海运') &&
    po1.body.includes('2026-12-20') &&
    po1.body.includes('共 3 项') &&
    po1.body.includes('MSKU1234567'),
);
check('po_new title/link', po1 && po1.title === '收到一张新的采购单' && po1.link === 'warehouse-check-domestic');
check('uploader got no po_new', countType(nCaigou.notifications, 'po_new') === 0);
check('second clerk got po_new', countType(nWenyuan2.notifications, 'po_new') === 1);
check('admins got po_new too (visible to all)', countType(nCody.notifications, 'po_new') === 1 && countType(nAdmin2.notifications, 'po_new') === 1);

// PO visible to one person only
const p2 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCaigou,
  body: {
    changes: [
      {
        table: 'purchase_orders',
        id: p2,
        data: {
          transport: 'air',
          shipDate: '2026-12-04',
          eta: '2026-12-10',
          rows: [{}],
          visible_to: [wenyuan.id],
        },
      },
    ],
  },
});
check('push new PO (visible to one) 200', r.status === 200, JSON.stringify(r.data));
nWenyuan = await listNotifs(tWenyuan);
nWenyuan2 = await listNotifs(tWenyuan2);
nCody = await listNotifs(tCody);
const po2 = nWenyuan.notifications.find((n) => n.type === 'po_new' && n.body.includes('2026-12-04'));
check('only the listed clerk got the second po_new', !!po2);
check(
  'air PO body has 空运, 1 item, no container',
  po2 && po2.body.includes('空运') && po2.body.includes('共 1 项') && !po2.body.includes('柜号'),
);
check('other clerk po_new count unchanged', countType(nWenyuan2.notifications, 'po_new') === 1);
check('admin po_new count unchanged', countType(nCody.notifications, 'po_new') === 1);

// Editing an existing PO must NOT notify again
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCaigou,
  body: {
    changes: [
      {
        table: 'purchase_orders',
        id: p1,
        data: {
          transport: 'sea',
          shipDate: '2026-12-03',
          eta: '2026-12-25',
          container: 'MSKU1234567',
          rows: [{}, {}, {}],
          visible_to: ['*'],
        },
      },
    ],
  },
});
check('edit existing PO 200', r.status === 200, JSON.stringify(r.data));
nWenyuan = await listNotifs(tWenyuan);
check('edit does not create another po_new', countType(nWenyuan.notifications, 'po_new') === 2);

// PO visible to nobody notifies nobody
const p3 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCaigou,
  body: {
    changes: [
      {
        table: 'purchase_orders',
        id: p3,
        data: { transport: 'sea', shipDate: '2026-12-05', eta: '', rows: [{}], visible_to: [] },
      },
    ],
  },
});
check('push PO visible to nobody 200', r.status === 200, JSON.stringify(r.data));
nWenyuan = await listNotifs(tWenyuan);
nWenyuan2 = await listNotifs(tWenyuan2);
check('visible_to [] notifies nobody', countType(nWenyuan.notifications, 'po_new') === 2 && countType(nWenyuan2.notifications, 'po_new') === 1);

console.log('== (c) approve/reject notifies the requester ==');
r = await call(`/api/admin/delete-requests/${reqId1}/approve`, { method: 'POST', token: tCody });
check('approve delete request 200', r.status === 200, JSON.stringify(r.data));
nWenyuan = await listNotifs(tWenyuan);
const dec1 = nWenyuan.notifications.find((n) => n.type === 'delete_decision');
check('requester got approval notice', !!dec1);
check(
  'approval title/body/link',
  dec1 && dec1.title === '删除申请已通过' && dec1.body.includes('仓库盘点') && dec1.link === 'warehouse',
);

// Second request (suit order), rejected by the other admin
const o1 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: { changes: [{ table: 'suit_orders', id: o1, data: { customer: 'test' } }] },
});
check('push suit order 200', r.status === 200, JSON.stringify(r.data));
r = await call('/api/delete-requests', {
  method: 'POST',
  token: tWenyuan,
  body: { table: 'suit_orders', row_id: o1, reason: '客户取消' },
});
check('create second delete request 201', r.status === 201, JSON.stringify(r.data));
const reqId2 = r.data.request.id;
nCody = await listNotifs(tCody);
check(
  'admins got second delete_request (suit)',
  hasBody(nCody.notifications, 'delete_request', '西装定制') &&
    hasBody(nCody.notifications, 'delete_request', '客户取消'),
);
r = await call(`/api/admin/delete-requests/${reqId2}/reject`, { method: 'POST', token: tAdmin2 });
check('reject delete request 200', r.status === 200, JSON.stringify(r.data));
nWenyuan = await listNotifs(tWenyuan);
const dec2 = nWenyuan.notifications.find((n) => n.type === 'delete_decision' && n.title === '删除申请被驳回');
check('requester got rejection notice', !!dec2);
check(
  'rejection body/link',
  dec2 && dec2.body.includes('西装定制') && dec2.link === 'suit',
);

console.log('== list isolation + shape ==');
nWenyuan = await listNotifs(tWenyuan);
nCaigou = await listNotifs(tCaigou);
check('wenyuan has 4 notifications total', nWenyuan.notifications.length === 4, `got ${nWenyuan.notifications.length}`);
check('wenyuan unread_count is 4', nWenyuan.unread_count === 4);
check('caigou list is empty', nCaigou.notifications.length === 0 && nCaigou.unread_count === 0);
check(
  'notification shape',
  nWenyuan.notifications.every(
    (n) =>
      typeof n.id === 'string' &&
      typeof n.type === 'string' &&
      typeof n.title === 'string' &&
      typeof n.body === 'string' &&
      typeof n.created_at === 'number' &&
      n.read_at === null &&
      'link' in n,
  ),
);
check(
  'newest first',
  nWenyuan.notifications.every((n, i, arr) => i === 0 || arr[i - 1].created_at >= n.created_at),
);
r = await call('/api/notifications?limit=1&offset=0', { token: tWenyuan });
check('limit=1 returns 1 row', r.status === 200 && r.data.notifications.length === 1 && r.data.unread_count === 4);

console.log('== mark read ==');
const firstId = nWenyuan.notifications[0].id;
r = await call('/api/notifications/read', { method: 'POST', token: tWenyuan, body: { ids: [firstId] } });
check('mark one by id returns read:1', r.status === 200 && r.data.read === 1, JSON.stringify(r.data));
nWenyuan = await listNotifs(tWenyuan);
check('unread drops to 3', nWenyuan.unread_count === 3);
check('marked row has read_at set', nWenyuan.notifications.find((n) => n.id === firstId).read_at !== null);
r = await call('/api/notifications/read', { method: 'POST', token: tWenyuan, body: { ids: [firstId] } });
check('re-marking same id reads 0', r.status === 200 && r.data.read === 0, JSON.stringify(r.data));
r = await call('/api/notifications/read', { method: 'POST', token: tWenyuan, body: { all: true } });
check('mark all reads remaining 3', r.status === 200 && r.data.read === 3, JSON.stringify(r.data));
nWenyuan = await listNotifs(tWenyuan);
check('unread is 0 after mark all', nWenyuan.unread_count === 0);
// Cannot mark someone else's notification
nCody = await listNotifs(tCody);
const codyNotifId = nCody.notifications[0].id;
const codyUnreadBefore = nCody.unread_count;
r = await call('/api/notifications/read', { method: 'POST', token: tWenyuan, body: { ids: [codyNotifId] } });
check("marking another user's id reads 0", r.status === 200 && r.data.read === 0, JSON.stringify(r.data));
nCody = await listNotifs(tCody);
check("other user's unread unchanged", nCody.unread_count === codyUnreadBefore);
r = await call('/api/notifications/read', { method: 'POST', token: tWenyuan, body: {} });
check('empty body returns 400', r.status === 400, JSON.stringify(r.data));

console.log('== auth ==');
r = await call('/api/notifications');
check('GET without token is 401', r.status === 401 && r.data.error === 'unauthorized', JSON.stringify(r.data));
r = await call('/api/notifications/read', { method: 'POST', body: { all: true } });
check('POST read without token is 401', r.status === 401, JSON.stringify(r.data));
r = await call('/api/notifications', { token: 'bogus-token' });
check('GET with bad token is 401', r.status === 401, JSON.stringify(r.data));

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('failures:', failures.join(', '));
  process.exit(1);
}
