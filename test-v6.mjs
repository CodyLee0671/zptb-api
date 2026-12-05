// Local test harness for zptb-api v6 (warehouse data-edit requests:
// POST /api/edit-requests + list + admin approve/reject).
// Runs the real Worker code (src/index.js) against a real in-memory
// SQLite database (node:sqlite) standing in for D1, plus a stub R2.
// No network, no Cloudflare credentials, no test data on the live DB.
// Usage: node test-v6.mjs   (exit 0 = all pass)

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

// ---------- setup: fresh DB, schema + v5 migration, seed users ----------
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

const STAFF_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: false, inbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
// A clerk who IS allowed to do inbound stock-in (unlike wenyuan).
const RUKU_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
// A user with no warehouse access at all.
const NOVIEW_PERMS = JSON.stringify({
  warehouse: { view: false, add: false, edit: false, check: false, inbound: false, export: false, manage: false },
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
    .run(id, username, hash, salt, role, duty, perms ?? (role === 'admin' ? '{}' : STAFF_PERMS), Date.now());
  return { id, username, password, duty };
}

const TEST_PASSWORD = 'test1234';
const cody = seedUser('Cody', 'admin', TEST_PASSWORD);
const boss = seedUser('laoban', 'staff', TEST_PASSWORD, '老板');
const caigou = seedUser('caigou', 'staff', TEST_PASSWORD, '采购');
const wenyuan = seedUser('wenyuan', 'staff', TEST_PASSWORD, '文员');
const ruku = seedUser('ruku', 'staff', TEST_PASSWORD, '文员', RUKU_PERMS);
const noview = seedUser('noview', 'staff', TEST_PASSWORD, '', NOVIEW_PERMS);
// A clerk who may manage the warehouse (approve-list reader, not admin).
const MANAGE_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, export: true, manage: true },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
const manage = seedUser('guanli', 'staff', TEST_PASSWORD, '文员', MANAGE_PERMS);
// A clerk who can view the warehouse but not edit it.
const NOEDIT_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: false, check: false, inbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});
const noedit = seedUser('noedit', 'staff', TEST_PASSWORD, '文员', NOEDIT_PERMS);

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

// Item builders: the server key uses the code prefix + colour/size/
// fabric fields + name + ownership (same partition as the site's
// itemKey — see src/index.js).
function stdItem(code, color, size = 'M', name = '') {
  return { code, color, size, name, ownership: 'own' };
}
function fabricItem(code, fields) {
  return {
    code,
    color: fields.color || '',
    composition: fields.composition || '',
    gsm: fields.gsm || '',
    count: fields.count || '',
    density: fields.density || '',
    warp: fields.warp || '',
    weft: fields.weft || '',
    width: fields.width || '',
    name: fields.name || '',
    ownership: 'own',
  };
}


// ---------- run ----------
const tCody = await login(cody);
const tBoss = await login(boss);
const tCaigou = await login(caigou);
const tWenyuan = await login(wenyuan);
const tRuku = await login(ruku);
const tNoview = await login(noview);
const tManage = await login(manage);
const tNoedit = await login(noedit);

// Seed warehouse data: one count session with five coded items.
const S1 = randomUUID();
const S2 = randomUUID();
await push(tWenyuan, [
  {
    table: 'warehouse_sessions',
    id: S1,
    data: {
      date: '2026-12-04',
      items: [
        { code: 'FG-TS-001', color: '白色', size: 'M', value: 100, unit: '件', name: 'T恤', ownership: 'own' },
        { code: 'FB-001', color: '', composition: '棉', value: 50, unit: '米', name: '布料', ownership: 'own' },
        { code: 'FG-TS-002', color: '黑色', size: 'L', value: 20, unit: '件', name: 'T恤', ownership: 'own' },
        { code: 'FG-TS-003', color: '白色', size: 'S', value: 30, unit: '件', name: 'T恤', ownership: 'own' },
        { code: 'FG-TS-004', color: '蓝色', size: 'M', value: 40, unit: '件', name: 'T恤', ownership: 'own' },
      ],
    },
  },
  {
    table: 'warehouse_sessions',
    id: S2,
    data: {
      date: '2026-12-03',
      items: [
        { code: 'FG-TS-005', color: '灰色', size: 'M', value: 15, unit: '件', name: 'T恤', ownership: 'own' },
      ],
    },
  },
]);

console.log('== (a) POST /api/edit-requests auth + permission + validation ==');
let r = await call('/api/edit-requests', { method: 'POST', body: { code: 'FG-TS-001', changes: { value: 1 } } });
check('POST without token is 401', r.status === 401 && r.data.error === 'unauthorized', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tNoview, body: { code: 'FG-TS-001', changes: { value: 1 } } });
check('POST as user with no warehouse access is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tNoedit, body: { code: 'FG-TS-001', changes: { value: 1 } } });
check('POST as clerk with view but no edit is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { changes: { value: 1 } } });
check('POST missing code is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: '', changes: { value: 1 } } });
check('POST empty code is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001' } });
check('POST missing changes is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: {} } });
check('POST empty changes is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { bogus: 1 } } });
check('POST unknown field in changes is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { value: -1 } } });
check('POST negative value is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { value: 'abc' } } });
check('POST non-numeric value is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { color: 'x'.repeat(101) } } });
check('POST over-long colour is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { value: 1 }, reason: 'x'.repeat(501) } });
check('POST over-long reason is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-999', changes: { value: 1 } } });
check('POST for unknown code is 404 row_not_found', r.status === 404 && r.data.error === 'row_not_found', JSON.stringify(r.data));

console.log('== (b) create ok + duplicate pending ==');
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { value: 66 }, reason: '盘点多数了' } });
check(
  'create value edit 201 with pending + server snapshot old value',
  r.status === 201 &&
    r.data.request.status === 'pending' &&
    r.data.request.code === 'FG-TS-001' &&
    r.data.request.session_id === S1 &&
    r.data.request.old_values.value === 100 &&
    r.data.request.new_values.value === 66 &&
    r.data.request.requested_by_name === 'wenyuan',
  JSON.stringify(r.data),
);
const reqA1 = r.data.request.id;
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { value: 70 } } });
check('duplicate pending for same code is 409 request_pending', r.status === 409 && r.data.error === 'request_pending', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FB-001', changes: { color: '红色' } } });
check('create colour edit for another code 201', r.status === 201 && r.data.request.old_values.color === '' && r.data.request.new_values.color === '红色', JSON.stringify(r.data));
const reqB = r.data.request.id;
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-002', session_id: S1, changes: { size: 'XL' } } });
check('create with correct session_id hint 201', r.status === 201 && r.data.request.new_values.size === 'XL', JSON.stringify(r.data));
const reqC = r.data.request.id;
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-003', session_id: S2, changes: { value: 9 } } });
check('create with session_id not holding the code is 404', r.status === 404 && r.data.error === 'row_not_found', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-003', session_id: randomUUID(), changes: { value: 9 } } });
check('create with unknown session_id is 404', r.status === 404 && r.data.error === 'row_not_found', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-003', changes: { qty: 7 } } });
check('create with qty alias normalises to value', r.status === 201 && r.data.request.new_values.value === 7 && !('qty' in r.data.request.new_values), JSON.stringify(r.data));
const reqD = r.data.request.id;
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-004', changes: { value: 41, remark: '盘点多数了1件' } } });
check('create multi-field edit 201 with both old values', r.status === 201 && r.data.request.old_values.value === 40 && r.data.request.new_values.value === 41 && r.data.request.new_values.remark === '盘点多数了1件', JSON.stringify(r.data));
const reqE = r.data.request.id;

console.log('== (c) GET /api/edit-requests permissions + ordering ==');
r = await call('/api/edit-requests');
check('GET without token is 401', r.status === 401 && r.data.error === 'unauthorized', JSON.stringify(r.data));
r = await call('/api/edit-requests', { token: tWenyuan });
check('GET as plain clerk is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/edit-requests', { token: tNoedit });
check('GET as clerk without manage is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/edit-requests', { token: tManage });
check(
  'GET as manage staff lists 5 pending requests',
  r.status === 200 && Array.isArray(r.data.requests) && r.data.requests.length === 5 && r.data.requests.every((x) => x.status === 'pending'),
  JSON.stringify(r.data),
);
r = await call('/api/edit-requests', { token: tCody });
check('GET as admin lists the same 5 pending', r.status === 200 && r.data.requests.length === 5, JSON.stringify(r.data));

console.log('== (d) approve ==');
r = await call(`/api/edit-requests/${reqA1}/approve`, { method: 'POST', token: tWenyuan });
check('approve as non-admin is 403', r.status === 403, JSON.stringify(r.data));
r = await call(`/api/edit-requests/${reqA1}/approve`, { method: 'POST', token: tCody });
check(
  'approve as admin 200 with decided_by',
  r.status === 200 && r.data.request.status === 'approved' && r.data.request.decided_by === cody.id && typeof r.data.request.decided_at === 'number',
  JSON.stringify(r.data),
);
let sessions = await pullSessions(tCody);
check('approved value lands in the stored session', sessions[S1] && sessions[S1].items.find((i) => i.code === 'FG-TS-001').value === 66, JSON.stringify(sessions[S1]));
let notes = sqlite.prepare("SELECT * FROM notifications WHERE user_id = ? AND type = 'edit_decision'").all(wenyuan.id);
check('requester notified of approval', notes.length === 1 && notes[0].title === '修改申请已通过' && notes[0].body.includes('FG-TS-001'), JSON.stringify(notes));
r = await call('/api/admin/audit-log?limit=100&offset=0', { token: tCody });
check(
  'audit log has edit_request_create + approve',
  (r.data.entries || []).some((e) => e.action === 'edit_request_create') &&
    (r.data.entries || []).some((e) => e.action === 'edit_request_approve'),
  JSON.stringify((r.data.entries || []).map((e) => e.action)),
);
r = await call(`/api/edit-requests/${reqA1}/approve`, { method: 'POST', token: tCody });
check('approve twice is 400 not_pending', r.status === 400 && r.data.error === 'not_pending', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-001', changes: { value: 5 } } });
check('new request for same code after decision is 201 again', r.status === 201, JSON.stringify(r.data));
const reqA2 = r.data.request.id;
r = await call(`/api/edit-requests/${reqA2}/approve`, { method: 'POST', token: tCody });
check('approve second value edit 200', r.status === 200 && r.data.request.status === 'approved', JSON.stringify(r.data));
sessions = await pullSessions(tCody);
check('second approval overwrites to 5', sessions[S1] && sessions[S1].items.find((i) => i.code === 'FG-TS-001').value === 5, JSON.stringify(sessions[S1]));
notes = sqlite.prepare("SELECT * FROM notifications WHERE user_id = ? AND type = 'low_stock'").all(boss.id);
check('dropping below threshold on approve notifies low-stock recipients', notes.some((n) => n.body.includes('FG-TS-001')), JSON.stringify(notes));
r = await call('/api/edit-requests/does-not-exist/approve', { method: 'POST', token: tCody });
check('approve unknown id is 404 not_found', r.status === 404 && r.data.error === 'not_found', JSON.stringify(r.data));

console.log('== (e) reject ==');
r = await call(`/api/edit-requests/${reqB}/reject`, { method: 'POST', token: tCody });
check('reject as admin 200', r.status === 200 && r.data.request.status === 'rejected' && r.data.request.decided_by === cody.id, JSON.stringify(r.data));
sessions = await pullSessions(tCody);
check('rejected edit leaves stored data unchanged', sessions[S1] && sessions[S1].items.find((i) => i.code === 'FB-001').color === '', JSON.stringify(sessions[S1]));
notes = sqlite.prepare("SELECT * FROM notifications WHERE user_id = ? AND type = 'edit_decision'").all(wenyuan.id);
check('requester notified of rejection', notes.some((n) => n.title === '修改申请被驳回' && n.body.includes('FB-001')), JSON.stringify(notes));
r = await call(`/api/edit-requests/${reqB}/reject`, { method: 'POST', token: tCody });
check('reject twice is 400 not_pending', r.status === 400 && r.data.error === 'not_pending', JSON.stringify(r.data));
r = await call('/api/edit-requests/does-not-exist/reject', { method: 'POST', token: tCody });
check('reject unknown id is 404 not_found', r.status === 404 && r.data.error === 'not_found', JSON.stringify(r.data));

console.log('== (f) identity change refreshes the code registry ==');
r = await call(`/api/edit-requests/${reqC}/approve`, { method: 'POST', token: tCody });
check('approve size change 200', r.status === 200 && r.data.request.status === 'approved', JSON.stringify(r.data));
const regRow = sqlite.prepare('SELECT item_key FROM codes WHERE code = ?').get('FG-TS-002');
check(
  'registry key follows the new identity (size XL, lowercased by nrmKey)',
  regRow && regRow.item_key === 'FG-TS|黑色|xl||||||||t恤|own',
  JSON.stringify(regRow),
);
sessions = await pullSessions(tCody);
const itemC = sessions[S1] && sessions[S1].items.find((i) => i.code === 'FG-TS-002');
check('stored item keeps its code, size is XL', itemC && itemC.code === 'FG-TS-002' && itemC.size === 'XL', JSON.stringify(itemC));
r = await call(`/api/edit-requests/${reqD}/approve`, { method: 'POST', token: tCody });
check('approve qty-alias edit 200', r.status === 200, JSON.stringify(r.data));
sessions = await pullSessions(tCody);
check('qty-alias approval writes value 7', sessions[S1] && sessions[S1].items.find((i) => i.code === 'FG-TS-003').value === 7, JSON.stringify(sessions[S1]));
r = await call(`/api/edit-requests/${reqE}/approve`, { method: 'POST', token: tCody });
check('approve multi-field edit 200', r.status === 200, JSON.stringify(r.data));
sessions = await pullSessions(tCody);
const itemE = sessions[S1] && sessions[S1].items.find((i) => i.code === 'FG-TS-004');
check('multi-field approval writes value + remark', itemE && itemE.value === 41 && itemE.remark === '盘点多数了1件', JSON.stringify(itemE));

console.log('== (g) list after all decisions ==');
r = await call('/api/edit-requests', { token: tCody });
check(
  'list has 6 requests, none pending',
  r.status === 200 && r.data.requests.length === 6 && r.data.requests.every((x) => x.status !== 'pending'),
  JSON.stringify(r.data.requests.map((x) => x.code + ':' + x.status)),
);

console.log('== (h) v5 routes still work ==');
const po9 = randomUUID();
await call('/api/sync/push', { method: 'POST', token: tCody, body: { changes: [
  { table: 'purchase_orders', id: po9, data: { visible_to: ['*'], items: [] } },
] } });
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: { po_id: po9 } });
check('po-stock-in still 200', r.status === 200 && r.data.ok === true, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: { po_id: po9 } });
check('po-stock-in duplicate still 409', r.status === 409 && r.data.error === 'already_stocked_in', JSON.stringify(r.data));

console.log('== (i) client field aliases (item_id / row_id) ==');
// FG-TS-001 is at value 5 after section (d); no pending request for it now.
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { item_id: 'FG-TS-001', row_id: S1, changes: { value: 8 } } });
check(
  'create with item_id + row_id aliases 201, code resolved, session hint kept',
  r.status === 201 && r.data.request.code === 'FG-TS-001' && r.data.request.session_id === S1 && r.data.request.old_values.value === 5 && r.data.request.new_values.value === 8,
  JSON.stringify(r.data),
);
const reqF = r.data.request.id;
r = await call(`/api/edit-requests/${reqF}/approve`, { method: 'POST', token: tCody });
check('approve alias request 200', r.status === 200 && r.data.request.status === 'approved', JSON.stringify(r.data));
sessions = await pullSessions(tCody);
check('alias approval writes value 8', sessions[S1] && sessions[S1].items.find((i) => i.code === 'FG-TS-001').value === 8, JSON.stringify(sessions[S1]));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: '', item_id: 'FG-TS-002', changes: { value: 3 } } });
check('empty code falls back to item_id 201', r.status === 201 && r.data.request.code === 'FG-TS-002', JSON.stringify(r.data));
const reqG = r.data.request.id;
r = await call(`/api/edit-requests/${reqG}/reject`, { method: 'POST', token: tCody });
check('reject alias request 200, no pending left', r.status === 200 && r.data.request.status === 'rejected', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { item_id: randomUUID(), changes: { value: 1 } } });
check('item_id that is not a code is 404 row_not_found (honest error)', r.status === 404 && r.data.error === 'row_not_found', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { code: 'FG-TS-003', row_id: S2, changes: { value: 9 } } });
check('row_id hint not holding the code is 404', r.status === 404 && r.data.error === 'row_not_found', JSON.stringify(r.data));
r = await call('/api/edit-requests', { method: 'POST', token: tWenyuan, body: { item_id: 'FG-TS-004', changes: { remark: '别名测试' } } });
check('item_id alone (no code field) 201', r.status === 201 && r.data.request.code === 'FG-TS-004', JSON.stringify(r.data));
const reqH = r.data.request.id;
r = await call(`/api/edit-requests/${reqH}/reject`, { method: 'POST', token: tCody });
check('reject item_id-only request 200', r.status === 200 && r.data.request.status === 'rejected', JSON.stringify(r.data));

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('failures:', failures.join(', '));
  process.exit(1);
}
