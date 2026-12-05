// Local test harness for zptb-api v5 (server-side warehouse checks:
// PO stock-in flags + warehouse code registry on push).
// Runs the real Worker code (src/index.js) against a real in-memory
// SQLite database (node:sqlite) standing in for D1, plus a stub R2.
// No network, no Cloudflare credentials, no test data on the live DB.
// Usage: node test-v5.mjs   (exit 0 = all pass)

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
for (const file of ['schema.sql', 'migrate-v5.sql']) {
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

console.log('== (a) POST /api/po-stock-in auth + permission + validation ==');
let r = await call('/api/po-stock-in', { method: 'POST', body: { po_id: 'po-x' } });
check('POST without token is 401', r.status === 401 && r.data.error === 'unauthorized', JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tWenyuan, body: { po_id: 'po-x' } });
check('POST as clerk without inbound is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tNoview, body: { po_id: 'po-x' } });
check('POST as user with no warehouse access is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: {} });
check('POST missing po_id is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: { po_id: '' } });
check('POST empty po_id is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: { po_id: 123 } });
check('POST non-string po_id is 400', r.status === 400, JSON.stringify(r.data));

console.log('== (b) stock-in once ok; second is 409 with original date/checker ==');
const po1 = randomUUID();
// v9: the PO must exist and be visible before it can be stocked in.
await call('/api/sync/push', { method: 'POST', token: tCaigou, body: { changes: [
  { table: 'purchase_orders', id: po1, data: { visible_to: ['*'], items: [] } },
] } });
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: { po_id: po1 } });
check(
  'first stock-in 200 with ok + date + checker',
  r.status === 200 && r.data.ok === true && typeof r.data.stocked_in_at === 'number' && r.data.stocked_in_by === 'ruku',
  JSON.stringify(r.data),
);
const firstAt = r.data.stocked_in_at;
r = await call('/api/po-stock-in', { method: 'GET', token: tRuku });
check(
  'GET list returns the stocked PO',
  r.status === 200 &&
    Array.isArray(r.data.stocked_in) &&
    r.data.stocked_in.some((x) => x.po_id === po1 && x.stocked_in_by === 'ruku' && x.stocked_in_at === firstAt),
  JSON.stringify(r.data),
);
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: { po_id: po1 } });
check(
  'second stock-in by same user is 409 already_stocked_in',
  r.status === 409 && r.data.error === 'already_stocked_in' && r.data.stocked_in_at === firstAt && r.data.stocked_in_by === 'ruku',
  JSON.stringify(r.data),
);
r = await call('/api/po-stock-in', { method: 'POST', token: tCody, body: { po_id: po1 } });
check(
  'second stock-in by admin is 409 with the ORIGINAL date/checker',
  r.status === 409 && r.data.error === 'already_stocked_in' && r.data.stocked_in_at === firstAt && r.data.stocked_in_by === 'ruku',
  JSON.stringify(r.data),
);
const po2 = randomUUID();
await call('/api/sync/push', { method: 'POST', token: tCaigou, body: { changes: [
  { table: 'purchase_orders', id: po2, data: { visible_to: ['*'], items: [] } },
] } });
const chk1 = randomUUID();
r = await call('/api/po-stock-in', { method: 'POST', token: tRuku, body: { po_id: po2, session_id: chk1 } });
check('stock-in with session_id 200', r.status === 200 && r.data.ok === true, JSON.stringify(r.data));
const row2 = sqlite.prepare('SELECT session_id FROM po_stocked_in WHERE po_id = ?').get(po2);
check('session_id stored', row2 && row2.session_id === chk1, JSON.stringify(row2));
r = await call('/api/admin/audit-log?limit=100&offset=0', { token: tCody });
const actions = (r.data.entries || []).map((e) => e.action + ':' + e.row_id);
check(
  'audit log has po_stock_in for po1',
  r.status === 200 && actions.includes('po_stock_in:' + po1),
  JSON.stringify(actions),
);
check(
  'audit log has po_stock_in_duplicate for the 409 attempt',
  actions.includes('po_stock_in_duplicate:' + po1),
  JSON.stringify(actions),
);

console.log('== (c) registry backfill: pre-v5 session seeds the registry ==');
// A session pushed before v5 existed (inserted directly, bypassing
// the API): the first v5 push must seed its codes into the registry.
const s0 = randomUUID();
sqlite
  .prepare('INSERT INTO warehouse_sessions (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run(
    s0,
    JSON.stringify({ date: '2026-12-01', items: [stdItem('FG-PO-001', '蓝色', 'L')] }),
    Date.now() - 86400000,
    ruku.id,
  );
let d = await push(tRuku, [
  { table: 'warehouse_sessions', id: randomUUID(), data: { date: '2026-12-04', items: [stdItem('FG-PO-001', '绿色', 'L')] } },
]);
check(
  'conflict with a pre-v5 code renames to FG-PO-002',
  Array.isArray(d.renamed_codes) &&
    d.renamed_codes.some((x) => x.old_code === 'FG-PO-001' && x.new_code === 'FG-PO-002'),
  JSON.stringify(d.renamed_codes),
);
d = await push(tRuku, [
  { table: 'warehouse_sessions', id: randomUUID(), data: { date: '2026-12-04', items: [stdItem('FG-PO-001', '蓝色', 'L')] } },
]);
check('same goods as the pre-v5 row keeps FG-PO-001', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d.renamed_codes));

console.log('== (d) same-goods code kept across pushes and sessions ==');
const s1 = randomUUID();
d = await push(tWenyuan, [
  { table: 'warehouse_sessions', id: s1, data: { date: '2026-12-04', items: [stdItem('FG-TS-001', '黑色')] } },
]);
check('first push registers FG-TS-001, no renames', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d.renamed_codes));
d = await push(tWenyuan, [
  { table: 'warehouse_sessions', id: s1, data: { date: '2026-12-04', items: [stdItem('FG-TS-001', '黑色')] } },
]);
check('re-push of the same session: no renames', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d.renamed_codes));
const s2 = randomUUID();
d = await push(tRuku, [
  { table: 'warehouse_sessions', id: s2, data: { date: '2026-12-04', items: [stdItem('FG-TS-001', '黑色')] } },
]);
check('second phone, same goods, same code: no renames', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d.renamed_codes));
let sessions = await pullSessions(tCody);
check(
  'stored JSON keeps FG-TS-001 in both sessions',
  sessions[s1] && sessions[s1].items[0].code === 'FG-TS-001' && sessions[s2] && sessions[s2].items[0].code === 'FG-TS-001',
  JSON.stringify(sessions[s1]) + ' / ' + JSON.stringify(sessions[s2]),
);

console.log('== (e) different goods, same code: renamed, stored JSON updated, re-push stable ==');
const s3 = randomUUID();
d = await push(tRuku, [
  { table: 'warehouse_sessions', id: s3, data: { date: '2026-12-04', items: [stdItem('FG-TS-001', '红色')] } },
]);
check(
  'red T-shirt on FG-TS-001 renames to FG-TS-002',
  d.renamed_codes.some((x) => x.old_code === 'FG-TS-001' && x.new_code === 'FG-TS-002' && typeof x.item_key === 'string' && x.item_key.includes('红色')),
  JSON.stringify(d.renamed_codes),
);
sessions = await pullSessions(tCody);
check('stored session JSON has the rewritten code FG-TS-002', sessions[s3] && sessions[s3].items[0].code === 'FG-TS-002', JSON.stringify(sessions[s3]));
d = await push(tRuku, [
  { table: 'warehouse_sessions', id: s3, data: { date: '2026-12-04', items: [stdItem('FG-TS-001', '红色')] } },
]);
check(
  're-push without applying the rename renames to FG-TS-002 again (not FG-TS-003)',
  d.renamed_codes.some((x) => x.old_code === 'FG-TS-001' && x.new_code === 'FG-TS-002'),
  JSON.stringify(d.renamed_codes),
);
const hasTs003 = sqlite.prepare("SELECT code FROM codes WHERE code = 'FG-TS-003'").get();
check('no FG-TS-003 was minted by the re-push', !hasTs003, JSON.stringify(hasTs003));
d = await push(tWenyuan, [
  { table: 'warehouse_sessions', id: randomUUID(), data: { date: '2026-12-04', items: [stdItem('FG-TS-002', '红色')] } },
]);
check('a later push of FG-TS-002 for the same red goods is kept', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d.renamed_codes));

console.log('== (f) new code is registered as-is (no server-side merge) ==');
d = await push(tRuku, [
  { table: 'warehouse_sessions', id: randomUUID(), data: { date: '2026-12-04', items: [stdItem('FG-TS-009', '黑色')] } },
]);
check(
  'FG-TS-009 for the known black goods is registered, NOT renamed',
  Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0,
  JSON.stringify(d.renamed_codes),
);
const hasTs009 = sqlite.prepare("SELECT code FROM codes WHERE code = 'FG-TS-009'").get();
check('FG-TS-009 is in the registry', !!hasTs009, JSON.stringify(hasTs009));

console.log('== (g) fabric key: density / warp / weft / width distinguish goods ==');
d = await push(tWenyuan, [
  {
    table: 'warehouse_sessions',
    id: randomUUID(),
    data: { date: '2026-12-04', items: [fabricItem('FB-CO-001', { color: '白色', composition: '棉', gsm: '120', count: '40' })] },
  },
]);
check('fabric FB-CO-001 registers, no renames', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d.renamed_codes));
d = await push(tRuku, [
  {
    table: 'warehouse_sessions',
    id: randomUUID(),
    data: { date: '2026-12-04', items: [fabricItem('FB-CO-001', { color: '白色', composition: '棉', gsm: '120', count: '40', density: '133x72' })] },
  },
]);
check(
  'same code, different density renames to FB-CO-002',
  d.renamed_codes.some((x) => x.old_code === 'FB-CO-001' && x.new_code === 'FB-CO-002' && x.item_key.includes('133x72')),
  JSON.stringify(d.renamed_codes),
);
d = await push(tWenyuan, [
  {
    table: 'warehouse_sessions',
    id: randomUUID(),
    data: { date: '2026-12-04', items: [fabricItem('FB-CO-001', { color: '白色', composition: '棉', gsm: '120', count: '40', width: '150' })] },
  },
]);
check(
  'same code, different width renames to FB-CO-003 (skips taken FB-CO-002)',
  d.renamed_codes.some((x) => x.old_code === 'FB-CO-001' && x.new_code === 'FB-CO-003'),
  JSON.stringify(d.renamed_codes),
);

console.log('== (h) next free serial skips taken serials ==');
d = await push(tRuku, [
  { table: 'warehouse_sessions', id: randomUUID(), data: { date: '2026-12-04', items: [stdItem('FG-TS-001', '黄色')] } },
]);
check(
  'third distinct goods on FG-TS-001 gets FG-TS-003',
  d.renamed_codes.some((x) => x.old_code === 'FG-TS-001' && x.new_code === 'FG-TS-003'),
  JSON.stringify(d.renamed_codes),
);

console.log('== (i) string data + uncoded items + non-warehouse pushes ==');
const s9 = randomUUID();
d = await push(tWenyuan, [
  {
    table: 'warehouse_sessions',
    id: s9,
    data: JSON.stringify({ date: '2026-12-04', items: [stdItem('FG-TS-001', '紫色')] }),
  },
]);
check(
  'string data: conflict renames to FG-TS-004',
  d.renamed_codes.some((x) => x.old_code === 'FG-TS-001' && x.new_code === 'FG-TS-004'),
  JSON.stringify(d.renamed_codes),
);
sessions = await pullSessions(tCody);
check('stored string-data session has FG-TS-004', sessions[s9] && sessions[s9].items[0].code === 'FG-TS-004', JSON.stringify(sessions[s9]));
d = await push(tWenyuan, [
  { table: 'warehouse_sessions', id: randomUUID(), data: { date: '2026-12-04', items: [{ code: '', color: '黑色', size: 'M', name: '', ownership: 'own' }] } },
]);
check('uncoded item keeps empty code, no renames', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d.renamed_codes));
d = await push(tWenyuan, [
  { table: 'suit_orders', id: randomUUID(), data: { customer: '测试客户', measurements: {} } },
]);
check('suit push response still has renamed_codes: []', Array.isArray(d.renamed_codes) && d.renamed_codes.length === 0, JSON.stringify(d));

console.log('== (j) GET /api/po-stock-in permissions ==');
r = await call('/api/po-stock-in', { method: 'GET' });
check('GET without token is 401', r.status === 401 && r.data.error === 'unauthorized', JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'GET', token: tNoview });
check('GET as user with no warehouse view is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/po-stock-in', { method: 'GET', token: tWenyuan });
check(
  'GET as clerk with view lists both stocked POs',
  r.status === 200 &&
    Array.isArray(r.data.stocked_in) &&
    r.data.stocked_in.some((x) => x.po_id === po1) &&
    r.data.stocked_in.some((x) => x.po_id === po2),
  JSON.stringify(r.data),
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('failures:', failures.join(', '));
  process.exit(1);
}
