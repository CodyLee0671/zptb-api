// Local test harness for zptb-api v17 (bulk style library / 款式库）:
// fsa permission group + duty derivation （稽核 deduct, 老板 all,
// 文员A view+manage), employee upsert/import, lookup remaining,
// deduction submit (server-side points), photo upload gate,
// list/filter, appeal cancel refunds, ranking tiers, config edit.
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
// NOTE: migrate-v16.sql deliberately NOT run: the Worker must create
// fsa tables lazily, so deploying code before the migration is safe.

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
const auditor = seedUser('auditor', 'staff', PW, '稽核');       // legacy shape, no fsa key
const boss = seedUser('boss', 'staff', PW, '老板');
const clerkA = seedUser('clerkA', 'staff', PW, '文员A');
const clerkB = seedUser('clerkB', 'staff', PW, '文员B');
// Settings split: 名单设置 only / 扣分标准 only / legacy manage
// (stored before employees/standards existed) / manage with both
// sub-switches explicitly off (manage still covers settings).
const fsaPerms = (fsa) => JSON.stringify({ ...FULL_STAFF, fsa });
const listOnly = seedUser('listOnly', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: false, employees: true, standards: false }));
const stdOnly = seedUser('stdOnly', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: false, employees: false, standards: true }));
const legacyManage = seedUser('legacyManage', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: true }));
const manageOff = seedUser('manageOff', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: true, employees: false, standards: false }));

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


const tCody = await login(cody);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);

console.log('== 1. permissions ==');
let r = await call('/api/auth/me', { token: tA });
check('文员A bulk.approve true', r.data.user.permissions.bulk.approve === true, JSON.stringify(r.data.user.permissions.bulk));
r = await call('/api/auth/me', { token: tB });
check('文员B bulk view, no approve', r.data.user.permissions.bulk.view === true && r.data.user.permissions.bulk.approve === false, JSON.stringify(r.data.user.permissions.bulk));

console.log('== 2. empty library / read gate ==');
r = await call('/api/bulk/styles', { token: tB });
check('clerkB can list (empty), can_write false', r.status === 200 && r.data.total === 0 && r.data.can_write === false, JSON.stringify(r.data));
r = await call('/api/bulk/styles', { token: tA });
check('clerkA can_write true', r.status === 200 && r.data.can_write === true);
r = await call('/api/bulk/styles/lookup?no=60603-2', { token: tB });
check('lookup missing found:false', r.status === 200 && r.data.found === false);

console.log('== 3. write gate ==');
const style1 = { style_no: '60603-2', name: '迷彩蛙服裤子 Camouflage Frog Suit Trousers', category: '军队制服 Army Uniform', fabric: '迷彩布', accessories: '拉链', customer: 'Zambia Correctional Service (ZCS)', company: 'ZCS', remark: 'test', default_price: 350, currency: 'K' };
r = await call('/api/bulk/styles', { method: 'POST', token: tB, body: style1 });
check('普通文员 create 403 bulk.approve', r.status === 403 && /bulk\.approve/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: style1 });
check('文员A create 201', r.status === 201 && r.data.created === true && r.data.style.style_no === '60603-2' && r.data.style.default_price === 350, JSON.stringify(r.data));
const id1 = r.data.style.id;
r = await call('/api/bulk/styles', { method: 'POST', token: tCody, body: { style_no: '61108', name: '立领开衫 Stand-collar Cardigan Polo', category: 'Polo衫 Polo Shirt' } });
check('admin create 201', r.status === 201 && r.data.style.category === 'Polo衫 Polo Shirt');
const id2 = r.data.style.id;
r = await call('/api/bulk/styles', { method: 'POST', token: tBoss, body: { style_no: '50911-3', name: '小学长袖衬衣 Primary school long-sleeved shirt', category: '校服 School Uniform', customer: "Adrian Mwang'andu Secondary School" } });
check('boss (approve) create 201', r.status === 201, JSON.stringify(r.data));

console.log('== 4. lookup / search / filter ==');
r = await call('/api/bulk/styles/lookup?no=60603-2', { token: tB });
check('lookup exact hit with fabric/price/customer', r.data.found === true && r.data.style.fabric === '迷彩布' && r.data.style.default_price === 350 && /Correctional/.test(r.data.style.customer));
r = await call('/api/bulk/styles?q=correctional', { token: tB });
check('search by customer', r.data.total === 1 && r.data.styles[0].style_no === '60603-2');
r = await call('/api/bulk/styles?q=' + encodeURIComponent('校服'), { token: tB });
check('search by category zh', r.data.total === 1);
r = await call('/api/bulk/styles?category=' + encodeURIComponent('Polo衫 Polo Shirt'), { token: tB });
check('category filter', r.data.total === 1 && r.data.styles[0].style_no === '61108');
r = await call('/api/bulk/styles', { token: tB });
check('categories list present', Array.isArray(r.data.categories) && r.data.categories.length === 3, JSON.stringify(r.data.categories));

console.log('== 5. photo / pattern upload gate ==');
const tinyPng = Buffer.from([137, 80, 78, 71]).toString('base64');
r = await call('/api/files', { method: 'POST', token: tB, body: { site: 'bulk-style', name: 'style.png', content_type: 'image/png', data_base64: tinyPng } });
check('普通文员 style photo upload 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/files', { method: 'POST', token: tA, body: { site: 'bulk-style', name: 'style.png', content_type: 'image/png', data_base64: tinyPng } });
check('文员A style photo upload 201 bulk-style key', r.status === 201 && r.data.key.startsWith('files/bulk-style/'), JSON.stringify(r.data));
const photoKey = r.data.key;
r = await call('/api/files', { method: 'POST', token: tA, body: { site: 'bulk-style', name: 'pattern.pdf', content_type: 'application/pdf', data_base64: tinyPng } });
const patternKey = r.data.key;
check('pattern upload 201', r.status === 201 && patternKey.startsWith('files/bulk-style/'));
r = await call('/api/files/' + photoKey.split('/').map(encodeURIComponent).join('/'), { token: tB });
check('bulk.view can download style photo 200', r.status === 200);

console.log('== 6. edit / validation ==');
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: { ...style1, id: id1, default_price: 380, photo_key: photoKey, photo_name: 'style.png', photo_type: 'image/png', pattern_files: [{ key: patternKey, name: 'pattern.pdf', content_type: 'application/pdf', size: 4 }] } });
check('edit by id keeps id, price/photo/pattern saved', r.status === 200 && r.data.style.id === id1 && r.data.style.default_price === 380 && r.data.style.photo_key === photoKey && r.data.style.pattern_files.length === 1, JSON.stringify(r.data));
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: { ...style1, id: id1, style_no: '61108' } });
check('rename to existing style_no 409', r.status === 409 && r.data.error === 'style_no_exists', JSON.stringify(r.data));
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: { style_no: 'X1', name: 'x', default_price: -5 } });
check('negative price 400', r.status === 400);
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: { style_no: 'X1', name: 'x', currency: 'JPY' } });
check('bad currency 400', r.status === 400);
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: { style_no: 'X1', name: 'x', photo_key: 'files/bulk/abc/x.png' } });
check('non bulk-style photo_key 400', r.status === 400);
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: { style_no: '', name: 'x' } });
check('empty style_no 400', r.status === 400);

console.log('== 7. deactivate / reactivate ==');
r = await call(`/api/bulk/styles/${id2}/delete`, { method: 'POST', token: tB, body: {} });
check('普通文员 deactivate 403', r.status === 403);
r = await call(`/api/bulk/styles/${id2}/delete`, { method: 'POST', token: tA, body: {} });
check('文员A deactivate ok active:false', r.status === 200 && r.data.style.active === false);
r = await call('/api/bulk/styles', { token: tB });
check('default list hides inactive (2 left)', r.data.total === 2, JSON.stringify(r.data.total));
r = await call('/api/bulk/styles?active=all', { token: tB });
check('active=all shows 3', r.data.total === 3);
r = await call('/api/bulk/styles?active=0', { token: tB });
check('active=0 shows inactive only', r.data.total === 1 && r.data.styles[0].style_no === '61108');
r = await call('/api/bulk/styles/lookup?no=61108', { token: tB });
check('lookup inactive still found, flagged', r.data.found === true && r.data.style.active === false);
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: { id: id2, style_no: '61108', name: '立领开衫 Stand-collar Cardigan Polo', category: 'Polo衫 Polo Shirt', active: true } });
check('reactivate via save active:true', r.status === 200 && r.data.style.active === true);
r = await call('/api/bulk/styles/nope/delete', { method: 'POST', token: tA, body: {} });
check('delete unknown 404', r.status === 404);

console.log('== 8. audit + backup ==');
const audits = sqlite.prepare("SELECT action FROM audit_log WHERE table_name='bulk_styles'").all().map((x) => x.action);
check('audit create/update/deactivate written', audits.includes('bulk_style_create') && audits.includes('bulk_style_update') && audits.includes('bulk_style_deactivate'), audits.join(','));
r = await call('/api/admin/backup', { token: tCody });
check('backup includes bulk_styles 3 rows', r.status === 200 && r.data.tables.bulk_styles && r.data.tables.bulk_styles.length === 3, JSON.stringify(r.data.manifest && r.data.manifest.counts));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
