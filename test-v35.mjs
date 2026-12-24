// Local test harness for zptb-api v35 (factory dropdown options):
// Hardware/furniture dropdown options: defaults, settings-backed
// add/remove, bootstrap carries them, bulk.edit gate on POST,
// empty list stays empty, invalid shapes 400, announcement.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v35.mjs   (exit 0 = all pass)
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
console.log('== factory options defaults ==');
let r = await call('/api/factory/options', { token: tHw });
check('hardware clerk can read options', r.status === 200, `${r.status}`);
{
  const o = r.data.factory_options;
  check('hardware defaults bilingual',
    o.hardware.category.some((x) => x.zh === '门锁' && x.en === 'Door Lock') &&
    o.hardware.material.some((x) => x.zh === '不锈钢') &&
    o.hardware.surface_treatment.some((x) => x.zh === '镀锌') &&
    o.hardware.unit.some((x) => x.zh === '公斤' && x.en === 'kg'));
  check('furniture defaults bilingual',
    o.furniture.board_material.some((x) => x.zh === '多层板' && x.en === 'Plywood') &&
    o.furniture.fabric.some((x) => x.zh === '科技布') &&
    o.furniture.color.some((x) => x.zh === '胡桃色') &&
    o.furniture.unit.some((x) => x.zh === '张'));
}
r = await call('/api/factory/options', { token: tNone });
check('no-access user cannot read options', r.status === 403, `${r.status}`);

console.log('== factory options save gate + add/remove ==');
r = await call('/api/factory/options', { method: 'POST', token: tHw,
  body: { factory_options: { hardware: { category: [{ zh: '铰链', en: '' }] } } } });
check('POST needs bulk.edit (hardware clerk 403)', r.status === 403, `${r.status} ${JSON.stringify(r.data)}`);
r = await call('/api/factory/options', { method: 'POST', token: tCody,
  body: { factory_options: { hardware: { category: [
    { zh: '门锁', en: 'Door Lock' }, { zh: '铰链', en: '' }, '地弹簧'] } } } });
check('admin saves added option, English optional, string accepted',
  r.status === 200 &&
  r.data.factory_options.hardware.category.some((x) => x.zh === '铰链' && x.en === '') &&
  r.data.factory_options.hardware.category.some((x) => x.zh === '地弹簧') &&
  !r.data.factory_options.hardware.category.some((x) => x.zh === '合页'),
  JSON.stringify(r.data));
check('other fields keep defaults after partial save',
  r.data.factory_options.hardware.material.some((x) => x.zh === '铜') &&
  r.data.factory_options.furniture.category.some((x) => x.zh === '沙发'));
r = await call('/api/factory/options', { token: tHw });
check('saved options persist on re-read',
  r.data.factory_options.hardware.category.some((x) => x.zh === '铰链'));
r = await call('/api/crm/bootstrap', { token: tHw });
check('bootstrap carries factory_options for offline cache',
  r.status === 200 && r.data.factory_options.hardware.category.some((x) => x.zh === '铰链') &&
  r.data.factory_options.furniture.fabric.some((x) => x.zh === '皮革'));
r = await call('/api/factory/options', { method: 'POST', token: tCody,
  body: { factory_options: { furniture: { fabric: [] } } } });
check('empty list stays empty (all removed, no default resurrection)',
  r.status === 200 && r.data.factory_options.furniture.fabric.length === 0);
r = await call('/api/factory/options', { token: tCody });
check('empty list persists', r.data.factory_options.furniture.fabric.length === 0);
r = await call('/api/factory/options', { method: 'POST', token: tCody,
  body: { factory_options: { hardware: { color: [{ zh: 'x'.repeat(41), en: '' }] } } } });
check('overlong option 400', r.status === 400, `${r.status}`);
r = await call('/api/factory/options', { method: 'POST', token: tCody,
  body: { factory_options: { hardware: { color: 'not-an-array' } } } });
check('malformed list 400', r.status === 400, `${r.status}`);
r = await call('/api/factory/options', { method: 'POST', token: tCody, body: {} });
check('nothing to update 400', r.status === 400, `${r.status}`);

console.log('== announcement ==');
r = await call('/api/announcements?site=hub', { token: tB });
{
  const ann = r.data.announcement;
  const text = JSON.stringify(ann && ann.items);
  check('hub announcement hub-2026-12-24-bigscreen bilingual',
    r.status === 200 && ann && ann.version === 'hub-2026-12-24-bigscreen' &&
    ann.items.every((i) => i.en && i.zh) &&
    /Custom/.test(text) && /自定义/.test(text) && /基础资料/.test(text) &&
    /一键上传服务器/.test(text) && /刷新拉取/.test(text),
    JSON.stringify(ann && ann.version));
}
r = await call('/api/announcements?site=learn', { token: tB });
check('learn announcement unchanged',
  r.status === 200 && r.data.announcement.version === 'learn-2026-12-20');

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
