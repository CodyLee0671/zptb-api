// Local test harness for zptb-api v37 (clear-all cache/resurrection fix):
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
const r2Fail = new Set();
const env = {
  AI: { run: async () => ({ response: 'mock' }) },
  DB: makeDb(sqlite),
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    head: async (key) => (r2.has(key) ? { size: r2.get(key).byteLength ?? r2.get(key).length } : null),
    get: async (key) => (r2.has(key) ? { body: r2.get(key), size: r2.get(key).byteLength } : null),
    delete: async (key) => { if (r2Fail.has(key)) throw new Error('r2 down'); r2.delete(key); },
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
const tB = await login(clerkB);
// trigger aux tables
await call('/api/crm/bootstrap', { token: tCody });

const PAST = Date.now() - 60000;
const alive=(t,id)=>{ const r=sqlite.prepare(`SELECT deleted FROM ${t} WHERE id=?`).get(id); return !!r && r.deleted!==1; };
let r;
// Build real data through the API: CRM customer + hardware order + bulk order.
r = await call('/api/crm/customers', { method:'POST', token:tCody, body:{ customer:{
  id:'cust-old', name:'Old Cust', phone:'0977000111', area:'Lusaka',
  interested_factories:['hardware'], created_at:PAST } } });
check('create customer before clear', r.status===201, JSON.stringify(r.data));
r = await call('/api/factory/orders', { method:'POST', token:tCody, body:{ order:{
  id:'hw-old', factory:'hardware', customer_id:'cust-old', currency:'ZMW', created_at:PAST,
  items:[{ product_name:'Hinge', qty:2, unit_price:100 }] } } });
check('create hardware order before clear', r.status===201, JSON.stringify(r.data));
r = await call('/api/sync/push', { method:'POST', token:tCody, body:{ changes:[
  { table:'bulk_orders', id:'bulk-old', data:{ id:'bulk-old', customer_name:'Old Cust', status:'pending', created_at:PAST, updated_at:PAST } },
  { table:'customers', id:'bcust-old', data:{ id:'bcust-old', name:'Old Cust', created_at:PAST, updated_at:PAST } },
] } });
check('push bulk order before clear', r.status===200 && r.data.applied===2, JSON.stringify(r.data));
r = await call('/api/crm/bootstrap', { token:tCody });
check('bootstrap shows data before clear', r.data.customers.length===1 && r.data.orders.length===1);

// Admin clears everything.
r = await call('/api/admin/clear', { method:'POST', token:tCody, body:{ scope:'all', confirm:true } });
check('clear all 200 with crm+factory counts', r.status===200 && r.data.cleared.crm_customers===1 && r.data.cleared.factory_orders===1 && r.data.cleared.bulk_orders===1, JSON.stringify(r.data));
r = await call('/api/crm/bootstrap', { token:tCody });
check('bootstrap empty after clear all', r.data.customers.length===0 && r.data.orders.length===0 && r.data.surveys.length===0);
check('bootstrap epochs stamped', ['bulk','hardware','customers'].every(k=>Number(r.data.clear_epochs[k])>PAST), JSON.stringify(r.data.clear_epochs));
check('accounts kept', sqlite.prepare('SELECT COUNT(*) n FROM users').get().n>=2);

// Stale device uploads pre-clear records: must not revive.
r = await call('/api/sync/push', { method:'POST', token:tCody, body:{ changes:[
  { table:'bulk_orders', id:'bulk-old', data:{ id:'bulk-old', customer_name:'Old Cust', status:'pending', created_at:PAST, updated_at:PAST } },
  { table:'bulk_orders', id:'bulk-never', data:{ id:'bulk-never', customer_name:'Never Uploaded', status:'pending', created_at:PAST, updated_at:PAST } },
  { table:'customers', id:'bcust-never', data:{ id:'bcust-never', name:'Never', created_at:PAST, updated_at:PAST } },
] } });
check('stale bulk push skipped, nothing revived', r.status===200 && r.data.applied===0 && r.data.skipped_deleted.length===3 && !alive('bulk_orders','bulk-old') && !alive('bulk_orders','bulk-never') && !alive('customers','bcust-never'), JSON.stringify(r.data));
r = await call('/api/crm/customers', { method:'POST', token:tCody, body:{ customer:{
  id:'cust-never', name:'Never Uploaded', phone:'0977000222', area:'Lusaka',
  interested_factories:['hardware'], created_at:PAST } } });
check('stale customer create blocked 410', r.status===410 && !alive('crm_customers','cust-never'), `${r.status} ${JSON.stringify(r.data)}`);
r = await call('/api/crm/customers/cust-old', { method:'PATCH', token:tCody, body:{ customer:{
  id:'cust-old', name:'Old Cust', phone:'0977000111', area:'Lusaka', interested_factories:['hardware'], created_at:PAST } } });
check('patch cleared customer 404, stays cleared', r.status===404 && !alive('crm_customers','cust-old'), `${r.status}`);

// New data after the clear still works.
await new Promise(res=>setTimeout(res,10));
r = await call('/api/crm/customers', { method:'POST', token:tCody, body:{ customer:{
  id:'cust-new', name:'New Cust', phone:'0977000333', area:'Lusaka',
  interested_factories:['hardware'], created_at:Date.now() } } });
check('new customer after clear ok', r.status===201 && alive('crm_customers','cust-new'), JSON.stringify(r.data));
r = await call('/api/factory/orders', { method:'POST', token:tCody, body:{ order:{
  id:'hw-never', factory:'hardware', customer_id:'cust-new', currency:'ZMW', created_at:PAST,
  items:[{ product_name:'Hinge', qty:1, unit_price:100 }] } } });
check('stale hardware order blocked 410', r.status===410 && !alive('factory_orders','hw-never'), `${r.status} ${JSON.stringify(r.data)}`);
r = await call('/api/factory/orders', { method:'POST', token:tCody, body:{ order:{
  id:'hw-new', factory:'hardware', customer_id:'cust-new', currency:'ZMW', created_at:Date.now(),
  items:[{ product_name:'Hinge', qty:1, unit_price:100 }] } } });
check('new hardware order after clear ok', r.status===201 && alive('factory_orders','hw-new'), JSON.stringify(r.data));
r = await call('/api/sync/push', { method:'POST', token:tCody, body:{ changes:[
  { table:'bulk_orders', id:'bulk-new', data:{ id:'bulk-new', customer_name:'New Cust', status:'pending', created_at:Date.now(), updated_at:Date.now() } },
] } });
check('new bulk order after clear ok', r.status===200 && r.data.applied===1 && alive('bulk_orders','bulk-new'), JSON.stringify(r.data));
r = await call('/api/crm/bootstrap', { token:tCody });
check('bootstrap only new data', r.data.customers.length===1 && r.data.customers[0].id==='cust-new' && r.data.orders.length===1 && r.data.orders[0].id==='hw-new');
r = await call('/api/announcements?site=hub', { token:tCody });
check('announcement clear-fix version', r.status===200 && (!r.data.announcement || r.data.announcement.version==='hub-2026-12-24-clear-fix'), JSON.stringify(r.data.announcement&&r.data.announcement.version));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed?1:0);
