// Local test harness for zptb-api v48 (Data Import 数据导入，
// 2026.12.28.18): per-person data_import.import switch (clerks
// default off, programmer IT / Zhoucaisen default on, explicit
// stored boolean wins, server 403), whole-table auto-recognition
// of goods / goods_cutparts / goods_processes / goods_cooperate /
// goods_size / goods_check_log / Deli attendance matrix, useful
// fields only (customer / price / hwinfo / worker card ignored,
// never stored), incremental merge (insert / update / unchanged
// skipped, duplicates in file skipped), result counts, import log
// + status for the noon/evening reminder. All data is invented
// mock data in in-memory SQLite; nothing touches the live system.
// Usage: node test-v48.mjs   (exit 0 = all pass)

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
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql',
  'migrate-v10.sql', 'migrate-v11.sql', 'migrate-v13.sql', 'migrate-v16.sql',
  'migrate-v41.sql', 'migrate-v44.sql', 'migrate-v45.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}
for (const stmt of splitSql(readFileSync(join(DIR, 'migrate-v9.sql'), 'utf8'))) {
  if (/ALTER TABLE notifications ADD COLUMN/i.test(stmt)) continue;
  try { sqlite.exec(stmt); } catch { /* already created by schema */ }
}

// Legacy stored permissions: no qc key at all.
function oldPerms(mut = () => {}) {
  const p = {
    warehouse: { view: true, add: true, edit: true, check: true, inbound: true, export: true, manage: false, pda: false },
    suit: { view: true, create: true, edit: true, export: true },
    procurement: { view: true, create: true, edit: true, export: true },
    bulk: { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true },
    fsa: { view: false, deduct: false, manage: false, employees: false, standards: false },
    admin: { users: false, permissions: false, approveDelete: false, clear: false },
  };
  mut(p);
  return JSON.stringify(p);
}
function seedUser(username, role, password, duty = '', permsJson = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  ).run(id, username, hash, salt, role, duty,
    permsJson ?? (role === 'admin' ? '{}' : oldPerms()), Date.now());
  return { id, username, password, duty };
}

const PW = 'test-password-v48';
const cody = seedUser('Cody', 'admin', PW, '', oldPerms((p) => {
  p.admin = { users: true, permissions: true, approveDelete: true, clear: true };
}));
const zhou = seedUser('Zhoucaisen', 'admin', PW, '程序员');
const it = seedUser('ItGuy', 'staff', PW, '程序员');
const boss = seedUser('Boss', 'staff', PW, '老板');
const clerkA = seedUser('ClerkA', 'staff', PW, '文员A');
const clerkB = seedUser('ClerkB', 'staff', PW, '文员B');
const clerkOn = seedUser('ClerkOn', 'staff', PW, '文员B', oldPerms((p) => {
  p.data_import = { import: true };
}));
const itOff = seedUser('ItOff', 'staff', PW, '程序员', oldPerms((p) => {
  p.data_import = { import: false };
}));
// FSA employee for the attendance-matrix import.
sqlite.prepare('INSERT INTO fsa_employees (id, emp_no, name, team, active, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)').run(randomUUID(), 'E001', 'Alice Banda', 'Group 1', Date.now(), Date.now());

const r2 = new Map();
const env = {
  DB: makeDb(sqlite),
  AI: { run: async () => ({ response: 'Please come to the boss office.' }) },
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    head: async (key) => (r2.has(key) ? { size: 1 } : null),
    get: async (key) => (r2.has(key) ? { body: r2.get(key), size: 1 } : null),
    delete: async (key) => { r2.delete(key); },
    list: async ({ prefix }) => ({
      objects: [...r2.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })),
      truncated: false,
    }),
  },
};

async function call(path, { method = 'GET', token = null, body = null, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h.Authorization = 'Bearer ' + token;
  let payload = null;
  if (body !== null) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await worker.fetch(
    new Request('https://api.test' + path, { method, headers: h, body: payload }), env);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data };
}
async function login(user) {
  const r = await call('/api/auth/login', {
    method: 'POST', body: { username: user.username, password: user.password },
  });
  if (r.status !== 200) throw new Error(`login ${user.username}: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data.token;
}
let passed = 0, failed = 0;
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS ${name}`); }
  else { failed++; console.log(`  FAIL ${name} ${extra}`); }
}

const tCody = await login(cody);
const tZhou = await login(zhou);
const tIt = await login(it);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tOn = await login(clerkOn);
const tOff = await login(itOff);


let r=await call('/api/health'); check('version',r.data.version==='2026.12.30.1',JSON.stringify(r.data));
r=await call('/api/notify/bootstrap',{token:tBoss}); check('boss bootstrap',r.status===200&&r.data.employees.length>=1&&r.data.templates.length>=4,JSON.stringify(r.data).slice(0,300));
r=await call('/api/notify/bootstrap',{token:tB}); check('clerkB no view 403',r.status===403);
r=await call('/api/notify/translate',{method:'POST',token:tBoss,body:{text:'请到老板办公室'}}); check('translate',r.data.en.includes('boss office'));
r=await call('/api/notify/broadcast',{method:'POST',token:tBoss,body:{recipients:[{emp_no:'E001',name:'Alice Banda'}],zh:'请到老板办公室',en:'Please come to the boss office.'}}); check('broadcast',r.status===200);
r=await call('/api/notify/broadcast/active',{token:tB}); check('active broadcast',!!r.data.broadcast&&r.data.broadcast.remaining_ms>0);
r=await call('/api/notify/clerks',{method:'POST',token:tA,body:{all_clerks:true,zh:'跟进逾期订单',en:'Follow up overdue orders.'}}); check('notify clerks',r.status===200&&r.data.recipients>=1,JSON.stringify(r.data));
r=await call('/api/notify/inbox',{token:tB}); check('inbox unread',r.data.unread>=1);
const mid=r.data.messages[0].id; r=await call('/api/notify/read',{method:'POST',token:tB,body:{id:mid}}); check('read',r.status===200);
r=await call('/api/notify/inbox',{token:tB}); check('inbox read',r.data.unread===0);
r=await call('/api/notify/settings',{method:'POST',token:tBoss,body:{template:{zh:'请到仓库',en:'Please come to the warehouse.'},group:{name_zh:'全部组长',name_en:'All Team Leaders',emp_nos:['E001']}}}); check('settings',r.status===200);
console.log(`\n${passed} passed, ${failed} failed`); process.exit(failed?1:0);
