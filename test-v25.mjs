// Local test harness for zptb-api v25 (FSA 一键上传服务器 / offline queue):
// client_id idempotency (re-upload never deducts twice) +
// frontend queue behaviour extracted from the FSA page.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v16.mjs   (exit 0 = all pass)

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


const PW = 'test-password-25';
const auditor = seedUser('auditor', 'staff', PW, '稽核');
const clerkA = seedUser('clerkA', 'staff', PW, '文员A');
const r2 = new Map();
const env = {
  DB: makeDb(sqlite),
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    head: async (key) => (r2.has(key) ? { size: r2.get(key).byteLength ?? r2.get(key).length } : null),
    get: async (key) => (r2.has(key) ? { body: r2.get(key), size: r2.get(key).byteLength } : null),
    delete: async (key) => { r2.delete(key); },
    list: async ({ prefix }) => ({ objects: [...r2.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })), truncated: false }),
  },
};
async function call(path, { method = 'GET', token = null, body = null, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Authorization'] = 'Bearer ' + token;
  let payload = null;
  if (body !== null) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await worker.fetch(new Request('https://api.test' + path, { method, headers: h, body: payload }), env);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, headers: res.headers };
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
const tAud = await login(auditor);
const tA = await login(clerkA);
let r = await call('/api/fsa/bootstrap', { token: tAud });
const rule = r.data.rules.find((x) => x.points === 5);
await call('/api/fsa/employees', { method: 'POST', token: tA, body: { employees: [{ emp_no: 'E001', name: 'Mary Banda', team: 'A组' }] } });

console.log('== 1. queued item upload + idempotent re-upload ==');
const item = { emp_no: 'E001', seat_no: 'A01', date: '2026-12-18', time: '10:30', rule_id: rule.id, photos: [], note: 'offline queued', client_id: 'fsa-test-queue-0001' };
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: item });
check('first upload 201 remaining 95', r.status === 201 && r.data.remaining === 95 && r.data.count === 1, JSON.stringify(r.data));
const firstId = r.data.deduction.id;
check('client_id echoed', r.data.deduction.client_id === item.client_id);
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: item });
check('re-upload same client_id 200 duplicate, same record', r.status === 200 && r.data.duplicate === true && r.data.deduction.id === firstId, JSON.stringify(r.data));
check('no double deduction (remaining still 95, count 1)', r.data.remaining === 95 && r.data.count === 1);
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: item });
check('third upload still duplicate only', r.status === 200 && r.data.count === 1 && r.data.remaining === 95);
r = await call('/api/fsa/deductions?month=2026-12', { token: tAud });
check('list has exactly 1 record', r.data.deductions.length === 1);

console.log('== 2. different client_id is a new deduction; old clients unaffected ==');
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: { ...item, client_id: 'fsa-test-queue-0002' } });
check('different client_id 201 count 2 remaining 90', r.status === 201 && r.data.count === 2 && r.data.remaining === 90, JSON.stringify(r.data));
const { client_id, ...noClient } = item;
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: noClient });
check('no client_id (old page) still 201', r.status === 201 && r.data.count === 3);
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: { ...item, client_id: 'bad id!' } });
check('invalid client_id 400', r.status === 400);

console.log('== 3. frontend offline queue (extracted from FSA page) ==');
const html = readFileSync(join(DIR, '..', 'fsa-jihe', 'site', 'index.html'), 'utf8');
check('home upload button + pending count present', html.includes('btnUploadQueue') && html.includes('一键上传服务器 Upload to Server') && html.includes('待上传扣分'));
check('save-on-device button present', html.includes('先存本机，稍后上传'));
const seg = html.slice(html.indexOf('function genClientId()'), html.indexOf('function syncBarHtml()'));
const store = new Map();
const sandbox = {
  S: { queue: [], uploading: false, queueMsg: '', draft: { emp_no: 'E001', seat_no: 'A01', date: '2026-12-18', time: '10:30', rule_id: rule.id, note: '', photos: [], client_id: '' } },
  LS_QUEUE: 'zptb_fsa_queue',
  localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) },
  saveDraft: () => {},
  toast: () => {},
  render: () => {},
  $: () => null,
  apiJson: null, // set per phase
};
const run = new Function(...Object.keys(sandbox), seg + '; return { enqueueDraft, uploadQueue, loadQueue };');
const q = run(...Object.values(sandbox));
// offline: enqueue (what submit failure / Save on Device does)
check('offline enqueue ok, queue 1', q.enqueueDraft() === true && sandbox.S.queue.length === 1);
check('queue persisted to localStorage with client_id', JSON.parse(store.get('zptb_fsa_queue')).length === 1 && !!JSON.parse(store.get('zptb_fsa_queue'))[0].client_id);
check('re-enqueue same draft does not duplicate queue', q.enqueueDraft() === true && sandbox.S.queue.length === 1);
// upload fails (still offline): item kept
sandbox.apiJson = () => Promise.reject(new Error('network down'));
const run2 = new Function(...Object.keys(sandbox), seg + '; return { uploadQueue };');
await new Promise((res) => { run2(...Object.values(sandbox)).uploadQueue(); setTimeout(res, 50); });
check('failed upload keeps item in queue', sandbox.S.queue.length === 1 && /没传上去/.test(sandbox.S.queueMsg), sandbox.S.queueMsg);
// back online: click upload succeeds, queue cleared, client_id sent
let sentBody = null;
sandbox.apiJson = (path, opts) => { sentBody = JSON.parse(opts.body); return Promise.resolve({ deduction: { id: 'x' } }); };
await new Promise((res) => { run2(...Object.values(sandbox)).uploadQueue(); setTimeout(res, 50); });
check('upload success clears queue', sandbox.S.queue.length === 0 && JSON.parse(store.get('zptb_fsa_queue')).length === 0);
check('upload sent client_id for server dedupe', !!sentBody.client_id && sentBody.emp_no === 'E001');

console.log(`\ntest-v25: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
