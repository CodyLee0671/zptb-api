// Local test harness for zptb-api v32 (what's-new popup):
// Workbench (hub) and Learning (learn) each have a current
// bilingual announcement, shown once per account+site+version.
// Confirming records it server-side, so another device / login
// does not pop it again; the other site still pops its own.
// Runs the real Worker against in-memory SQLite + stub R2 and a
// mocked push service (global fetch capture).
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v31.mjs   (exit 0 = all pass)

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
// NOTE: migrate-v18.sql deliberately NOT run: the Worker must create
// bulk_payment_delete_requests lazily, so deploying code before the
// migration is safe.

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

const r2 = new Map();
let aiCalls = [];
const mockAI = { run: async (model, opts) => { aiCalls.push({ model, opts }); return { response: 'mock reply 模拟回复' }; } };
const env = {
  AI: mockAI,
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
const tB = await login(clerkB);
const tB2 = await login(clerkB); // second device/session, same account

console.log('== announcement fetch ==');
let r = await call('/api/announcements?site=hub', { token: tB });
check('hub announcement returned', r.status === 200 && !!r.data.announcement, JSON.stringify(r.data));
const hubAnn = r.data.announcement;
check('hub announcement bilingual items', hubAnn && hubAnn.title_en && hubAnn.title_zh &&
  Array.isArray(hubAnn.items) && hubAnn.items.length >= 3 &&
  hubAnn.items.every((i) => i.en && i.zh));
check('user_id returned for local fallback', r.data.user_id === clerkB.id);
check('hub version is hub-scoped', hubAnn.version.startsWith('hub-'), hubAnn.version);
r = await call('/api/announcements?site=learn', { token: tB });
check('learn announcement returned separately', r.status === 200 && !!r.data.announcement &&
  r.data.announcement.site === 'learn' && r.data.announcement.items.every((i) => i.en && i.zh));
const learnAnn = r.data.announcement;
check('learn version separate from hub', learnAnn.version.startsWith('learn-') && learnAnn.version !== hubAnn.version, learnAnn.version);
check('hub content has no learning-site update', !hubAnn.items.some((i) => /Learning site|学习网站/.test(i.en + i.zh)));
check('learn content is learning-only', !learnAnn.items.some((i) => /Bulk|Warehouse|Procurement|FSA|PDA|大货|仓储|采购|巴枪/.test(i.en + i.zh)));
r = await call('/api/announcements?site=warehouse', { token: tB });
check('other sites rejected (no popup there)', r.status === 400, `${r.status}`);
r = await call('/api/announcements', { token: tB });
check('missing site rejected', r.status === 400, `${r.status}`);
r = await call('/api/announcements?site=hub');
check('unauthenticated rejected', r.status === 401, `${r.status}`);

console.log('== ack once, across devices ==');
r = await call('/api/announcements/ack', { method: 'POST', token: tB, body: { site: 'hub', version: hubAnn.version } });
check('ack hub ok', r.status === 200 && r.data.ok === true, JSON.stringify(r.data));
r = await call('/api/announcements?site=hub', { token: tB });
check('hub not shown again same session', r.status === 200 && r.data.announcement === null);
r = await call('/api/announcements?site=hub', { token: tB2 });
check('hub not shown again other device/session', r.status === 200 && r.data.announcement === null);
r = await call('/api/announcements?site=learn', { token: tB2 });
check('learn still shown (separate system)', r.status === 200 && !!r.data.announcement);
r = await call('/api/announcements/ack', { method: 'POST', token: tB2, body: { site: 'learn', version: learnAnn.version } });
check('ack learn ok', r.status === 200);
r = await call('/api/announcements/ack', { method: 'POST', token: tB, body: { site: 'learn', version: learnAnn.version } });
check('double ack idempotent', r.status === 200);
r = await call('/api/announcements?site=learn', { token: tB });
check('learn not shown again', r.data.announcement === null);
check('seen rows recorded per site',
  sqlite.prepare('SELECT COUNT(*) AS n FROM announcement_seen WHERE user_id=?').get(clerkB.id).n === 2);

console.log('== per account ==');
r = await call('/api/announcements?site=hub', { token: tCody });
check('other account still sees hub announcement', !!r.data.announcement);
r = await call('/api/announcements/ack', { method: 'POST', token: tB, body: { site: 'hub', version: '' } });
check('empty version rejected', r.status === 400, `${r.status}`);
r = await call('/api/announcements/ack', { method: 'POST', token: tB, body: { site: 'fsa', version: 'x' } });
check('invalid site ack rejected', r.status === 400, `${r.status}`);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
