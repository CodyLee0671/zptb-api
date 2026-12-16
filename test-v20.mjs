// Local test harness for zptb-api v20 (AI assistant): ai.chat derivation, 403 gate, how-to system
// prompt, permission-checked data context (orders/arrears/stock/FSA),
// arrears hidden without payment_view, rate limit, missing env.AI
// 503, message caps. env.AI is mocked and captures the prompt.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v20.mjs   (exit 0 = all pass)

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


// Users: boss/clerkA/clerkB seeded above with FULL_STAFF (no ai key).
const aiPerms = (chat, bulkExtra = {}) => JSON.stringify({ ...FULL_STAFF,
  bulk: { view: true, create: true, edit: true, approve: false, export: true, payment_view: false, payment_add: false, ...bulkExtra },
  ai: { chat } });
const clerkAiNoPay = seedUser('clerkAiNoPay', 'staff', PW, '文员B', aiPerms(true));
const clerkAiPay = seedUser('clerkAiPay', 'staff', PW, '文员B', aiPerms(true, { payment_view: true }));
const clerkNoAi = seedUser('clerkNoAi', 'staff', PW, '文员B', aiPerms(false));

const tCody = await login(cody);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tAiNoPay = await login(clerkAiNoPay);
const tAiPay = await login(clerkAiPay);
const tNoAi = await login(clerkNoAi);
const me = async (token) => (await call('/api/auth/me', { token })).data.user.permissions;
const chat = (token, content, site = 'hub') =>
  call('/api/ai/chat', { method: 'POST', token, body: { site, messages: [{ role: 'user', content }] } });
const lastPrompt = () => aiCalls[aiCalls.length - 1].opts.messages[0].content;

console.log('== 1. ai.chat derivation ==');
check('admin ai.chat on', (await me(tCody)).ai.chat === true);
check('老板 (no ai key) derived on', (await me(tBoss)).ai.chat === true);
check('文员A (no ai key) derived on', (await me(tA)).ai.chat === true);
check('文员B (no ai key) derived off', (await me(tB)).ai.chat === false);
check('explicit ai.chat true on', (await me(tAiNoPay)).ai.chat === true);
check('explicit ai.chat false stays off', (await me(tNoAi)).ai.chat === false);

console.log('== 2. 403 gate + how-to ==');
let r = await chat(tB, '怎么录付款？');
check('no ai.chat -> 403 naming permission', r.status === 403 && /ai\.chat/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await chat(tA, '怎么录付款？', 'bulk');
check('how-to returns reply', r.status === 200 && r.data.reply.includes('mock reply'), JSON.stringify(r.data));
check('system prompt has payment how-to + language rule',
  lastPrompt().includes('付款 Payment') && lastPrompt().includes('Answer in the language'));
check('how-to question injects no FACTS', !lastPrompt().includes('\n\nFACTS FROM THE SYSTEM'));
check('model is Workers AI llama 70b fp8', aiCalls[aiCalls.length - 1].model === '@cf/meta/llama-3.3-70b-instruct-fp8-fast');
check('max_tokens capped 800', aiCalls[aiCalls.length - 1].opts.max_tokens === 800);

console.log('== 3. data context: orders + arrears permission ==');
const soon = new Date(Date.now() + 3 * 86400000).toISOString().slice(0, 10);
sqlite.prepare('INSERT INTO bulk_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run('ord20', JSON.stringify({
    order_no: 'DH-AI-1', status: 'producing', customer_name: 'Acme School', company: '',
    delivery_date: soon, currency: 'K', deposit: 4000,
    items: [{ style: '校服', sizes: { M: 10 }, unit_price: 1000 }],
    payments: [{ id: 'p1', amount: 4000, currency: 'ZMW', rate: 1, converted: 4000, is_deposit: true }],
  }), Date.now(), clerkA.id);
r = await chat(tAiPay, '哪些订单快到期了？');
check('due-soon facts contain real order', r.status === 200 && lastPrompt().includes('DH-AI-1') && lastPrompt().includes('Acme School'), lastPrompt().slice(-400));
r = await chat(tAiPay, '哪个客户还欠多少钱？');
check('arrears with payment_view shows owed 6000', lastPrompt().includes('still owed 6000'), lastPrompt().slice(-400));
r = await chat(tAiNoPay, '哪个客户还欠多少钱？');
check('arrears without payment_view: no money figures, no-permission note',
  !lastPrompt().includes('6000') && lastPrompt().includes('NO permission to view payments'), lastPrompt().slice(-400));

console.log('== 4. stock + FSA context ==');
sqlite.prepare('INSERT INTO warehouse_sessions (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run('ws20', JSON.stringify({ source: 'stockin', at: Date.now(), items: [
    { code: 'FB-001', name: '蓝布 Blue Fabric', unit: '米', value: 3 },
    { code: 'FB-002', name: '白布 White Fabric', unit: '米', value: 500 },
  ] }), Date.now(), clerkA.id);
r = await chat(tAiPay, '蓝布库存还剩多少？');
check('stock keyword facts contain FB-001 qty 3', lastPrompt().includes('FB-001') && lastPrompt().includes('qty 3'), lastPrompt().slice(-500));
const month = new Date().toISOString().slice(0, 7);
sqlite.prepare(`INSERT INTO fsa_employees (id, emp_no, name, team, active, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)`)
  .run('emp20', 'E001', 'Worker One', '缝纫', Date.now(), Date.now());
sqlite.prepare(`INSERT INTO fsa_deductions (id, employee_id, emp_no, employee_name, team, seat_no, date, time, rule_id, rule_zh, rule_en, points, photos, note, status, created_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '', 'active', ?)`)
  .run('ded20', 'emp20', 'E001', 'Worker One', '缝纫', 'A1', month + '-05', '09:00', 'r1', '桌面不整齐', 'Messy table', 10, Date.now());
// clerkAiPay has no fsa.view (FULL_STAFF has no fsa key, duty 文员B)
r = await chat(tAiPay, '这个月扣分排名怎么样？');
check('FSA without fsa.view: no names/scores', !lastPrompt().includes('Worker One') && lastPrompt().includes('NO permission to view FSA'), lastPrompt().slice(-400));
r = await chat(tA, '这个月扣分排名怎么样？');
check('FSA with fsa.view (文员A derived): score 90 present', lastPrompt().includes('Worker One') && lastPrompt().includes('score 90/100'), lastPrompt().slice(-500));

console.log('== 5. caps, rate limit, missing AI, audit ==');
r = await call('/api/ai/chat', { method: 'POST', token: tA, body: { site: 'hub',
  messages: Array.from({ length: 21 }, () => ({ role: 'user', content: 'hi' })) } });
check('>20 messages -> 400', r.status === 400, JSON.stringify(r.data));
r = await chat(tA, 'x'.repeat(2001));
check('content >2000 chars -> 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/ai/chat', { method: 'POST', token: tA, body: { site: 'hub',
  messages: [{ role: 'assistant', content: 'hi' }] } });
check('last message not user -> 400', r.status === 400, JSON.stringify(r.data));
const day = new Date().toISOString().slice(0, 10);
sqlite.prepare('INSERT INTO ai_usage (user_id, day, count, updated_at) VALUES (?, ?, 60, ?) ON CONFLICT(user_id, day) DO UPDATE SET count = 60')
  .run(clerkA.id, day, Date.now());
r = await chat(tA, '你好');
check('60/day reached -> 429 bilingual', r.status === 429 && /Daily AI limit/.test(r.data.detail || ''), JSON.stringify(r.data));
const savedAI = env.AI; delete env.AI;
r = await chat(tBoss, '你好');
check('env.AI missing -> 503 bilingual', r.status === 503 && /AI助手暂时不可用/.test(r.data.detail || ''), JSON.stringify(r.data));
env.AI = savedAI;
const audit = sqlite.prepare("SELECT detail FROM audit_log WHERE action = 'ai_chat'").all();
check('audit ai_chat rows exist, no question content',
  audit.length >= 3 && audit.every((a) => !String(a.detail).includes('欠多少')), JSON.stringify(audit));

console.log(`\ntest-v20: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
