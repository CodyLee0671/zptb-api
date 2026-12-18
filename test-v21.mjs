// Local test harness for zptb-api v21 (AI analysis + fabric estimate):
// delivery risk, quote reference, abnormal orders, stale stock,
// replenishment, FSA trend, permission gating, bulk_styles
// fabric_per_piece (optional, human-entered wins, never written by AI),
// and original flows unchanged (order sync push/pull, style upsert
// without the new field, AI failure does not affect other endpoints).
// env.AI is mocked and captures the prompt.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v21.mjs   (exit 0 = all pass)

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


// ---- seed orders ----
// overdue undelivered, low deposit; due in 2 days; huge qty; delivered old
const d = (offset) => new Date(Date.now() + offset * 86400000).toISOString().slice(0, 10);
const insOrder = (id, o) => sqlite.prepare(
  'INSERT INTO bulk_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run(id, JSON.stringify(o), Date.now(), clerkA.id);
insOrder('ord-overdue', { order_no: 'DH-OVERDUE', status: 'producing', customer_name: 'Late School',
  delivery_date: d(-5), currency: 'K', deposit: 100,
  items: [{ style_no: '60603-2', category: '校服 School Uniform', style: '衬衫 Shirt', sizes: { M: 100 }, unit_price: 100 }],
  payments: [{ id: 'p1', converted: 100, is_deposit: true }] });
insOrder('ord-soon', { order_no: 'DH-SOON', status: 'pending', customer_name: 'Soon School',
  delivery_date: d(2), currency: 'K', deposit: 5000,
  items: [{ style_no: '60603-2', category: '校服 School Uniform', style: '衬衫 Shirt', sizes: { M: 50 }, unit_price: 120 }],
  payments: [{ id: 'p2', converted: 5000, is_deposit: true }] });
insOrder('ord-huge', { order_no: 'DH-HUGE', status: 'pending', customer_name: 'Big Army',
  delivery_date: d(60), currency: 'K', deposit: 90000,
  items: [{ style_no: 'ARMY-1', category: '军队制服 Military Uniform', style: '军装', sizes: { M: 9000 }, unit_price: 10 }],
  payments: [{ id: 'p3', converted: 90000, is_deposit: true }] });
insOrder('ord-done', { order_no: 'DH-DONE', status: 'delivered', customer_name: 'Done School',
  delivery_date: d(-30), currency: 'K', deposit: 1000,
  items: [{ style_no: '60603-2', category: '校服 School Uniform', style: '衬衫 Shirt', sizes: { M: 10 }, unit_price: 110 }],
  payments: [{ id: 'p4', converted: 1100, is_deposit: true }] });

console.log('== 1. delivery risk ==');
let r = await chat(tAiPay, '交货风险分析');
check('risk facts: overdue order flagged with days',
  r.status === 200 && lastPrompt().includes('DH-OVERDUE') && /OVERDUE by 5/.test(lastPrompt()), lastPrompt().slice(-600));
check('risk facts: due within 3 days listed', lastPrompt().includes('DH-SOON'));
check('risk facts: delivered order excluded', !lastPrompt().includes('DH-DONE'));
r = await chat(tAiPay, 'Delivery risk analysis');
check('english risk chip triggers same facts', lastPrompt().includes('DH-OVERDUE'));

console.log('== 2. quote reference + permission ==');
r = await chat(tAiPay, '报价参考');
check('quote facts: category price range/avg from history',
  lastPrompt().includes('校服') && lastPrompt().includes('min 100') && lastPrompt().includes('max 120'), lastPrompt().slice(-600));
check('quote facts labelled reference/human decides', /human decides/.test(lastPrompt()));
r = await chat(tAiNoPay, '报价参考');
check('quote without payment_view: no prices',
  !lastPrompt().includes('min 100') && lastPrompt().includes('NO permission to view prices'), lastPrompt().slice(-400));

console.log('== 3. abnormal orders ==');
r = await chat(tAiPay, '异常订单');
check('anomaly: overdue flagged', lastPrompt().includes('DH-OVERDUE') && /overdue by 5/.test(lastPrompt()));
check('anomaly: huge qty flagged', lastPrompt().includes('DH-HUGE') && /very large quantity 9000/.test(lastPrompt()));
check('anomaly: low paid ratio flagged with permission', /low deposit\/paid ratio 1%/.test(lastPrompt()), lastPrompt().slice(-600));
r = await chat(tAiNoPay, '异常订单');
check('anomaly without payment perm: money rule skipped, no amounts',
  lastPrompt().includes('money rules skipped') && !/paid 100 of/.test(lastPrompt()), lastPrompt().slice(-500));

// ---- warehouse: stale + replenishment ----
const now = Date.now();
const insSession = (id, data, at) => sqlite.prepare(
  'INSERT INTO warehouse_sessions (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)')
  .run(id, JSON.stringify(data), at, clerkA.id);
// old fabric stocked in 120 days ago, never moved, qty remains
insSession('ws-old', { source: 'stockin', at: now - 120 * 86400000, items: [
  { code: 'FB-OLD', name: '旧布 Old Fabric', unit: '米', value: 800 }] }, now - 120 * 86400000);
// fast-moving accessory: stocked 100, out 90 over last 90 days -> low cover
insSession('ws-in', { source: 'stockin', at: now - 80 * 86400000, items: [
  { code: 'AC-ZIP', name: '拉链 Zipper', unit: '件', value: 100 }] }, now - 80 * 86400000);
insSession('ws-out', { source: 'stockout', at: now - 5 * 86400000, items: [
  { code: 'AC-ZIP', name: '拉链 Zipper', unit: '件', value: 90 }] }, now - 5 * 86400000);

console.log('== 4. stale stock + replenishment ==');
r = await chat(tAiPay, '呆滞库存');
check('stale facts: old fabric listed with idle days',
  lastPrompt().includes('FB-OLD') && /no movement for 1\d\d/.test(lastPrompt()), lastPrompt().slice(-500));
check('stale facts: recently moved item not stale', !/AC-ZIP[^\n]*no movement/.test(lastPrompt()));
r = await chat(tAiPay, '补货建议');
check('replenish facts: zipper low cover + estimate label',
  lastPrompt().includes('AC-ZIP') && /day\(s\) of stock left/.test(lastPrompt()) && /estimate/.test(lastPrompt()), lastPrompt().slice(-600));

// ---- FSA trend: this month + last month, repeat-low person ----
const month = new Date().toISOString().slice(0, 7);
const prev = new Date(Date.UTC(Number(month.slice(0,4)), Number(month.slice(5,7)) - 2, 1)).toISOString().slice(0, 7);
sqlite.prepare(`INSERT INTO fsa_employees (id, emp_no, name, team, active, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)`)
  .run('emp21', 'E021', 'Repeat Worker', '缝纫', now, now);
const insDed = (id, date, rule, pts) => sqlite.prepare(
  `INSERT INTO fsa_deductions (id, employee_id, emp_no, employee_name, team, seat_no, date, time, rule_id, rule_zh, rule_en, points, photos, note, status, created_at)
   VALUES (?, 'emp21', 'E021', 'Repeat Worker', '缝纫', 'A1', ?, '09:00', 'r1', ?, 'Messy', ?, '[]', '', 'active', ?)`)
  .run(id, date, rule, pts, now);
insDed('ded21a', month + '-05', '桌面不整齐', 15);
insDed('ded21b', prev + '-05', '桌面不整齐', 20);

console.log('== 5. FSA trend + permission ==');
r = await chat(tA, '扣分趋势');
check('trend facts: clause + team + both months',
  lastPrompt().includes('桌面不整齐') && lastPrompt().includes('缝纫') && lastPrompt().includes(prev), lastPrompt().slice(-700));
check('trend facts: repeat-low watch list', lastPrompt().includes('Repeat Worker') && /BOTH months/.test(lastPrompt()));
r = await chat(tAiPay, '扣分趋势');
check('trend without fsa.view: no names', !lastPrompt().includes('Repeat Worker') && lastPrompt().includes('NO permission to view FSA'));

console.log('== 6. style library fabric_per_piece (human-entered, optional) ==');
// clerkA is 文员A (bulk.approve derived) -> can write styles
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: {
  style_no: '60603-2', name: '校服衬衣', category: '校服 School Uniform',
  fabric_per_piece: 1.35, default_price: 115, currency: 'K' } });
check('upsert with fabric_per_piece saved', (r.status === 200 || r.status === 201) && r.data.style.fabric_per_piece === 1.35, JSON.stringify(r.data));
// old client: no fabric_per_piece field at all -> still works, becomes null (not an error)
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: {
  style_no: 'OLD-1', name: '旧款', category: '校服 School Uniform' } });
check('upsert without new field still works (old client compat)',
  (r.status === 200 || r.status === 201) && r.data.style.fabric_per_piece === null, JSON.stringify(r.data));
r = await call('/api/bulk/styles/lookup?no=60603-2', { token: tAiPay });
check('lookup returns human-entered fabric_per_piece', r.data.found && r.data.style.fabric_per_piece === 1.35);
r = await call('/api/bulk/styles', { method: 'POST', token: tA, body: {
  style_no: 'BAD-1', name: 'x', fabric_per_piece: -1 } });
check('negative fabric_per_piece rejected 400', r.status === 400, JSON.stringify(r.data));
// AI chat must never write human data: row unchanged after analysis chats
await chat(tAiPay, '报价参考');
const row = sqlite.prepare("SELECT fabric_per_piece FROM bulk_styles WHERE style_no = '60603-2'").get();
check('AI analysis does not modify human-entered data', row && row.fabric_per_piece === 1.35);

console.log('== 7. original flows unchanged ==');
// bulk order sync push/pull still works exactly as before
r = await call('/api/sync/push', { method: 'POST', token: tAiPay, body: { changes: [{
  table: 'bulk_orders', id: 'ord-sync-21', updated_at: Date.now(),
  data: { order_no: 'DH-SYNC', status: 'pending', customer_name: 'Sync School',
    delivery_date: d(10), currency: 'K', deposit: 0,
    items: [{ style_no: '60603-2', category: '校服 School Uniform', sizes: { M: 5 }, unit_price: 115 }] },
}] } });
check('bulk order sync push unchanged', r.status === 200, JSON.stringify(r.data).slice(0, 300));
r = await call('/api/sync/pull?table=bulk_orders&since=0', { token: tAiPay });
check('bulk order sync pull returns pushed order',
  r.status === 200 && JSON.stringify(r.data).includes('DH-SYNC'), JSON.stringify(r.data).slice(0, 300));
// AI unavailable must not affect other endpoints
const savedAI = env.AI; delete env.AI;
r = await chat(tBoss, '交货风险分析');
check('AI missing -> 503 only for chat', r.status === 503);
r = await call('/api/health');
check('health still ok while AI down', r.status === 200 && r.data.ok === true);
r = await call('/api/bulk/styles/lookup?no=60603-2', { token: tAiPay });
check('style lookup still works while AI down', r.status === 200 && r.data.found === true);
env.AI = savedAI;
// how-to still injects no facts
r = await chat(tA, '怎么录付款？', 'bulk');
check('how-to unchanged, no FACTS', r.status === 200 && !lastPrompt().includes('\n\nFACTS FROM THE SYSTEM'));

console.log('== 8. reply language follows latest question ==');
r = await chat(tAiPay, 'How do I record a payment?');
check('english question -> strict English directive last',
  r.status === 200 && lastPrompt().includes('LANGUAGE REQUIREMENT (strict)') &&
  lastPrompt().trimEnd().endsWith('give button names in English only.') &&
  !lastPrompt().includes('语言要求（严格）'), lastPrompt().slice(-400));
r = await chat(tAiPay, '怎么录付款？');
check('chinese question -> strict Chinese directive last',
  r.status === 200 && lastPrompt().includes('语言要求（严格）') &&
  lastPrompt().trimEnd().endsWith('按钮名称只写中文名。') &&
  !lastPrompt().includes('LANGUAGE REQUIREMENT (strict)'), lastPrompt().slice(-400));
r = await chat(tAiPay, 'FSA扣分怎么查？');
check('chinese question with English term -> Chinese', lastPrompt().includes('语言要求（严格）'));
r = await chat(tAiPay, 'How do I tap the 付款 button?');
check('english question quoting Chinese button -> English', lastPrompt().includes('LANGUAGE REQUIREMENT (strict)'));
r = await call('/api/ai/chat', { method: 'POST', token: tAiPay, body: { site: 'hub', messages: [
  { role: 'user', content: '怎么录付款？' }, { role: 'assistant', content: '在订单详情里。' },
  { role: 'user', content: 'And how do I delete a payment?' }] } });
check('latest question language wins in multi-turn', r.status === 200 && lastPrompt().includes('LANGUAGE REQUIREMENT (strict)'));

console.log(`\ntest-v21: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
