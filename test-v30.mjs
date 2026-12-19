// Local test harness for zptb-api v30 (permission sweep):
// ordinary-clerk interception (outbound / procurement / FSA /
// approvals / AI / learn), the five approve switches one by one,
// payment_view stripping, notifications only to permitted people
// (PO visible_to "*" must not reach PDA-only / no-procurement
// accounts; approval bells only to that switch's holders), AI
// arrears hidden from bulk.approve without payment_view, PDA-only
// pull/push scope, and the warehouse frontend gates (admin explicit
// false hides outbound/manage like warehouse.pda; PDA-only shape).
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v30.mjs   (exit 0 = all pass)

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

// Complete explicit permission shape (every section present, so no
// legacy derivation can widen an account), all off unless turned on.
function perms(on = {}) {
  const base = {
    warehouse: { view: false, add: false, edit: false, check: false, inbound: false, outbound: false, export: false, manage: false, pda: false },
    suit: { view: false, create: false, edit: false, export: false },
    procurement: { view: false, create: false, edit: false, export: false },
    bulk: { view: false, create: false, edit: false, approve: false, export: false, payment_view: false, payment_add: false },
    learn: { access: false, manage: false },
    fsa: { view: false, deduct: false, manage: false, employees: false, standards: false },
    ai: { chat: false },
    approve: { delete: false, edit: false, bulk_edit: false, bulk_delete: false, payment_delete: false },
    admin: { users: false, permissions: false, approveDelete: false, clear: false },
  };
  for (const [section, keys] of Object.entries(on)) {
    for (const k of keys) base[section][k] = true;
  }
  return JSON.stringify(base);
}

function seedUser(username, role, password, duty = '', permsJson = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  ).run(id, username, hash, salt, role, duty, permsJson ?? '{}', Date.now());
  return { id, username, password, duty };
}

const PW = 'test-password-30';
const admin = seedUser('admin30', 'admin', PW);
// Ordinary clerk: warehouse + bulk + suit, but NO outbound, NO
// procurement, NO FSA, NO approvals, NO AI, NO learn, NO payments.
const clerk = seedUser('clerk30', 'staff', PW, '文员B', perms({
  warehouse: ['view', 'add', 'edit', 'check', 'export'],
  suit: ['view', 'create', 'edit', 'export'],
  bulk: ['view', 'create', 'edit', 'export'],
}));
const procUser = seedUser('proc30', 'staff', PW, '采购', perms({
  warehouse: ['view'], procurement: ['view', 'create', 'edit', 'export'],
}));
const procViewer = seedUser('procView30', 'staff', PW, '采购', perms({
  procurement: ['view'],
}));
const pdaOnly = seedUser('baqiang30', 'staff', PW, '', perms({
  warehouse: ['pda'],
}));
const aiApproveNoPay = seedUser('aiAppr30', 'staff', PW, '文员A', perms({
  warehouse: ['view'], bulk: ['view', 'create', 'edit', 'approve', 'export'], ai: ['chat'],
}));
const learnAccess = seedUser('learnAcc30', 'staff', PW, '文员B', perms({
  learn: ['access'],
}));
const learnManage = seedUser('learnMgr30', 'staff', PW, '文员A', perms({
  learn: ['manage'],
}));
const APPROVE_KEYS = ['delete', 'edit', 'bulk_edit', 'bulk_delete', 'payment_delete'];
const approvers = {};
for (const k of APPROVE_KEYS) {
  approvers[k] = seedUser('appr-' + k, 'staff', PW, '文员A', perms({
    warehouse: ['view'], bulk: ['view', 'edit', 'payment_view'], approve: [k],
  }));
}

const r2 = new Map();
const aiCalls = [];
const env = {
  DB: makeDb(sqlite),
  AI: { run: async (model, opts) => { aiCalls.push({ model, opts }); return { response: 'mock reply' }; } },
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    head: async (key) => (r2.has(key) ? { size: r2.get(key).byteLength ?? r2.get(key).length } : null),
    get: async (key) => (r2.has(key) ? { body: r2.get(key), size: r2.get(key).byteLength } : null),
    delete: async (key) => { r2.delete(key); },
    list: async ({ prefix }) => ({ objects: [...r2.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })), truncated: false }),
  },
};
async function call(path, { method = 'GET', token = null, body = null } = {}) {
  const h = {};
  if (token) h['Authorization'] = 'Bearer ' + token;
  let payload = null;
  if (body !== null) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await worker.fetch(new Request('https://api.test' + path, { method, headers: h, body: payload }), env);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data };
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
const tAdmin = await login(admin);
const tClerk = await login(clerk);
const tProc = await login(procUser);
const tProcView = await login(procViewer);
const tPda = await login(pdaOnly);
const tAi = await login(aiApproveNoPay);
const tLearnAcc = await login(learnAccess);
const tLearnMgr = await login(learnManage);
const tAppr = {};
for (const k of APPROVE_KEYS) tAppr[k] = await login(approvers[k]);

// ---- seed stock + a bulk order with a payment ----
const item = { id: 'it-30', catId: 'cat_ac', name: '纽扣 Button', code: 'AC-030', value: 100, unit: '个', confirmed: true, photos: [] };
let r = await call('/api/sync/push', { method: 'POST', token: tAdmin, body: { changes: [
  { table: 'warehouse_sessions', id: 'count-30', deleted: 0,
    data: { id: 'count-30', date: '2026-12-19', source: 'count', manager: '', categories: [], items: [item] } },
  { table: 'bulk_orders', id: 'ord-30', deleted: 0, data: {
    id: 'ord-30', order_no: 'DH-30', status: 'producing', customer_name: 'Acme School',
    delivery_date: '2026-12-25', currency: 'K', deposit: 4000,
    items: [{ style: '校服', sizes: { M: 10 }, unit_price: 1000 }],
    payments: [{ id: 'pay-30', amount: 4000, currency: 'ZMW', rate: 1, converted: 4000, is_deposit: true }],
  } },
] } });
check('admin seeds stock + order', r.status === 200, JSON.stringify(r.data));

console.log('== ordinary clerk interception ==');
r = await call('/api/sync/push', { method: 'POST', token: tClerk, body: { changes: [
  { table: 'warehouse_sessions', id: 'out-30', deleted: 0,
    data: { id: 'out-30', date: '2026-12-19', source: 'stockout', manager: '', categories: [], items: [{ ...item, id: 'o1', value: 1 }] } },
] } });
check('clerk outbound off: stock-out push 403 naming warehouse.outbound',
  r.status === 403 && /warehouse\.outbound/.test(JSON.stringify(r.data)), `${r.status} ${JSON.stringify(r.data)}`);
r = await call('/api/sync/push', { method: 'POST', token: tClerk, body: { changes: [
  { table: 'purchase_orders', id: 'po-clerk-30', deleted: 0,
    data: { id: 'po-clerk-30', visible_to: ['*'], rows: [] } },
] } });
check('clerk no procurement: PO push 403', r.status === 403, String(r.status));
r = await call('/api/fsa/bootstrap', { token: tClerk });
check('clerk no FSA: bootstrap 403', r.status === 403, String(r.status));
r = await call('/api/fsa/ranking', { token: tClerk });
check('clerk no FSA: ranking 403', r.status === 403, String(r.status));
r = await call('/api/fsa/deductions', { method: 'POST', token: tClerk, body: {} });
check('clerk no FSA: deduct 403', r.status === 403, String(r.status));
r = await call('/api/ai/chat', { method: 'POST', token: tClerk, body: { site: 'hub', messages: [{ role: 'user', content: '你好' }] } });
check('clerk no AI: chat 403 naming ai.chat',
  r.status === 403 && /ai\.chat/.test(JSON.stringify(r.data)), `${r.status} ${JSON.stringify(r.data)}`);
r = await call('/api/learn/courses', { token: tClerk });
check('clerk no learn access: courses 403', r.status === 403, String(r.status));
r = await call('/api/learn/admin/overview', { token: tClerk });
check('clerk no learn manage: overview 403', r.status === 403, String(r.status));

console.log('== payment permissions ==');
r = await call('/api/sync/pull?since=0', { token: tClerk });
const pulledOrder = (r.data.rows || []).find((x) => x.table === 'bulk_orders' && x.id === 'ord-30');
check('clerk pull: order payments + deposit stripped',
  !!pulledOrder && !('payments' in pulledOrder.data) && pulledOrder.data.deposit === 0 && pulledOrder.data.payments_hidden === true,
  JSON.stringify(pulledOrder && pulledOrder.data));
check('clerk pull: no purchase_orders rows',
  !(r.data.rows || []).some((x) => x.table === 'purchase_orders'));
r = await call('/api/sync/push', { method: 'POST', token: tClerk, body: { changes: [
  { table: 'bulk_orders', id: 'ord-clerk-pay', deleted: 0, data: {
    id: 'ord-clerk-pay', order_no: 'DH-31', status: 'pending', deposit: 500, items: [], payments: [],
  } },
] } });
check('clerk no payment_add: new order with deposit 403',
  r.status === 403 && /payment_add/.test(JSON.stringify(r.data)), `${r.status} ${JSON.stringify(r.data)}`);

console.log('== five approve switches, one by one ==');
const DECIDE = {
  delete: '/api/admin/delete-requests/nope/approve',
  edit: '/api/edit-requests/nope/approve',
  bulk_edit: '/api/bulk/edit-requests/nope/approve',
  bulk_delete: '/api/bulk/delete-requests/nope/approve',
  payment_delete: '/api/bulk/payment-delete-requests/nope/approve',
};
for (const holder of APPROVE_KEYS) {
  for (const key of APPROVE_KEYS) {
    const rr = await call(DECIDE[key], { method: 'POST', token: tAppr[holder], body: {} });
    if (holder === key) {
      check(`approve.${holder} holder passes ${key} gate (404, not 403)`, rr.status === 404, String(rr.status));
    } else {
      check(`approve.${holder} holder blocked from ${key} (403)`, rr.status === 403, String(rr.status));
    }
  }
}
for (const key of APPROVE_KEYS) {
  const rr = await call(DECIDE[key], { method: 'POST', token: tClerk, body: {} });
  check(`ordinary clerk blocked from ${key} decide (403)`, rr.status === 403, String(rr.status));
}
r = await call('/api/admin/delete-requests', { token: tClerk });
check('clerk cannot list delete-approval queue', r.status === 403, String(r.status));
r = await call('/api/edit-requests', { token: tClerk });
check('clerk cannot list edit-approval queue', r.status === 403, String(r.status));

console.log('== learn access/manage split ==');
r = await call('/api/learn/courses', { token: tLearnAcc });
check('learn.access holder reads courses', r.status === 200, String(r.status));
r = await call('/api/learn/admin/overview', { token: tLearnAcc });
check('learn.access without manage: overview 403', r.status === 403, String(r.status));
r = await call('/api/learn/admin/access', { method: 'POST', token: tLearnAcc, body: { user_id: clerk.id, access: true } });
check('learn.access without manage: toggle access 403', r.status === 403, String(r.status));
r = await call('/api/learn/admin/overview', { token: tLearnMgr });
check('learn.manage holder reads overview', r.status === 200, String(r.status));
r = await call('/api/learn/courses', { token: tLearnMgr });
check('learn.manage without access: courses 403 (split holds)', r.status === 403, String(r.status));
r = await call('/api/learn/admin/access', { method: 'POST', token: tLearnMgr, body: { user_id: clerk.id, manage: true } });
check('learn.manage holder cannot grant manage (admin only)', r.status === 403, String(r.status));

console.log('== notifications only to permitted people ==');
async function notifTypes(token) {
  const rr = await call('/api/notifications?limit=50&offset=0', { token });
  return (rr.data.notifications || []).map((n) => n.type);
}
// New PO visible to "*": only procurement.view holders may be told.
r = await call('/api/sync/push', { method: 'POST', token: tProc, body: { changes: [
  { table: 'purchase_orders', id: 'po-30', deleted: 0, data: {
    id: 'po-30', visible_to: ['*'], transport: 'sea', shipDate: '2026-12-19',
    eta: '2027-01-10', container: 'CONT-30', rows: [{ code: 'AC-030', value: 10 }],
  } },
] } });
check('procurement pushes PO', r.status === 200, JSON.stringify(r.data));
check('PO bell: procurement viewer notified', (await notifTypes(tProcView)).includes('po_new'));
check('PO bell: admin notified', (await notifTypes(tAdmin)).includes('po_new'));
check('PO bell: uploader not notified', !(await notifTypes(tProc)).includes('po_new'));
check('PO bell: clerk without procurement NOT notified', !(await notifTypes(tClerk)).includes('po_new'));
check('PO bell: PDA-only NOT notified', !(await notifTypes(tPda)).includes('po_new'));
// Delete request: only approve.delete holders (+ admins) may be told.
r = await call('/api/delete-requests', { method: 'POST', token: tClerk,
  body: { table: 'warehouse_sessions', row_id: 'count-30', reason: 'test' } });
check('clerk files delete request', r.status === 201, `${r.status} ${JSON.stringify(r.data)}`);
check('delete bell: approve.delete holder notified', (await notifTypes(tAppr.delete)).includes('delete_request'));
check('delete bell: admin notified', (await notifTypes(tAdmin)).includes('delete_request'));
check('delete bell: approve.edit-only holder NOT notified', !(await notifTypes(tAppr.edit)).includes('delete_request'));
check('delete bell: requester NOT notified', !(await notifTypes(tClerk)).includes('delete_request'));
check('delete bell: PDA-only NOT notified', !(await notifTypes(tPda)).includes('delete_request'));

console.log('== AI arrears need payment_view, not bulk.approve ==');
r = await call('/api/ai/chat', { method: 'POST', token: tAi,
  body: { site: 'bulk', messages: [{ role: 'user', content: '哪个客户还欠多少钱？' }] } });
const prompt = aiCalls.length ? aiCalls[aiCalls.length - 1].opts.messages[0].content : '';
check('AI chat works for ai.chat holder', r.status === 200, String(r.status));
check('AI arrears: bulk.approve without payment_view sees no money figure',
  !prompt.includes('still owed 6000') && prompt.includes('NO permission to view payments'),
  prompt.slice(-400));

console.log('== PDA-only scope ==');
r = await call('/api/sync/pull?since=0', { token: tPda });
const pdaTables = [...new Set((r.data.rows || []).map((x) => x.table))];
check('PDA-only pull: warehouse tables only',
  pdaTables.every((t) => t === 'warehouse_sessions' || t === 'warehouse_checks'),
  pdaTables.join(','));
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [
  { table: 'warehouse_sessions', id: 'count-pda-30', deleted: 0,
    data: { id: 'count-pda-30', date: '2026-12-19', source: 'count', manager: '', categories: [], items: [item] } },
] } });
check('PDA-only cannot push count sheet', r.status === 403, String(r.status));
r = await call('/api/sync/push', { method: 'POST', token: tPda, body: { changes: [
  { table: 'warehouse_sessions', id: 'pda-scan-300', deleted: 0, data: {
    id: 'pda-scan-300', client_id: 'scan-300', pda: true, date: '2026-12-19', time: '10:00',
    at: Date.now(), manager: clerk.username,
    pdaPerson: { id: clerk.id, name: clerk.username, duty: '文员B' },
    source: 'stockin', fileName: '', remark: '', pdaQty: 5, pdaUnit: '个',
    categories: [], items: [{ ...item, id: 'mv-30', value: 5 }],
  } },
] } });
check('PDA-only pushes scan movement', r.status === 200, JSON.stringify(r.data));

console.log('== warehouse frontend gates ==');
const html = readFileSync(join(DIR, '..', 'cangku-pandian', 'site', 'index.html'), 'utf8');
function extractFn(name) {
  const start = html.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`frontend function ${name} not found`);
  let depth = 0;
  for (let i = html.indexOf('{', start); i < html.length; i++) {
    if (html[i] === '{') depth++;
    else if (html[i] === '}' && --depth === 0) return html.slice(start, i + 1);
  }
  throw new Error(`frontend function ${name} unterminated`);
}
const cloud = { user: null };
const fe = new Function('cloud',
  [extractFn('explicitPerm'), extractFn('hasPerm'), extractFn('canOutbound'),
   extractFn('isPdaPerm'), extractFn('isPdaOnly')].join('\n') +
  '; return { hasPerm, canOutbound, isPdaPerm, isPdaOnly };')(cloud);
// Admin with PDA + outbound + manage explicitly off (view on).
cloud.user = { role: 'admin', permissions: { warehouse: { view: true, pda: false, outbound: false, manage: false } } };
check('FE admin pda off: scan/today/printer hidden (isPdaPerm false)', fe.isPdaPerm() === false);
check('FE admin outbound off: outbound hidden (canOutbound false)', fe.canOutbound() === false);
check('FE admin manage off: settings hidden (hasPerm manage false)', fe.hasPerm('warehouse', 'manage') === false);
check('FE admin view on: view kept', fe.hasPerm('warehouse', 'view') === true);
check('FE admin unrecorded switch: still allowed', fe.hasPerm('warehouse', 'edit') === true);
// Admin with PDA on.
cloud.user = { role: 'admin', permissions: { warehouse: { view: true, pda: true, outbound: true, manage: true } } };
check('FE admin pda on: scan row shown', fe.isPdaPerm() === true);
check('FE admin is never PDA-only', fe.isPdaOnly() === false);
// PDA-only staff account: six entries + printer, nothing else.
cloud.user = { role: 'staff', permissions: { warehouse: {
  view: false, add: false, edit: false, check: false, inbound: false,
  outbound: false, export: false, manage: false, pda: true } } };
check('FE PDA-only: isPdaOnly true', fe.isPdaOnly() === true);
check('FE PDA-only: scan row shown', fe.isPdaPerm() === true);
check('FE PDA-only: outbound/inventory/settings hidden',
  fe.canOutbound() === false && fe.hasPerm('warehouse', 'view') === false && fe.hasPerm('warehouse', 'manage') === false);
// Ordinary clerk, outbound explicitly off / legacy missing.
cloud.user = { role: 'staff', permissions: { warehouse: { view: true, edit: true, outbound: false } } };
check('FE clerk outbound off: hidden', fe.canOutbound() === false);
cloud.user = { role: 'staff', permissions: { warehouse: { view: true, edit: true } } };
check('FE clerk legacy no outbound record: edit fallback keeps outbound', fe.canOutbound() === true);
// Static wiring: the rows are gated by these helpers in applyPerms.
check('FE applyPerms gates scan + today/printer rows by isPdaPerm',
  /gate\("pdaScanRow", isPdaPerm\(\)\)/.test(html) && /gate\("pdaLastRow", isPdaPerm\(\)\)/.test(html));
check('FE applyPerms gates outbound card by canOutbound',
  /gate\("homeOutBtn", canOutbound\(\)\)/.test(html));
check('FE applyPerms keeps lookup + check for PDA-only',
  /gate\("homeLookupBtn", hasPerm\("warehouse", "view"\) \|\| isPdaOnly\(\)\)/.test(html) &&
  /gate\("homeCheckBtn", hasPerm\("warehouse", "check"\) \|\| isPdaOnly\(\)\)/.test(html));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
