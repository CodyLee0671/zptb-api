// Local test harness for zptb-api v41 (warehouse v2, 2026.12.28.5):
// warehouse2 permission derivation (incl. procurement and the
// baqiang device account), personal cards (hash only), catalog,
// domestic PO checks in batches, roll prepare/confirm, whole-roll
// issue with lot-mix/substitution/over-planned guards, returns and
// closed-roll approval, accessory stock, finished bags + pickup
// signing + order delivery, count locks + difference approval,
// temporary grants, idempotency/conflict exceptions, old warehouse
// write rejection, low stock + AI on v2, backup and clear.
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v41.mjs   (exit 0 = all pass)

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
  'migrate-v10.sql', 'migrate-v11.sql', 'migrate-v13.sql', 'migrate-v41.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}
for (const stmt of splitSql(readFileSync(join(DIR, 'migrate-v9.sql'), 'utf8'))) {
  if (/ALTER TABLE notifications ADD COLUMN/i.test(stmt)) continue;
  try { sqlite.exec(stmt); } catch { /* already created by schema */ }
}

const clone = (o) => JSON.parse(JSON.stringify(o));
function oldPerms(mut = () => {}) {
  const p = {
    warehouse: { view: true, add: true, edit: true, check: true, inbound: true, export: true, manage: false, pda: false },
    suit: { view: true, create: true, edit: true, export: true },
    procurement: { view: true, create: true, edit: true, export: true },
    bulk: { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true },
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

const PW = 'test-password-41';
// Cody: admin, explicit old warehouse.pda=false, no warehouse2 stored.
const cody = seedUser('Cody', 'admin', PW, '', oldPerms((p) => {
  p.warehouse.pda = false;
  p.admin = { users: true, permissions: true, approveDelete: true, clear: true };
}));
const clerkA = seedUser('ClerkA', 'staff', PW, '文员A');
const clerkB = seedUser('ClerkB', 'staff', PW, '文员B', oldPerms((p) => {
  p.warehouse.check = false; p.warehouse.inbound = false;
  p.ai = { chat: true };
}));
const testPax = seedUser('test-pax', 'staff', PW, '文员B');
const boss = seedUser('Qiao', 'staff', PW, '老板');
const prog = seedUser('Programmer', 'staff', PW, '程序员', oldPerms((p) => {
  p.warehouse.pda = true;
}));
const baqiang = seedUser('baqiang', 'staff', PW, '', oldPerms((p) => {
  for (const k of Object.keys(p.warehouse)) p.warehouse[k] = false;
  p.warehouse.pda = true;
  p.bulk.view = false; p.procurement.view = false; p.suit.view = false;
}));
const buyer = seedUser('Buyer', 'staff', PW, '采购');
const unknown = seedUser('Unknown', 'staff', PW, '其他', oldPerms((p) => {
  p.procurement.view = false;
}));
const noQuery = seedUser('NoQuery', 'staff', PW, '其他', oldPerms((p) => {
  p.warehouse.view = false; p.ai = { chat: true };
  p.bulk.view = false; p.procurement.view = false; p.suit.view = false;
}));
const suitOnly = seedUser('SuitOnly', 'staff', PW, '其他', oldPerms((p) => {
  p.warehouse.view = false; p.bulk.view = false; p.procurement.view = false;
}));

const aiCalls = [];
const r2 = new Map();
const env = {
  DB: makeDb(sqlite),
  AI: { run: async (model, opts) => { aiCalls.push({ model, opts }); return { response: 'mock reply' }; } },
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

async function call(path, { method = 'GET', token = null, body = null } = {}) {
  const h = {};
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
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS ${name}`); }
  else { failed++; failures.push(name); console.log(`  FAIL ${name} ${extra}`); }
}

// Seed orders + purchase orders + one legacy warehouse row.
const now = Date.now();
const insBulk = (id, data) => sqlite.prepare(
  'INSERT INTO bulk_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)',
).run(id, JSON.stringify({ id, ...data }), now, clerkA.id);
insBulk('ord1', {
  order_no: 'ORD-1', customer_name: 'Alpha School', phone: '0977111222',
  status: 'producing', responsible_clerk: 'ClerkB', delivery_date: '2027-01-20',
  items: [{
    style_no: 'S1', category: '校服', sizes: { M: 100 }, unit_price: 999,
    fabric: { code: 'FB-001', usage: 120 },
    accessories: [{ code: 'AC-001', qty: 50 }],
  }],
  payments: [{ amount: 12345 }],
});
insBulk('ord2', { order_no: 'ORD-2', customer_name: 'Beta', status: 'delivered', items: [] });
insBulk('ord3', { order_no: 'ORD-3', customer_name: 'Gamma', status: 'producing', items: [{ sizes: { L: 10 } }] });
insBulk('ord4', {
  order_no: 'ORD-4', customer_name: 'Delta', status: 'pending',
  items: [{ sizes: { M: 10 }, fabric: { code: 'FB-001', usage: 20 },
    accessories: [{ code: 'AC-001', qty: 10 }] }],
});
const insPo = (id, data) => sqlite.prepare(
  'INSERT INTO purchase_orders (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)',
).run(id, JSON.stringify({ id, ...data }), now, buyer.id);
insPo('po1', {
  po_no: 'PO-1', supplier: 'China Supplier', visible_to: ['*'],
  rows: [
    { code: 'FB-001', name: '蓝布', qty: 200, unit: 'metre', price: 777 },
    { code: 'AC-001', name: '纽扣', qty: 100, unit: 'pcs', price: 888 },
  ],
});
insPo('po2', {
  po_no: 'PO-2', visible_to: [clerkA.id],
  rows: [{ code: 'FB-002', name: '白布', qty: 10, unit: 'roll' }],
});
sqlite.prepare(
  'INSERT INTO warehouse_sessions (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, 0, ?)',
).run('legacy1', JSON.stringify({
  source: 'stockin', items: [{ code: 'OLD-1', name: '旧货', value: 5, unit: 'pcs' }],
}), now, clerkA.id);

const tCody = await login(cody);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tBoss = await login(boss);
const tPda = await login(baqiang);
const tBuyer = await login(buyer);
const tUnknown = await login(unknown);
const tNoQuery = await login(noQuery);
const tSuit = await login(suitOnly);

let seq = 0;
const op = (type, payload) => ({
  client_id: `op41-${++seq}`, type, at: Date.now(), payload,
});
async function sync(token, operations) {
  const r = await call('/api/warehouse-v2/sync', {
    method: 'POST', token, body: { operations },
  });
  if (r.status !== 200) throw new Error(`sync ${r.status} ${JSON.stringify(r.data)}`);
  return r.data.results;
}
const one = async (token, type, payload) => (await sync(token, [op(type, payload)]))[0];
const bootstrap = async (token) =>
  (await call('/api/warehouse-v2/bootstrap', { token })).data;
const catalog = async (token) =>
  (await call('/api/warehouse-v2/catalog', { token })).data.items;
const catItem = async (token, code) =>
  (await catalog(token)).find((i) => i.code === code);

console.log('== warehouse2 permission derivation ==');
{
  const me = async (token) => (await call('/api/auth/me', { token })).data.user.permissions;
  const pCody = await me(tCody);
  check('admin all warehouse2 except pdaDevice (Cody pda false)',
    pCody.warehouse2.query && pCody.warehouse2.cardManage &&
    pCody.warehouse2.approve && pCody.warehouse2.pdaDevice === false,
    JSON.stringify(pCody.warehouse2));
  const pA = await me(tA);
  check('文员A catalogManage/approve/tempGrant/cardManage/inbound, no issue/return',
    pA.warehouse2.catalogManage && pA.warehouse2.approve &&
    pA.warehouse2.tempGrant && pA.warehouse2.cardManage &&
    pA.warehouse2.inbound && !pA.warehouse2.issue && !pA.warehouse2.returnFabric);
  const pB = await me(tB);
  check('文员B query/records/catalogEdit/count/domestic/pickup/export, no inbound/issue/approve',
    pB.warehouse2.query && pB.warehouse2.records && pB.warehouse2.catalogEdit &&
    pB.warehouse2.count && pB.warehouse2.domesticCheck && pB.warehouse2.pickup &&
    pB.warehouse2.export && !pB.warehouse2.inbound && !pB.warehouse2.issue &&
    !pB.warehouse2.approve && !pB.warehouse2.catalogManage);
  const pBoss = await me(tBoss);
  check('老板 query/records/export/approve/tempGrant/cardManage, no issue inferred',
    pBoss.warehouse2.query && pBoss.warehouse2.approve &&
    pBoss.warehouse2.cardManage && !pBoss.warehouse2.issue &&
    !pBoss.warehouse2.pickup && !pBoss.warehouse2.count);
  const tProg = await login(prog);
  const pProg = await me(tProg);
  check('程序员 catalogManage + pdaDevice from old pda, no issue',
    pProg.warehouse2.catalogManage && pProg.warehouse2.pdaDevice &&
    !pProg.warehouse2.issue);
  const pPda = await me(tPda);
  check('baqiang only pdaDevice',
    pPda.warehouse2.pdaDevice &&
    Object.entries(pPda.warehouse2).every(([k, v]) => k === 'pdaDevice' || v === false),
    JSON.stringify(pPda.warehouse2));
  const pBuyer = await me(tBuyer);
  check('采购 query/records/domesticCheck from old view/check, no count',
    pBuyer.warehouse2.query && pBuyer.warehouse2.records &&
    pBuyer.warehouse2.domesticCheck && !pBuyer.warehouse2.count &&
    !pBuyer.warehouse2.catalogEdit);
  const pUnknown = await me(tUnknown);
  check('unknown duty query only from old view',
    pUnknown.warehouse2.query &&
    Object.entries(pUnknown.warehouse2).every(([k, v]) => k === 'query' || v === false));
  const pNo = await me(tNoQuery);
  check('unknown duty without old view: no query', pNo.warehouse2.query === false);
  check('omitted warehouse.outbound no longer defaults true',
    pB.warehouse.outbound === false);
}

console.log('== bootstrap / catalog access + lite data ==');
{
  const boot = await bootstrap(tPda);
  check('baqiang bootstrap ok with ordersLite + purchaseOrdersLite',
    boot.ordersLite.length === 4 && boot.purchaseOrdersLite.length === 2);
  check('ordersLite has no phone/money',
    !JSON.stringify(boot.ordersLite).includes('0977111222') &&
    !JSON.stringify(boot.ordersLite).includes('999') &&
    !JSON.stringify(boot.ordersLite).includes('12345'));
  check('purchaseOrdersLite has no prices',
    !JSON.stringify(boot.purchaseOrdersLite).includes('777'));
  check('people synthesized, baqiang excluded, no card hash yet',
    boot.people.some((p) => p.username === 'ClerkB') &&
    !boot.people.some((p) => p.username === 'baqiang') &&
    boot.people.every((p) => p.cardCodeHash === null));
  const rNo = await call('/api/warehouse-v2/bootstrap', { token: tNoQuery });
  check('no-query bootstrap 403', rNo.status === 403);
  const rSuitBoot = await call('/api/warehouse-v2/bootstrap', { token: tSuit });
  const rSuitCat = await call('/api/warehouse-v2/catalog', { token: tSuit });
  check('suit-only: catalog read-only ok, bootstrap 403',
    rSuitCat.status === 200 && rSuitBoot.status === 403);
  const bootUnknown = await bootstrap(tUnknown);
  check('unknown query: no purchase orders lite (no procurement/domestic)',
    bootUnknown.purchaseOrdersLite.length === 0);
  const bootBuyer = await bootstrap(tBuyer);
  check('buyer purchase lite respects visible_to (po1 only)',
    bootBuyer.purchaseOrdersLite.length === 1 &&
    bootBuyer.purchaseOrdersLite[0].id === 'po1');
}

console.log('== personal cards ==');
let cuttingCard, clerkBCard, clerkACard, bossCard, cuttingPerson;
{
  const r = await call('/api/warehouse-v2/cards', {
    method: 'POST', token: tA,
    body: {
      action: 'create', name: 'Cutting Head',
      permissions: { inbound: true, issue: true, returnFabric: true, returnAccessory: true },
    },
  });
  check('cardManage creates cutting head card, raw code once',
    r.status === 201 && /^ZPTB-PERSON2:[^:]+:1:.+/.test(r.data.cardCode || ''),
    JSON.stringify(r.data));
  cuttingCard = r.data.cardCode;
  cuttingPerson = r.data.person;
  const rotate = async (user, token = tA) => {
    const rr = await call('/api/warehouse-v2/cards', {
      method: 'POST', token, body: { action: 'rotate', personId: user.id },
    });
    if (!rr.data.cardCode) throw new Error('rotate failed ' + JSON.stringify(rr.data));
    return rr.data.cardCode;
  };
  clerkBCard = await rotate(clerkB);
  clerkACard = await rotate(clerkA);
  bossCard = await rotate(boss);
  const boot = await bootstrap(tPda);
  check('bootstrap returns hash only, never raw card code',
    boot.people.find((p) => p.id === cuttingPerson.id).cardCodeHash &&
    !JSON.stringify(boot).includes(cuttingCard) &&
    !JSON.stringify(boot).includes(clerkBCard));
  const rForbidden = await call('/api/warehouse-v2/cards', {
    method: 'POST', token: tB, body: { action: 'rotate', personId: clerkB.id },
  });
  check('clerk B cannot manage cards', rForbidden.status === 403);
}

console.log('== catalog + domestic batches + roll inbound ==');
let roll1, roll2, roll3;
{
  let r = await one(tB, 'item_upsert', {
    item: { code: 'FB-001', kind: 'fabric', nameZh: '蓝布', nameEn: 'Blue Fabric',
      unit: 'metre', lowThreshold: 100, lowUnit: 'metre' },
  });
  check('clerk B catalogEdit creates fabric item', r.ok, JSON.stringify(r));
  r = await one(tB, 'item_upsert', {
    item: { code: 'AC-001', kind: 'accessory', nameZh: '纽扣', nameEn: 'Buttons',
      unit: 'pcs', lowThreshold: 5 },
  });
  check('clerk B creates accessory item', r.ok);
  r = await one(tPda, 'item_upsert', {
    item: { code: 'XX-1', kind: 'fabric', nameZh: 'x' },
  });
  check('baqiang cannot edit catalog', !r.ok && r.error === 'forbidden');
  r = await one(tA, 'item_upsert', {
    item: { id: 'item-other', code: 'FB-001', kind: 'fabric', nameZh: 'dup' },
  });
  check('duplicate item code conflict + exception', !r.ok && r.conflict &&
    r.error === 'duplicate_code');

  r = await one(tB, 'domestic_check', {
    poId: 'po1', lineKey: '1:FB-001', receivedQty: 150, shortage: 50,
    cardCode: clerkBCard,
  });
  check('domestic check fabric received 150 shortage 50',
    r.ok && r.entity.receivedQty === 150 && r.entity.stockedQty === 0,
    JSON.stringify(r));
  r = await one(tB, 'domestic_check', {
    poId: 'po1', lineKey: '2:AC-001', receivedQty: 80, damaged: 20,
  });
  check('domestic check accessory received 80', r.ok && r.entity.receivedQty === 80);

  const prepare = (code, metres, lotNo) => one(tPda, 'roll_inbound_prepare', {
    itemCode: 'FB-001', rollCode: code, metres, lotNo,
    poId: 'po1', lineKey: '1:FB-001', cardCode: cuttingCard,
  });
  r = await prepare('R-001', 60, 'L1');
  check('roll prepare pending_label', r.ok && r.entity.status === 'pending_label');
  roll1 = r.entity;
  let cat = await catItem(tB, 'FB-001');
  check('pending roll not in stock yet', cat.rolls === 0 && cat.metres === 0 &&
    cat.pendingRolls === 1);
  const confirmOp = op('roll_inbound_confirm', { rollId: roll1.id, cardCode: cuttingCard });
  r = (await sync(tPda, [confirmOp]))[0];
  check('roll confirm in_stock', r.ok && r.entity.status === 'in_stock');
  const dup = (await sync(tPda, [confirmOp]))[0];
  check('duplicate confirm idempotent', dup.ok && dup.duplicate === true);
  const reuse = (await sync(tPda, [{ ...confirmOp, payload: { rollId: 'other' } }]))[0];
  check('client_id reuse with different payload conflicts',
    !reuse.ok && reuse.conflict && reuse.error === 'client_id_reused');
  r = await prepare('R-002', 70, 'L2');
  roll2 = r.entity;
  r = await one(tPda, 'roll_inbound_confirm', { rollId: roll2.id, cardCode: cuttingCard });
  check('second roll confirmed (stocked 130 of received 150)', r.ok);
  r = await prepare('R-003', 30, 'L2');
  check('prepare beyond received rejected (130+30 > 150)',
    !r.ok && r.conflict && r.error === 'domestic_exceeds_received', JSON.stringify(r));
  r = await one(tB, 'domestic_check', {
    poId: 'po1', lineKey: '1:FB-001', receivedDelta: 30,
  });
  check('second domestic batch received 180', r.ok && r.entity.receivedQty === 180);
  r = await prepare('R-003', 30, 'L2');
  roll3 = r.entity;
  r = await one(tPda, 'roll_inbound_confirm', { rollId: roll3.id, cardCode: cuttingCard });
  check('third roll confirmed after batch (stocked 160)', r.ok);
  const boot = await bootstrap(tB);
  const chk = boot.purchaseChecks.find((c) => c.lineKey === '1:FB-001');
  check('purchase check stockedQty 160 <= received 180',
    chk.stockedQty === 160 && chk.receivedQty === 180, JSON.stringify(chk));
  r = await one(tPda, 'accessory_inbound', {
    itemCode: 'AC-001', qty: 80, poId: 'po1', lineKey: '2:AC-001',
    cardCode: cuttingCard,
  });
  check('accessory inbound 80', r.ok && r.entity.qty === 80, JSON.stringify(r));
  r = await one(tPda, 'accessory_inbound', {
    itemCode: 'AC-001', qty: 1, poId: 'po1', lineKey: '2:AC-001',
    cardCode: cuttingCard,
  });
  check('accessory inbound beyond received rejected',
    !r.ok && r.error === 'domestic_exceeds_received');
  cat = await catItem(tB, 'FB-001');
  check('catalog fabric rolls/metres/reserved/available + aliases',
    cat.rolls === 3 && cat.metres === 160 && cat.reserved === 140 &&
    cat.reservedUnissuedPlanned === 140 && cat.available === 20,
    JSON.stringify(cat));
}

console.log('== issue / return guards ==');
{
  let r = await one(tB, 'issue_roll', {
    rollId: roll1.id, orderNo: 'ORD-1', cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('clerk account cannot issue even with head card',
    !r.ok && r.error === 'forbidden', JSON.stringify(r));
  r = await one(tCody, 'issue_roll', {
    rollId: roll1.id, orderNo: 'ORD-1', cardCode: bossCard, followClerk: 'ClerkB',
  });
  check('admin cannot bypass card (boss card has no issue role)',
    !r.ok && r.error === 'forbidden');
  r = await one(tPda, 'issue_roll', {
    rollId: roll1.id, orderNo: 'ZPTB-ORDER:ORD-1', cardCode: cuttingCard,
  });
  check('PDA issue needs follow clerk', !r.ok && r.error === 'follow_clerk_required');
  r = await one(tPda, 'issue_roll', {
    rollId: roll1.id, orderNo: 'ZPTB-ORDER:ORD-1', cardCode: cuttingCard,
    followClerk: 'ClerkB',
  });
  check('issue whole roll to order via PDA + head card + follow clerk',
    r.ok && r.entity.status === 'issued' && r.entity.issuedMetres === 60,
    JSON.stringify(r));
  r = await one(tPda, 'issue_roll', {
    rollId: roll1.id, orderNo: 'ORD-1', cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('re-issue same roll conflict (exception, no overwrite)',
    !r.ok && r.conflict && r.error === 'roll_not_in_stock');
  r = await one(tPda, 'issue_roll', {
    rollId: roll2.id, orderNo: 'ORD-1', cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('lot mix warning blocks until acknowledged',
    !r.ok && r.conflict && r.error === 'lot_mix_warning');
  r = await one(tPda, 'issue_roll', {
    rollId: roll2.id, orderNo: 'ORD-1', cardCode: cuttingCard,
    followClerk: 'ClerkB', lotMixAcknowledged: true,
  });
  check('lot mix acknowledged issue ok', r.ok);
  r = await one(tPda, 'accessory_issue', {
    itemCode: 'AC-001', qty: 60, orderNo: 'ORD-1',
    cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('accessory over planned needs reason',
    !r.ok && r.conflict && r.error === 'over_planned');
  r = await one(tPda, 'accessory_issue', {
    itemCode: 'AC-001', qty: 60, orderNo: 'ORD-1', reason: 'extra buttons',
    cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('accessory over planned with reason ok, stock 20',
    r.ok && r.entity.qty === 20);
  r = await one(tPda, 'accessory_issue', {
    itemCode: 'AC-001', qty: 30, orderNo: 'ORD-1', reason: 'x',
    cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('accessory issue beyond stock conflict',
    !r.ok && r.error === 'insufficient_stock');
  r = await one(tPda, 'return_roll', {
    rollId: roll1.id, metres: 25, cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('return remnant 25m back in stock',
    r.ok && r.entity.status === 'in_stock' && r.entity.metres === 25);
  r = await one(tPda, 'return_roll', {
    rollId: roll1.id, metres: 25, cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('double return conflict', !r.ok && r.error === 'roll_not_issued');
  r = await one(tPda, 'issue_roll', {
    rollId: roll1.id, orderNo: 'ORD-1', cardCode: cuttingCard,
    followClerk: 'ClerkB', lotMixAcknowledged: true,
  });
  check('re-issue returned roll ok', r.ok);
  r = await one(tPda, 'close_roll_no_remnant', {
    rollId: roll1.id, cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('close no remnant', r.ok && r.entity.status === 'closed');
  r = await one(tPda, 'return_roll', {
    rollId: roll1.id, metres: 5, cardCode: cuttingCard, followClerk: 'ClerkB',
    reason: 'found remnant',
  });
  check('closed roll return creates approval, stock unchanged',
    r.ok && r.entity.kind === 'closed_roll_return' && r.entity.status === 'pending',
    JSON.stringify(r));
  const closedApprovalId = r.entity.id;
  let cat = await catItem(tB, 'FB-001');
  check('closed remnant not in stock before approval', cat.metres === 30);
  r = await one(tA, 'approval_decide', {
    approvalId: closedApprovalId, id: closedApprovalId,
    decision: 'approve', status: 'approved',
  });
  check('approval_decide compat fields approve closed return',
    r.ok && r.entity.status === 'approved', JSON.stringify(r));
  cat = await catItem(tB, 'FB-001');
  check('approved remnant back in stock (30+5)', cat.metres === 35 && cat.rolls === 2);
}

console.log('== temp grant + non-order issue ==');
{
  let r = await one(tA, 'temp_grant_create', {
    personId: clerkB.id, orderNo: 'ORD-1',
    expiresAt: Date.now() + 3600000, reason: 'head away',
  });
  check('temp grant create', r.ok && r.entity.action === 'issue');
  const grantId = r.entity.id;
  r = await one(tPda, 'accessory_issue', {
    itemCode: 'AC-001', qty: 5, orderNo: 'ORD-1', reason: 'grant issue',
    cardCode: clerkBCard, followClerk: 'ClerkA',
  });
  check('temp grant lets clerk card issue for that order', r.ok, JSON.stringify(r));
  r = await one(tA, 'temp_grant_revoke', { grantId });
  check('temp grant revoke', r.ok && r.entity.revoked === true);
  r = await one(tPda, 'accessory_issue', {
    itemCode: 'AC-001', qty: 1, orderNo: 'ORD-1', reason: 'x',
    cardCode: clerkBCard, followClerk: 'ClerkA',
  });
  check('revoked grant no longer issues', !r.ok && r.error === 'forbidden');
  r = await one(tPda, 'non_order_issue', {
    itemCode: 'AC-001', qty: 5, cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('non-order issue needs reason', !r.ok && r.error === 'reason_required');
  r = await one(tPda, 'non_order_issue', {
    itemCode: 'AC-001', qty: 5, reason: 'sample room',
    cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('non-order issue with reason ok, accessory stock 10',
    r.ok && r.entity.qty === 10, JSON.stringify(r));
}

console.log('== bags + pickup + delivery ==');
let bag1, bag2, bagOther, pickup;
{
  const mkBag = async (code, orderNo, sizes) => {
    let r = await one(tB, 'bag_inbound_prepare', {
      bagCode: code, orderNo, styleNo: 'S1', bagNo: code, sizes,
      cardCode: clerkBCard,
    });
    if (!r.ok) throw new Error('bag prepare ' + JSON.stringify(r));
    const bag = r.entity;
    r = await one(tB, 'bag_inbound_confirm', { bagId: bag.id, cardCode: clerkBCard });
    if (!r.ok) throw new Error('bag confirm ' + JSON.stringify(r));
    return r.entity;
  };
  bag1 = await mkBag('BAG-1', 'ORD-1', { M: 60 });
  bag2 = await mkBag('BAG-2', 'ORD-1', { M: 40 });
  bagOther = await mkBag('BAG-3', 'ORD-3', { L: 10 });
  check('bags in stock with per-size totals',
    bag1.status === 'in_stock' && bag1.total === 60 && bag2.total === 40);
  let r = await one(tB, 'pickup_create', {
    pickupCode: 'PU-1', orderNo: 'ORD-1', bagIds: [bag1.id, bag2.id],
    cardCode: clerkBCard,
  });
  check('pickup create reserves bags', r.ok && r.entity.status === 'open');
  pickup = r.entity;
  r = await one(tB, 'pickup_create', {
    pickupCode: 'PU-2', orderNo: 'ORD-1', bagIds: [bag1.id],
  });
  check('bag cannot be in two open pickups',
    !r.ok && r.error === 'bag_in_other_pickup');
  r = await one(tB, 'pickup_scan', { pickupId: pickup.id, bagCode: 'ZPTB-FBAG:BAG-1' });
  check('pickup scan bag 1', r.ok && r.entity.scannedBagIds.length === 1);
  r = await one(tB, 'pickup_scan', { pickupId: pickup.id, bagId: bag1.id });
  check('duplicate scan rejected', !r.ok && r.error === 'bag_already_scanned');
  r = await one(tB, 'pickup_scan', { pickupId: pickup.id, bagId: bagOther.id });
  check('wrong-order bag rejected', !r.ok && r.error === 'bag_wrong_order');
  r = await one(tB, 'pickup_sign', { pickupId: pickup.id, signerName: 'Alpha' });
  check('sign before all scanned rejected',
    !r.ok && r.error === 'pickup_not_fully_scanned');
  r = await one(tB, 'pickup_scan', { pickupId: pickup.id, bagId: bag2.id });
  check('pickup scan bag 2', r.ok && r.entity.scannedBagIds.length === 2);
  r = await one(tB, 'pickup_sign', { pickupId: pickup.id, signaturePending: true });
  check('sign without signer/photo/paper rejected, signaturePending kept',
    !r.ok && r.error === 'signature_required');
  let boot = await bootstrap(tB);
  check('signaturePending persisted, pickup not signed',
    boot.pickups.find((x) => x.id === pickup.id).signaturePending === true &&
    boot.pickups.find((x) => x.id === pickup.id).status === 'scanned');
  r = await one(tB, 'pickup_sign', {
    pickupId: pickup.id, signerName: 'Alpha Receiver', paperSigned: true,
  });
  check('pickup signed, order delivered flag',
    r.ok && r.entity.status === 'signed' && r.entity.orderDelivered === true,
    JSON.stringify(r));
  const orderRow = sqlite.prepare('SELECT data FROM bulk_orders WHERE id = ?').get('ord1');
  const orderData = JSON.parse(orderRow.data);
  check('all bags picked -> order delivered + survey due date',
    orderData.status === 'delivered' && !!orderData.survey_due_date);
  r = await one(tPda, 'issue_roll', {
    rollId: roll3.id, orderNo: 'ORD-1', cardCode: cuttingCard, followClerk: 'ClerkB',
  });
  check('issue to delivered order rejected', !r.ok && r.error === 'order_closed');
  // bag void approval for the other order's bag
  r = await one(tB, 'bag_void_request', { bagId: bagOther.id, reason: 'wrong bag' });
  check('bag void request creates approval', r.ok && r.entity.kind === 'bag_void');
  const voidApproval = r.entity.id;
  r = await one(tB, 'approval_decide', { approvalId: voidApproval, decision: 'approve' });
  check('clerk B cannot decide approvals', !r.ok && r.error === 'forbidden');
  r = await one(tA, 'approval_decide', { approvalId: voidApproval, decision: 'approve' });
  check('clerk A approves bag void', r.ok && r.entity.status === 'approved');
  boot = await bootstrap(tB);
  check('bag voided after approval',
    boot.bags.find((b) => b.id === bagOther.id).status === 'void');
}

console.log('== count lock + difference approval ==');
{
  let r = await one(tB, 'count_start', { itemIds: ['item-ac-001'] });
  check('count start accessory', r.ok && r.entity.status === 'open', JSON.stringify(r));
  const countId = r.entity.id;
  r = await one(tPda, 'accessory_inbound', {
    itemCode: 'AC-001', qty: 1, cardCode: cuttingCard,
  });
  check('count locks inbound', !r.ok && r.error === 'count_locked');
  r = await one(tB, 'count_scan', { countId, itemCode: 'AC-001', countedQty: 9 });
  check('count scan counted 9 (system 10)', r.ok);
  r = await one(tB, 'count_review', { countId });
  check('count review diff -1',
    r.ok && r.entity.lines[0].diff === -1 && r.entity.status === 'review');
  r = await one(tB, 'count_submit', { countId });
  check('count submit pending approval',
    r.ok && r.entity.status === 'pending_approval');
  const boot = await bootstrap(tA);
  const approval = boot.approvals.find((a) =>
    a.kind === 'count_adjust' && a.status === 'pending');
  check('count approval visible to approver, notified not broadcast',
    !!approval);
  const notifA = (await call('/api/notifications', { token: tA })).data.notifications;
  const notifUnknown = (await call('/api/notifications', { token: tUnknown })).data.notifications;
  check('approval bell to approver only',
    notifA.some((n) => n.type === 'warehouse2_approval') &&
    !notifUnknown.some((n) => n.type === 'warehouse2_approval'));
  r = await one(tA, 'approval_decide', {
    approvalId: approval.id, decision: 'approve',
  });
  check('count difference approved', r.ok);
  const cat = await catItem(tB, 'AC-001');
  check('accessory stock adjusted to counted 9', cat.qty === 9, JSON.stringify(cat));

  // Fabric roll count with a missing roll, rejected by boss.
  r = await one(tB, 'count_start', { kind: 'fabric' });
  const fabricCountId = r.entity.id;
  check('fabric count start by kind', r.ok);
  r = await one(tB, 'count_scan', { countId: fabricCountId, rollId: roll3.id });
  check('count scan roll found', r.ok);
  r = await one(tB, 'count_review', { countId: fabricCountId });
  check('missing in-stock roll flagged in review',
    r.ok && r.entity.lines.some((l) => l.rollId === roll1.id && l.missing));
  r = await one(tB, 'count_submit', { countId: fabricCountId });
  const boot2 = await bootstrap(tBoss);
  const approval2 = boot2.approvals.find((a) =>
    a.kind === 'count_adjust' && a.status === 'pending');
  r = await one(tBoss, 'approval_decide', {
    approvalId: approval2.id, id: approval2.id, status: 'rejected',
  });
  check('boss rejects count adjustment (status compat)', r.ok &&
    r.entity.status === 'rejected');
  const boot3 = await bootstrap(tB);
  check('rejected count cancelled (lock released), roll untouched',
    boot3.counts.find((c) => c.id === fabricCountId).status === 'cancelled' &&
    boot3.rolls.find((x) => x.id === roll1.id).status === 'in_stock');
}

console.log('== self-approval / exception resolve / reprint ==');
{
  let r = await one(tA, 'approval_request', {
    kind: 'substitution', reason: 'use other fabric',
    payload: { orderNo: 'ORD-4', itemId: 'item-fb-001' },
  });
  check('approval request created', r.ok);
  const approvalId = r.entity.id;
  r = await one(tA, 'approval_decide', { approvalId, decision: 'approve' });
  check('cannot self-approve', !r.ok && r.error === 'forbidden');
  r = await one(tBoss, 'approval_decide', { approvalId, decision: 'approve' });
  check('boss approves substitution', r.ok && r.entity.status === 'approved');

  const boot = await bootstrap(tA);
  const exception = boot.exceptions.find((e) => e.status === 'open');
  check('open exceptions exist from conflicts', !!exception);
  r = await one(tA, 'exception_resolve', {
    exceptionId: exception.id, id: exception.id,
    status: 'resolved', resolution: 'resolved',
  });
  check('exception_resolve compat fields', r.ok && r.entity.status === 'resolved');

  r = await one(tPda, 'label_reprint', { kind: 'roll', rollId: roll3.id, copies: 2 });
  check('label reprint same code, movement only',
    r.ok && r.entity.labelCode === 'ZPTB-ROLL:R-003' && r.entity.copies === 2);
  r = await one(tA, 'label_reprint', { kind: 'person', personId: clerkB.id });
  check('person card reprint requires rotate',
    !r.ok && r.error === 'card_rotate_required');
}

console.log('== query bootstrap reads movements/bags/pickups; catalog reserved ==');
{
  const boot = await bootstrap(tUnknown);
  check('query account reads movements/bags/pickups',
    boot.movements.length > 0 && boot.bags.length >= 3 && boot.pickups.length >= 1);
  const cat = await catItem(tSuit, 'FB-001');
  check('catalog reserved for ORD-4 planned 20, available 35-20=15',
    cat.reservedUnissuedPlanned === 20 && cat.available === 15 &&
    cat.metres === 35 && cat.rolls === 2, JSON.stringify(cat));
  const acc = await catItem(tSuit, 'AC-001');
  check('catalog accessory qty/reserved/available',
    acc.qty === 9 && acc.reservedUnissuedPlanned === 10 && acc.available === -1);
}

console.log('== low stock + AI on v2 ==');
{
  const notifBoss = (await call('/api/notifications', { token: tBoss })).data.notifications;
  check('low stock bell to boss with v2 fabric qty',
    notifBoss.some((n) => n.type === 'low_stock' && n.body.includes('FB-001')),
    JSON.stringify(notifBoss.map((n) => n.type)));
  const chat = (token, content) => call('/api/ai/chat', {
    method: 'POST', token, body: { site: 'hub', messages: [{ role: 'user', content }] },
  });
  let r = await chat(tB, 'FB-001 库存还剩多少？');
  const facts = aiCalls[aiCalls.length - 1].opts.messages[0].content;
  check('AI stock facts from v2 (rolls/metres/reserved/available)',
    r.status === 200 && facts.includes('FB-001') && facts.includes('35 metres') &&
    facts.includes('reserved 20') && facts.includes('available 15'),
    facts.slice(facts.indexOf('Matching'), facts.indexOf('Matching') + 300));
  r = await chat(tNoQuery, 'FB-001 库存还剩多少？');
  const facts2 = aiCalls[aiCalls.length - 1].opts.messages[0].content;
  check('AI no query permission: no stock figures',
    facts2.includes('NO permission to view warehouse stock') &&
    !facts2.includes('35 metres'));
}

console.log('== old warehouse writes rejected, history readable ==');
{
  let r = await call('/api/sync/push', {
    method: 'POST', token: tA,
    body: { changes: [{ table: 'warehouse_sessions', id: 'x1', data: { items: [] } }] },
  });
  check('old sync push warehouse_sessions 409 warehouse_v2_required bilingual',
    r.status === 409 && r.data.error === 'warehouse_v2_required' &&
    /旧仓储/.test(r.data.detail) && /Old warehouse/.test(r.data.detail),
    JSON.stringify(r.data));
  r = await call('/api/sync/push', {
    method: 'POST', token: tA,
    body: { changes: [{ table: 'warehouse_checks', id: 'x2', data: { rows: [] } }] },
  });
  check('old sync push warehouse_checks 409', r.status === 409);
  r = await call('/api/po-stock-in', {
    method: 'POST', token: tA, body: { po_id: 'po1' },
  });
  check('old PO stock-in POST 409', r.status === 409 &&
    r.data.error === 'warehouse_v2_required');
  r = await call('/api/edit-requests', {
    method: 'POST', token: tA, body: { code: 'OLD-1', changes: { value: 1 } },
  });
  check('old edit request 409', r.status === 409);
  r = await call('/api/delete-requests', {
    method: 'POST', token: tA,
    body: { table: 'warehouse_sessions', row_id: 'legacy1' },
  });
  check('old warehouse delete request 409', r.status === 409);
  r = await call('/api/sync/pull?since=0', { token: tB });
  check('old warehouse history still pullable',
    r.status === 200 && r.data.rows.some((row) => row.id === 'legacy1'));
}

console.log('== announcement version ==');
{
  const r = await call('/api/announcements?site=hub', { token: tB });
  check('hub announcement 2026.12.28.5 bilingual auto-translate items',
    r.data.announcement.version === 'hub-2026.12.28.5' &&
    r.data.announcement.items[0].en.includes('auto-translate') &&
    r.data.announcement.items[0].zh.includes('自动翻译') &&
    r.data.announcement.items[1].en.includes('Pickup moved to the Workbench'));
}

console.log('== frontend payload compatibility ==');
{
  const boot = await bootstrap(tPda);
  const cutting = boot.people.find((x) => x.id === cuttingPerson.id);
  check('people cardHash is SHA-256 hex of full code + permissions present',
    /^[0-9a-f]{64}$/.test(cutting.cardHash || '') &&
    cutting.cardHash === cutting.cardCodeHash &&
    cutting.permissions.issue === true);
  let r = await one(tB, 'item_upsert', {
    item: { code: 'AC-001', kind: 'accessory', nameZh: '纽扣', nameEn: 'Buttons',
      unit: 'pcs', lowThreshold: 5,
      photo: 'data:image/png;base64,iVBORw0KGgo=' },
  });
  check('item photo dataURL accepted', r.ok &&
    r.entity.photo.startsWith('data:image/png;base64,'));
  r = await one(tB, 'domestic_check', {
    check: { poId: 'po1', lineKey: '2:AC-001' }, receivedQty: 80,
    actorPersonId: clerkB.id, actorName: 'ClerkB', clearEpoch: 0,
  });
  check('redundant entity snapshot + flat fields merged', r.ok);
  r = await one(tB, 'count_start', { count: { itemIds: ['item-ac-001'] } });
  check('count_start snapshot itemIds', r.ok);
  const cancelCountId = r.entity.id;
  r = await one(tB, 'count_review', {
    count: { id: cancelCountId }, status: 'cancelled',
  });
  check('count_cancel via count_review status cancelled',
    r.ok && r.entity.status === 'cancelled');
}

console.log('== card rotate/disable ==');
{
  const rr = await call('/api/warehouse-v2/cards', {
    method: 'POST', token: tA, body: { action: 'rotate', personId: clerkB.id },
  });
  const newClerkBCard = rr.data.cardCode;
  check('rotate issues new code version', !!newClerkBCard && newClerkBCard !== clerkBCard);
  let r = await one(tB, 'domestic_check', {
    poId: 'po1', lineKey: '2:AC-001', receivedQty: 80, cardCode: clerkBCard,
  });
  check('old card code invalid after rotate', !r.ok && r.error === 'card_invalid');
  const rd = await call('/api/warehouse-v2/cards', {
    method: 'POST', token: tA,
    body: { action: 'disable', personId: cuttingPerson.id },
  });
  check('disable cutting card', rd.status === 200 && rd.data.person.active === false);
  r = await one(tPda, 'accessory_inbound', {
    itemCode: 'AC-001', qty: 1, cardCode: cuttingCard,
  });
  check('disabled card cannot act', !r.ok &&
    (r.error === 'card_disabled' || r.error === 'card_invalid'));
}

console.log('== backup + clear ==');
{
  let r = await call('/api/admin/backup', { token: tCody });
  check('backup includes v2 tables with counts',
    r.status === 200 && r.data.manifest.counts.wh2_rolls >= 3 &&
    r.data.manifest.counts.wh2_items === 2 &&
    r.data.manifest.counts.wh2_people >= 3 &&
    r.data.manifest.counts.wh2_movements > 0,
    JSON.stringify(r.data.manifest && r.data.manifest.counts));
  check('backup contains no raw card code',
    !JSON.stringify(r.data).includes(clerkBCard) &&
    !JSON.stringify(r.data).includes(cuttingCard));
  const bootBefore = await bootstrap(tB);
  const epochBefore = bootBefore.clearEpoch;
  r = await call('/api/admin/clear', {
    method: 'POST', token: tCody, body: { scope: 'warehouse', confirm: true },
  });
  check('clear warehouse ok with v2 counts',
    r.status === 200 && r.data.cleared.wh2_rolls >= 3 &&
    r.data.cleared.wh2_movements > 0, JSON.stringify(r.data));
  const boot = await bootstrap(tB);
  check('clear keeps items/people, clears rolls/bags/movements/pickups/counts/approvals/exceptions/grants/checks',
    boot.items.length === 2 && boot.people.length >= 5 &&
    boot.rolls.length === 0 && boot.bags.length === 0 &&
    boot.movements.length === 0 && boot.pickups.length === 0 &&
    boot.counts.length === 0 && boot.approvals.length === 0 &&
    boot.exceptions.length === 0 && boot.grants.length === 0 &&
    boot.purchaseChecks.every((c) => c.stockedQty === 0 && c.receivedQty === 0));
  check('clear epoch increased', boot.clearEpoch > epochBefore && boot.clearEpoch > 0);
  const stale = await one(tB, 'domestic_check', {
    poId: 'po1', lineKey: '1:FB-001', receivedQty: 10, clearEpoch: 0,
  });
  check('pre-clear queued operation rejected as stale',
    !stale.ok && stale.conflict && stale.error === 'stale_clear_epoch');
  const pull = await call('/api/sync/pull?since=0', { token: tB });
  check('legacy warehouse row tombstoned by clear',
    pull.data.rows.some((row) => row.id === 'legacy1' && row.deleted === 1));
}


console.log('== goods name auto-translate ==');
{
  const tr = (token, body) => call('/api/warehouse-v2/translate-name', { method: 'POST', token, body });
  let r = await tr(tB, { text: '测试钮扣', from: 'zh' });
  check('translate dict zh->en', r.status === 200 && r.data.translation === 'Test Buttons' && r.data.source === 'dict', JSON.stringify(r.data));
  r = await tr(tB, { text: 'Test Buttons', from: 'en' });
  check('translate dict en->zh', r.status === 200 && r.data.translation === '测试钮扣', JSON.stringify(r.data));
  r = await tr(tB, { text: '松紧带', from: 'zh' });
  check('translate dict elastic', r.status === 200 && r.data.translation === 'Elastic');
  const aiBefore = aiCalls.length;
  r = await tr(tB, { text: '珍珠棉', from: 'zh' });
  check('translate unknown term goes to AI', r.status === 200 && r.data.source === 'ai' && aiCalls.length === aiBefore + 1, JSON.stringify(r.data));
  r = await tr(tUnknown, { text: '钮扣', from: 'zh' });
  check('translate no catalog perm 403', r.status === 403, JSON.stringify(r.data));
  r = await tr(tPda, { text: '钮扣', from: 'zh' });
  check('translate baqiang device account 403', r.status === 403);
  r = await tr(null, { text: '钮扣', from: 'zh' });
  check('translate unauthenticated 401', r.status === 401);
  r = await tr(tB, { text: '钮'.repeat(81), from: 'zh' });
  check('translate too long 400', r.status === 400);
  r = await tr(tB, { text: '钮扣', from: 'fr' });
  check('translate bad from 400', r.status === 400);
  r = await tr(tB, { text: '  ', from: 'zh' });
  check('translate empty 400', r.status === 400);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length) console.log('failures:', failures.join('; '));
process.exit(failed ? 1 : 0);
