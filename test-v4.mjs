// Local test harness for zptb-api v4 (low-stock notification settings
// + per-item thresholds).
// Runs the real Worker code (src/index.js) against a real in-memory
// SQLite database (node:sqlite) standing in for D1, plus a stub R2.
// No network, no Cloudflare credentials, no test data on the live DB.
// Usage: node test-v4.mjs   (exit 0 = all pass)

import { DatabaseSync } from 'node:sqlite';
import { pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const DIR = dirname(fileURLToPath(import.meta.url));
const worker = (await import(join(DIR, 'src', 'index.js'))).default;

// ---------- tiny D1 shim over node:sqlite ----------
function makeDb(sqlite) {
  function wrapStmt(sql) {
    return {
      _sql: sql,
      _params: [],
      bind(...params) {
        this._params = params;
        return this;
      },
      async run() {
        const info = sqlite.prepare(this._sql).run(...this._params);
        return { meta: { changes: info.changes, last_row_id: info.lastInsertRowid ?? null } };
      },
      async first() {
        const row = sqlite.prepare(this._sql).get(...this._params);
        return row === undefined ? null : row;
      },
      async all() {
        return { results: sqlite.prepare(this._sql).all(...this._params) };
      },
    };
  }
  return {
    prepare: (sql) => wrapStmt(sql),
    async batch(stmts) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
}

// ---------- setup: fresh DB, schema + v4 migration, seed users ----------
const sqlite = new DatabaseSync(':memory:');
function splitSql(text) {
  // Strip -- comments to end of line first: some comments contain ';'
  // (e.g. the duty column comment in schema.sql), which would break a
  // naive split. No string literal in these files contains '--'.
  const noComments = text
    .split('\n')
    .map((l) => {
      const i = l.indexOf('--');
      return i >= 0 ? l.slice(0, i) : l;
    })
    .join('\n');
  return noComments
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
}
for (const file of ['schema.sql', 'migrate-v4.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}

const STAFF_PERMS = JSON.stringify({
  warehouse: { view: true, add: true, edit: true, check: false, inbound: false, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
});

function seedUser(username, role, password, duty = '') {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite
    .prepare(
      'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
    )
    .run(id, username, hash, salt, role, duty, role === 'admin' ? '{}' : STAFF_PERMS, Date.now());
  return { id, username, password, duty };
}

const TEST_PASSWORD = 'test1234';
const cody = seedUser('Cody', 'admin', TEST_PASSWORD);
const boss = seedUser('laoban', 'staff', TEST_PASSWORD, '老板');
const caigou = seedUser('caigou', 'staff', TEST_PASSWORD, '采购');
const wenyuan = seedUser('wenyuan', 'staff', TEST_PASSWORD, '文员');

const env = {
  DB: makeDb(sqlite),
  PHOTOS: { put: async () => {}, get: async () => null, delete: async () => {} },
};

// ---------- HTTP driver ----------
async function call(path, { method = 'GET', token = null, body = null } = {}) {
  const headers = {};
  if (token) headers['Authorization'] = 'Bearer ' + token;
  if (body !== null) headers['Content-Type'] = 'application/json';
  const req = new Request('https://test.local' + path, {
    method,
    headers,
    body: body === null ? undefined : JSON.stringify(body),
  });
  const res = await worker.fetch(req, env);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data };
}

async function login(user) {
  const r = await call('/api/auth/login', {
    method: 'POST',
    body: { username: user.username, password: user.password },
  });
  if (r.status !== 200 || !r.data.token) throw new Error(`login failed for ${user.username}: ${r.status}`);
  return r.data.token;
}

async function listNotifs(token) {
  const r = await call('/api/notifications?limit=100&offset=0', { token });
  if (r.status !== 200) throw new Error(`list notifications failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data;
}
async function lowNotifs(token) {
  const d = await listNotifs(token);
  return d.notifications.filter((n) => n.type === 'low_stock');
}
async function getSettings(token) {
  const r = await call('/api/settings', { token });
  if (r.status !== 200) throw new Error(`GET settings failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data;
}

// ---------- assertions ----------
let passed = 0;
let failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) {
    passed++;
    console.log(`  PASS ${name}`);
  } else {
    failed++;
    failures.push(name);
    console.log(`  FAIL ${name} ${extra}`);
  }
}
function hasBody(list, substr) {
  return list.some((n) => typeof n.body === 'string' && n.body.includes(substr));
}
function countLow(list) {
  return list.filter((n) => n.type === 'low_stock').length;
}
function sameIdSet(a, b) {
  const sa = [...a].sort();
  const sb = [...b].sort();
  return sa.length === sb.length && sa.every((v, i) => v === sb[i]);
}

// ---------- run ----------
const tCody = await login(cody);
const tBoss = await login(boss);
const tCaigou = await login(caigou);
const tWenyuan = await login(wenyuan);

console.log('== (a) settings GET defaults + auth ==');
let r = await call('/api/settings');
check('GET without token is 401', r.status === 401 && r.data.error === 'unauthorized', JSON.stringify(r.data));
let s = await getSettings(tWenyuan);
check('GET as staff works, threshold default is 10', s.low_stock_threshold === 10, JSON.stringify(s));
check('GET as plain staff hides recipient ids (v9)', s.low_stock_recipients === null, JSON.stringify(s));
s = await getSettings(tCody);
check(
  'GET default recipients are boss + procurement (by duty)',
  sameIdSet(s.low_stock_recipients, [boss.id, caigou.id]),
  JSON.stringify(s.low_stock_recipients),
);
check('GET default flag is true', s.low_stock_recipients_default === true, JSON.stringify(s));

console.log('== (b) POST permission + validation ==');
r = await call('/api/settings', { method: 'POST', token: tWenyuan, body: { low_stock_threshold: 5 } });
check('POST as non-admin is 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: -1 } });
check('POST threshold -1 is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 1.5 } });
check('POST threshold 1.5 is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 'abc' } });
check("POST threshold 'abc' is 400", r.status === 400, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 1000001 } });
check('POST threshold over max is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_recipients: ['no-such-id'] } });
check('POST recipients with unknown user id is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_recipients: 'x' } });
check('POST recipients non-array is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: {} });
check('POST empty body is 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: '25' } });
check("POST threshold string '25' is accepted", r.status === 200 && r.data.low_stock_threshold === 25, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 0 } });
check('POST threshold 0 is accepted', r.status === 200 && r.data.low_stock_threshold === 0, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 10 } });
check('POST threshold 10 resets default', r.status === 200 && r.data.low_stock_threshold === 10, JSON.stringify(r.data));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_recipients: [wenyuan.id] } });
check(
  'POST recipients [clerk] stored, default flag false',
  r.status === 200 && sameIdSet(r.data.low_stock_recipients, [wenyuan.id]) && r.data.low_stock_recipients_default === false,
  JSON.stringify(r.data),
);
s = await getSettings(tCody);
check('GET shows stored recipients, threshold untouched', s.low_stock_threshold === 10 && sameIdSet(s.low_stock_recipients, [wenyuan.id]), JSON.stringify(s));
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_recipients: [boss.id, caigou.id] } });
check('POST recipients back to boss + procurement', r.status === 200 && sameIdSet(r.data.low_stock_recipients, [boss.id, caigou.id]), JSON.stringify(r.data));

console.log('== (c) first drop notifies; per-item threshold overrides default; uploader never notified ==');
const s1 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s1,
        data: {
          date: '2026-12-04',
          items: [
            { code: 'FG-TS-001', value: 8, low_stock_threshold: 5, unit: '件', name: '白T恤' },
            { code: 'FG-TS-002', value: 3, unit: '件', name: '黑T恤' },
          ],
        },
      },
    ],
  },
});
check('push session S1 200', r.status === 200, JSON.stringify(r.data));
let nBoss = await lowNotifs(tBoss);
let nCaigou = await lowNotifs(tCaigou);
let nWenyuan = await lowNotifs(tWenyuan);
let nCody = await lowNotifs(tCody);
check('boss got 1 low_stock (FG-TS-002 only)', nBoss.length === 1, `got ${nBoss.length}`);
check(
  'low_stock body names code/qty/threshold/name',
  hasBody(nBoss, 'FG-TS-002') && hasBody(nBoss, '3') && hasBody(nBoss, '10') && hasBody(nBoss, '黑T恤'),
  JSON.stringify(nBoss.map((n) => n.body)),
);
check(
  'low_stock title/link',
  nBoss.some((n) => n.title === '库存不足提醒' && n.link === 'warehouse-lookup'),
  JSON.stringify(nBoss),
);
check('item with per-item threshold 5 at qty 8 did NOT notify', !hasBody(nBoss, 'FG-TS-001'));
check('procurement got the same 1 low_stock', nCaigou.length === 1);
check('uploader (clerk) got nothing', nWenyuan.length === 0);
check('admin (not a recipient) got nothing', nCody.length === 0);

// Same session edited: FG-TS-001 drops to 4 (below its own threshold 5)
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s1,
        data: {
          date: '2026-12-04',
          items: [
            { code: 'FG-TS-001', value: 4, low_stock_threshold: 5, unit: '件', name: '白T恤' },
            { code: 'FG-TS-002', value: 3, unit: '件', name: '黑T恤' },
          ],
        },
      },
    ],
  },
});
check('push session S1 edit 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('boss now has 2 low_stock (TS-001 newly low)', nBoss.length === 2, `got ${nBoss.length}`);
check('second notice is for FG-TS-001 at qty 4 vs threshold 5', hasBody(nBoss, 'FG-TS-001') && hasBody(nBoss, '4') && hasBody(nBoss, '5'));
check('procurement also has 2', nCaigou.length === 2);

// A recipient pushes the low data themselves: they must NOT be notified
const s2 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCaigou,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s2,
        data: { date: '2026-12-04', items: [{ code: 'FG-PO-001', value: 2, unit: '件' }] },
      },
    ],
  },
});
check('push session S2 by procurement 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('boss got FG-PO-001 too (now 3)', nBoss.length === 3 && hasBody(nBoss, 'FG-PO-001'), `got ${nBoss.length}`);
check('uploader (procurement, a recipient) WAS notified too (2026-12-05)', nCaigou.length === 3, `got ${nCaigou.length}`);

console.log('== (d) no duplicate on repeat push while still low ==');
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s1,
        data: {
          date: '2026-12-04',
          items: [
            { code: 'FG-TS-001', value: 4, low_stock_threshold: 5, unit: '件', name: '白T恤' },
            { code: 'FG-TS-002', value: 2, unit: '件', name: '黑T恤' },
          ],
        },
      },
    ],
  },
});
check('repeat push 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('boss still 3 after repeat low push', nBoss.length === 3, `got ${nBoss.length}`);
check('procurement still 3 after repeat low push', nCaigou.length === 3, `got ${nCaigou.length}`);

console.log('== (e) recovery then second drop re-notifies ==');
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s1,
        data: {
          date: '2026-12-04',
          items: [
            { code: 'FG-TS-001', value: 4, low_stock_threshold: 5, unit: '件', name: '白T恤' },
            { code: 'FG-TS-002', value: 15, unit: '件', name: '黑T恤' },
          ],
        },
      },
    ],
  },
});
check('recovery push 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
check('no new notice on recovery (still 3)', nBoss.length === 3, `got ${nBoss.length}`);
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s1,
        data: {
          date: '2026-12-04',
          items: [
            { code: 'FG-TS-001', value: 4, low_stock_threshold: 5, unit: '件', name: '白T恤' },
            { code: 'FG-TS-002', value: 5, unit: '件', name: '黑T恤' },
          ],
        },
      },
    ],
  },
});
check('second drop push 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('boss re-notified after recovery + second drop (now 4)', nBoss.length === 4, `got ${nBoss.length}`);
check('procurement re-notified too (now 4)', nCaigou.length === 4, `got ${nCaigou.length}`);

console.log('== (f) PO per-item threshold ==');
const p1 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCaigou,
  body: {
    changes: [
      {
        table: 'purchase_orders',
        id: p1,
        data: { transport: 'sea', shipDate: '2026-12-04', eta: '2026-12-20', rows: [{ code: 'FG-TS-009', value: 100, low_stock_threshold: 20 }], visible_to: ['*'] },
      },
    ],
  },
});
check('push PO with per-item threshold 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
check('PO alone (no warehouse stock) notifies nobody (still 4)', nBoss.length === 4, `got ${nBoss.length}`);
const s3 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s3,
        data: { date: '2026-12-04', items: [{ code: 'FG-TS-009', value: 15, unit: '件' }] },
      },
    ],
  },
});
check('push session with FG-TS-009 qty 15 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('qty 15 below PO threshold 20 notifies (boss now 5)', nBoss.length === 5 && hasBody(nBoss, 'FG-TS-009'), `got ${nBoss.length}`);
check('notice body shows PO threshold 20', hasBody(nBoss, '20'));
check('procurement got it too (now 5)', nCaigou.length === 5, `got ${nCaigou.length}`);

console.log('== (g) settings POST triggers evaluation ==');
const s4 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s4,
        data: { date: '2026-12-04', items: [{ code: 'FG-TS-010', value: 30, unit: '件' }] },
      },
    ],
  },
});
check('push session with FG-TS-010 qty 30 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
check('qty 30 above default 10: no notice (still 5)', nBoss.length === 5, `got ${nBoss.length}`);
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 50 } });
check('POST threshold 50 200', r.status === 200 && r.data.low_stock_threshold === 50, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('raising threshold to 50 notifies for FG-TS-010 (boss now 6)', nBoss.length === 6 && hasBody(nBoss, 'FG-TS-010'), `got ${nBoss.length}`);
check('procurement got it too (now 6)', nCaigou.length === 6, `got ${nCaigou.length}`);
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_threshold: 10 } });
check('POST threshold back to 10 200', r.status === 200 && r.data.low_stock_threshold === 10, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
check('lowering threshold recovers FG-TS-010 without a notice (still 6)', nBoss.length === 6, `got ${nBoss.length}`);

console.log('== (h) non-numeric quantity never notifies ==');
const s5 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s5,
        data: { date: '2026-12-04', items: [{ code: 'FG-TS-011', value: '', unit: '件' }] },
      },
    ],
  },
});
check('push session with empty qty 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
check('empty quantity notifies nobody (still 6)', nBoss.length === 6, `got ${nBoss.length}`);

console.log('== (i) inbound check record threshold source ==');
const chk1 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tCody,
  body: {
    changes: [
      {
        table: 'warehouse_checks',
        id: chk1,
        data: { kind: 'domestic', rows: [{ newCode: 'FG-TS-012', code: '', low_stock_threshold: 25 }] },
      },
    ],
  },
});
check('push inbound check record with threshold 25 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
check('check record alone (no stock) notifies nobody (still 6)', nBoss.length === 6, `got ${nBoss.length}`);
const s6 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s6,
        data: { date: '2026-12-04', items: [{ code: 'FG-TS-012', value: 20, unit: '件' }] },
      },
    ],
  },
});
check('push session with FG-TS-012 qty 20 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('qty 20 below check-record threshold 25 notifies (boss now 7)', nBoss.length === 7 && hasBody(nBoss, 'FG-TS-012'), `got ${nBoss.length}`);
check('notice body shows threshold 25', hasBody(nBoss, '25'));
check('procurement got it too (now 7)', nCaigou.length === 7, `got ${nCaigou.length}`);

console.log('== (j) explicit recipient list is respected ==');
r = await call('/api/settings', { method: 'POST', token: tCody, body: { low_stock_recipients: [boss.id] } });
check('POST recipients [boss] 200', r.status === 200 && sameIdSet(r.data.low_stock_recipients, [boss.id]), JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('no new notices from the settings change itself', nBoss.length === 7 && nCaigou.length === 7, `boss ${nBoss.length}, caigou ${nCaigou.length}`);
const s7 = randomUUID();
r = await call('/api/sync/push', {
  method: 'POST',
  token: tWenyuan,
  body: {
    changes: [
      {
        table: 'warehouse_sessions',
        id: s7,
        data: { date: '2026-12-04', items: [{ code: 'FG-TS-013', value: 1, unit: '件' }] },
      },
    ],
  },
});
check('push session with FG-TS-013 qty 1 200', r.status === 200, JSON.stringify(r.data));
nBoss = await lowNotifs(tBoss);
nCaigou = await lowNotifs(tCaigou);
check('only the boss was notified (boss now 8)', nBoss.length === 8 && hasBody(nBoss, 'FG-TS-013'), `got ${nBoss.length}`);
check('procurement got nothing new (still 7)', nCaigou.length === 7, `got ${nCaigou.length}`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log('failures:', failures.join(', '));
  process.exit(1);
}
