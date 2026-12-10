// Local test harness for zptb-api v16 (FSA audit / 稽核系统）:
// fsa permission group + duty derivation （稽核 deduct, 老板 all,
// 文员A view+manage), employee upsert/import, lookup remaining,
// deduction submit (server-side points), photo upload gate,
// list/filter, appeal cancel refunds, ranking tiers, config edit.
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

const PW = 'test-password-16';
const cody = seedUser('Cody', 'admin', PW);
const auditor = seedUser('auditor', 'staff', PW, '稽核');       // legacy shape, no fsa key
const boss = seedUser('boss', 'staff', PW, '老板');
const clerkA = seedUser('clerkA', 'staff', PW, '文员A');
const clerkB = seedUser('clerkB', 'staff', PW, '文员B');
// Settings split: 名单设置 only / 扣分标准 only / legacy manage
// (stored before employees/standards existed) / manage with both
// sub-switches explicitly off (manage still covers settings).
const fsaPerms = (fsa) => JSON.stringify({ ...FULL_STAFF, fsa });
const listOnly = seedUser('listOnly', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: false, employees: true, standards: false }));
const stdOnly = seedUser('stdOnly', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: false, employees: false, standards: true }));
const legacyManage = seedUser('legacyManage', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: true }));
const manageOff = seedUser('manageOff', 'staff', PW, '文员B', fsaPerms({ view: true, deduct: false, manage: true, employees: false, standards: false }));

const r2 = new Map();
const env = {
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
const tAud = await login(auditor);
const tBoss = await login(boss);
const tA = await login(clerkA);
const tB = await login(clerkB);
const tList = await login(listOnly);
const tStd = await login(stdOnly);
const tLegacy = await login(legacyManage);
const tManageOff = await login(manageOff);

console.log('== 1. fsa permission parsing / duty derivation ==');
let r = await call('/api/auth/me', { token: tCody });
check('admin fsa all true', r.data.user.permissions.fsa.view && r.data.user.permissions.fsa.deduct && r.data.user.permissions.fsa.manage && r.data.user.permissions.fsa.employees && r.data.user.permissions.fsa.standards);
r = await call('/api/auth/me', { token: tAud });
check('稽核 duty: view+deduct, no manage/settings', r.data.user.permissions.fsa.view === true && r.data.user.permissions.fsa.deduct === true && r.data.user.permissions.fsa.manage === false && r.data.user.permissions.fsa.employees === false && r.data.user.permissions.fsa.standards === false, JSON.stringify(r.data.user.permissions.fsa));
r = await call('/api/auth/me', { token: tBoss });
check('老板 duty: fsa all true', r.data.user.permissions.fsa.view && r.data.user.permissions.fsa.deduct && r.data.user.permissions.fsa.manage && r.data.user.permissions.fsa.employees && r.data.user.permissions.fsa.standards);
r = await call('/api/auth/me', { token: tA });
check('文员A duty: view+manage+settings, no deduct', r.data.user.permissions.fsa.view === true && r.data.user.permissions.fsa.manage === true && r.data.user.permissions.fsa.employees === true && r.data.user.permissions.fsa.standards === true && r.data.user.permissions.fsa.deduct === false);
r = await call('/api/auth/me', { token: tB });
check('文员B duty: no fsa access', !r.data.user.permissions.fsa.view && !r.data.user.permissions.fsa.deduct && !r.data.user.permissions.fsa.manage);
r = await call('/api/fsa/bootstrap', { token: tB });
check('文员B bootstrap 403 fsa.view', r.status === 403 && /fsa\.view/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/fsa/bootstrap', { method: 'OPTIONS', headers: { Origin: 'https://zptb-fsa.1316668677.workers.dev' } });
check('CORS allows fsa origin', r.headers.get('access-control-allow-origin') === 'https://zptb-fsa.1316668677.workers.dev');

console.log('== 2. bootstrap defaults (empty employees) ==');
r = await call('/api/fsa/bootstrap', { token: tAud });
check('bootstrap 200, employees empty', r.status === 200 && Array.isArray(r.data.employees) && r.data.employees.length === 0, JSON.stringify(r.data).slice(0, 200));
check('default rules 19 with 2/5/10/20 tiers', r.data.rules.length === 19 && [2, 5, 10, 20].every((p) => r.data.rules.some((x) => x.points === p)));
check('default bonus 95/90/70, full 100', r.data.bonus.full === 95 && r.data.bonus.half === 90 && r.data.bonus.stop === 70 && r.data.full_score === 100);
const rulePhone = r.data.rules.find((x) => x.points === 5 && /手机/.test(x.zh));
const ruleFight = r.data.rules.find((x) => x.points === 20 && /打架/.test(x.zh));
check('rules bilingual', r.data.rules.every((x) => x.zh && x.en));

console.log('== 3. employees manage ==');
r = await call('/api/fsa/employees', { method: 'POST', token: tAud, body: { employees: [{ emp_no: 'E001', name: 'Test One' }] } });
check('auditor (no manage) cannot add employees 403', r.status === 403);
r = await call('/api/fsa/employees', { method: 'POST', token: tA, body: { employees: [
  { emp_no: 'E001', name: 'Mary Banda', team: 'A组' },
  { emp_no: 'E002', name: 'John Phiri', team: 'A组' },
  { emp_no: 'E003', name: 'Grace Mwanza', team: 'B组' },
] } });
check('文员A batch import 3 employees', r.status === 200 && r.data.employees.length === 3, JSON.stringify(r.data));
r = await call('/api/fsa/employees', { method: 'POST', token: tA, body: { employees: [{ emp_no: 'E002', name: 'John Phiri Jr', team: 'B组' }] } });
check('upsert by emp_no updates, no duplicate', r.status === 200 && r.data.employees.length === 3 && r.data.employees.find((e) => e.emp_no === 'E002').name === 'John Phiri Jr');
r = await call('/api/fsa/employee?no=E001&month=2026-12', { token: tAud });
check('lookup E001 remaining 100', r.data.found === true && r.data.employee.name === 'Mary Banda' && r.data.remaining === 100 && r.data.deducted === 0);
r = await call('/api/fsa/employee?no=NOPE&month=2026-12', { token: tAud });
check('lookup unknown found:false', r.status === 200 && r.data.found === false);

console.log('== 4. photo upload gate ==');
const tinyPng = Buffer.from([137, 80, 78, 71]).toString('base64');
r = await call('/api/files', { method: 'POST', token: tA, body: { site: 'fsa', name: 'evidence.png', content_type: 'image/png', data_base64: tinyPng } });
check('文员A (no deduct) photo upload 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/files', { method: 'POST', token: tAud, body: { site: 'fsa', name: 'evidence.png', content_type: 'image/png', data_base64: tinyPng } });
check('auditor photo upload 201 files/fsa key', r.status === 201 && r.data.key.startsWith('files/fsa/'), JSON.stringify(r.data));
const photoKey = r.data.key;
r = await call('/api/files/' + photoKey.split('/').map(encodeURIComponent).join('/'), { token: tB });
check('文员B cannot download fsa photo 403', r.status === 403);
r = await call('/api/files/' + photoKey.split('/').map(encodeURIComponent).join('/'), { token: tBoss });
check('boss can download fsa photo 200', r.status === 200);

console.log('== 5. deduction submit ==');
r = await call('/api/fsa/deductions', { method: 'POST', token: tA, body: { emp_no: 'E001', seat_no: 'A01', date: '2026-12-10', time: '10:30', rule_id: rulePhone.id, photos: [], note: '' } });
check('文员A cannot deduct 403', r.status === 403);
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: { emp_no: 'NOPE', seat_no: 'A01', date: '2026-12-10', time: '10:30', rule_id: rulePhone.id, photos: [], note: '' } });
check('unknown employee 400 employee_not_found', r.status === 400 && r.data.error === 'employee_not_found', JSON.stringify(r.data));
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: { emp_no: 'E001', seat_no: 'A01', date: '2026-12-10', time: '10:30', rule_id: rulePhone.id, photos: [photoKey], note: 'phone at seat', points: 999 } });
check('auditor deducts 201, server points 5 (client 999 ignored)', r.status === 201 && r.data.deduction.points === 5 && r.data.remaining === 95, JSON.stringify(r.data));
const ded1 = r.data.deduction.id;
check('deduction snapshot name/seat/photos', r.data.deduction.employee_name === 'Mary Banda' && r.data.deduction.seat_no === 'A01' && r.data.deduction.photos[0] === photoKey);
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: { emp_no: 'E001', seat_no: 'A02', date: '2026-12-11', time: '09:00', rule_id: ruleFight.id, photos: [], note: '' } });
check('second deduction 20pts remaining 75', r.status === 201 && r.data.remaining === 75 && r.data.count === 2);
r = await call('/api/fsa/employee?no=E001&month=2026-12', { token: tAud });
check('lookup remaining 75 after deductions', r.data.remaining === 75 && r.data.deducted === 25);
r = await call('/api/fsa/employee?no=E001&month=2026-11', { token: tAud });
check('other month remaining 100', r.data.remaining === 100);

console.log('== 6. list / filter / ranking ==');
r = await call('/api/fsa/deductions?month=2026-12', { token: tBoss });
check('list month 2 records newest first', r.data.deductions.length === 2 && r.data.deductions[0].date === '2026-12-11');
r = await call('/api/fsa/deductions?q=E002', { token: tBoss });
check('search E002 empty', r.data.deductions.length === 0);
r = await call('/api/fsa/ranking?month=2026-12', { token: tBoss });
const e1 = r.data.rows.find((x) => x.emp_no === 'E001');
const e2 = r.data.rows.find((x) => x.emp_no === 'E002');
check('ranking E001 score75 tier none', e1.score === 75 && e1.tier === 'none' && e1.count === 2 && e1.stop_training === false, JSON.stringify(e1));
check('ranking E002 score100 tier full, sorted desc', e2.score === 100 && e2.tier === 'full' && r.data.rows[0].score === 100);

console.log('== 7. appeal decide ==');
r = await call(`/api/fsa/deductions/${ded1}/decide`, { method: 'POST', token: tAud, body: { action: 'cancel', reason: 'x' } });
check('auditor cannot decide appeal 403', r.status === 403);
r = await call(`/api/fsa/deductions/${ded1}/decide`, { method: 'POST', token: tA, body: { action: 'cancel', reason: '' } });
check('cancel without reason 400', r.status === 400);
r = await call(`/api/fsa/deductions/${ded1}/decide`, { method: 'POST', token: tA, body: { action: 'cancel', reason: '误扣 wrong person' } });
check('文员A cancels, record kept marked cancelled', r.status === 200 && r.data.deduction.status === 'cancelled' && r.data.deduction.cancel_reason.includes('误扣'));
r = await call('/api/fsa/employee?no=E001&month=2026-12', { token: tAud });
check('points refunded remaining 80', r.data.remaining === 80 && r.data.deducted === 20);
r = await call('/api/fsa/deductions?month=2026-12', { token: tBoss });
check('cancelled record still listed', r.data.deductions.length === 2 && r.data.deductions.some((d) => d.status === 'cancelled'));

console.log('== 8. config edit ==');
r = await call('/api/fsa/config', { method: 'POST', token: tAud, body: { seats: ['A01'] } });
check('auditor cannot edit config 403', r.status === 403);
r = await call('/api/fsa/config', { method: 'POST', token: tBoss, body: { seats: ['A01', 'A02', 'B01'], bonus: { full: 96, half: 90, stop: 70 } } });
check('boss saves seats+bonus', r.status === 200 && r.data.seats.length === 3 && r.data.bonus.full === 96);
r = await call('/api/fsa/bootstrap', { token: tAud });
check('bootstrap sees saved seats/bonus', r.data.seats.includes('B01') && r.data.bonus.full === 96);
r = await call('/api/fsa/config', { method: 'POST', token: tBoss, body: { bonus: { full: 80, half: 90, stop: 70 } } });
check('invalid bonus order 400', r.status === 400);

console.log('== 9. delete employee soft ==');
r = await call('/api/fsa/employees/delete', { method: 'POST', token: tA, body: { emp_no: 'E003' } });
check('delete E003 ok', r.status === 200);
r = await call('/api/fsa/bootstrap', { token: tAud });
check('bootstrap employees now 2', r.data.employees.length === 2);
r = await call('/api/fsa/deductions', { method: 'POST', token: tAud, body: { emp_no: 'E003', seat_no: 'B01', date: '2026-12-12', time: '08:00', rule_id: rulePhone.id, photos: [], note: '' } });
check('deduct deleted employee 400', r.status === 400 && r.data.error === 'employee_not_found');

console.log('== 10. settings split: 名单设置 vs 扣分标准 ==');
r = await call('/api/auth/me', { token: tLegacy });
check('legacy manage (no sub-keys) defaults employees+standards on', r.data.user.permissions.fsa.employees === true && r.data.user.permissions.fsa.standards === true, JSON.stringify(r.data.user.permissions.fsa));
r = await call('/api/fsa/employees', { method: 'POST', token: tList, body: { employees: [{ emp_no: 'E010', name: 'List Only' }] } });
check('名单设置 only: can add employee', r.status === 200 && r.data.employees.some((e) => e.emp_no === 'E010'), JSON.stringify(r.data));
r = await call('/api/fsa/config', { method: 'POST', token: tList, body: { seats: ['A01', 'A02', 'B01', 'C01'] } });
check('名单设置 only: can save seats', r.status === 200 && r.data.seats.includes('C01'));
r = await call('/api/fsa/config', { method: 'POST', token: tList, body: { bonus: { full: 95, half: 90, stop: 70 } } });
check('名单设置 only: cannot save bonus 403 fsa.standards', r.status === 403 && /fsa\.standards/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/fsa/config', { method: 'POST', token: tList, body: { rules: [{ zh: '测试条款', en: 'Test rule', points: 3 }] } });
check('名单设置 only: cannot save rules 403', r.status === 403);
r = await call('/api/fsa/employees', { method: 'POST', token: tStd, body: { employees: [{ emp_no: 'E011', name: 'Std Only' }] } });
check('扣分标准 only: cannot add employee 403 fsa.employees', r.status === 403 && /fsa\.employees/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/fsa/employees/delete', { method: 'POST', token: tStd, body: { emp_no: 'E010' } });
check('扣分标准 only: cannot delete employee 403', r.status === 403);
r = await call('/api/fsa/config', { method: 'POST', token: tStd, body: { seats: ['X01'] } });
check('扣分标准 only: cannot save seats 403', r.status === 403);
r = await call('/api/fsa/config', { method: 'POST', token: tStd, body: { bonus: { full: 95, half: 90, stop: 70 } } });
check('扣分标准 only: can save bonus', r.status === 200 && r.data.bonus.full === 95);
r = await call('/api/fsa/config', { method: 'POST', token: tStd, body: { seats: ['X01'], bonus: { full: 95, half: 90, stop: 70 } } });
check('mixed patch seats+bonus needs both rights 403', r.status === 403);
r = await call('/api/fsa/employees/delete', { method: 'POST', token: tList, body: { emp_no: 'E010' } });
check('名单设置 only: can delete employee', r.status === 200);
r = await call('/api/fsa/employees', { method: 'POST', token: tLegacy, body: { employees: [{ emp_no: 'E012', name: 'Legacy Manage' }] } });
check('legacy manage: can add employee (not locked out)', r.status === 200);
r = await call('/api/fsa/config', { method: 'POST', token: tLegacy, body: { bonus: { full: 95, half: 90, stop: 70 } } });
check('legacy manage: can save bonus (not locked out)', r.status === 200);
r = await call('/api/fsa/config', { method: 'POST', token: tManageOff, body: { seats: ['A01'] } });
check('manage covers settings even with sub-switches off', r.status === 200);
r = await call('/api/fsa/bootstrap', { token: tList });
check('bootstrap still fsa.view (listOnly has view)', r.status === 200 && r.data.permissions.employees === true && r.data.permissions.standards === false);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
