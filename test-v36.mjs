// Local test harness for zptb-api v35 (factory dropdown options):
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
await call('/api/fsa/bootstrap', { token: tCody });

const NOW = Date.now();
function J(o){ return JSON.stringify(o); }
function seed(){
  const tables=['warehouse_sessions','warehouse_checks','suit_orders','purchase_orders','bulk_orders','customers',
   'crm_customers','factory_orders','crm_surveys','fsa_deductions','factory_approval_requests',
   'delete_requests','edit_requests','order_status_requests','bulk_edit_requests','bulk_payment_delete_requests',
   'notifications','file_objects','photo_objects'];
  for (const t of tables) { try{ sqlite.prepare(`DELETE FROM ${t}`).run(); }catch{} }
  r2.clear(); r2Fail.clear();
  const sync=(t,id,data)=>sqlite.prepare(`INSERT INTO ${t} (id,data,updated_at,deleted,updated_by) VALUES (?,?,?,0,?)`).run(id,J(data),NOW,cody.id);
  sync('warehouse_sessions','wh1',{id:'wh1'});
  sync('warehouse_checks','wc1',{id:'wc1'});
  sync('suit_orders','suit1',{id:'suit1',customer_name:'Suit Cust'});
  sync('purchase_orders','po1',{id:'po1'});
  sync('bulk_orders','bulk1',{id:'bulk1',customer_name:'Bulk Cust',attachments:[{key:'files/bulk/bulk1.pdf'}]});
  sync('customers','bcust1',{id:'bcust1',name:'Bulk Cust'});
  sqlite.prepare(`INSERT INTO crm_customers (id,data,updated_at,deleted,updated_by) VALUES (?,?,?,0,?)`)
    .run('cust1',J({id:'cust1',name:'Cust One',phone:'0977',photos:[{key:'files/crm/cust1.jpg'}]}),NOW,cody.id);
  const ford=(id,factory,no,file)=>sqlite.prepare(
    `INSERT INTO factory_orders (id,factory,customer_id,data,updated_at,deleted,updated_by) VALUES (?,?,?,?,?,0,?)`)
    .run(id,factory,'cust1',J({id,factory,order_no:no,customer_id:'cust1',customer_name:'Cust One',
      payments:[{id:'pay-'+id,amount:10}],attachments:[{key:file},{key:'files/factory/shared.jpg'}]}),NOW,cody.id);
  ford('hw1','hardware','HW-1','files/factory/hw1.jpg');
  ford('fu1','furniture','FU-1','files/factory/fu1.jpg');
  const surv=(id,factory,src,oid)=>sqlite.prepare(
    `INSERT INTO crm_surveys (id,customer_id,order_source,order_id,factory,data,updated_at,deleted,updated_by) VALUES (?,?,?,?,?,?,?,0,?)`)
    .run(id,'cust1',src,oid,factory,J({id,customer_id:'cust1',factory,order_source:src,order_id:oid,nps:9}),NOW,cody.id);
  surv('sv-hw','hardware','hardware','hw1');
  surv('sv-fu','furniture','furniture','fu1');
  surv('sv-ga','garment','bulk','bulk1');
  // kept libraries
  sqlite.prepare(`DELETE FROM factory_products`).run();
  sqlite.prepare(`INSERT INTO factory_products (id,factory,data,updated_at,deleted,updated_by) VALUES (?,?,?,?,0,?)`)
    .run('prod-hw','hardware',J({id:'prod-hw',factory:'hardware',name:'Lock',photos:[{key:'files/factory/shared.jpg'}]}),NOW,cody.id);
  sqlite.prepare(`DELETE FROM bulk_styles`).run();
  sqlite.prepare(`INSERT INTO bulk_styles (id,style_no,name,photo_key,pattern_files,created_at,updated_at) VALUES (?,?,?,?,?,?,?)`)
    .run('style1','S1','Uniform','files/bulk-style/style1.jpg',J([{key:'files/bulk-style/pat.pdf'}]),NOW,NOW);
  sqlite.prepare(`DELETE FROM fsa_employees`).run();
  sqlite.prepare(`INSERT INTO fsa_employees (id,emp_no,name,team,active,created_at,updated_at) VALUES (?,?,?,?,1,?,?)`)
    .run('emp1','E001','Worker One','A',NOW,NOW);
  try{ sqlite.prepare(`INSERT INTO fsa_deductions (id,employee_id,emp_no,employee_name,date,time,rule_id,points,photos,created_at,client_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
    .run('ded1','emp1','E001','Worker One','2026-12-24','09:00','r1',2,J(['files/fsa/ded1.jpg']),NOW,'fsa-client-1'); }
  catch{ sqlite.prepare(`INSERT INTO fsa_deductions (id,employee_id,emp_no,employee_name,date,time,rule_id,points,photos,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .run('ded1','emp1','E001','Worker One','2026-12-24','09:00','r1',2,J(['files/fsa/ded1.jpg']),NOW); }
  const appr=(id,kind,factory,oid,sid)=>sqlite.prepare(
    `INSERT INTO factory_approval_requests (id,kind,factory,order_id,survey_id,requested_by,status,created_at) VALUES (?,?,?,?,?,?,?,?)`)
    .run(id,kind,factory,oid,sid,clerkB.id,'pending',NOW);
  appr('ap-hw','order_delete','hardware','hw1',null);
  appr('ap-fu','order_delete','furniture','fu1',null);
  appr('ap-sv','survey_edit','garment',null,'sv-ga');
  sqlite.prepare(`INSERT INTO delete_requests (id,table_name,row_id,requested_by,requested_by_name,created_at) VALUES (?,?,?,?,?,?)`)
    .run('dr1','warehouse_sessions','wh1',clerkB.id,'clerkB',NOW);
  sqlite.prepare(`INSERT INTO edit_requests (id,code,requested_by,requested_by_name,created_at) VALUES (?,?,?,?,?)`)
    .run('er1','FG-1',clerkB.id,'clerkB',NOW);
  sqlite.prepare(`INSERT INTO order_status_requests (id,order_id,from_status,to_status,requested_by,created_at) VALUES (?,?,?,?,?,?)`)
    .run('osr1','bulk1','pending','producing',clerkB.id,NOW);
  sqlite.prepare(`INSERT INTO bulk_edit_requests (id,order_id,old_data,new_data,requested_by,created_at) VALUES (?,?,?,?,?,?)`)
    .run('ber1','bulk1','{}','{}',clerkB.id,NOW);
  sqlite.prepare(`INSERT INTO bulk_payment_delete_requests (id,order_id,payment_id,requested_by,created_at) VALUES (?,?,?,?,?)`)
    .run('bpdr1','bulk1','pay1',clerkB.id,NOW);
  const notif=(id,type,body,table)=>sqlite.prepare(
    `INSERT INTO notifications (id,user_id,type,title,body,link,created_at,read_at,table_name) VALUES (?,?,?,?,?,?,?,NULL,?)`)
    .run(id,cody.id,type,'t',body,'bulk',NOW,table);
  notif('n-hw','crm_followup','订单 HW-1 已交货','factory_orders');
  notif('n-fu','crm_followup','订单 FU-1 已交货','factory_orders');
  notif('n-ap','factory_approval','申请删除','factory_orders');
  notif('n-gen','announcement','hello',null);
  const file=(key,site)=>{ r2.set(key,new Uint8Array([1,2,3]));
    sqlite.prepare(`INSERT INTO file_objects (key,site,owner_id,name,content_type,size,created_at) VALUES (?,?,?,?,?,?,?)`)
      .run(key,site,cody.id,key.split('/').pop(),'image/jpeg',3,NOW); };
  file('files/factory/hw1.jpg','factory'); file('files/factory/fu1.jpg','factory');
  file('files/factory/shared.jpg','factory'); file('files/crm/cust1.jpg','crm');
  file('files/fsa/ded1.jpg','fsa'); file('files/bulk/bulk1.pdf','bulk');
  file('files/bulk-style/style1.jpg','bulk-style'); file('files/bulk-style/pat.pdf','bulk-style');
  // kept settings / learning / push
  sqlite.prepare(`INSERT INTO settings (key,value,updated_at) VALUES ('factory_options',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`)
    .run(J({hardware:{category:[{zh:'铰链',en:''}]}}),NOW);
  sqlite.prepare(`INSERT INTO settings (key,value,updated_at) VALUES ('fsa_rules',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`)
    .run(J([{id:'r1',zh:'桌面乱',en:'Messy desk',points:2}]),NOW);
  try{ sqlite.prepare(`DELETE FROM learn_progress`).run();
    sqlite.prepare(`INSERT INTO learn_progress (user_id,course_id,watched_seconds,max_position,completed_at,last_heartbeat_at) VALUES (?,?,?,?,?,?)`)
      .run(clerkB.id,'intro',100,100,NOW,NOW); }catch{}
  try{ sqlite.prepare(`DELETE FROM push_subscriptions`).run();
    sqlite.prepare(`INSERT INTO push_subscriptions (id,user_id,endpoint,keys_json,site,created_at,updated_at) VALUES (?,?,?,?,?,?,?)`)
      .run('push1',cody.id,'https://push.example/1','{}','hub',NOW,NOW); }catch{}
}
const alive=(t,id)=>{ const r=sqlite.prepare(`SELECT deleted FROM ${t} WHERE id=?`).get(id); return !!r && r.deleted!==1; };
const count=(t,where='')=>sqlite.prepare(`SELECT COUNT(*) AS n FROM ${t} ${where}`).get().n;
async function clear(scope,token=tCody,confirm=true){
  return call('/api/admin/clear',{method:'POST',token,body:{scope,confirm}});
}

console.log('== gates ==');
seed();
let r=await call('/api/admin/clear',{method:'POST',body:{scope:'hardware',confirm:true}});
check('no login 401',r.status===401,`${r.status}`);
r=await clear('hardware',tB);
check('staff without clear permission 403',r.status===403,`${r.status} ${JSON.stringify(r.data)}`);
r=await clear('hardware',tCody,false);
check('no confirm 400',r.status===400,`${r.status}`);
r=await call('/api/admin/clear',{method:'POST',token:tCody,body:{scope:'nope',confirm:true}});
check('invalid scope 400',r.status===400,`${r.status}`);
check('gates cleared nothing',alive('factory_orders','hw1'));

console.log('== hardware ==');
r=await clear('hardware');
check('hardware 200 + counts',r.status===200 && r.data.cleared.factory_orders===1 && r.data.cleared.crm_surveys===1,JSON.stringify(r.data));
check('hw order tombstoned, fu alive',!alive('factory_orders','hw1') && alive('factory_orders','fu1'));
check('customer + product library kept',alive('crm_customers','cust1') && alive('factory_products','prod-hw'));
check('hw survey gone, fu/garment surveys kept',!alive('crm_surveys','sv-hw') && alive('crm_surveys','sv-fu') && alive('crm_surveys','sv-ga'));
check('hw approval gone, fu approval kept',count('factory_approval_requests',"WHERE id='ap-hw'")===0 && count('factory_approval_requests',"WHERE id='ap-fu'")===1);
check('hw notification gone, fu/general kept',count('notifications',"WHERE id='n-hw'")===0 && count('notifications',"WHERE id='n-fu'")===1 && count('notifications',"WHERE id='n-gen'")===1);
check('hw unique file deleted, shared library file kept',!r2.has('files/factory/hw1.jpg') && r2.has('files/factory/shared.jpg') && count('file_objects',"WHERE key='files/factory/shared.jpg'")===1);
check('hardware epoch stamped',count('settings',"WHERE key='clear_epoch_hardware'")===1);
check('audit clear row written',count('audit_log',"WHERE action='clear' AND detail LIKE 'hardware:%'")>=1);

console.log('== furniture + file warning ==');
seed(); r2Fail.add('files/factory/fu1.jpg');
r=await clear('furniture');
check('furniture cleared, hw kept',r.status===200 && !alive('factory_orders','fu1') && alive('factory_orders','hw1'));
check('r2 failure reported as warning, not fake success',Array.isArray(r.data.warnings) && r.data.warnings.length===1 && r2.has('files/factory/fu1.jpg'),JSON.stringify(r.data.warnings));

console.log('== customers ==');
seed(); r=await clear('customers');
check('customers + all surveys gone',!alive('crm_customers','cust1') && !alive('crm_surveys','sv-hw') && !alive('crm_surveys','sv-ga'));
check('orders kept with customer snapshot',alive('factory_orders','hw1') &&
  JSON.parse(sqlite.prepare(`SELECT data FROM factory_orders WHERE id='hw1'`).get().data).customer_name==='Cust One');
check('customer photo deleted, order file kept',!r2.has('files/crm/cust1.jpg') && r2.has('files/factory/hw1.jpg'));
check('survey-edit approval gone',count('factory_approval_requests',"WHERE id='ap-sv'")===0);

console.log('== surveys only ==');
seed(); r=await clear('surveys');
check('surveys gone, customers/orders kept',!alive('crm_surveys','sv-fu') && alive('crm_customers','cust1') && alive('factory_orders','fu1'));

console.log('== fsa ==');
seed(); r=await clear('fsa');
check('deductions gone, employee + standards kept',count('fsa_deductions')===0 && count('fsa_employees')===1 &&
  count('settings',"WHERE key='fsa_rules'")===1);
check('evidence photo deleted',!r2.has('files/fsa/ded1.jpg'));
r=await call('/api/fsa/bootstrap',{token:tCody});
check('fsa bootstrap carries clear epoch',r.status===200 && Number(r.data.clear_epoch_fsa)>0,JSON.stringify(r.data.clear_epoch_fsa));

console.log('== approvals ==');
seed(); r=await clear('approvals');
check('all approval tables empty',['delete_requests','edit_requests','order_status_requests','bulk_edit_requests','bulk_payment_delete_requests','factory_approval_requests'].every(t=>count(t)===0));
check('business data kept',alive('factory_orders','hw1') && alive('crm_customers','cust1') && alive('bulk_orders','bulk1'));
check('approval notification gone, general kept',count('notifications',"WHERE id='n-ap'")===0 && count('notifications',"WHERE id='n-gen'")===1);

console.log('== notifications ==');
seed(); r=await clear('notifications');
check('notifications empty, push subscription kept',count('notifications')===0 && count('push_subscriptions')===1);
check('orders kept',alive('factory_orders','hw1'));
r=await call('/api/notifications?site=hub',{token:tCody});
check('bell unread back to zero',r.status===200 && r.data.unread_count===0,JSON.stringify(r.data.unread_count));

console.log('== all ==');
seed(); r=await clear('all');
check('all 200',r.status===200,JSON.stringify(r.data));
check('legacy + factory + crm tombstoned',['warehouse_sessions','suit_orders','purchase_orders','bulk_orders','customers'].every(t=>count(t,'WHERE deleted=0')===0) &&
  !alive('factory_orders','hw1') && !alive('factory_orders','fu1') && !alive('crm_customers','cust1') && !alive('crm_surveys','sv-ga'));
check('fsa/approvals/notifications empty',count('fsa_deductions')===0 && count('factory_approval_requests')===0 && count('notifications')===0 && count('delete_requests')===0);
check('accounts/libraries/employees/settings/learning kept',
  count('users')>=2 && count('bulk_styles')===1 && alive('factory_products','prod-hw') &&
  count('fsa_employees')===1 && count('settings',"WHERE key='factory_options'")===1 &&
  count('settings',"WHERE key='fsa_rules'")===1 && count('learn_progress')===1 && count('push_subscriptions')===1);
check('style library files kept, business files deleted',r2.has('files/bulk-style/style1.jpg') && r2.has('files/factory/shared.jpg') && !r2.has('files/factory/hw1.jpg') && !r2.has('files/crm/cust1.jpg'));
r=await call('/api/crm/bootstrap',{token:tCody});
check('bootstrap clear_epochs cover all scopes',r.status===200 &&
  ['warehouse','suit','procurement','bulk','hardware','furniture','customers','surveys','fsa','approvals','notifications']
    .every(k=>Number(r.data.clear_epochs[k])>0),JSON.stringify(r.data.clear_epochs));
check('bootstrap empty after all',r.data.customers.length===0 && r.data.orders.length===0 && r.data.surveys.length===0 && r.data.products.length===1);
r=await call('/api/announcements?site=hub',{token:tCody});
check('announcement is clear version',r.status===200 && (!r.data.announcement || r.data.announcement.version==='hub-2026-12-24-clear-fix'),JSON.stringify(r.data.announcement&&r.data.announcement.version));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed?1:0);
