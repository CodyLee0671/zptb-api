// zptb-api — shared backend for the ZPTB static sites.
//   zptb-warehouse / zptb-suit / zptb-cai-gou / zptb-orders (static Workers)
//   zptb-hub                                   (login entry + user admin UI)
// Data model: document-per-entity. Each business row is one entity stored
// as JSON text, so the frontends' exact structures are preserved and this
// Worker never has to understand their fields. Sync is offline-first:
// clients keep localStorage/IndexedDB as the source of truth on the
// device, push changes here, and pull changes made elsewhere.
// Auth: username/password accounts in D1 (PBKDF2-SHA-256, per-user salt),
// bearer tokens whose SHA-256 hash is stored in `sessions` (30 days).
// Login happens on the hub; sites get a one-time ?code=... and exchange
// it for a token (see README.md for the full flow).
// Permissions: per-user JSON in users.permissions, enforced on EVERY
// business route server-side, never only by hiding UI. See README.md.

const ALLOWED_ORIGINS = new Set([
  'https://zptb-warehouse.1316668677.workers.dev',
  'https://zptb-suit.1316668677.workers.dev',
  'https://zptb-cai-gou.1316668677.workers.dev',
  'https://zptb-orders.1316668677.workers.dev',
  'https://zptb-hub.1316668677.workers.dev',
  'https://zptb-learn.1316668677.workers.dev',
  'https://zptb-fsa.1316668677.workers.dev',
]);

// Business tables and the permission each operation needs.
// view = the table is included in sync/pull results. Write/delete
// permissions are NOT decided here: handlePush decides them per row
// (new vs existing, and warehouse_checks rows with kind 'domestic'
// need warehouse.inbound, and warehouse_sessions rows with source
// 'stockout' need warehouse.outbound), and deletes no longer go
// through sync at all — they go through delete-requests (see §5 in README).
const TABLE_PERMS = {
  warehouse_sessions: {
    view: ['warehouse', 'view'],
    // v26 PDA （巴枪专用）: a pda-only account pulls warehouse sessions
    // (stock + its own scan movements) without warehouse.view.
    pdaView: true,
    // v10: the bulk-orders site reads warehouse stock to show
    // remaining quantities while picking fabric/accessories, so
    // bulk.view alone may pull this table (read-only; push still
    // needs the warehouse write permissions).
    altView: ['bulk', 'view'],
  },
  warehouse_checks: {
    view: ['warehouse', 'view'],
    pdaView: true,
  },
  suit_orders: {
    view: ['suit', 'view'],
  },
  purchase_orders: {
    view: ['procurement', 'view'],
  },
  // v10: bulk orders + their customer list. Push needs bulk.create
  // for new rows and bulk.edit for existing rows
  // (see requiredPushPerms); deletes go through delete-requests.
  bulk_orders: {
    view: ['bulk', 'view'],
  },
  customers: {
    view: ['bulk', 'view'],
  },
};

// Photo upload needs a write permission on the site: any ONE of the
// listed [section, key] pairs is enough (a user who can add rows can
// attach photos to them; a user who can only edit existing rows can
// attach photos to those).
const SITE_PHOTO_PERMS = {
  warehouse: [
    ['warehouse', 'add'],
    ['warehouse', 'edit'],
    ['warehouse2', 'catalogEdit'],
    ['warehouse2', 'catalogManage'],
    ['warehouse2', 'pdaDevice'],
    ['warehouse2', 'pickup'],
  ],
  suit: [
    ['suit', 'create'],
    ['suit', 'edit'],
  ],
  procurement: [
    ['procurement', 'create'],
    ['procurement', 'edit'],
  ],
};
const SITE_VIEW_PERM = {
  warehouse: ['warehouse', 'view'],
  suit: ['suit', 'view'],
  procurement: ['procurement', 'view'],
};

const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes, one-time
// Cloudflare Workers caps PBKDF2 at 100,000 iterations — asking for
// more throws, which broke verification of any 600k hash (found
// 2026-12-07 when directly-seeded clerk accounts could not log in).
const PBKDF2_ITERATIONS = 100000;
const LEGACY_PBKDF2_ITERATIONS = 100000;
const MIN_PASSWORD_LENGTH = 8;
const MAX_BATCH_STATEMENTS = 50; // D1 batch limit per call
const MAX_PUSH_CHANGES = 500;
const MAX_CHANGE_DATA_BYTES = 5 * 1024 * 1024;
const MAX_ROW_ID_LENGTH = 128;
const MAX_PULL_ROWS = 1000;
const MAX_PHOTO_BYTES = 10 * 1024 * 1024;
const MAX_FILE_BYTES = 10 * 1024 * 1024; // v10 order attachments / patterns
const LOGIN_MAX_FAILURES = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const EXCHANGE_MAX_FAILURES = 20;

// Low-stock notifications (v4): a warehouse item whose latest quantity
// drops to/below its threshold notifies the configured recipients.
// The admin default threshold is 10; per-item values (set at stock-in
// or when writing a purchase order) override it. Recipients default to
// every enabled user with duty 老板 or 采购.
const DEFAULT_LOW_STOCK_THRESHOLD = 10;
const LOW_STOCK_MAX_THRESHOLD = 1000000;
const LOW_STOCK_RECIPIENT_DUTIES = ['老板', '采购'];

// v10 bulk orders: order lifecycle. Clerks without bulk.approve
// cannot change status directly — they file a request a senior
// clerk / boss / admin approves (see handleOrderStatusChange).
const ORDER_STATUSES = ['pending', 'producing', 'delivered'];
const ORDER_STATUS_LABELS = { pending: '待生产', producing: '生产中', delivered: '已交货' };
// Editable pick-lists for the orders site (sizes / styles / colours),
// stored in settings; these defaults apply until someone saves a list.
// Colours match the warehouse site's fixed 12.
const DEFAULT_BULK_CONFIG = {
  sizes: ['XS', 'S', 'M', 'L', 'XL', '2XL', '3XL', '4XL', '5XL', '6XL', '均码'],
  styles: ['T恤 T-Shirt', 'Polo衫 Polo Shirt', '校服 School Uniform', '军装 Military Uniform', '衬衫 Shirt', '裤子 Trousers', '裙子 Skirt', '外套 Jacket'],
  colors: ['白色 White', '黑色 Black', '红色 Red', '黄色 Yellow', '蓝色 Blue', '绿色 Green', '灰色 Grey', '藏青色 Navy', '粉色 Pink', '橙色 Orange', '紫色 Purple', '棕色 Brown'],
};
const BULK_CONFIG_KEYS = {
  sizes: 'bulk_sizes',
  styles: 'bulk_styles',
  colors: 'bulk_colors',
};

const enc = new TextEncoder();
const ZPTB_VERSION = '2026.12.28.19';

// ---------- small helpers ----------

class HttpError extends Error {
  constructor(status, code, message) {
    super(message || code);
    this.status = status;
    this.code = code;
  }
}

function bytesToBase64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
function base64ToBytes(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}
async function sha256Hex(text) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return bytesToHex(new Uint8Array(d));
}

async function derivePassword(password, saltB64, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: base64ToBytes(saltB64), iterations, hash: 'SHA-256' },
    key,
    256,
  );
  return bytesToBase64(new Uint8Array(bits));
}
// New hashes carry their iteration count so the cost can be raised
// again later. Bare base64 hashes are the pre-v9 format (100k).
async function hashPassword(password, saltB64) {
  const hash = await derivePassword(password, saltB64, PBKDF2_ITERATIONS);
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${hash}`;
}
function passwordHashIterations(hashB64) {
  const m = /^pbkdf2-sha256\$(\d+)\$/.exec(hashB64 || '');
  return m ? Number.parseInt(m[1], 10) : LEGACY_PBKDF2_ITERATIONS;
}
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function verifyPassword(password, saltB64, hashB64) {
  const iterations = passwordHashIterations(hashB64);
  // A hash stored above the Workers PBKDF2 cap can never verify here;
  // fail as a wrong password instead of throwing a 500.
  if (!Number.isFinite(iterations) || iterations <= 0 || iterations > PBKDF2_ITERATIONS) return false;
  const expected = hashB64.startsWith('pbkdf2-sha256$')
    ? hashB64.slice(hashB64.lastIndexOf('$') + 1)
    : hashB64;
  return timingSafeEqual(await derivePassword(password, saltB64, iterations), expected);
}

// ---------- permissions ----------

function defaultPermissions(role) {
  if (role === 'admin') {
    return {
      warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: true, pda: true },
      // v41 warehouse v2: admins hold every warehouse2 switch except
      // pdaDevice, which follows the explicit old warehouse.pda
      // switch (Cody's is false, so the PDA entry stays hidden for
      // her). parsePermissions applies that derivation when no
      // warehouse2 object is stored.
      warehouse2: { query: true, records: true, catalogEdit: true, catalogManage: true, export: true, pdaDevice: false, inbound: true, issue: true, returnFabric: true, pickup: true, count: true, domesticCheck: true, approve: true, tempGrant: true, cardManage: true },
      suit: { view: true, create: true, edit: true, export: true },
      procurement: { view: true, create: true, edit: true, export: true },
      bulk: { view: true, create: true, edit: true, approve: true, export: true, payment_view: true, payment_add: true },
      // v13 learning site: admins always have access and course
      // settings (the learn handlers also let role admin through
      // regardless of a stored false, same as the other admin gates).
      learn: { access: true, manage: true },
      fsa: { view: true, deduct: true, manage: true, employees: true, standards: true },
      // v44 attendance: view/import/edit for clerks; manage
      // (settings/audit/month export/past edits) is additionally
      // duty-gated to boss / Clerk A / admin on the server.
      attendance: { view: true, edit: true, history: true, import: true, manage: true },
      // v45 QC 质检登记: view/register/records/import/manage.
      qc: { view: true, register: true, records: true, import: true, manage: true },
      // v48 data import (Settings -> Data Import): whole-table Excel
      // imports by IT. Admins hold it by default.
      data_import: { import: true },
      ai: { chat: true },
      // v22 approval permissions: five approval types, per person.
      // v33 adds factory_edit / factory_delete /
      // factory_payment_delete / survey_edit.
      approve: { delete: true, edit: true, bulk_edit: true, bulk_delete: true, payment_delete: true, factory_edit: true, factory_delete: true, factory_payment_delete: true, survey_edit: true },
      // v33 hardware/furniture factory orders + CRM/NPS surveys.
      factory: { hardware_view: true, hardware_create: true, hardware_edit: true, furniture_view: true, furniture_create: true, furniture_edit: true, product_manage: true, payment_view: true, payment_add: true, export: true },
      crm: { view: true, create: true, edit: true, survey: true, export: true, amount_view: true },
      admin: { users: true, permissions: true, approveDelete: true, clear: true },
    };
  }
  return {
    // v41: warehouse.outbound no longer defaults to true when the
    // stored JSON omits it. Old warehouse quantity writes are
    // rejected entirely (warehouse_v2_required); the old object is
    // kept only so old clients/history keep parsing.
    warehouse: { view: true, add: true, edit: true, check: false, inbound: false, outbound: false, export: true, manage: false, pda: false },
    // v41 warehouse v2 switches are opt-in in the stored shape;
    // duty derivation for accounts stored before warehouse2 existed
    // is in parsePermissions (deriveWarehouse2Permissions).
    warehouse2: { query: false, records: false, catalogEdit: false, catalogManage: false, export: false, pdaDevice: false, inbound: false, issue: false, returnFabric: false, pickup: false, count: false, domesticCheck: false, approve: false, tempGrant: false, cardManage: false },
    suit: { view: true, create: true, edit: true, export: true },
    procurement: { view: true, create: true, edit: true, export: true },
    // bulk defaults to all-false here: access for accounts created
    // before v10 is derived from duty in parsePermissions (their
    // stored JSON has no bulk key at all), and new accounts are
    // stored complete, so an omitted bulk section stays off.
    bulk: { view: false, create: false, edit: false, approve: false, export: false, payment_view: false, payment_add: false },
    // v13: learning access and course settings are opt-in per
    // account (admins tick them in the hub / POST
    // /api/learn/admin/access). No duty preset grants either, and
    // accounts stored before v13 have no learn key (or no manage
    // sub-key), which parses to false here — never auto-completed
    // into access or course settings.
    learn: { access: false, manage: false },
    // v16 FSA audit: opt-in; duty derivation in parsePermissions
    // covers accounts stored before the fsa key existed.
    // employees = 名单设置 (employee + seat lists), standards =
    // 扣分标准 (rules/points + bonus tiers); manage (appeals) also
    // covers both settings writes on the server.
    fsa: { view: false, deduct: false, manage: false, employees: false, standards: false },
    // v44 attendance: opt-in; duty derivation in parsePermissions
    // covers accounts stored before the attendance key existed.
    attendance: { view: false, edit: false, history: false, import: false, manage: false },
    // v45 QC: opt-in; duty derivation in parsePermissions covers
    // accounts stored before the qc key existed.
    qc: { view: false, register: false, records: false, import: false, manage: false },
    // v48 data import: opt-in; duty/username derivation in
    // parsePermissions covers accounts stored before this key
    // existed (programmer IT / Zhoucaisen / boss / Clerk A on,
    // clerks off).
    data_import: { import: false },
    // v20 AI assistant: opt-in; duty derivation in parsePermissions
    // (老板/文员A) covers accounts stored before the ai key existed.
    ai: { chat: false },
    // v22: approval switches are opt-in; derivation for accounts
    // stored before this key existed is in parsePermissions.
    approve: { delete: false, edit: false, bulk_edit: false, bulk_delete: false, payment_delete: false, factory_edit: false, factory_delete: false, factory_payment_delete: false, survey_edit: false },
    // v33: factory/CRM switches are opt-in in the stored shape;
    // duty derivation for accounts stored before these keys
    // existed is in parsePermissions.
    factory: { hardware_view: false, hardware_create: false, hardware_edit: false, furniture_view: false, furniture_create: false, furniture_edit: false, product_manage: false, payment_view: false, payment_add: false, export: false },
    crm: { view: false, create: false, edit: false, survey: false, export: false, amount_view: false },
    admin: { users: false, permissions: false, approveDelete: false, clear: false },
  };
}

// v10 duty presets for bulk orders, applied ONLY when a staff
// account's stored permissions have no bulk key at all (every
// account created before v10). 文员/文员B/采购/程序员 can view,
// create, edit and export orders; 文员A （总负责） and 老板 can also
// approve status changes. The hub stores an explicit bulk object
// once an admin edits the account, ending the derivation.
// bulk.export is a front-end print/export gate; the server only
// stores the value and never enforces it.
const BULK_DUTY_PRESETS = {
  '文员': { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true },
  '文员A': { view: true, create: true, edit: true, approve: true, export: true, payment_view: true, payment_add: true },
  '文员B': { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true },
  '采购': { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true },
  '老板': { view: true, create: true, edit: true, approve: true, export: true, payment_view: true, payment_add: true },
  '程序员': { view: true, create: true, edit: true, approve: false, export: true, payment_view: true, payment_add: true },
};

// Overlay caller-supplied values on a base permission object; unknown
// keys and non-boolean values are ignored.
// v16 FSA duty presets, applied ONLY when stored permissions have
// no fsa key at all (accounts created before v16): the auditor
// deducts, the boss does everything, Clerk A manages (appeals and
// standards) but does not deduct unless an admin ticks it.
const FSA_DUTY_PRESETS = {
  '稽核': { view: true, deduct: true, manage: false, employees: false, standards: false },
  '老板': { view: true, deduct: true, manage: true, employees: true, standards: true },
  '文员A': { view: true, deduct: false, manage: true, employees: true, standards: true },
};

// v44 attendance duty presets, applied ONLY when stored permissions
// have no attendance key at all. Clerks import punches, view past
// records read-only and enter/confirm today's exceptions; boss and
// Clerk A also manage (settings, audit, month export, past edits).
const ATTENDANCE_DUTY_PRESETS = {
  // Clerks: 查看考勤 + 考勤登记 + 查看往日 on; 导入考勤机 +
  // 管理考勤 off. Boss / Clerk A: all five on.
  '文员': { view: true, edit: true, history: true, import: false, manage: false },
  '文员B': { view: true, edit: true, history: true, import: false, manage: false },
  '文员A': { view: true, edit: true, history: true, import: true, manage: true },
  '老板': { view: true, edit: true, history: true, import: true, manage: true },
};

// v45 QC duty presets, applied ONLY when stored permissions have no
// qc key at all. Clerks register and view; boss and Clerk A also
// import the cutpart table and manage (settings/export/corrections).
const QC_DUTY_PRESETS = {
  '文员': { view: true, register: true, records: true, import: false, manage: false },
  '文员B': { view: true, register: true, records: true, import: false, manage: false },
  '文员A': { view: true, register: true, records: true, import: true, manage: true },
  '老板': { view: true, register: true, records: true, import: true, manage: true },
};

// v48 data-import default, applied ONLY when stored permissions
// have no data_import key at all: the programmer (IT) imports the
// whole production/attendance tables directly, so 程序员 and the
// Zhoucaisen account default on; boss / Clerk A keep the import
// right they already had via qc/attendance; clerks （文员/文员B)
// and everyone else default off. An explicitly stored boolean
// always wins, so an admin can turn it off per person in the hub.
function dataImportDefault(duty, username) {
  return duty === '程序员' || duty === '老板' || duty === '文员A' ||
    String(username || '').trim().toLowerCase() === 'zhoucaisen';
}
function normalizePermissions(role, input, base = defaultPermissions(role)) {
  const out = JSON.parse(JSON.stringify(base));
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    for (const section of Object.keys(out)) {
      const src = input[section];
      if (src && typeof src === 'object' && !Array.isArray(src)) {
        for (const key of Object.keys(out[section])) {
          if (typeof src[key] === 'boolean') out[section][key] = src[key];
        }
      }
    }
  }
  return out;
}
// Every known key explicitly false. New staff accounts are stored in
// this complete shape (with only the supplied true values turned on),
// so a missing key in a NEW account can never be auto-completed into
// access by the legacy defaults in parsePermissions.
function blankPermissions() {
  const base = defaultPermissions('staff');
  for (const section of Object.keys(base)) {
    for (const key of Object.keys(base[section])) base[section][key] = false;
  }
  return base;
}
function completePermissions(role, input) {
  return normalizePermissions(role, input, blankPermissions());
}
function hasPerm(perms, section, key) {
  return !!(perms && perms[section] && perms[section][key] === true);
}
// v48 data import right (per-person switch; see dataImportDefault).
function hasDataImport(user) {
  return hasPerm(user && user.permissions, 'data_import', 'import');
}
function requireDataImport(user) {
  if (!hasDataImport(user)) {
    throw new HttpError(403, 'forbidden',
      'missing permission data_import.import (Settings -> ' +
      'Account Management -> Data Import) 没有数据导入权限' +
      '（设置→账号管理→数据导入开关）');
  }
}
// Permission-save payloads: when a learn section is supplied, its
// known switches must be booleans. normalizePermissions would
// otherwise silently ignore a malformed learn.manage (e.g. the
// string "true") and the caller would believe it was saved.
function validateLearnPermInput(permissions) {
  if (!permissions || typeof permissions !== 'object' || Array.isArray(permissions)) return;
  if (permissions.learn === undefined) return;
  const learn = permissions.learn;
  if (!learn || typeof learn !== 'object' || Array.isArray(learn)) {
    throw new HttpError(400, 'invalid_request', 'permissions.learn must be an object');
  }
  for (const key of ['access', 'manage']) {
    if (learn[key] !== undefined && typeof learn[key] !== 'boolean') {
      throw new HttpError(400, 'invalid_request', `permissions.learn.${key} must be a boolean`);
    }
  }
}
// v33 duty derivation for the factory/CRM sections, applied only
// when the stored JSON has no explicit factory/crm object (every
// account created before v33). 老板 / 文员A run all three factories
// and the customer pool, so both sections open fully; 文员 / 文员B /
// 采购 / 程序员 work the customer pool and surveys but see no
// amounts, cannot export, and get no factory-order access until an
// admin ticks it. An explicitly stored object is authoritative.
function deriveFactoryCrmPermissions(out, parsed, duty) {
  const fullAccess = duty === '老板' || duty === '文员A';
  const clerkLike = ['文员', '文员B', '采购', '程序员'].includes(duty);
  const factoryStored = parsed ? parsed.factory : null;
  if (!factoryStored || typeof factoryStored !== 'object' || Array.isArray(factoryStored)) {
    if (fullAccess) for (const k of Object.keys(out.factory)) out.factory[k] = true;
  }
  const crmStored = parsed ? parsed.crm : null;
  if (!crmStored || typeof crmStored !== 'object' || Array.isArray(crmStored)) {
    if (fullAccess) {
      for (const k of Object.keys(out.crm)) out.crm[k] = true;
    } else if (clerkLike) {
      out.crm.view = true;
      out.crm.create = true;
      out.crm.edit = true;
      out.crm.survey = true;
      // amount_view / export stay false for clerk-like duties.
    }
  }
}
const WAREHOUSE2_KEYS = ['query', 'records', 'catalogEdit', 'catalogManage', 'export',
  'pdaDevice', 'inbound', 'issue', 'returnFabric', 'pickup', 'count',
  'domesticCheck', 'approve', 'tempGrant', 'cardManage'];
function blankWarehouse2() {
  const out = {};
  for (const k of WAREHOUSE2_KEYS) out[k] = false;
  return out;
}
// v41 warehouse2 duty derivation, applied ONLY when the stored JSON
// has no warehouse2 object at all. An explicitly stored object is
// authoritative (missing sub-keys stay false). Issue / returnFabric
// account switches are never inferred for clerks or the boss:
// issuing and returning fabric is done by the cutting / factory
// head's personal card (or a temporary grant), not by a clerk
// account. The baqiang device account gets pdaDevice only.
function deriveWarehouse2Permissions(parsed, role, duty, username) {
  const out = blankWarehouse2();
  const oldWh = parsed && parsed.warehouse && typeof parsed.warehouse === 'object'
    ? parsed.warehouse : {};
  const name = String(username || '').trim().toLowerCase();
  if (name === 'baqiang') {
    out.pdaDevice = true;
    return out;
  }
  if (role === 'admin') {
    for (const k of WAREHOUSE2_KEYS) out[k] = true;
    out.pdaDevice = oldWh.pda === true;
    return out;
  }
  if (duty === '文员A') {
    for (const k of ['query', 'records', 'catalogEdit', 'catalogManage', 'export',
      'inbound', 'pickup', 'count', 'domesticCheck', 'approve', 'tempGrant',
      'cardManage']) out[k] = true;
    return out;
  }
  if (duty === '文员B' || duty === '文员' || name === 'test-pax') {
    for (const k of ['query', 'records', 'catalogEdit', 'pickup', 'count',
      'domesticCheck']) out[k] = true;
    out.export = oldWh.export === true;
    return out;
  }
  if (duty === '老板') {
    for (const k of ['query', 'records', 'export', 'approve', 'tempGrant',
      'cardManage']) out[k] = true;
    return out;
  }
  if (duty === '程序员') {
    for (const k of ['query', 'records', 'catalogEdit', 'catalogManage',
      'export']) out[k] = true;
    out.pdaDevice = oldWh.pda === true;
    return out;
  }
  if (duty === '采购') {
    // Procurement reads the catalog / domestic-check lines it needs
    // (query + records follow old warehouse.view, domesticCheck
    // follows old warehouse.check) but never gains count/issue.
    out.query = oldWh.view === true;
    out.records = oldWh.view === true;
    out.domesticCheck = oldWh.check === true;
    return out;
  }
  // Unknown duty: query only, and only when the old
  // warehouse.view switch was on.
  out.query = oldWh.view === true;
  return out;
}
function storedWarehouse2(parsed, role, duty, username) {
  const stored = parsed ? parsed.warehouse2 : null;
  if (!stored || typeof stored !== 'object' || Array.isArray(stored)) {
    return deriveWarehouse2Permissions(parsed, role, duty, username);
  }
  const out = blankWarehouse2();
  for (const k of WAREHOUSE2_KEYS) {
    if (typeof stored[k] === 'boolean') out[k] = stored[k];
  }
  return out;
}
function parsePermissions(raw, role, duty = '', username = '') {
  let parsed = null;
  try {
    parsed = JSON.parse(raw || '{}');
  } catch {
    parsed = null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    // A corrupt/empty stored value must not widen a staff account.
    // Admins keep the historical all-true fallback for the seeded
    // v1-shaped row.
    if (role === 'admin') {
      const d = defaultPermissions('admin');
      d.warehouse2 = deriveWarehouse2Permissions(null, role, duty, username);
      return d;
    }
    return blankPermissions();
  }
  if (role === 'admin') {
    // Missing admin keys default to allowed (existing admins are not
    // locked out), but an explicitly stored false now wins, so a
    // limited admin really is limited.
    const adminOut = normalizePermissions('admin', parsed, defaultPermissions('admin'));
    if (!adminOut.bulk.payment_view) adminOut.bulk.payment_add = false;
    // v22: admins always hold every approval permission.
    for (const k of Object.keys(adminOut.approve)) adminOut.approve[k] = true;
    // v33: admins always hold every factory/CRM permission.
    for (const k of Object.keys(adminOut.factory)) adminOut.factory[k] = true;
    for (const k of Object.keys(adminOut.crm)) adminOut.crm[k] = true;
    // v41: warehouse2 is NOT force-completed for admins — derive it
    // from duty/old pda when absent, honour an explicit object
    // (incl. explicit false switches) when stored.
    adminOut.warehouse2 = storedWarehouse2(parsed, role, duty, username);
    return adminOut;
  }
  if (Object.keys(parsed).length === 0) {
    // Empty stored shape: stay blank for the legacy sections, but
    // the v33 factory/CRM + approval derivation still applies by
    // duty (there is no explicit object to be authoritative).
    const blank = blankPermissions();
    blank.warehouse2 = deriveWarehouse2Permissions(parsed, role, duty, username);
    deriveFactoryCrmPermissions(blank, parsed, duty);
    const derived = duty === '老板' || duty === '文员A';
    for (const k of Object.keys(blank.approve)) blank.approve[k] = derived;
    const attPreset = ATTENDANCE_DUTY_PRESETS[duty];
    if (attPreset) blank.attendance = { ...attPreset };
    const qcPreset = QC_DUTY_PRESETS[duty];
    if (qcPreset) blank.qc = { ...qcPreset };
    blank.data_import = { import: dataImportDefault(duty, username) };
    return blank;
  }
  // Stored staff permissions are authoritative: missing keys are
  // false, never auto-completed from the broad staff defaults.
  // v41 removed the old warehouse.outbound missing-key exception:
  // an omitted outbound is now explicit false (old warehouse writes
  // are rejected anyway; see warehouseV2RequiredError).
  const out = normalizePermissions(role, parsed, blankPermissions());
  out.warehouse2 = storedWarehouse2(parsed, role, duty, username);
  // v10 legacy exception, same shape as outbound: accounts created
  // before bulk orders have NO bulk key in their stored JSON, so
  // their bulk access is derived from duty (existing 文员/文员A/文员B/
  // 采购/老板/程序员 accounts work immediately). Once a bulk object is
  // stored — even a partial one — it is authoritative and missing
  // sub-keys stay false.
  if (!('bulk' in parsed)) {
    const preset = BULK_DUTY_PRESETS[duty];
    if (preset) out.bulk = { ...preset };
  }
  // v19 payment permissions （查看收款 / 收款）: accounts stored
  // before these keys existed must not be locked out — anyone who
  // could already edit orders (or approve) keeps seeing and adding
  // payments until an admin explicitly turns the switches off in
  // the hub (which then stores explicit booleans). New accounts are
  // stored complete with both false unless ticked (money is
  // sensitive; the hub duty presets only grant them to 老板/文员A).
  const bulkStored = parsed.bulk;
  if (bulkStored && typeof bulkStored === 'object' && !Array.isArray(bulkStored)) {
    const derived = out.bulk.approve || out.bulk.edit;
    if (typeof bulkStored.payment_view !== 'boolean') {
      out.bulk.payment_view = bulkStored.payment_add === true ? true : derived;
    }
    if (typeof bulkStored.payment_add !== 'boolean') {
      out.bulk.payment_add = out.bulk.payment_view ? derived : false;
    }
    if (!out.bulk.payment_view) out.bulk.payment_add = false;
  }
  if (!('fsa' in parsed)) {
    const preset = FSA_DUTY_PRESETS[duty];
    if (preset) out.fsa = { ...preset };
  }
  if (!('attendance' in parsed)) {
    const preset = ATTENDANCE_DUTY_PRESETS[duty];
    if (preset) out.attendance = { ...preset };
  } else if (parsed.attendance && typeof parsed.attendance === 'object' &&
      typeof parsed.attendance.history !== 'boolean') {
    // Stored before the 查看往日 switch existed: past viewing
    // followed 查看考勤 then, keep that until an admin saves.
    out.attendance.history = out.attendance.view === true;
  }
  if (!('qc' in parsed)) {
    const preset = QC_DUTY_PRESETS[duty];
    if (preset) out.qc = { ...preset };
  }
  if (!('data_import' in parsed)) {
    out.data_import = { import: dataImportDefault(duty, username) };
  }
  // v20 AI assistant: accounts stored before the ai key existed get
  // chat access only for 老板/文员A (admins handled above); everyone
  // else stays off until an admin ticks AI助手 in the hub, which
  // stores an explicit ai object and ends this derivation.
  if (!('ai' in parsed) && (duty === '老板' || duty === '文员A')) {
    out.ai = { chat: true };
  }
  // Settings split (名单设置 / 扣分标准）: accounts stored before
  // employees/standards existed have manage but no sub-keys — they
  // keep both settings rights (nobody gets locked out).
  // v22 approval permissions （审批权限）: accounts stored before the
  // approve key existed must not be locked out — 老板 / 文员A and
  // anyone already holding bulk.approve default all five switches
  // on (their previous approval rights), everyone else off. An
  // explicitly stored boolean always wins, so an admin can turn a
  // single approval type off for a bulk.approve holder in the hub.
  // v33 factory/CRM sections: derive from duty when no explicit
  // object is stored (see deriveFactoryCrmPermissions).
  deriveFactoryCrmPermissions(out, parsed, duty);
  const approveDerived = out.bulk.approve === true || duty === '老板' || duty === '文员A';
  const approveStored = parsed.approve;
  for (const k of Object.keys(out.approve)) {
    if (!approveStored || typeof approveStored !== 'object' ||
        typeof approveStored[k] !== 'boolean') {
      out.approve[k] = approveDerived;
    }
  }
  const fsaStored = parsed.fsa;
  if (out.fsa.manage && (!fsaStored || typeof fsaStored !== 'object')) {
    out.fsa.employees = true;
    out.fsa.standards = true;
  } else if (fsaStored && typeof fsaStored === 'object' && out.fsa.manage) {
    if (typeof fsaStored.employees !== 'boolean') out.fsa.employees = true;
    if (typeof fsaStored.standards !== 'boolean') out.fsa.standards = true;
  }
  return out;
}

// ---------- CORS / responses ----------

function corsHeaders(req) {
  const origin = req.headers.get('Origin');
  const h = {
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Photo-Id, X-Photo-Site, X-TV-Device, X-TV-Token, X-Attendance-Key, Range',
    // The learning site's video player reads these off 206 responses.
    'Access-Control-Expose-Headers': 'Content-Range, Accept-Ranges, Content-Length',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
  if (origin && ALLOWED_ORIGINS.has(origin)) h['Access-Control-Allow-Origin'] = origin;
  return h;
}
function json(data, status, req) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(req) },
  });
}
function errJson(err, req) {
  const status = err instanceof HttpError ? err.status : 500;
  const code = err instanceof HttpError ? err.code : 'internal_error';
  const body = { error: code };
  // HttpErrors carry a human-readable message (e.g. which permission
  // a push was missing); surface it as `detail` so clients can show a
  // clear reason instead of a bare 'forbidden'. Never include the
  // message of an unexpected error: it may contain internals.
  if (err instanceof HttpError && err.message && err.message !== code) body.detail = err.message;
  if (err instanceof HttpError && err.extra && typeof err.extra === 'object') {
    Object.assign(body, err.extra);
  }
  return json(body, status, req);
}
async function readJson(req) {
  let body;
  try {
    body = await req.json();
  } catch {
    throw new HttpError(400, 'invalid_json');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'invalid_json');
  }
  return body;
}


// ---------- shared data helpers (v9) ----------

function parseDataObject(data) {
  if (data && typeof data === 'object' && !Array.isArray(data)) return data;
  if (typeof data === 'string') {
    try {
      const obj = JSON.parse(data);
      return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : null;
    } catch { return null; }
  }
  return null;
}
function normalizeWarehouseCode(code) {
  return typeof code === 'string' ? code.trim().toUpperCase() : '';
}
// A PO visible_to is valid only as an array of short string ids (or
// '*'). Missing/corrupt values return null and mean ADMIN-ONLY —
// never silently world-readable.
function validVisibleTo(data) {
  const obj = parseDataObject(data);
  if (!obj || !Array.isArray(obj.visible_to) || obj.visible_to.length > 500) return null;
  if (!obj.visible_to.every((v) => typeof v === 'string' && v && v.length <= 128)) return null;
  return obj.visible_to;
}
function canSeePurchaseOrder(user, data, deleted = false) {
  if (user.role === 'admin') return true;
  const visibleTo = validVisibleTo(data);
  if (!visibleTo) {
    // A scrubbed tombstone ({}) carries no audience list; deliver it
    // to procurement viewers so people who could formerly see the PO
    // still learn it is gone. Live corrupt POs stay admin-only.
    return deleted === true;
  }
  return visibleTo.includes('*') || visibleTo.includes(user.id);
}
async function runBatches(db, stmts) {
  const out = [];
  for (let i = 0; i < stmts.length; i += MAX_BATCH_STATEMENTS) {
    out.push(...(await db.batch(stmts.slice(i, i + MAX_BATCH_STATEMENTS))));
  }
  return out;
}
async function tableExists(db, table) {
  try {
    const row = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).first();
    return !!row;
  } catch { return false; }
}
const auxReady = new WeakSet();
// v9 auxiliary tables/columns. Created lazily so deploying the Worker
// before running migrate-v9.sql cannot break login/photos; the
// migration file records the same schema for fresh installs.
async function ensureAuxTables(db) {
  if (auxReady.has(db)) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS login_attempts (
      key TEXT PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0,
      window_start INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS photo_objects (
      key TEXT PRIMARY KEY, site TEXT NOT NULL, owner_id TEXT,
      content_type TEXT NOT NULL, size INTEGER NOT NULL, created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_photo_objects_site ON photo_objects(site, created_at)'),
    // v10 bulk orders: two sync tables (same shape as the other
    // business tables), the status-approval queue, and the generic
    // file registry for order attachments / patterns.
    db.prepare(`CREATE TABLE IF NOT EXISTS bulk_orders (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_bulk_orders_updated ON bulk_orders(updated_at)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS customers (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_customers_updated ON customers(updated_at)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS order_status_requests (
      id TEXT PRIMARY KEY, order_id TEXT NOT NULL,
      from_status TEXT NOT NULL, to_status TEXT NOT NULL,
      requested_by TEXT NOT NULL, requested_by_name TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      created_at INTEGER NOT NULL, decided_by TEXT, decided_at INTEGER)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_order_status_requests_status_created ON order_status_requests(status, created_at)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_order_status_requests_order ON order_status_requests(order_id, status)'),
    // v11: approval queue for bulk-order data edits (full old/new
    // snapshots so approvers can diff 改前 -> 改后）.
    db.prepare(`CREATE TABLE IF NOT EXISTS bulk_edit_requests (
      id TEXT PRIMARY KEY, order_id TEXT NOT NULL,
      old_data TEXT NOT NULL, new_data TEXT NOT NULL,
      changes_summary TEXT,
      requested_by TEXT NOT NULL, requested_by_name TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      created_at INTEGER NOT NULL, decided_by TEXT, decided_at INTEGER)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_bulk_edit_requests_status_created ON bulk_edit_requests(status, created_at)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_bulk_edit_requests_order ON bulk_edit_requests(order_id, status)'),
    // v18: approval queue for deleting a payment record from a bulk
    // order. Payments themselves live in the order JSON (payments[]);
    // deleting an uploaded payment needs bulk.approve, so ordinary
    // clerks file a request here instead of editing the order.
    db.prepare(`CREATE TABLE IF NOT EXISTS bulk_payment_delete_requests (
      id TEXT PRIMARY KEY, order_id TEXT NOT NULL, payment_id TEXT NOT NULL,
      payment_snapshot TEXT NOT NULL DEFAULT '{}', reason TEXT,
      requested_by TEXT NOT NULL, requested_by_name TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      created_at INTEGER NOT NULL, decided_by TEXT, decided_at INTEGER)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_bulk_payment_delete_status ON bulk_payment_delete_requests(status, created_at)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_bulk_payment_delete_order ON bulk_payment_delete_requests(order_id, payment_id, status)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS file_objects (
      key TEXT PRIMARY KEY, site TEXT NOT NULL, owner_id TEXT,
      name TEXT NOT NULL, content_type TEXT NOT NULL,
      size INTEGER NOT NULL, created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_file_objects_site ON file_objects(site, created_at)'),
    // v15 login records: every login attempt (success and failure) so
    // the admin can see who logged in when, and spot password guessing.
    db.prepare(`CREATE TABLE IF NOT EXISTS login_logs (
      id TEXT PRIMARY KEY, user_id TEXT, username TEXT NOT NULL,
      success INTEGER NOT NULL DEFAULT 0, ip TEXT, device TEXT,
      user_agent TEXT, created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_login_logs_created ON login_logs(created_at DESC)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_login_logs_username ON login_logs(username, created_at DESC)'),
    // v16 FSA audit: factory employees (by employee number) and
    // point deductions with evidence photo keys. Rules / seats /
    // bonus tiers live in settings (fsa_rules / fsa_seats / fsa_bonus).
    db.prepare(`CREATE TABLE IF NOT EXISTS fsa_employees (
      id TEXT PRIMARY KEY, emp_no TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
      team TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS fsa_deductions (
      id TEXT PRIMARY KEY, employee_id TEXT, emp_no TEXT NOT NULL,
      employee_name TEXT NOT NULL DEFAULT '', team TEXT NOT NULL DEFAULT '',
      seat_no TEXT NOT NULL DEFAULT '', date TEXT NOT NULL, time TEXT NOT NULL,
      rule_id TEXT NOT NULL DEFAULT '', rule_zh TEXT NOT NULL DEFAULT '',
      rule_en TEXT NOT NULL DEFAULT '', points INTEGER NOT NULL,
      photos TEXT NOT NULL DEFAULT '[]', note TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active',
      appeal_status TEXT NOT NULL DEFAULT '',
      cancel_reason TEXT NOT NULL DEFAULT '',
      decided_by TEXT, decided_by_name TEXT NOT NULL DEFAULT '', decided_at INTEGER,
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_fsa_deductions_date ON fsa_deductions(date, created_at)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_fsa_deductions_emp ON fsa_deductions(emp_no, date)'),
    // v17 bulk style library （款式库）: factory styles by style no.
    // Order items reference style_no; selecting a style pre-fills
    // name/category/fabric/accessories/default price on the order.
    db.prepare(`CREATE TABLE IF NOT EXISTS bulk_styles (
      id TEXT PRIMARY KEY, style_no TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL, category TEXT NOT NULL DEFAULT '',
      fabric TEXT NOT NULL DEFAULT '', accessories TEXT NOT NULL DEFAULT '',
      customer TEXT NOT NULL DEFAULT '', company TEXT NOT NULL DEFAULT '',
      remark TEXT NOT NULL DEFAULT '',
      photo_key TEXT, photo_name TEXT NOT NULL DEFAULT '',
      photo_type TEXT NOT NULL DEFAULT '',
      pattern_files TEXT NOT NULL DEFAULT '[]',
      default_price REAL, currency TEXT NOT NULL DEFAULT 'K',
      fabric_per_piece REAL,
      active INTEGER NOT NULL DEFAULT 1,
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_bulk_styles_category ON bulk_styles(category, active)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_bulk_styles_active ON bulk_styles(active, style_no)'),
    // v20 AI assistant daily usage counter (rate limit, no content).
    db.prepare(`CREATE TABLE IF NOT EXISTS ai_usage (
      user_id TEXT NOT NULL, day TEXT NOT NULL,
      count INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, day))`),
    // v42 goods-name auto-translate daily counter (separate from AI chat).
    db.prepare(`CREATE TABLE IF NOT EXISTS translate_usage (
      user_id TEXT NOT NULL, day TEXT NOT NULL,
      count INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, day))`),
    // v23 Web Push subscriptions: one row per browser/device
    // endpoint, owned by the account that subscribed on it. The
    // endpoint is unique, so re-subscribing the same device under a
    // different account moves the row to that account.
    db.prepare(`CREATE TABLE IF NOT EXISTS push_subscriptions (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL,
      endpoint TEXT NOT NULL UNIQUE, keys_json TEXT NOT NULL,
      site TEXT,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user ON push_subscriptions(user_id)'),
    // v24 per-account push preferences by category (bell unaffected).
    db.prepare(`CREATE TABLE IF NOT EXISTS notification_prefs (
      user_id TEXT PRIMARY KEY, prefs_json TEXT NOT NULL DEFAULT '{}',
      updated_at INTEGER NOT NULL)`),
    // v33 CRM + hardware/furniture factory orders + NPS surveys +
    // their approval queue (document-per-entity, data is JSON).
    db.prepare(`CREATE TABLE IF NOT EXISTS crm_customers (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_crm_customers_updated ON crm_customers(updated_at)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS factory_products (
      id TEXT PRIMARY KEY, factory TEXT NOT NULL, data TEXT NOT NULL,
      updated_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
      updated_by TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_factory_products_factory ON factory_products(factory, deleted)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS factory_orders (
      id TEXT PRIMARY KEY, factory TEXT NOT NULL, customer_id TEXT,
      data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_factory_orders_factory ON factory_orders(factory, deleted)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_factory_orders_customer ON factory_orders(customer_id)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS crm_surveys (
      id TEXT PRIMARY KEY, customer_id TEXT, order_source TEXT,
      order_id TEXT, factory TEXT, data TEXT NOT NULL,
      updated_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
      updated_by TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_crm_surveys_order ON crm_surveys(order_source, order_id)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_crm_surveys_factory ON crm_surveys(factory, deleted)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS factory_approval_requests (
      id TEXT PRIMARY KEY, kind TEXT NOT NULL, factory TEXT,
      order_id TEXT, survey_id TEXT, old_data TEXT, new_data TEXT,
      reason TEXT, requested_by TEXT NOT NULL,
      requested_by_name TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      created_at INTEGER NOT NULL, decided_by TEXT, decided_at INTEGER)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_factory_approvals_status ON factory_approval_requests(status, created_at)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_factory_approvals_requester ON factory_approval_requests(requested_by, created_at)'),
    // v41 warehouse v2 (2026.12.28.1): document-per-entity tables.
    // Items and people (personal cards, hash only) survive a
    // warehouse clear; rolls/bags/movements/checks/pickups/counts/
    // approvals/exceptions/grants/operations are cleared with it.
    // wh2_operations is the idempotency ledger (client_id PK);
    // wh2_guard exists only so a batch can fail atomically when an
    // optimistic version guard does not hold.
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_items (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_rolls (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_bags (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_movements (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_wh2_movements_updated ON wh2_movements(updated_at)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_people (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_grants (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_purchase_checks (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_pickups (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_counts (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_approvals (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_exceptions (
      id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_operations (
      client_id TEXT PRIMARY KEY, type TEXT NOT NULL,
      payload_hash TEXT NOT NULL DEFAULT '', result TEXT NOT NULL,
      user_id TEXT, created_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS wh2_guard (
      x INTEGER NOT NULL CHECK (x = 1))`),
    // v44 attendance （考勤）: machine punches (imported / API-pushed,
    // deduped), exception records only (late / leave / absent /
    // early — normal attendance is never confirmed person by
    // person), import batches and a full audit trail. Employees
    // are the FSA list (fsa_employees); settings live in `settings`
    // under attendance_config. Machine value vs clerk-confirmed
    // value are both kept on each record; the clerk value wins.
    db.prepare(`CREATE TABLE IF NOT EXISTS attendance_punches (
      id TEXT PRIMARY KEY, emp_no TEXT NOT NULL,
      employee_name TEXT NOT NULL DEFAULT '', team TEXT NOT NULL DEFAULT '',
      date TEXT NOT NULL, punch_time TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'import', device_id TEXT NOT NULL DEFAULT '',
      external_id TEXT NOT NULL DEFAULT '', dedupe_key TEXT NOT NULL UNIQUE,
      raw TEXT NOT NULL DEFAULT '{}',
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_att_punches_emp_date ON attendance_punches(emp_no, date)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_att_punches_date ON attendance_punches(date)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS attendance_records (
      id TEXT PRIMARY KEY, client_id TEXT UNIQUE,
      emp_no TEXT NOT NULL, employee_name TEXT NOT NULL DEFAULT '',
      team TEXT NOT NULL DEFAULT '', date TEXT NOT NULL,
      type TEXT NOT NULL, leave_type TEXT NOT NULL DEFAULT '',
      start_date TEXT NOT NULL DEFAULT '', end_date TEXT NOT NULL DEFAULT '',
      start_time TEXT NOT NULL DEFAULT '', end_time TEXT NOT NULL DEFAULT '',
      half_day TEXT NOT NULL DEFAULT '', minutes INTEGER,
      arrival_time TEXT NOT NULL DEFAULT '', leave_time TEXT NOT NULL DEFAULT '',
      reason TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'clerk',
      machine_value TEXT, clerk_value TEXT,
      diff_reason TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1,
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      updated_by TEXT, updated_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_att_records_date ON attendance_records(date, status)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_att_records_emp ON attendance_records(emp_no, date)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS attendance_imports (
      id TEXT PRIMARY KEY, client_id TEXT UNIQUE,
      filename TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'import',
      rows INTEGER NOT NULL DEFAULT 0, inserted INTEGER NOT NULL DEFAULT 0,
      duplicates INTEGER NOT NULL DEFAULT 0, unmatched TEXT NOT NULL DEFAULT '[]',
      finalize INTEGER NOT NULL DEFAULT 0, dates TEXT NOT NULL DEFAULT '[]',
      roster TEXT NOT NULL DEFAULT '[]',
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS attendance_audit (
      id TEXT PRIMARY KEY, record_id TEXT, emp_no TEXT NOT NULL DEFAULT '',
      action TEXT NOT NULL, actor_id TEXT,
      actor_name TEXT NOT NULL DEFAULT '',
      before_json TEXT, after_json TEXT,
      diff_reason TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_att_audit_created ON attendance_audit(created_at DESC)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_att_audit_record ON attendance_audit(record_id, created_at)'),
    // v45 QC 质检登记 (2026.12.28.15): imported cutpart bundles
    // (one row per 扎, quantity = pieces in the bundle; sort_id is
    // the raw import field, NOT the group) and registration records
    // (defect qty only; group chosen at registration, first/recheck
    // decided by the server). Customer/price/hwinfo never stored.
    db.prepare(`CREATE TABLE IF NOT EXISTS qc_bundles (
      cutpart_id INTEGER PRIMARY KEY,
      goods_id INTEGER, goods_no TEXT NOT NULL DEFAULT '',
      bundling INTEGER, part_code TEXT NOT NULL DEFAULT '',
      part_name TEXT NOT NULL DEFAULT '', color TEXT NOT NULL DEFAULT '',
      size TEXT NOT NULL DEFAULT '', quantity INTEGER NOT NULL,
      sort_id INTEGER, bed_no TEXT NOT NULL DEFAULT '',
      imported_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_qc_bundles_goods_no ON qc_bundles(goods_no, bundling)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_qc_bundles_goods_id ON qc_bundles(goods_id)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS qc_records (
      id TEXT PRIMARY KEY, client_id TEXT UNIQUE,
      cutpart_id INTEGER NOT NULL, goods_id INTEGER,
      goods_no TEXT NOT NULL DEFAULT '', bundling INTEGER,
      part_code TEXT NOT NULL DEFAULT '',
      group_id TEXT NOT NULL DEFAULT '', group_name TEXT NOT NULL DEFAULT '',
      qc_name TEXT NOT NULL DEFAULT '',
      total_qty INTEGER NOT NULL, defect_qty INTEGER NOT NULL,
      qualified_qty INTEGER NOT NULL,
      check_type TEXT NOT NULL, record_date TEXT NOT NULL,
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_by TEXT, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_qc_records_cutpart ON qc_records(cutpart_id, check_type)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_qc_records_date_group ON qc_records(record_date, group_name, check_type)'),
    // v47 production processes (goods_processes + goods_cooperate
    // imports) for the TV Completion rate only. A bundle is
    // goods_id + bundling; only the fields the completion check
    // needs are kept (no price / worker card / hwinfo / customer).
    db.prepare(`CREATE TABLE IF NOT EXISTS production_processes (
      source TEXT NOT NULL, source_id INTEGER NOT NULL,
      goods_id INTEGER NOT NULL, goods_no TEXT NOT NULL DEFAULT '',
      bundling INTEGER NOT NULL,
      process_code TEXT NOT NULL DEFAULT '',
      process_name TEXT NOT NULL DEFAULT '',
      process_sort INTEGER, processes_id INTEGER,
      quantity INTEGER,
      start_time TEXT, end_time TEXT,
      imported_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      PRIMARY KEY (source, source_id))`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_prod_proc_bundle ON production_processes(goods_id, bundling)'),
    // v48 data import (2026.12.28.18): the rest of the IT whole-table
    // exports land here — goods （款式）, goods_size （尺码数量） and
    // goods_check_log （查货） — plus one log row per import batch for
    // the result history and the noon/evening reminder. Only useful
    // fields are kept: customer names, unit prices, hwinfo and
    // worker cards/names are dropped at import and never stored.
    // goods_cutparts -> qc_bundles, goods_processes/cooperate ->
    // production_processes, Deli matrix -> attendance tables.
    db.prepare(`CREATE TABLE IF NOT EXISTS production_goods (
      goods_id INTEGER PRIMARY KEY,
      goods_no TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '',
      date TEXT NOT NULL DEFAULT '', delivery_time TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '',
      color TEXT NOT NULL DEFAULT '', size TEXT NOT NULL DEFAULT '',
      processes_count INTEGER, normal_processes INTEGER, parts INTEGER,
      bundlings INTEGER, quantity INTEGER,
      instock TEXT NOT NULL DEFAULT '',
      imported_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_prod_goods_no ON production_goods(goods_no)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS production_goods_sizes (
      size_id INTEGER PRIMARY KEY, goods_id INTEGER,
      date TEXT NOT NULL DEFAULT '', color TEXT NOT NULL DEFAULT '',
      bed_no TEXT NOT NULL DEFAULT '', sizes TEXT NOT NULL DEFAULT '{}',
      total INTEGER, sort_id INTEGER,
      imported_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_prod_sizes_goods ON production_goods_sizes(goods_id)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS production_check_log (
      check_id INTEGER PRIMARY KEY, goods_id INTEGER,
      goods_no TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
      status_id INTEGER, cutpart_id INTEGER,
      feipiao TEXT NOT NULL DEFAULT '', bundling INTEGER,
      quantity INTEGER, check_quantity INTEGER, check_qualified INTEGER,
      check_code TEXT NOT NULL DEFAULT '', check_time TEXT,
      qualified TEXT NOT NULL DEFAULT '',
      imported_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_prod_check_goods ON production_check_log(goods_id, bundling)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_prod_check_cutpart ON production_check_log(cutpart_id)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS data_imports (
      id TEXT PRIMARY KEY, table_type TEXT NOT NULL,
      filename TEXT NOT NULL DEFAULT '',
      rows INTEGER NOT NULL DEFAULT 0, inserted INTEGER NOT NULL DEFAULT 0,
      updated INTEGER NOT NULL DEFAULT 0, skipped INTEGER NOT NULL DEFAULT 0,
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_data_imports_created ON data_imports(created_at DESC)'),
    // v32 what's-new announcement popup: one row per account+site+
    // version once confirmed, so it shows once even across devices.
    db.prepare(`CREATE TABLE IF NOT EXISTS announcement_seen (
      user_id TEXT NOT NULL, site TEXT NOT NULL, version TEXT NOT NULL,
      seen_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, site, version))`),
    // v43 TV big-screen control (2026.12.28.7): factory-overview TV
    // devices pair with a one-time 6-digit code; only hashes of the
    // device token and the pairing code are stored. Commands queue
    // here until the TV heartbeats and acks them.
    db.prepare(`CREATE TABLE IF NOT EXISTS tv_devices (
      id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
      token_hash TEXT, paired INTEGER NOT NULL DEFAULT 0,
      pairing_code_hash TEXT, pairing_expires_at INTEGER,
      settings TEXT NOT NULL DEFAULT '{}',
      app_version TEXT NOT NULL DEFAULT '',
      last_seen_at INTEGER, last_data_updated_at INTEGER,
      paired_at INTEGER, paired_by TEXT,
      created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_tv_devices_pairing ON tv_devices(paired, pairing_expires_at)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS tv_commands (
      id TEXT PRIMARY KEY, device_id TEXT NOT NULL,
      type TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '{}',
      status TEXT NOT NULL DEFAULT 'pending', result TEXT,
      created_by TEXT, created_by_name TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
      delivered_at INTEGER, acked_at INTEGER)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_tv_commands_device ON tv_commands(device_id, status, created_at)'),
  ]);
  // v13 learning site tables (see migrate-v13.sql).
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS learn_assignments (
      user_id TEXT NOT NULL, course_id TEXT NOT NULL, deadline INTEGER,
      assigned_by TEXT, created_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, course_id))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS learn_progress (
      user_id TEXT NOT NULL, course_id TEXT NOT NULL,
      watched_seconds REAL NOT NULL DEFAULT 0,
      max_position REAL NOT NULL DEFAULT 0,
      completed_at INTEGER, last_heartbeat_at INTEGER,
      PRIMARY KEY (user_id, course_id))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS learn_quiz_sessions (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, course_id TEXT NOT NULL,
      question_ids TEXT NOT NULL, option_orders TEXT NOT NULL,
      created_at INTEGER NOT NULL, submitted_at INTEGER)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_learn_quiz_sessions_user_course ON learn_quiz_sessions(user_id, course_id, created_at)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS learn_quiz_attempts (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, course_id TEXT NOT NULL,
      score INTEGER NOT NULL, total INTEGER NOT NULL,
      passed INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_learn_quiz_attempts_user_course ON learn_quiz_attempts(user_id, course_id, created_at)'),
    db.prepare(`CREATE TABLE IF NOT EXISTS learn_certificates (
      cert_no TEXT PRIMARY KEY, user_id TEXT NOT NULL, course_id TEXT NOT NULL,
      issued_at INTEGER NOT NULL, UNIQUE (user_id, course_id))`),
    db.prepare(`CREATE TABLE IF NOT EXISTS learn_deadline_alerts (
      user_id TEXT NOT NULL, course_id TEXT NOT NULL, deadline INTEGER NOT NULL,
      alerted_at INTEGER NOT NULL, PRIMARY KEY (user_id, course_id, deadline))`),
    // Short-lived video stream tokens: a <video> tag cannot send an
    // Authorization header, so the course detail mints one of these
    // (2h) and the player streams /api/learn/video/:id?vt=<token>.
    db.prepare(`CREATE TABLE IF NOT EXISTS learn_video_tokens (
      token TEXT PRIMARY KEY, user_id TEXT NOT NULL,
      course_id TEXT NOT NULL, expires_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_learn_video_tokens_expires ON learn_video_tokens(expires_at)'),
  ]);
  // v14: per-variant furthest position (JSON {"en":sec,"zh":sec}) on
  // learn_progress, and the variant a video stream token was minted
  // for. Added lazily so deploying code before migrate-v14.sql is safe.
  try {
    const pcols = await db.prepare('PRAGMA table_info(learn_progress)').all();
    const pnames = new Set((pcols.results || []).map((r) => r.name));
    if (pnames.size && !pnames.has('variant_progress')) {
      await db.prepare('ALTER TABLE learn_progress ADD COLUMN variant_progress TEXT').run();
    }
    const tcols = await db.prepare('PRAGMA table_info(learn_video_tokens)').all();
    const tnames = new Set((tcols.results || []).map((r) => r.name));
    if (tnames.size && !tnames.has('variant')) {
      await db.prepare('ALTER TABLE learn_video_tokens ADD COLUMN variant TEXT').run();
    }
  } catch { /* tables are created above; a failure here surfaces on use */ }
  // Structured scope on notifications so clear does not have to match
  // generated body text for new notifications.
  try {
    const cols = await db.prepare('PRAGMA table_info(notifications)').all();
    const names = new Set((cols.results || []).map((r) => r.name));
    if (names.size && !names.has('table_name')) {
      await db.prepare('ALTER TABLE notifications ADD COLUMN table_name TEXT').run();
    }
  } catch { /* older DB without notifications: notify stays best-effort */ }
  // v31: hub and learning are separate systems for notifications.
  // Each push subscription records which site subscribed it
  // ('hub' workbench/business sites, 'learn' learning site) so a
  // workbench alert never pops on the learning app and vice versa.
  // Legacy rows have site NULL (origin unknown) and receive no
  // push until that site is opened again and silently re-syncs
  // its subscription with its site tag.
  try {
    const pcols2 = await db.prepare('PRAGMA table_info(push_subscriptions)').all();
    const pnames2 = new Set((pcols2.results || []).map((r) => r.name));
    if (pnames2.size && !pnames2.has('site')) {
      await db.prepare('ALTER TABLE push_subscriptions ADD COLUMN site TEXT').run();
    }
  } catch { /* subscribe/push stay best-effort */ }
  // v21: optional per-piece fabric usage (metres) on the style
  // library, for the read-only fabric estimate on the order form.
  // Nullable and optional: old rows and old clients are unaffected.
  try {
    const scols = await db.prepare('PRAGMA table_info(bulk_styles)').all();
    const snames = new Set((scols.results || []).map((r) => r.name));
    if (snames.size && !snames.has('fabric_per_piece')) {
      await db.prepare('ALTER TABLE bulk_styles ADD COLUMN fabric_per_piece REAL').run();
    }
  } catch { /* style library stays usable without the estimate column */ }
  // v25: FSA offline upload queue idempotency. The phone assigns each
  // deduction a client_id when it is queued/submitted; re-uploading the
  // same queue item (weak Zambia network) must not deduct twice.
  try {
    const dcols = await db.prepare('PRAGMA table_info(fsa_deductions)').all();
    const dnames = new Set((dcols.results || []).map((r) => r.name));
    if (dnames.size && !dnames.has('client_id')) {
      await db.prepare('ALTER TABLE fsa_deductions ADD COLUMN client_id TEXT').run();
    }
    if (dnames.size) {
      await db.prepare(`CREATE UNIQUE INDEX IF NOT EXISTS idx_fsa_deductions_client
        ON fsa_deductions(client_id) WHERE client_id IS NOT NULL AND client_id <> ''`).run();
    }
  } catch { /* create-deduction also checks client_id before inserting */ }
  // v46 attendance matrix import: the clock file's employee list
  // (roster) is kept per import batch so absent is only derived for
  // in-service employees who are actually in the clock file, and
  // zero-punch / old employees in the file are reported for roster
  // checking instead of all being counted absent.
  try {
    const acols = await db.prepare('PRAGMA table_info(attendance_imports)').all();
    const anames = new Set((acols.results || []).map((r) => r.name));
    if (anames.size && !anames.has('roster')) {
      await db.prepare(
        "ALTER TABLE attendance_imports ADD COLUMN roster TEXT NOT NULL DEFAULT '[]'").run();
    }
  } catch { /* import handler also tolerates a missing roster column */ }
  // v27: item-level warehouse delete requests. A goods row in
  // Warehouse Goods Lookup can be deleted on its own (not only a
  // whole sheet): the request carries the item code/id/name and
  // approval removes that goods from every session holding it.
  try {
    const rcols = await db.prepare('PRAGMA table_info(delete_requests)').all();
    const rnames = new Set((rcols.results || []).map((r) => r.name));
    if (rnames.size) {
      if (!rnames.has('item_code')) await db.prepare('ALTER TABLE delete_requests ADD COLUMN item_code TEXT').run();
      if (!rnames.has('item_id')) await db.prepare('ALTER TABLE delete_requests ADD COLUMN item_id TEXT').run();
      if (!rnames.has('item_name')) await db.prepare('ALTER TABLE delete_requests ADD COLUMN item_name TEXT').run();
    }
  } catch { /* delete-request create also ensures these columns */ }
  auxReady.add(db);
}
function clientIp(req) {
  return req.headers.get('CF-Connecting-IP') ||
    (req.headers.get('X-Forwarded-For') || '').split(',')[0].trim() || 'unknown';
}
// Plain-words device label from the User-Agent, e.g. "手机 · Safari"
// or "电脑 · Chrome". The raw UA is stored too, but the hub shows
// only this label.
function describeDevice(ua) {
  const u = String(ua || '');
  if (!u) return '未知设备 Unknown device';
  let kind = '电脑 Computer';
  if (/iPad|Tablet/i.test(u)) kind = '平板 Tablet';
  else if (/iPhone|Android.*Mobile|Mobile/i.test(u)) kind = '手机 Phone';
  else if (/Android/i.test(u)) kind = '平板 Tablet';
  let browser = '';
  if (/MicroMessenger/i.test(u)) browser = '微信 WeChat';
  else if (/Edg\//i.test(u)) browser = 'Edge';
  else if (/OPR\/|Opera/i.test(u)) browser = 'Opera';
  else if (/Firefox\//i.test(u)) browser = 'Firefox';
  else if (/CriOS|Chrome\//i.test(u)) browser = 'Chrome';
  else if (/Safari\//i.test(u)) browser = 'Safari';
  return browser ? `${kind} · ${browser}` : kind;
}
// Best-effort like logAudit: a logging failure must never fail (or
// block) the login itself. Keeps roughly the last 180 days.
async function recordLoginLog(db, req, { userId, username, success }) {
  try {
    await ensureAuxTables(db);
    const ua = req.headers.get('User-Agent') || '';
    const now = Date.now();
    await db.prepare(
      'INSERT INTO login_logs (id, user_id, username, success, ip, device, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    ).bind(
      crypto.randomUUID(), userId ?? null, String(username || '').slice(0, 64),
      success ? 1 : 0, clientIp(req), describeDevice(ua), ua.slice(0, 300), now,
    ).run();
    await db.prepare('DELETE FROM login_logs WHERE created_at < ?')
      .bind(now - 180 * 24 * 60 * 60 * 1000).run();
  } catch { /* login must not fail because of the record */ }
}
async function checkRateLimit(db, key, maxFailures) {
  await ensureAuxTables(db);
  const row = await db.prepare('SELECT failures, window_start, locked_until FROM login_attempts WHERE key = ?').bind(key).first();
  const now = Date.now();
  if (row && row.locked_until > now) {
    const err = new HttpError(429, 'too_many_attempts', 'too many failed attempts; try again later');
    err.extra = { retry_after_ms: row.locked_until - now };
    throw err;
  }
  return row;
}
async function recordRateFailure(db, key, maxFailures) {
  await ensureAuxTables(db);
  const now = Date.now();
  const row = await db.prepare('SELECT failures, window_start FROM login_attempts WHERE key = ?').bind(key).first();
  const inWindow = row && now - row.window_start < LOGIN_WINDOW_MS;
  const failures = inWindow ? row.failures + 1 : 1;
  const windowStart = inWindow ? row.window_start : now;
  const lockedUntil = failures >= maxFailures ? now + LOGIN_WINDOW_MS : 0;
  await db.prepare(`INSERT INTO login_attempts (key, failures, window_start, locked_until, updated_at)
    VALUES (?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET failures = excluded.failures,
    window_start = excluded.window_start, locked_until = excluded.locked_until, updated_at = excluded.updated_at`)
    .bind(key, failures, windowStart, lockedUntil, now).run();
}
async function clearRateLimit(db, key) {
  try {
    await ensureAuxTables(db);
    await db.prepare('DELETE FROM login_attempts WHERE key = ?').bind(key).run();
  } catch { /* best effort */ }
}

// ---------- auth ----------

async function issueSession(db, userId) {
  const token = bytesToBase64Url(randomBytes(32));
  const tokenHash = await sha256Hex(token);
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  await db
    .prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(tokenHash, userId, expiresAt)
    .run();
  return { token, expiresAt };
}

function publicUser(row) {
  return {
    id: row.id,
    username: row.username,
    role: row.role,
    duty: row.duty || '',
    disabled: row.disabled === 1,
    permissions: parsePermissions(row.permissions, row.role, row.duty || '', row.username || ''),
    created_at: row.created_at,
  };
}

// Returns the authenticated user (with parsed permissions) or throws 401.
// Reads the user row on every call, so role/permission/disable changes
// take effect immediately, even for already-issued tokens.
async function authenticate(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const m = /^Bearer\s+(.+)$/.exec(auth);
  if (!m) throw new HttpError(401, 'unauthorized');
  const tokenHash = await sha256Hex(m[1]);
  const session = await env.DB.prepare(
    'SELECT user_id, expires_at FROM sessions WHERE token_hash = ?',
  )
    .bind(tokenHash)
    .first();
  if (!session) throw new HttpError(401, 'unauthorized');
  if (session.expires_at <= Date.now()) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    throw new HttpError(401, 'unauthorized');
  }
  const row = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(session.user_id).first();
  if (!row || row.disabled === 1) throw new HttpError(401, 'unauthorized');
  const user = publicUser(row);
  user._tokenHash = tokenHash;
  return user;
}

function requireAdmin(user) {
  // Any admin may use the admin read/manage routes (user list, audit
  // log, backup). Role admin always parses to all-true permissions (see
  // parsePermissions), so a stale v1 permissions JSON can never
  // restrict an admin here. Fine-grained gates (approveDelete, clear,
  // ...) use requireAdminPerm below instead.
  if (user.role !== 'admin') {
    throw new HttpError(403, 'forbidden', 'admin role required');
  }
}

// Throws 403 unless the user is an admin AND holds the given admin.*
// permission (users, permissions, approveDelete, clear). Runtime
// permissions for admins always parse to all-true, so this passes for
// any admin today; the check stays so a future stored-shape change
// cannot silently widen access.
function requireAdminPerm(user, key) {
  if (user.role !== 'admin' || !hasPerm(user.permissions, 'admin', key)) {
    throw new HttpError(403, 'forbidden', `missing permission admin.${key}`);
  }
}

// v22 approval permissions: approve.delete （删除审批）,
// approve.edit （仓储修改审批）, approve.bulk_edit （订单修改审批，
// including order-status approval), approve.bulk_delete （大货删除
// 审批）, approve.payment_delete （付款删除审批）. Admins always pass.
const APPROVE_LABELS = {
  delete: '删除审批', edit: '修改审批', bulk_edit: '订单修改审批',
  bulk_delete: '大货删除审批', payment_delete: '付款删除审批',
  factory_edit: '工厂订单修改审批', factory_delete: '工厂订单删除审批',
  factory_payment_delete: '工厂付款删除审批', survey_edit: '调查修改审批',
};
function hasApprove(user, key) {
  return user.role === 'admin' || hasPerm(user.permissions, 'approve', key);
}
function requireApprove(user, key) {
  if (!hasApprove(user, key)) {
    throw new HttpError(403, 'forbidden',
      `missing permission approve.${key} (${APPROVE_LABELS[key] || key})`);
  }
}

async function countEnabledAdmins(db) {
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0")
    .first();
  return row ? row.n : 0;
}

// ---------- audit log ----------

// Best-effort: never throws, so a logging failure can never fail the
// request it records. Callers that must not fail (push) wrap their
// batch in try/catch as well.
async function logAudit(db, { userId, username, action, tableName, rowId, detail }) {
  try {
    await db
      .prepare(
        'INSERT INTO audit_log (id, user_id, username, action, table_name, row_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .bind(
        crypto.randomUUID(),
        userId ?? null,
        username ?? null,
        action,
        tableName ?? null,
        rowId ?? null,
        detail ?? null,
        Date.now(),
      )
      .run();
  } catch {
    // swallow: audit logging must never break the request
  }
}

// ---------- Web Push (v23) ----------
//
// Standard Web Push (RFC 8030 / 8291 / 8292): VAPID-signed,
// aes128gcm-encrypted payloads sent to each subscribed browser's
// push endpoint, so approvals / low stock / deadlines also pop up
// on the phone, not only in the bell. The hub and learning sites
// register a service worker and subscribe after login. Hub and
// learning are separate systems: a subscription is tagged with
// the site that created it and only receives that system's
// notifications (workbench alerts never pop on the learning app).
//
// The VAPID key pair is generated lazily on first use and stored in
// the D1 settings table under 'vapid_keys' (no Worker secret
// available in this setup). It is excluded from backup exports.
// Rotating it would invalidate every existing subscription, so it
// is generated exactly once (INSERT ... DO NOTHING, then re-read).
//
// Sending is best-effort like the bell: a push failure never fails
// the request that created the notification. Endpoints answering
// 404/410 are dead subscriptions and are deleted.

const VAPID_SUBJECT = 'https://zptb-hub.1316668677.workers.dev/';
const PUSH_TTL_SECONDS = 24 * 60 * 60;

function base64UrlToBytes(s) {
  const b64 = String(s).replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  return base64ToBytes(padded);
}
function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, dataBytes));
}

// Returns { publicKey (base64url, 65-byte uncompressed point),
// privateJwk } or null when unavailable (e.g. settings table
// missing on a very old DB). Never throws.
async function getVapidKeys(db) {
  try {
    await ensureAuxTables(db);
    const read = async () => {
      const row = await db.prepare('SELECT value FROM settings WHERE key = ?')
        .bind('vapid_keys').first();
      if (!row) return null;
      const parsed = JSON.parse(row.value);
      if (!parsed || typeof parsed.public_key !== 'string' || !parsed.private_jwk) return null;
      return { publicKey: parsed.public_key, privateJwk: parsed.private_jwk };
    };
    const existing = await read();
    if (existing) return existing;
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const publicRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
    const value = JSON.stringify({
      public_key: bytesToBase64Url(publicRaw),
      private_jwk: privateJwk,
    });
    // DO NOTHING on conflict: if two requests race, the first key
    // pair wins and the loser re-reads it, so subscribers and the
    // signer always agree on one pair.
    await db.prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO NOTHING`,
    ).bind('vapid_keys', value, Date.now()).run();
    return await read();
  } catch {
    return null;
  }
}

async function vapidAuthorization(endpoint, vapid) {
  const aud = new URL(endpoint).origin;
  const header = bytesToBase64Url(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const payload = bytesToBase64Url(enc.encode(JSON.stringify({
    aud, exp: Math.floor(Date.now() / 1000) + 12 * 60 * 60, sub: VAPID_SUBJECT,
  })));
  const signingInput = `${header}.${payload}`;
  const key = await crypto.subtle.importKey(
    'jwk', vapid.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(signingInput)));
  return `vapid t=${signingInput}.${bytesToBase64Url(sig)}, k=${vapid.publicKey}`;
}

// RFC 8291 aes128gcm payload encryption for one subscription
// (keys: p256dh = browser public key, auth = auth secret, both
// base64url as PushSubscription.toJSON() returns them).
async function encryptPushPayload(payloadBytes, keys) {
  const uaPublic = base64UrlToBytes(keys.p256dh); // 65 bytes, 0x04..
  const authSecret = base64UrlToBytes(keys.auth);
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const uaKey = await crypto.subtle.importKey(
    'raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: uaKey }, pair.privateKey, 256));
  // HKDF(auth, ecdh) then HKDF(salt, ikm) per RFC 8291 §3.3-3.4,
  // done with raw HMAC so it behaves identically in Workers/Node.
  const prk = await hmacSha256(authSecret, ecdhSecret);
  const keyInfo = concatBytes(enc.encode('WebPush: info\0'), uaPublic, asPublic);
  const ikm = await hmacSha256(prk, concatBytes(keyInfo, new Uint8Array([1])));
  const salt = randomBytes(16);
  const prk2 = await hmacSha256(salt, ikm);
  const cek = (await hmacSha256(
    prk2, concatBytes(enc.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmacSha256(
    prk2, concatBytes(enc.encode('Content-Encoding: nonce\0'), new Uint8Array([1])))).slice(0, 12);
  const aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  // Single record: plaintext + 0x02 final-record delimiter.
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce }, aesKey,
    concatBytes(payloadBytes, new Uint8Array([2]))));
  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096);
  return concatBytes(salt, rs, new Uint8Array([asPublic.length]), asPublic, ciphertext);
}

// Send one payload to one subscription row. Returns the HTTP status
// (0 on network error). Never throws.
async function sendWebPush(subscription, payloadObject, vapid) {
  try {
    const keys = JSON.parse(subscription.keys_json);
    const body = await encryptPushPayload(enc.encode(JSON.stringify(payloadObject)), keys);
    const res = await fetch(subscription.endpoint, {
      method: 'POST',
      headers: {
        Authorization: await vapidAuthorization(subscription.endpoint, vapid),
        TTL: String(PUSH_TTL_SECONDS),
        Urgency: 'normal',
        'Content-Encoding': 'aes128gcm',
        'Content-Type': 'application/octet-stream',
      },
      body,
      signal: AbortSignal.timeout(8000),
    });
    return res.status;
  } catch {
    return 0;
  }
}

// Push a notification to every device the user subscribed.
// Best-effort; dead endpoints (404/410) are cleaned up.
async function pushToUser(db, userId, payloadObject, site = 'hub') {
  try {
    await ensureAuxTables(db);
    const res = await db.prepare(
      'SELECT id, endpoint, keys_json FROM push_subscriptions WHERE user_id = ? AND site = ?',
    ).bind(userId, site === 'learn' ? 'learn' : 'hub').all();
    const subs = res.results || [];
    if (!subs.length) return 0;
    const vapid = await getVapidKeys(db);
    if (!vapid) return 0;
    let sent = 0;
    await Promise.all(subs.map(async (sub) => {
      const status = await sendWebPush(sub, payloadObject, vapid);
      if (status >= 200 && status < 300) sent++;
      else if (status === 404 || status === 410) {
        try {
          await db.prepare('DELETE FROM push_subscriptions WHERE id = ?').bind(sub.id).run();
        } catch { /* cleanup is best-effort */ }
      }
    }));
    return sent;
  } catch {
    return 0;
  }
}

// Notification link values are hub anchors; map them to a URL the
// service worker can open on tap. Learning deadlines open the
// learning site, everything else the hub (its bell shows detail).
function pushUrlForLink(link) {
  if (link === 'learn') return 'https://zptb-learn.1316668677.workers.dev/';
  return 'https://zptb-hub.1316668677.workers.dev/';
}

async function handlePushVapidKey(req, env, user) {
  const vapid = await getVapidKeys(env.DB);
  if (!vapid) throw new HttpError(503, 'push_unavailable', 'web push is not available');
  return json({ public_key: vapid.publicKey }, 200, req);
}

function validPushSubscription(body) {
  const sub = body && typeof body === 'object' ? body.subscription || body : null;
  if (!sub || typeof sub !== 'object') return null;
  const endpoint = typeof sub.endpoint === 'string' ? sub.endpoint.trim() : '';
  if (!endpoint || endpoint.length > 2048) return null;
  let url;
  try { url = new URL(endpoint); } catch { return null; }
  if (url.protocol !== 'https:') return null;
  const keys = sub.keys && typeof sub.keys === 'object' ? sub.keys : {};
  if (typeof keys.p256dh !== 'string' || typeof keys.auth !== 'string') return null;
  try {
    const p256dh = base64UrlToBytes(keys.p256dh);
    const auth = base64UrlToBytes(keys.auth);
    if (p256dh.length !== 65 || p256dh[0] !== 4 || auth.length < 16) return null;
  } catch { return null; }
  return { endpoint, keys: { p256dh: keys.p256dh, auth: keys.auth } };
}

async function handlePushSubscribe(req, env, user) {
  const body = await readJson(req);
  const sub = validPushSubscription(body);
  if (!sub) throw new HttpError(400, 'invalid_subscription', 'invalid push subscription');
  await ensureAuxTables(env.DB);
  const now = Date.now();
  // Which system subscribed: 'hub' (workbench) or 'learn'
  // (learning site). Unknown/old clients store NULL and get no
  // push until an updated page re-syncs with its site tag.
  const site = body.site === 'hub' || body.site === 'learn' ? body.site : null;
  await env.DB.prepare(
    `INSERT INTO push_subscriptions (id, user_id, endpoint, keys_json, site, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id,
       keys_json = excluded.keys_json, site = excluded.site,
       updated_at = excluded.updated_at`,
  ).bind(crypto.randomUUID(), user.id, sub.endpoint, JSON.stringify(sub.keys), site, now, now).run();
  return json({ ok: true, subscribed: true, site }, 200, req);
}

async function handlePushUnsubscribe(req, env, user) {
  const body = await readJson(req);
  const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
  if (!endpoint || endpoint.length > 2048) {
    throw new HttpError(400, 'invalid_request', 'invalid endpoint');
  }
  await ensureAuxTables(env.DB);
  // Scoped to the caller: one account cannot unsubscribe another's
  // device by guessing its endpoint.
  const r = await env.DB.prepare(
    'DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?',
  ).bind(endpoint, user.id).run();
  return json({ ok: true, removed: r?.meta?.changes || 0 }, 200, req);
}


// v24 notification categories for push preferences. Bell rows are
// always kept; preferences only decide whether the phone pops.
const NOTIFICATION_CATEGORIES = ['approval', 'low_stock', 'procurement', 'learn', 'other'];
function notificationCategory(type) {
  const s = String(type || '');
  if (s.endsWith('_request') || s.endsWith('_decision')) return 'approval';
  if (s === 'factory_approval') return 'approval';
  if (s === 'low_stock') return 'low_stock';
  if (s === 'po_new') return 'procurement';
  if (s === 'learn_deadline') return 'learn';
  return 'other';
}
async function getNotificationPrefs(db, userId) {
  const prefs = {};
  for (const c of NOTIFICATION_CATEGORIES) prefs[c] = true;
  try {
    await ensureAuxTables(db);
    const row = await db.prepare('SELECT prefs_json FROM notification_prefs WHERE user_id = ?').bind(userId).first();
    if (row) {
      const saved = JSON.parse(row.prefs_json || '{}');
      for (const c of NOTIFICATION_CATEGORIES) if (saved[c] === false) prefs[c] = false;
    }
  } catch { /* default all on */ }
  return prefs;
}
async function handleGetNotificationPrefs(req, env, user) {
  return json({ ok: true, preferences: await getNotificationPrefs(env.DB, user.id), categories: NOTIFICATION_CATEGORIES }, 200, req);
}
async function handlePostNotificationPrefs(req, env, user) {
  const body = await readJson(req);
  const input = body && typeof body === 'object' ? (body.preferences || body) : {};
  const prefs = await getNotificationPrefs(env.DB, user.id);
  for (const c of NOTIFICATION_CATEGORIES) {
    if (typeof input[c] === 'boolean') prefs[c] = input[c];
  }
  await ensureAuxTables(env.DB);
  await env.DB.prepare(
    `INSERT INTO notification_prefs (user_id, prefs_json, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET prefs_json = excluded.prefs_json, updated_at = excluded.updated_at`,
  ).bind(user.id, JSON.stringify(prefs), Date.now()).run();
  return json({ ok: true, preferences: prefs }, 200, req);
}

// ---------- what's-new announcement popup (v32) ----------
// Shown once per account on the Workbench ('hub') and Learning
// ('learn') home pages only — the other sites are opened from the
// Workbench, so they never pop this. To publish a new update:
// Content and versions are separate per site: 'learn' only ever
// announces Learning-site updates; 'hub' announces everything
// else (bulk, suit, warehouse, procurement, FSA, PDA). To publish
// a new update: bump that site's `version` (keep the hub-/learn-
// prefix) and edit its title/items; everyone who
// has not confirmed the new version sees it once, in English and
// Chinese, and confirming records it server-side per account.
const ANNOUNCEMENTS = {
  hub: {
    version: 'hub-2026.12.28.19',
    title_en: "What's New",
    title_zh: '新功能更新',
    items: [
      {
        en: 'Attendance import speed fix (2026.12.28.19): importing a whole Deli attendance matrix (about ten thousand punches) no longer times out part-way. Machine exceptions and audit rows are now written in batches, so the import finishes and reports inserted / duplicate / unmatched counts. Re-importing the same file still never double-counts. Please refresh once and check the version is 2026.12.28.19.',
        zh: '考勤导入速度修复（2026.12.28.19）：整表导入得力考勤矩阵（一万条左右打卡）不再中途超时。机器异常和审计记录改成批量写入，导入能完整跑完并显示新增、重复、未匹配数量。同一份文件重复导入仍不会重复计算。请刷新一次，确认版本是 2026.12.28.19。',
      },
      {
        en: 'Data Import is live (2026.12.28.18): Workbench Settings now has Data Import for IT. Export the whole table from the old system and import the Excel file as-is — the system recognises goods, goods_cutparts, goods_processes, goods_cooperate, goods_size, goods_check_log and the Deli attendance matrix by itself, keeps only the useful fields (customer names, unit prices, hwinfo and worker cards are ignored and never stored), and merges incrementally without duplicates. The result shows the table type, rows, new, updated and skipped counts. Please import twice a day, before lunch and before finishing work; a reminder shows once before each. Importing needs the per-person Data Import switch (Settings -> Account Management): clerks default off, the programmer (IT) defaults on. Please refresh once and check the version is 2026.12.28.18.',
        zh: '数据导入上线（2026.12.28.18）：工作台「设置」里新增 Data Import 数据导入，给 IT 用。从旧系统把整张表导出 Excel 直接导入即可——系统会自动识别 goods、goods_cutparts、goods_processes、goods_cooperate、goods_size、goods_check_log 和得力考勤矩阵，只取有用字段（客户名、单价、hwinfo、工人卡自动忽略、不会存进系统），增量合并、不重复。导入结果会显示表类型、行数、新增、更新、跳过。请每天中午下班前和晚上下班前各导入一次，每次之前会有一次提示。导入需要逐人开关「数据导入」（设置→账号管理）：文员默认关，程序员（IT）默认开。请刷新一次，确认版本是 2026.12.28.18。',
      },
      {
        en: 'Factory overview TV now connects directly to ZPTB (2026.12.28.17): attendance, quality, orders, warehouse and FSA figures on the TV come from this ZPTB system only, not the old factory server. Quality shows Completion on the TV only (bundles where every process has an end time OR a QC defect registration exists (either one counts), divided by the total distinct bundles in the cutpart table; sample imports are marked as sample), the factory pass rate and each group pass rate. Where there is no data yet the TV shows -- instead of a made-up figure. Please refresh once and check the version is 2026.12.28.17.',
        zh: '工厂总览电视直连 ZPTB（2026.12.28.17）：电视上的考勤、质检、订单、仓储和 FSA 数字只来自本 ZPTB 系统，不再用旧工厂服务器。电视质检显示 Completion 完成率（只在电视显示：所有工序都有结束时间、或已有质检登记不合格数（任一即算完成）的扎数 / 裁片表 distinct 总扎数；样本导入会标明样本口径）、全厂合格率和各组合格率。还没有数据的地方电视显示 --，不显示编造数字。请刷新一次，确认版本是 2026.12.28.17。',
      },
      {
        en: 'QC group pass rates simplified (2026.12.28.16): on the QC home, Group 1-8 now show as simple two-column tiles with just the big percentage (e.g. Group 1 98%). Tap Today / This Month to switch. The factory pass rate stays at the top. Please refresh once and check the version is 2026.12.28.16.',
        zh: '质检各组合格率简化（2026.12.28.16）：质检首页一组到八组改成两列小格，只显示大百分比（例如 Group 1 98%）。点「今日 / 本月」切换。全厂合格率保留在顶部。请刷新一次，确认版本是 2026.12.28.16。',
      },
      {
        en: 'QC registration is live (2026.12.28.15): the Workbench home now has QC. Scan the fly-ticket QR code (or search by cutpart ID / style ID / style no. / bundle no. / part code), choose the group (Group 1-8 by default 一组-八组； picking a QC can fill the group in), and enter only the defect quantity — the bundle quantity comes from the imported cutpart table, and the system marks the first check and rechecks automatically. The QC home shows today\'s and this month\'s factory and per-group pass rates and how many bundles are not registered yet; Records lists registrations. Importing the cutpart table, QC settings (group names and which group each QC belongs to), monthly export and correcting/deleting records are for the boss, Clerk A and admins only. The factory overview TV quality module now shows the real pass rate. Please refresh once and check the version is 2026.12.28.15.',
        zh: '质检登记上线（2026.12.28.15）：工作台首页新增「质检」。扫飞票二维码（或按裁片ID、款式ID、款号、扎号、裁片代码搜索），选择组别（默认一组到八组；选 QC 可以自动带出所属组），只填不合格数——每扎件数来自导入的裁片表，初检和复检系统自动判断。质检首页显示今日和本月全厂、各组合格率和未登记扎数，「质检记录」可以查登记。导入裁片表、质检设置（组名和 QC 所属组）、月导出、修改/删除记录只限老板、文员A和管理员。工厂总览电视的质量模块现在显示真实合格率。请刷新一次，确认版本是 2026.12.28.15。',
      },
      {
        en: 'Attendance is live (2026.12.28.14): the Workbench home now has Attendance. Clerks use Register to enter today\'s late / leave / absent / early departures (leave may be entered in advance; normal attendance needs no person-by-person confirmation) and Records to view by date or month — past days are read-only for clerks, and submitted records are changed through Clerk A or the boss. Import Clock (Excel/CSV from the time clock), Monthly Export and Attendance Settings are for the boss, Clerk A and admins only. Default hours are 08:00-17:00 with 5 minutes grace and Sunday rest — management please confirm these in Attendance Settings. The factory overview TV now shows today\'s Present / Late / Leave / Absent (four numbers only, no names) and updates within about 30 seconds after a change is uploaded. Please refresh once and check the version is 2026.12.28.14.',
        zh: '考勤上线（2026.12.28.14）：工作台首页新增「考勤」。文员用「考勤登记」登记今日迟到、请假、旷工、早退（请假可以提前登记，正常上班不用逐个确认），用「考勤记录」按日期或月份查看，往日记录文员只能看、不能改，提交后的修改找文员A或老板。「导入考勤机」（考勤机导出的 Excel/CSV）、月统计导出和考勤设置只限老板、文员A和管理员。默认作息 08:00-17:00、宽限 5 分钟、周日休息，请管理层在考勤设置里确认。工厂总览电视现在显示今日在岗、迟到、请假、旷工四个数字（不显示姓名），改动上传后约 30 秒内更新。请刷新一次，确认版本是 2026.12.28.14。',
      },
      {
        en: 'Goods specs restored (2026.12.28.13): Warehouse Goods Catalog fabric add/edit again has composition, GSM (g/m²), width (cm), weave/fabric type, yarn count, density, warp, weft, shrinkage, lot requirement, supplier and remark, grouped in sections. Accessories have size/spec, material, unit (pcs/kg/g/m/box/pack/roll/custom), packaging, supplier and remark. Existing goods keep their old spec fields after saving. Key specs now show in the catalog list, goods lookup/detail, book codes, procurement item picker/add-goods form, and PDA stock-in/issue/return/domestic check. Please refresh once and check the version is 2026.12.28.13.',
        zh: '货品规格恢复（2026.12.28.13）：仓储货品资料布料新增/修改恢复成分、克重 g/m²、幅宽 cm、织法/布种、纱支、密度、经向、纬向、缩水率、缸号要求、供应商和备注，分组显示不挤在一起。辅料可填规格尺寸、材质、单位 pcs/kg/g/m/盒/包/卷/自定义、包装、供应商和备注。已有货品旧规格保存后不丢。关键规格会显示在货品列表、仓库查询/详情、册子码、采购选货/新增货品、巴枪入库领料退料和国内查货。请刷新一次，确认版本是 2026.12.28.13。',
      },
      {
        en: 'Final confirm buttons (2026.12.28.11): Stock In, Issue and Return now end with one clear summary page and a big Confirm Stock In / Confirm Issue / Confirm Return button. Nothing is saved to stock before you tap confirm. After confirming, the record is saved on this device and shows how many items are waiting to upload. Label printing happens after Confirm Stock In; reprinting never stocks in twice. Warehouse exception titles are now plain Chinese + English, with remaining quantity, this quantity and the scanned code shown for checking. Please refresh once and check the version is 2026.12.28.11.',
        zh: '最后确认按钮（2026.12.28.11）：入库、领料、退料最后都有汇总页和大按钮「确认入库 / 确认领料 / 确认退料」。没点确认前不写库存、不生成正式记录；点了确认才存到本机，并显示待上传几条。确认入库后才打印标签，重打不会重复入库。仓储异常标题改成人话中英文，并写清还剩多少、这次多少、扫的卷码/货号，方便核对。请刷新一次，确认版本是 2026.12.28.11。',
      },
      {
        en: 'Warehouse repeated-loading fix (2026.12.28.9): opening Warehouse on a computer no longer loops between sign-in redirects or stays on the loading screen when the network/API is slow. Sign-in exchange and API calls now time out instead of hanging, the warehouse home opens with local data while account refresh finishes in the background, and repeated redirect failures stop with a clear retry message. Do not clear browser data — pending uploads stay on the device. Please refresh once and check the version is 2026.12.28.9.',
        zh: '仓储反复加载修复（2026.12.28.9）：电脑打开仓储不再在登录跳转之间反复加载，网络或接口慢时也不会一直停在加载页。登录换码和接口请求加了超时，不再无限等待；仓储主页会先用本机数据显示，账号信息在后台刷新；登录跳转反复失败会停下来并给出重试提示。不要清浏览器数据，本机待上传数据还在。请刷新一次，确认版本是 2026.12.28.9。',
      },
      {
        en: 'TV big-screen control (2026.12.28.7): Workbench Settings now has TV Control for the factory overview TV. Only the boss, Clerk A and admins can use it: enter the 6-digit pairing code shown on the TV to pair and name it, then send refresh / restart / clear cache / check update / hide screen / show data, choose which modules show, set the announcement, thresholds and on/off schedule, or unpair. Commands queue while the TV is offline and run when it reconnects. TV data refreshes every 30 minutes; it still shows sample data until the real factory data is connected. Please refresh once and check the version is 2026.12.28.7.',
        zh: '电视大屏控制（2026.12.28.7）：工作台「设置」里新增电视大屏控制，管工厂总览电视。只有老板、文员A和管理员能用：输入电视上显示的 6 位配对码配对并起名，之后可以发刷新、重启、清缓存、检查更新、隐藏画面、显示数据，选显示哪些模块，设置公告、阈值和开关机时间，也可以解除配对。电视离线时命令会排队，联网后自动执行。电视数据每半小时刷新一次；真实工厂数据接通前，电视上仍是样例数据。请刷新一次，确认版本是 2026.12.28.7。',
      },
      {
        en: 'Full-system check & fixes (2026.12.28.6): the Pickup page no longer shows the duplicate “Pickup starts from the Workbench” card, the title is not cut off, and the AI star no longer covers buttons. Every site was checked page by page (phone 390/320, computer, dark/light): sync cards on top, buttons not cut off, long names wrap, dark-mode text readable. Fixed permission leaks (customer-only accounts can now upload; overdue balances only show factories you may view), warehouse actions now need the right personal card, disabled goods can be re-enabled, and the PDA home/printer layout matches the agreed design. Please refresh once and check the version is 2026.12.28.6. Your pending uploads on this device are untouched — upload them when ready.',
        zh: '全系统检查修复（2026.12.28.6）：提货页不再有重复的「提货在工作台进入」大卡，标题不被裁切，AI 星星不再挡按钮。每个站逐页检查过（手机 390/320、电脑、深色/浅色）：同步卡在最上面、按钮不截断、长名字自动换行、深色文字清楚。修了权限问题（只有客户管理权限的账号也能上传；尾款逾期只显示你有权限看的工厂），仓储动作必须扫对个人卡，停用的货品可以恢复，巴枪主页和打印机页按定版排版。请刷新一次，确认版本是 2026.12.28.6。你手机上没上传的数据没有动，准备好再点上传。',
      },
      {
        en: 'Goods name auto-translate (2026.12.28.5): in Warehouse > Goods Catalog > Add/Edit Goods, type the Chinese name and the English name fills in automatically after a short pause; type English and the Chinese name fills in. Anything you typed or edited yourself is never overwritten, and if translation fails you can still type it manually and save. The Workbench Pickup card now opens the Pickup screen directly (refresh stays on Pickup). Please refresh once and check the version is 2026.12.28.5.',
        zh: '货品名自动翻译（2026.12.28.5）：仓储 > 货品资料 > 新增/修改货品里，输入中文名停顿一下，英文名会自动填；输入英文名，中文名也会自动填。自己手动填过或改过的内容不会被覆盖；翻译失败也可以手动填、照常保存。工作台「提货」卡现在直接进入提货界面，刷新也停在提货。请刷新一次，确认版本是 2026.12.28.5。',
      },
      {
        en: 'Pickup moved to the Workbench (2026.12.28.4): the Workbench home now has a Pickup entry (camera scan the pickup code and each finished bag, then customer sign/photo; computer can type codes). Warehouse phone/computer home shows only Goods Catalog, Goods Lookup (search only), Stock Movements and Settings. Stock In, Issue, Count / Check, Today Records, Printer Settings, label reprint and lookup scanning show only inside the ZPTB PDA App. Labels now show long codes/names in full, book codes print from Goods Catalog with a photo box, and Warehouse Settings is a tidy menu. Please refresh once and check the version is 2026.12.28.4.',
        zh: '提货移到工作台（2026.12.28.4）：工作台首页新增「提货」入口（摄像头扫提货单码、逐袋扫成品袋、客户签字拍照；电脑可手动输码）。仓储手机/电脑主页只剩货品资料、仓库货物查询（只搜索）、出入库记录和设置。入库、领料、盘点查货、今日记录、打印机设置、标签补打和查询扫码只在巴枪 App 里显示。标签长货号/品名完整显示，册子码在货品资料里打印并带图片方框，仓储设置改成分类菜单。请刷新一次，确认版本是 2026.12.28.4。',
      },
      {
        en: 'Warehouse PDA fix (2026.12.28.3): personal-card scans upload correctly, the following clerk is required for issue/return, retryable upload failures stay on the PDA, count / substitution / non-order accessory flows were aligned, and finished-bag numbers are saved correctly so duplicate bag numbers on the same order are blocked. Please refresh Warehouse once and check the version is 2026.12.28.3.',
        zh: '仓储巴枪修复（2026.12.28.3）：个人卡扫码能正确上传，领料/退料必须填跟随文员，可重试的上传失败会保留在巴枪上，盘点、换布、非订单辅料已对齐，成品袋袋号能正确保存，同一订单重复袋号会被拦住。请在仓储里刷新一次，确认版本是 2026.12.28.3。',
      },
      {
        en: 'Warehouse has been rebuilt (2026.12.28.1). Fabric is now tracked roll by roll: every roll gets its own label with its metres and lot number, and is issued whole to an order; leftover fabric comes back by scanning the same roll label and entering the remaining metres. Accessories are counted by quantity with one shared bag label per item. Finished goods go into the warehouse bag by bag (sizes inside each bag), and the customer pickup sheet has a pickup code: scan each bag, then the customer signs. Issuing and returning fabric needs the cutting / factory head personal card plus the clerk following to check; clerks cannot issue fabric with their account alone. Domestic goods are checked line by line against the purchase order and can arrive and be stocked in batches. Please tap Refresh / Pull in Warehouse once, and do not use the old warehouse pages to change quantities any more.',
        zh: '仓储系统已重做（2026.12.28.1）。布料按每一卷管理：每卷有自己的标签，写明米数和缸号，整卷领给订单；裁完剩下的布扫原卷标签、填剩余米数退回。辅料按数量管理，同一种辅料共用一个袋子标签。成品按每一袋入库（写清每袋各码多少件），客户提货单上有提货码：逐袋扫码后客户签字。领布、退布必须扫裁床/工厂负责人的个人卡，文员跟着核对；文员账号自己不能领布。国内货对着采购单逐行查货，可以分批到、分批入库。请在仓储里点一次「刷新拉取」，不要再用旧仓储页面改数量。',
      },
      {
        en: 'On the PDA there is one device for the warehouse: scan your personal card once, then keep working on the same task (inbound, issue, return, pickup, count, domestic check) without scanning the card again; switch person or task in one tap. Work is saved on the device first and sent with Upload; if the server finds a conflict (for example the same roll was already issued) it will not overwrite — it records an exception for the approver to check. Personal cards are printed by Clerk A / boss / admin in card management; a reprint of a lost card needs a new card code from card management.',
        zh: '巴枪全仓只有一台：扫一次个人卡，就可以一直做同一件事（入库、领料、退料、提货、盘点、国内查货），不用反复扫卡；换人或换任务点一下就行。操作先存巴枪本机，点上传才传服务器；服务器发现冲突（比如同一卷已被领走）不会覆盖，会记一条异常给审批人核对。个人卡由文员A/老板/管理员在卡片管理里打印；卡丢了要在卡片管理里换新码重新打印。',
      },
      {
        en: 'Stock Query shows one summary row per fabric/accessory; tap a fabric to see every roll still in the warehouse with its code, metres and lot (issued rolls are not listed). Records & Approvals shows movements, count differences, bag voids and conflicts for approvers to handle; nobody can approve their own request. If a page still looks old, tap Refresh / Pull once in Warehouse and check the version in Settings.',
        zh: '仓库货物查询每种布料/辅料只显示一条汇总，点开布料能看到还在仓库的每一卷（卷号、米数、缸号；已领走的不显示）。记录/审批里有出入库记录、盘点差异、成品袋作废和冲突异常，给审批人处理；自己提交的不能自己批。如果页面还是旧的，在仓储点一次「刷新拉取」，并在设置里看版本号。',
      },
    ],
  },
  learn: {
    version: 'learn-2026.12.28.3',
    title_en: "What's New",
    title_zh: '新功能更新',
    items: [
      {
        en: 'Warehouse PDA fix (2026.12.28.3): scan the personal card, fill in the following clerk for issue/return, then tap Upload. Retryable failures stay on the PDA, and duplicate finished-bag numbers are blocked. The Warehouse course and certificates are unchanged.',
        zh: '仓储巴枪修复（2026.12.28.3）：先扫个人卡，领料/退料填跟随文员，再点一键上传；可重试的失败会保留在巴枪上，成品袋重复袋号会被拦住。仓储课程和证书不变。',
      },
      {
        en: 'The Warehouse course has been remade for the new warehouse system (2026.12.28.1): fabric roll by roll with its own label, one PDA with personal cards, label first then confirm, issuing whole rolls to an order, returning leftover fabric, pickup with signature, domestic check and counting, and offline upload. The quiz questions are updated too. If you already finished the Warehouse course, your certificate stays valid — you do not need to take it again unless your admin assigns it.',
        zh: '仓储课程已按新版仓储系统（2026.12.28.1）重做：布卷逐卷贴自己的标签、一台巴枪扫个人卡、先贴标再确认、整卷领给订单、退余布、提货签字、国内查货与盘点、离线上传。考试题也已更新。已经学完仓储课的，证书继续有效，不用重学，除非管理员重新派课。',
      },
    ],
  },
};
function announcementSite(value) {
  return value === 'hub' || value === 'learn' ? value : null;
}
async function handleGetAnnouncement(req, env, user) {
  const site = announcementSite(new URL(req.url).searchParams.get('site'));
  if (!site) throw new HttpError(400, 'invalid_site');
  const ann = ANNOUNCEMENTS[site];
  await ensureAuxTables(env.DB);
  const row = await env.DB.prepare(
    'SELECT version FROM announcement_seen WHERE user_id = ? AND site = ? AND version = ?',
  ).bind(user.id, site, ann.version).first();
  return json({ ok: true, user_id: user.id, announcement: row ? null : { site, ...ann } }, 200, req);
}
async function handleAckAnnouncement(req, env, user) {
  const body = await readJson(req);
  const site = announcementSite(body.site);
  if (!site) throw new HttpError(400, 'invalid_site');
  const version = String(body.version || '').trim();
  if (!version || version.length > 64) throw new HttpError(400, 'invalid_version');
  await ensureAuxTables(env.DB);
  await env.DB.prepare(
    `INSERT INTO announcement_seen (user_id, site, version, seen_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(user_id, site, version) DO NOTHING`,
  ).bind(user.id, site, version, Date.now()).run();
  return json({ ok: true, site, version }, 200, req);
}

// Send a test push to the caller's own devices so they can confirm
// the phone actually receives it after enabling notifications.
async function handlePushTest(req, env, user) {
  const body = await readJson(req).catch(() => ({}));
  const site = body && body.site === 'learn' ? 'learn' : 'hub';
  const sent = await pushToUser(env.DB, user.id, {
    title: site === 'learn' ? 'ZPTB 学习 Learning' : 'ZPTB',
    body: '推送通知测试成功 Test notification — you will receive ZPTB alerts here.',
    url: pushUrlForLink(site === 'learn' ? 'learn' : null),
    tag: 'zptb-test',
  }, site);
  return json({ ok: true, sent }, 200, req);
}

// ---------- notifications (v3) ----------

// Table display names used in notification bodies.
const TABLE_DISPLAY_NAMES = {
  warehouse_sessions: '仓库盘点',
  warehouse_checks: '仓库盘点',
  suit_orders: '西装定制',
  purchase_orders: '采购单',
  bulk_orders: '大货订单',
  customers: '客户',
};

// Hub front-end anchor for a business table (used as the notification
// link so the bell can jump to the right page).
function tableLink(table) {
  if (table === 'suit_orders') return 'suit';
  if (table === 'purchase_orders') return 'procurement';
  if (table === 'bulk_orders' || table === 'customers') return 'bulk';
  return 'warehouse';
}

// Which system a notification belongs to: learning types/links go
// to the learning site, everything else to the workbench system.
function notificationSite(type, link) {
  return type === 'learn_deadline' || link === 'learn' ? 'learn' : 'hub';
}
// SQL fragment matching one system's notifications (bell scoping).
function notificationSiteSql(site) {
  return site === 'learn'
    ? "(type = 'learn_deadline' OR link = 'learn')"
    : "NOT (type = 'learn_deadline' OR link = 'learn')";
}

// Best-effort: never throws, so a notification failure can never fail
// the request it announces. Same pattern as logAudit.
async function notifyUser(db, { userId, type, title, body, link, tableName = null }) {
  let inserted = false;
  try {
    await ensureAuxTables(db);
    await db
      .prepare(
        'INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at, table_name) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)',
      )
      .bind(crypto.randomUUID(), userId, type, title, body, link ?? null, Date.now(), tableName)
      .run();
    inserted = true;
  } catch {
    try {
      await db
        .prepare(
          'INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)',
        )
        .bind(crypto.randomUUID(), userId, type, title, body, link ?? null, Date.now())
        .run();
      inserted = true;
    } catch {
      return false; // callers that dedupe (low stock) need to know
    }
  }
  if (inserted) {
    // v24: respect per-account category preferences (bell stays).
    const prefs = await getNotificationPrefs(db, userId);
    if (prefs[notificationCategory(type)] === false) return true;
    // v23: also pop it on the user's subscribed phones. Best-effort
    // (pushToUser never throws) and after the bell row exists, so a
    // push problem can never lose the notification itself.
    // Separate systems: learning notifications only push to
    // learning-site subscriptions, everything else only to
    // workbench subscriptions.
    const site = notificationSite(type, link);
    await pushToUser(db, userId, {
      title: site === 'learn' ? 'ZPTB 学习 Learning' : 'ZPTB',
      body: body ? `${title}\n${body}` : title,
      url: pushUrlForLink(link),
      tag: `zptb-${type || 'notice'}`,
    }, site);
  }
  return true;
}

// Notify every enabled admin (used for delete requests). Returns the
// ids notified so a caller that also notifies another approver group
// (bulk-order delete requests) can dedupe people in both groups.
async function notifyAdmins(db, { type, title, body, link, tableName = null }) {
  const notified = [];
  try {
    const res = await db
      .prepare("SELECT id FROM users WHERE role = 'admin' AND disabled = 0")
      .all();
    for (const r of res.results || []) {
      await notifyUser(db, { userId: r.id, type, title, body, link, tableName });
      notified.push(r.id);
    }
  } catch {
    // swallow: notifications must never break the request
  }
  return notified;
}

// Read a purchase order's display fields tolerantly: the procurement
// site stores shipDate/transport/eta/container/rows, but older or
// imported rows may use aliases (shipMethod, containerNo, items...).
function poSummary(data) {
  let obj = null;
  if (typeof data === 'string') {
    try {
      obj = JSON.parse(data);
    } catch {
      obj = null;
    }
  } else if (data && typeof data === 'object') {
    obj = data;
  }
  if (!obj) return { parts: [], visibleTo: null };
  const shipDate = obj.shipDate || obj.shippingDate || obj.date || '';
  const transportRaw = obj.transport || obj.shipMethod || 'sea';
  const transport = transportRaw === 'air' ? 'air' : 'sea';
  const eta = obj.eta || obj.ETA || '';
  const container = transport === 'sea' ? obj.container || obj.containerNo || '' : '';
  const rows = Array.isArray(obj.rows) ? obj.rows : Array.isArray(obj.items) ? obj.items : [];
  const parts = [];
  if (shipDate) parts.push(`采购日期：${shipDate}`);
  parts.push(`运输方式：${transport === 'sea' ? '海运' : '空运'}`);
  if (eta) parts.push(`预计到达时间：${eta}`);
  parts.push(`共 ${rows.length} 项`);
  if (container) parts.push(`柜号：${container}`);
  const visibleTo = validVisibleTo(obj);
  return { parts, visibleTo };
}

// Notify the people who can see a newly pushed purchase order.
// visible_to ["*"] means every enabled user; a list of user ids means
// only those people. The uploader is never notified. Only enabled
// accounts receive notifications, and only ones that may actually
// pull purchase orders (procurement.view — the same gate handlePull
// applies to the purchase_orders table): a PDA-only account or a
// clerk without procurement access must not get the PO summary in
// their bell just because visible_to says "*".
async function notifyNewPurchaseOrder(db, uploader, change) {
  const { parts, visibleTo } = poSummary(change.data);
  const body = parts.join('，');
  try {
    if (!visibleTo || visibleTo.length === 0) return; // admin-only / nobody: notify nobody
    let rows;
    if (visibleTo.includes('*')) {
      const res = await db.prepare('SELECT id, username, role, duty, permissions FROM users WHERE disabled = 0').all();
      rows = res.results || [];
    } else {
      const placeholders = visibleTo.map(() => '?').join(',');
      const res = await db
        .prepare(`SELECT id, username, role, duty, permissions FROM users WHERE disabled = 0 AND id IN (${placeholders})`)
        .bind(...visibleTo)
        .all();
      rows = res.results || [];
    }
    const recipients = rows
      .filter((r) => hasPerm(parsePermissions(r.permissions, r.role, r.duty || '', r.username || ''), 'procurement', 'view'))
      .map((r) => r.id);
    for (const userId of recipients) {
      if (userId === uploader.id) continue;
      await notifyUser(db, {
        userId,
        type: 'po_new',
        title: '收到一张新的采购单',
        body,
        link: 'warehouse-check-domestic',
        tableName: 'purchase_orders',
      });
    }
  } catch {
    // swallow: notifications must never break the push
  }
}

// ---------- low-stock notifications (v4) ----------

// A threshold is a non-negative integer up to LOW_STOCK_MAX_THRESHOLD.
// Accepts a JSON number or a digit string (the warehouse/procurement
// sites send form values as strings); anything else is invalid.
function parseThresholdValue(v) {
  if (typeof v === 'number') {
    if (!Number.isInteger(v) || v < 0 || v > LOW_STOCK_MAX_THRESHOLD) return null;
    return v;
  }
  if (typeof v === 'string') {
    const s = v.trim();
    if (!/^\d+$/.test(s)) return null;
    const n = Number(s);
    if (!Number.isSafeInteger(n) || n > LOW_STOCK_MAX_THRESHOLD) return null;
    return n;
  }
  return null;
}

// Effective low-stock settings: the stored values when the admin has
// set them, otherwise the defaults. Recipients default to every
// enabled user with duty 老板 or 采购, resolved at read time so a
// newly created boss/procurement account is picked up automatically.
async function getLowStockSettings(db) {
  const res = await db
    .prepare('SELECT key, value FROM settings WHERE key IN (?, ?)')
    .bind('low_stock_threshold', 'low_stock_recipients')
    .all();
  const byKey = {};
  for (const r of res.results || []) byKey[r.key] = r.value;
  let threshold = DEFAULT_LOW_STOCK_THRESHOLD;
  if (byKey.low_stock_threshold !== undefined) {
    const t = parseThresholdValue(byKey.low_stock_threshold);
    if (t !== null) threshold = t;
  }
  let recipients = null;
  let recipientsIsDefault = false;
  if (byKey.low_stock_recipients !== undefined) {
    try {
      const parsed = JSON.parse(byKey.low_stock_recipients);
      if (Array.isArray(parsed)) {
        recipients = parsed.filter((id) => typeof id === 'string' && id);
      }
    } catch {
      // fall through to the duty default
    }
  }
  if (recipients === null) {
    recipientsIsDefault = true;
    const dRes = await db
      .prepare(
        'SELECT id FROM users WHERE disabled = 0 AND duty IN (?, ?) ORDER BY username ASC',
      )
      .bind(...LOW_STOCK_RECIPIENT_DUTIES)
      .all();
    recipients = (dRes.results || []).map((r) => r.id);
  }
  return { threshold, recipients, recipientsIsDefault };
}

// Current quantity per warehouse code, replayed oldest -> newest
// with the warehouse site's cumulative rule: a count sheet (any
// source other than stockin/stockout) SETS the baseline, a stock-in
// ADDS, a stock-out SUBTRACTS. Rows inside one session are summed
// first. Ordering uses the record's real time (data.at, else
// data.date+data.time, else the server updated_at), not merely the
// count date — same-day in/out records must replay in true order.
function sessionEventTime(data, updatedAt) {
  if (data && Number.isFinite(data.at) && data.at > 0) return data.at;
  if (data && typeof data.date === 'string' && data.date) {
    const time = typeof data.time === 'string' && /^\d{1,2}:\d{2}/.test(data.time) ? data.time : '00:00';
    const parsed = Date.parse(`${data.date}T${time}:00`);
    if (Number.isFinite(parsed)) return parsed;
  }
  return updatedAt || 0;
}
async function collectLatestStock(db) {
  const res = await db
    .prepare('SELECT data, updated_at FROM warehouse_sessions WHERE deleted = 0')
    .all();
  const rows = [];
  for (const r of res.results || []) {
    const data = parseDataObject(r.data);
    if (data && Array.isArray(data.items)) {
      rows.push({ data, at: sessionEventTime(data, r.updated_at), updated_at: r.updated_at });
    }
  }
  rows.sort((a, b) => a.at - b.at || a.updated_at - b.updated_at);
  const stock = new Map();
  for (const { data } of rows) {
    const perCode = new Map();
    for (const item of data.items) {
      if (!item || typeof item !== 'object') continue;
      const code = normalizeWarehouseCode(item.code);
      if (!code) continue;
      const qty = item.value === '' || item.value == null ? NaN : Number(item.value);
      if (!Number.isFinite(qty)) continue;
      const prev = perCode.get(code);
      perCode.set(code, {
        qty: (prev ? prev.qty : 0) + qty,
        unit: typeof item.unit === 'string' && item.unit ? item.unit : (prev?.unit || ''),
        name: typeof item.name === 'string' && item.name ? item.name : (prev?.name || ''),
      });
    }
    for (const [code, info] of perCode) {
      const prev = stock.get(code);
      let qty;
      if (data.source === 'stockin') qty = (prev ? prev.qty : 0) + info.qty;
      else if (data.source === 'stockout') qty = (prev ? prev.qty : 0) - info.qty;
      else qty = info.qty;
      stock.set(code, {
        qty: Math.round(qty * 1000) / 1000,
        unit: info.unit || prev?.unit || '',
        name: info.name || prev?.name || '',
      });
    }
  }
  return stock;
}

// Per-item low-stock thresholds, newest value wins per code. Sources,
// in the order they are scanned (candidates carry their row's server
// time, so the newest set value wins regardless of source):
//   - warehouse_sessions items: item.code + item.low_stock_threshold
//     (set when stocking goods in — the warehouse site copies the
//     value onto the stocked item);
//   - warehouse_checks rows: row.newCode || row.code +
//     row.low_stock_threshold (inbound / stock-check records);
//   - purchase_orders rows: row.code + row.low_stock_threshold
//     (set when writing the purchase order; only applies when the row
//     carries the warehouse code — otherwise the warehouse site copies
//     the value onto the stocked item at stock-in time).
async function collectItemThresholds(db) {
  const candidates = [];
  const scan = (rows, getItems, getCode) => {
    for (const r of rows) {
      let data = null;
      try {
        data = typeof r.data === 'string' ? JSON.parse(r.data) : r.data;
      } catch {
        // ignore rows with unparseable data
      }
      const items = getItems(data);
      if (!Array.isArray(items)) continue;
      for (const item of items) {
        if (!item || typeof item !== 'object') continue;
        const code = getCode(item);
        const t = parseThresholdValue(item.low_stock_threshold);
        if (typeof code === 'string' && code.trim() && t !== null) {
          candidates.push({ code: normalizeWarehouseCode(code), threshold: t, at: r.updated_at });
        }
      }
    }
  };
  const sRes = await db
    .prepare('SELECT data, updated_at FROM warehouse_sessions WHERE deleted = 0 ORDER BY updated_at ASC')
    .all();
  scan(sRes.results || [], (d) => (d ? d.items : null), (it) => it.code);
  const cRes = await db
    .prepare('SELECT data, updated_at FROM warehouse_checks WHERE deleted = 0 ORDER BY updated_at ASC')
    .all();
  scan(cRes.results || [], (d) => (d ? d.rows : null), (it) => it.newCode || it.code);
  const pRes = await db
    .prepare('SELECT data, updated_at FROM purchase_orders WHERE deleted = 0 ORDER BY updated_at ASC')
    .all();
  scan(pRes.results || [], (d) => (d ? d.rows : null), (it) => it.code);
  candidates.sort((a, b) => a.at - b.at);
  const thresholds = new Map();
  for (const c of candidates) thresholds.set(c.code, c.threshold);
  return thresholds;
}

// Recompute low stock for every code and notify once per low episode.
// Runs after a warehouse/purchase-order push and after the admin
// changes the settings. Best-effort: never throws, so an evaluation
// failure can never fail the request that triggered it.
async function evaluateLowStock(db, { excludeUserId = null } = {}) {
  // v41: low stock is computed from warehouse v2 items/rolls/
  // accessory movements. Best-effort: never throws, so an
  // evaluation failure can never fail the request that triggered it.
  try {
    await evaluateLowStockV2(db);
  } catch {
    // swallow: low-stock evaluation must never break the request
  }
}

// Parse a push row's data (string JSON or already an object) and return
// its top-level `kind` field, if any. Used to spot warehouse inbound
// stock-in records, which the warehouse site saves with kind 'domestic'.
function dataKind(data) {
  try {
    const obj = typeof data === 'string' ? JSON.parse(data) : data;
    return obj && typeof obj === 'object' ? obj.kind : undefined;
  } catch {
    return undefined;
  }
}

// Session source for warehouse_sessions rows (e.g. 'stockin',
// 'stockout', or undefined for plain count sheets). Same tolerant
// parsing as dataKind: a string data value is JSON-parsed first.
function dataSource(data) {
  try {
    const obj = typeof data === 'string' ? JSON.parse(data) : data;
    return obj && typeof obj === 'object' ? obj.source : undefined;
  } catch {
    return undefined;
  }
}

// Walk a stored data value and collect every string that looks like an
// R2 photo key (starts with 'photos/', no '..'), for best-effort
// cleanup on clear.
function collectPhotoKeys(data, out) {
  let obj = null;
  if (typeof data === 'string') {
    try {
      obj = JSON.parse(data);
    } catch {
      return;
    }
  } else {
    obj = data;
  }
  const walk = (v) => {
    if (typeof v === 'string') {
      if ((v.startsWith('photos/') || v.startsWith('files/')) && !v.includes('..')) out.add(v);
    } else if (Array.isArray(v)) {
      for (const item of v) walk(item);
    } else if (v && typeof v === 'object') {
      for (const k of Object.keys(v)) walk(v[k]);
    }
  };
  walk(obj);
}

// Full JSON export used by GET /api/admin/backup and by the scheduled
// weekly backup. Users rows exclude password_hash and salt.
// A table that exists but cannot be read FAILS the backup: silently
// substituting an empty array would produce a "successful" backup
// that has lost data. Tables from later migrations that do not exist
// yet are recorded as missing in the manifest instead.
const BACKUP_TABLES = [
  ['users', 'SELECT id, username, role, duty, permissions, disabled, created_at FROM users', true],
  ['warehouse_sessions', 'SELECT id, data, updated_at, deleted, updated_by FROM warehouse_sessions', true],
  ['warehouse_checks', 'SELECT id, data, updated_at, deleted, updated_by FROM warehouse_checks', true],
  ['suit_orders', 'SELECT id, data, updated_at, deleted, updated_by FROM suit_orders', true],
  ['purchase_orders', 'SELECT id, data, updated_at, deleted, updated_by FROM purchase_orders', true],
  ['delete_requests', 'SELECT * FROM delete_requests', true],
  ['audit_log', 'SELECT * FROM audit_log', true],
  ['edit_requests', 'SELECT * FROM edit_requests', false],
  // vapid_keys holds the Web Push private key: never export it.
  // vapid_keys + the attendance API-key hash never leave the server.
  ['settings', "SELECT key, value, updated_at FROM settings WHERE key NOT IN ('vapid_keys', 'attendance_api_key')", false],
  ['low_stock_alerts', 'SELECT code, notified, threshold, quantity, updated_at FROM low_stock_alerts', false],
  ['po_stocked_in', 'SELECT po_id, stocked_in_at, stocked_in_by, session_id FROM po_stocked_in', false],
  ['codes', 'SELECT code, item_key, session_id, updated_at FROM codes', false],
  ['photo_objects', 'SELECT key, site, owner_id, content_type, size, created_at FROM photo_objects', false],
  ['bulk_orders', 'SELECT id, data, updated_at, deleted, updated_by FROM bulk_orders', false],
  ['customers', 'SELECT id, data, updated_at, deleted, updated_by FROM customers', false],
  ['order_status_requests', 'SELECT * FROM order_status_requests', false],
  ['bulk_edit_requests', 'SELECT * FROM bulk_edit_requests', false],
  ['file_objects', 'SELECT key, site, owner_id, name, content_type, size, created_at FROM file_objects', false],
  ['notifications', 'SELECT * FROM notifications', false],
  ['fsa_employees', 'SELECT * FROM fsa_employees', false],
  ['fsa_deductions', 'SELECT * FROM fsa_deductions', false],
  ['bulk_styles', 'SELECT * FROM bulk_styles', false],
  ['bulk_payment_delete_requests', 'SELECT * FROM bulk_payment_delete_requests', false],
  ['learn_assignments', 'SELECT * FROM learn_assignments', false],
  ['learn_progress', 'SELECT * FROM learn_progress', false],
  ['learn_quiz_sessions', 'SELECT * FROM learn_quiz_sessions', false],
  ['learn_quiz_attempts', 'SELECT * FROM learn_quiz_attempts', false],
  ['learn_certificates', 'SELECT * FROM learn_certificates', false],
  ['learn_deadline_alerts', 'SELECT * FROM learn_deadline_alerts', false],
  ['crm_customers', 'SELECT id, data, updated_at, deleted, updated_by FROM crm_customers', false],
  ['factory_products', 'SELECT id, factory, data, updated_at, deleted, updated_by FROM factory_products', false],
  ['factory_orders', 'SELECT id, factory, customer_id, data, updated_at, deleted, updated_by FROM factory_orders', false],
  ['crm_surveys', 'SELECT id, customer_id, order_source, order_id, factory, data, updated_at, deleted, updated_by FROM crm_surveys', false],
  ['factory_approval_requests', 'SELECT * FROM factory_approval_requests', false],
  // v41 warehouse v2. wh2_people holds card code HASHES only (the
  // raw code is never stored), so it is safe to export.
  ['wh2_items', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_items', false],
  ['wh2_rolls', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_rolls', false],
  ['wh2_bags', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_bags', false],
  ['wh2_movements', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_movements', false],
  ['wh2_people', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_people', false],
  ['wh2_grants', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_grants', false],
  ['wh2_purchase_checks', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_purchase_checks', false],
  ['wh2_pickups', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_pickups', false],
  ['wh2_counts', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_counts', false],
  ['wh2_approvals', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_approvals', false],
  ['wh2_exceptions', 'SELECT id, data, updated_at, deleted, updated_by FROM wh2_exceptions', false],
  ['wh2_operations', 'SELECT client_id, type, payload_hash, result, user_id, created_at FROM wh2_operations', false],
  // v44 attendance (config rides in settings; the API-key hash is
  // excluded above).
  ['attendance_punches', 'SELECT * FROM attendance_punches', false],
  ['attendance_records', 'SELECT * FROM attendance_records', false],
  ['attendance_imports', 'SELECT * FROM attendance_imports', false],
  ['attendance_audit', 'SELECT * FROM attendance_audit', false],
  // v45 QC bundles/records (group settings ride in settings).
  ['qc_bundles', 'SELECT * FROM qc_bundles', false],
  ['qc_records', 'SELECT * FROM qc_records', false],
  // v47 production processes (TV Completion; import basis flag
  // rides in settings).
  ['production_processes', 'SELECT * FROM production_processes', false],
  // v48 data import tables + import batch log.
  ['production_goods', 'SELECT * FROM production_goods', false],
  ['production_goods_sizes', 'SELECT * FROM production_goods_sizes', false],
  ['production_check_log', 'SELECT * FROM production_check_log', false],
  ['data_imports', 'SELECT * FROM data_imports', false],
];
const BACKUP_RETENTION_DAYS = 90;
async function buildExport(db) {
  const tables = {};
  const counts = {};
  const missingTables = [];
  for (const [name, sql, required] of BACKUP_TABLES) {
    if (!(await tableExists(db, name))) {
      if (required) throw new Error(`backup failed: required table ${name} is missing`);
      missingTables.push(name);
      continue;
    }
    const res = await db.prepare(sql).all(); // throws on read failure
    tables[name] = res.results || [];
    counts[name] = tables[name].length;
  }
  return {
    exported_at: Date.now(),
    tables,
    manifest: {
      counts,
      missing_tables: missingTables,
      retention_days: BACKUP_RETENTION_DAYS,
    },
  };
}

// ---------- v5: warehouse code registry + PO stock-in flags ----------

// The warehouse site mints item codes on the phone (FG-TS-001, ...),
// so two phones can mint the same code for different goods, or two
// different codes for the same goods. The v5 registry makes the
// server the authority: every code pushed in a warehouse session is
// checked here, conflicts are renamed on the server, and the push
// response tells the client which codes changed (renamed_codes).
// The registry keys goods by an item identity key that must partition
// goods exactly like the warehouse site's itemKey():
//   garments/accessories: subcategory + colour + size + name + ownership
//   fabric: subcategory + colour + composition + GSM + count + density
//     + warp + weft + width + name + ownership
// Two differences from the client's spelling, both deliberate:
//   - The client keys by subcategory display name (sub.zh) and
//     category code; the server has no category tables, so it keys by
//     the code prefix instead (FG-TS, FB-CO, ...). The prefix is a
//     1:1 function of (category, subcategory), so the partition is
//     identical. (Subcategory ids are per-device random ids, so they
//     cannot be used: two phones give the same subcategory different
//     ids.)
//   - The client branches on category kind (fabric vs the rest); the
//     server uses one unified key (the union of both field lists —
//     garment rows carry empty fabric fields and vice versa), so no
//     kind lookup is needed. The partition is identical for every row
//     the site's own forms can produce.
// NOTE: the on-disk copy of the warehouse site at
// ~/workspace/work/cangku-pandian/site/index.html (commit 142c714)
// is stale: its itemKey() has no density/warp/weft/width for fabric.
// The key below follows the repaired client (density/warp/weft/width
// included), per the v5 task spec. If the client ever changes its
// itemKey fields, this function must change in lockstep.
function nrmKey(s) {
  return (s === undefined || s === null ? '' : String(s)).trim().toLowerCase();
}
function itemKeyForServer(item) {
  const prefix = parseWarehouseCode(normalizeWarehouseCode(item.code)).prefix;
  return [
    prefix,
    nrmKey(item.color),
    nrmKey(item.size),
    nrmKey(item.composition),
    nrmKey(item.gsm),
    nrmKey(item.count),
    nrmKey(item.density),
    nrmKey(item.warp),
    nrmKey(item.weft),
    nrmKey(item.width),
    nrmKey(item.name),
    typeof item.ownership === 'string' ? item.ownership : '',
  ].join('|');
}

// Split a warehouse code into its series prefix and serial number:
// "FG-TS-001" -> { prefix: "FG-TS", serial: 1 }; "FB-001" ->
// { prefix: "FB", serial: 1 }. A code with no trailing "-<digits>"
// (should not happen — the site always mints "-001" style codes) is
// treated as a prefix of its own with serial 0, so the rename
// fallback still works.
function parseWarehouseCode(code) {
  const m = /^(.*)-(\d+)$/.exec(typeof code === 'string' ? code.trim() : '');
  if (!m) return { prefix: normalizeWarehouseCode(code), serial: 0 };
  return { prefix: m[1].trim().toUpperCase(), serial: parseInt(m[2], 10) };
}
function formatWarehouseCode(prefix, serial) {
  return prefix + '-' + String(serial).padStart(3, '0');
}

// Backfill the registry from sessions pushed before v5: the first
// reconcile on a migrated database seeds codes from every
// non-deleted warehouse session (oldest first, first code wins per
// code and per item key). Runs at most once — afterwards the registry
// is maintained by reconcile itself. A code already held by different
// goods in old data is seeded once (first wins); the other item is
// renamed on its next push, so old collisions heal themselves.
async function seedCodeRegistry(db) {
  const countRow = await db.prepare('SELECT COUNT(*) AS n FROM codes').first();
  if (countRow && countRow.n > 0) return;
  const res = await db
    .prepare(
      'SELECT id, data, updated_at FROM warehouse_sessions WHERE deleted = 0 ORDER BY updated_at ASC',
    )
    .all();
  const byCode = new Map();
  const stmts = [];
  for (const r of res.results || []) {
    let data = null;
    try {
      data = typeof r.data === 'string' ? JSON.parse(r.data) : r.data;
    } catch {
      continue;
    }
    if (!data || !Array.isArray(data.items)) continue;
    for (const item of data.items) {
      if (!item || typeof item !== 'object') continue;
      const code = normalizeWarehouseCode(item.code);
      if (!code) continue;
      const key = itemKeyForServer(item);
      if (byCode.has(code)) continue; // first wins per code
      byCode.set(code, key);
      stmts.push(db.prepare(
        'INSERT INTO codes (code, item_key, session_id, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(code) DO NOTHING',
      ).bind(code, key, r.id, r.updated_at));
    }
  }
  await runBatches(db, stmts);
}

// Check every coded item in the pushed warehouse sessions against
// the registry and rewrite codes where needed. Returns the renames
// [{old_code, new_code, item_key}] so the client can update its local
// copy and tell the user. Mutates the passed changes in place (their
// data objects) so the stored session JSON already contains the
// rewritten codes.
//   - code unknown + key unknown: register it, keep the code.
//   - code known with the same key: same goods, keep the code.
//   - code known with a different key: same code, different goods —
//     rename. If the same goods already hold another code, reuse it
//     (this also keeps re-pushes stable when the client never applied
//     an earlier rename, e.g. the push response was lost); otherwise
//     mint the next free serial in the same series.
//   A brand-new code is always registered as-is, even if the same
//   goods already hold a different code: reusing a known code for
//   known goods is the client's pre-push job (its findExistingCode);
//   the server only resolves same-code conflicts, never rewrites a
//   code that is not taken.
// The whole push never fails because of a code conflict: an item
// whose rename cannot be completed keeps its code and the push goes
// on. Registry errors (e.g. the v5 tables were never migrated) are
// thrown to the caller, which skips reconciliation and pushes as v4.
async function reconcileWarehouseCodes(db, changes, registryStmts = [], warnings = []) {
  const renamed = [];
  await seedCodeRegistry(db);
  const regRes = await db.prepare('SELECT code, item_key FROM codes').all();
  const byCode = new Map(); // code -> item_key
  const byKey = new Map(); // item_key -> code (first registered wins)
  for (const r of regRes.results || []) {
    const code = normalizeWarehouseCode(r.code);
    if (!byCode.has(code)) byCode.set(code, r.item_key);
    if (!byKey.has(r.item_key)) byKey.set(r.item_key, code);
  }
  // Serial numbers already used per prefix (registry + this push).
  const usedSerials = new Map(); // prefix -> Set(serial)
  const markUsed = (code) => {
    const { prefix, serial } = parseWarehouseCode(code);
    if (!prefix) return;
    if (!usedSerials.has(prefix)) usedSerials.set(prefix, new Set());
    usedSerials.get(prefix).add(serial);
  };
  for (const code of byCode.keys()) markUsed(code);
  const now = Date.now();
  // Registry inserts are queued into the caller's push batch (last
  // statements), so a failed push does not leave ghost codes behind.
  const register = (code, key, sessionId) => {
    code = normalizeWarehouseCode(code);
    markUsed(code);
    if (byCode.has(code)) return byCode.get(code) === key;
    registryStmts.push(db.prepare(
      'INSERT INTO codes (code, item_key, session_id, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(code) DO NOTHING',
    ).bind(code, key, sessionId, now));
    byCode.set(code, key);
    if (!byKey.has(key)) byKey.set(key, code);
    return true;
  };
  const nextFreeCode = (prefix) => {
    const used = usedSerials.get(prefix) || new Set();
    let serial = 1;
    while (used.has(serial)) serial++;
    return formatWarehouseCode(prefix, serial);
  };
  for (const c of changes) {
    if (c.table !== 'warehouse_sessions') continue;
    if (c.deleted === 1 || c.deleted === true) continue;
    let data = null;
    try {
      data = typeof c.data === 'string' ? JSON.parse(c.data) : c.data;
    } catch {
      continue;
    }
    if (!data || typeof data !== 'object' || !Array.isArray(data.items)) continue;
    let mutated = false;
    for (const item of data.items) {
      if (!item || typeof item !== 'object') continue;
      const rawCode = typeof item.code === 'string' ? item.code.trim() : '';
      const code = normalizeWarehouseCode(rawCode);
      if (!code) continue; // uncoded rows never enter the registry
      if (item.code !== code) { item.code = code; mutated = true; }
      const key = itemKeyForServer(item);
      const owner = byCode.get(code);
      if (owner === undefined) {
        // Brand-new code: register it as-is (the client-side dedup
        // is responsible for reusing a known code for known goods;
        // the server only resolves same-code conflicts, never
        // rewrites a code that is not taken).
        if (!register(code, key, c.id)) warnings.push(`code registry conflict for ${code}`);
      } else if (owner === key) {
        // Same goods, same code: keep.
      } else {
        // Same code, different goods: rename.
        const known = byKey.get(key);
        let newCode;
        if (known !== undefined) {
          newCode = known;
        } else {
          const { prefix } = parseWarehouseCode(code);
          newCode = nextFreeCode(prefix || code);
          let ok = register(newCode, key, c.id);
          let guard = 0;
          while (!ok && guard < 10) {
            newCode = nextFreeCode(prefix || code);
            ok = register(newCode, key, c.id);
            guard++;
          }
          if (!ok) { warnings.push(`could not register renamed code for ${code}`); continue; }
        }
        item.code = newCode;
        renamed.push({ old_code: rawCode, new_code: newCode, item_key: key });
        mutated = true;
      }
    }
    if (mutated && typeof c.data === 'string') c.data = JSON.stringify(data);
    // (When c.data was already an object, the mutation is in place.)
  }
  return renamed;
}

// ---------- v5: PO stock-in flags ----------

// Mark a purchase order as stocked in. Requires warehouse.inbound
// (the same permission as the warehouse inbound check itself). The
// first stock-in wins: a second attempt for the same po_id returns
// 409 already_stocked_in with the ORIGINAL date and checker, so the
// client can tell the user when and by whom it was already stocked.
// The PO is not required to exist in purchase_orders: an
// Excel-imported PO has no server row until the client pushes it, so
// the client must use the PO's server id (for Excel imports, generate
// a stable id and push the PO first). The insert is guarded against
// a concurrent duplicate: a lost race re-reads the row and returns
// the same 409 instead of a 500.
async function handlePoStockIn(req, env, user) {
  // v41: domestic stock-in now happens per PO line through
  // warehouse v2 inbound operations; the old one-click flag write
  // is rejected. The GET list stays as history.
  throw warehouseV2RequiredError();
  if (!hasPerm(user.permissions, 'warehouse', 'inbound')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse.inbound');
  }
  const body = await readJson(req);
  const poId = typeof body.po_id === 'string' ? body.po_id.trim() : '';
  if (!poId || poId.length > 128) throw new HttpError(400, 'invalid_request');
  const sessionId =
    typeof body.session_id === 'string' && body.session_id ? body.session_id : null;
  // A PO row that exists as a tombstone was deleted or cleared. A stale
  // phone must not be able to stock it in again and recreate warehouse
  // stock from it. (No row at all is still allowed: Excel-imported POs
  // may not have been pushed yet.)
  const poRow = await env.DB.prepare(
    'SELECT data, deleted FROM purchase_orders WHERE id = ?',
  )
    .bind(poId)
    .first();
  if (poRow && poRow.deleted === 1) throw new HttpError(404, 'row_not_found');
  if (!poRow && !poId.startsWith('xls-')) {
    // No pre-claiming arbitrary/future PO ids. Excel-imported POs use
    // a stable xls-<hash> id and may legitimately have no server row
    // yet, so that path stays available.
    throw new HttpError(404, 'row_not_found', 'purchase order not found');
  }
  if (poRow && !canSeePurchaseOrder(user, poRow.data)) {
    throw new HttpError(403, 'forbidden', 'purchase order is not visible to you');
  }
  const existing = await env.DB.prepare(
    'SELECT po_id, stocked_in_at, stocked_in_by FROM po_stocked_in WHERE po_id = ?',
  )
    .bind(poId)
    .first();
  if (existing) {
    await logAudit(env.DB, {
      userId: user.id,
      username: user.username,
      action: 'po_stock_in_duplicate',
      tableName: 'purchase_orders',
      rowId: poId,
      detail: `already stocked in by ${existing.stocked_in_by} at ${existing.stocked_in_at}`,
    });
    return json(
      {
        error: 'already_stocked_in',
        stocked_in_at: existing.stocked_in_at,
        stocked_in_by: existing.stocked_in_by,
      },
      409,
      req,
    );
  }
  const now = Date.now();
  try {
    await env.DB.prepare(
      'INSERT INTO po_stocked_in (po_id, stocked_in_at, stocked_in_by, session_id) VALUES (?, ?, ?, ?)',
    )
      .bind(poId, now, user.username, sessionId)
      .run();
  } catch {
    // Lost a race with a concurrent stock-in of the same PO: re-read
    // and answer with the same 409 instead of failing the request.
    const raced = await env.DB.prepare(
      'SELECT po_id, stocked_in_at, stocked_in_by FROM po_stocked_in WHERE po_id = ?',
    )
      .bind(poId)
      .first();
    if (raced) {
      return json(
        {
          error: 'already_stocked_in',
          stocked_in_at: raced.stocked_in_at,
          stocked_in_by: raced.stocked_in_by,
        },
        409,
        req,
      );
    }
    throw new HttpError(500, 'internal_error');
  }
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'po_stock_in',
    tableName: 'purchase_orders',
    rowId: poId,
    detail: sessionId || '',
  });
  return json({ ok: true, stocked_in_at: now, stocked_in_by: user.username }, 200, req);
}

// List every stocked-in purchase order, so a client can refresh its
// local flags after login or after another phone stocked something
// in. Any user who can view the warehouse may read it.
async function handleListPoStockedIn(req, env, user) {
  if (!hasPerm(user.permissions, 'warehouse', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse.view');
  }
  const res = await env.DB.prepare(
    'SELECT po_id, stocked_in_at, stocked_in_by FROM po_stocked_in ORDER BY stocked_in_at ASC',
  ).all();
  return json({ stocked_in: res.results || [] }, 200, req);
}

// ---------- handlers ----------

async function handleLogin(req, env) {
  const { username, password } = await readJson(req);
  if (typeof username !== 'string' || typeof password !== 'string') {
    throw new HttpError(400, 'invalid_request');
  }
  const name = username.trim();
  const rateKey = 'login:' + (await sha256Hex(clientIp(req) + '\n' + name.toLowerCase()));
  try {
    await checkRateLimit(env.DB, rateKey, LOGIN_MAX_FAILURES);
  } catch (e) {
    // Locked-out attempts are still attempts — record them too.
    await recordLoginLog(env.DB, req, { userId: null, username: name, success: false });
    throw e;
  }
  const row = await env.DB.prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE')
    .bind(name)
    .first();
  // Same generic error for unknown user, disabled user, wrong password:
  // never reveal which one failed.
  if (!row || row.disabled === 1 || !(await verifyPassword(password, row.salt, row.password_hash))) {
    await recordRateFailure(env.DB, rateKey, LOGIN_MAX_FAILURES);
    await recordLoginLog(env.DB, req, {
      userId: row ? row.id : null, username: name, success: false,
    });
    throw new HttpError(401, 'invalid_credentials');
  }
  await clearRateLimit(env.DB, rateKey);
  // Transparently upgrade a legacy 100k-iteration hash on login.
  if (passwordHashIterations(row.password_hash) < PBKDF2_ITERATIONS) {
    try {
      const upgraded = await hashPassword(password, row.salt);
      await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(upgraded, row.id).run();
      row.password_hash = upgraded;
    } catch { /* login must not fail because of the upgrade */ }
  }
  // Opportunistic expiry cleanup (also done by the scheduled job).
  try {
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(Date.now()),
      env.DB.prepare('DELETE FROM auth_codes WHERE expires_at <= ?').bind(Date.now()),
    ]);
  } catch { /* best effort */ }
  const { token } = await issueSession(env.DB, row.id);
  await recordLoginLog(env.DB, req, { userId: row.id, username: row.username, success: true });
  return json({ token, user: publicUser(row) }, 200, req);
}

async function handleLogout(req, env, user) {
  await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(user._tokenHash).run();
  return json({ ok: true }, 200, req);
}

async function handleMe(req, env, user) {
  const { _tokenHash, ...safe } = user;
  return json({ user: safe }, 200, req);
}

// Self-service password change (hub + learning site). The username
// never changes here — accounts keep their name for life; only the
// password rotates. Other sessions are revoked so a shared initial
// password stops working everywhere else, while the current session
// stays logged in.
async function handleChangePassword(req, env, user) {
  const body = await readJson(req);
  const current = body.current_password;
  const next = body.new_password;
  if (typeof current !== 'string' || typeof next !== 'string') {
    throw new HttpError(400, 'invalid_request');
  }
  if (next.length < MIN_PASSWORD_LENGTH) {
    throw new HttpError(400, 'password_too_short', `password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const rateKey = 'change-password:' + (await sha256Hex(clientIp(req) + '\n' + user.id));
  await checkRateLimit(env.DB, rateKey, LOGIN_MAX_FAILURES);
  const row = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(user.id).first();
  if (!row || row.disabled === 1 || !(await verifyPassword(current, row.salt, row.password_hash))) {
    await recordRateFailure(env.DB, rateKey, LOGIN_MAX_FAILURES);
    throw new HttpError(401, 'invalid_credentials', 'current password is incorrect');
  }
  await clearRateLimit(env.DB, rateKey);
  const salt = bytesToBase64(randomBytes(16));
  const passwordHash = await hashPassword(next, salt);
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET salt = ?, password_hash = ? WHERE id = ?')
      .bind(salt, passwordHash, user.id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?')
      .bind(user.id, user._tokenHash),
    env.DB.prepare('DELETE FROM auth_codes WHERE user_id = ?').bind(user.id),
  ]);
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'password_change',
    tableName: 'users', rowId: user.id, detail: user.username,
  });
  return json({ ok: true }, 200, req);
}

// Account picker list. Only users who actually need to pick people
// (procurement visibility, warehouse management, admins) may read it.
async function handleListUsers(req, env, user) {
  const allowed = user.role === 'admin' ||
    hasPerm(user.permissions, 'procurement', 'create') ||
    hasPerm(user.permissions, 'procurement', 'edit') ||
    hasPerm(user.permissions, 'warehouse', 'manage');
  if (!allowed) throw new HttpError(403, 'forbidden', 'account list requires procurement or management permission');
  const res = await env.DB.prepare(
    'SELECT id, username, duty, role FROM users WHERE disabled = 0 ORDER BY username ASC',
  ).all();
  return json(
    {
      users: (res.results || []).map((r) => ({
        id: r.id,
        username: r.username,
        duty: r.duty || '',
        role: r.role,
      })),
    },
    200,
    req,
  );
}

// v26 PDA 取货人花名册: Clerk A + Clerk B accounts only. The PDA
// account reads it to validate the scanned person code and cache it
// for offline scanning; warehouse managers/admins read it to print
// the roster sheet. Person codes are ZPTB-PERSON:<id>:<username>.
async function handlePdaClerks(req, env, user) {
  // No admin bypass: the warehouse.pda switch binds admins too
  // (warehouse.manage still reads the roster to print it).
  const allowed = hasPerm(user.permissions, 'warehouse', 'pda') ||
    hasPerm(user.permissions, 'warehouse', 'manage') ||
    wh2Perm(user, 'pdaDevice') || wh2Perm(user, 'catalogManage') ||
    wh2Perm(user, 'cardManage');
  if (!allowed) throw new HttpError(403, 'forbidden', 'missing permission warehouse.pda （巴枪专用）');
  /* Roster: clerks A+B, the bosses （老板 duty — Mr alee and Qiao),
     and Cody herself, so they can also stock in/out on the PDA. */
  const res = await env.DB.prepare(
    "SELECT id, username, duty FROM users WHERE disabled = 0 AND (duty IN ('文员A', '文员B', '老板') OR username = 'Cody') ORDER BY duty ASC, username ASC",
  ).all();
  return json(
    { clerks: (res.results || []).map((r) => ({ id: r.id, username: r.username, duty: r.duty || '' })) },
    200,
    req,
  );
}

// Hub mints a one-time code after login, then redirects to a site as
// ?code=... ; the site exchanges it for a real token.
async function handleMintCode(req, env, user) {
  const code = bytesToBase64Url(randomBytes(32));
  const codeHash = await sha256Hex(code);
  const expiresAt = Date.now() + CODE_TTL_MS;
  await env.DB.batch([
    env.DB.prepare('DELETE FROM auth_codes WHERE expires_at <= ?').bind(Date.now()),
    env.DB.prepare('INSERT INTO auth_codes (code_hash, user_id, expires_at) VALUES (?, ?, ?)').bind(codeHash, user.id, expiresAt),
  ]);
  return json({ code, expires_at: expiresAt }, 200, req);
}

async function handleExchange(req, env) {
  const { code } = await readJson(req);
  if (typeof code !== 'string' || !code) throw new HttpError(400, 'invalid_request');
  const rateKey = 'exchange:' + (await sha256Hex(clientIp(req)));
  await checkRateLimit(env.DB, rateKey, EXCHANGE_MAX_FAILURES);
  const codeHash = await sha256Hex(code);
  // Atomic one-time consumption: only the request whose DELETE
  // actually removes the row may exchange it.
  const row = await env.DB.prepare(
    'DELETE FROM auth_codes WHERE code_hash = ? RETURNING user_id, expires_at',
  ).bind(codeHash).first();
  if (!row) {
    await recordRateFailure(env.DB, rateKey, EXCHANGE_MAX_FAILURES);
    throw new HttpError(401, 'invalid_code');
  }
  if (row.expires_at <= Date.now()) throw new HttpError(401, 'code_expired');
  const userRow = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(row.user_id).first();
  if (!userRow || userRow.disabled === 1) throw new HttpError(401, 'unauthorized');
  await clearRateLimit(env.DB, rateKey);
  const { token } = await issueSession(env.DB, userRow.id);
  return json({ token, user: publicUser(userRow) }, 200, req);
}

function warehouseSessionType(data) {
  const source = dataSource(data);
  if (source === 'stockout') return 'stockout';
  if (source === 'stockin') return 'stockin';
  return 'count';
}
// v26 PDA scan movement validation: a warehouse.pda holder may push
// ONLY a well-formed scan record — one item, positive quantity, a
//取货人 (pdaPerson), and a row id derived from its client_id
// ('pda-<client_id>') so re-uploading the offline queue overwrites
// the same row instead of counting the movement twice.
function isPdaMovement(change) {
  const d = parseDataObject(change.data);
  if (!d || d.pda !== true) return false;
  if (d.source !== 'stockin' && d.source !== 'stockout') return false;
  if (typeof d.client_id !== 'string' || !/^[A-Za-z0-9_-]{8,100}$/.test(d.client_id)) return false;
  if (change.id !== 'pda-' + d.client_id) return false;
  if (!d.pdaPerson || typeof d.pdaPerson !== 'object' ||
      typeof d.pdaPerson.id !== 'string' || !d.pdaPerson.id ||
      typeof d.pdaPerson.name !== 'string' || !d.pdaPerson.name) return false;
  if (!Array.isArray(d.items) || d.items.length !== 1) return false;
  const it = d.items[0];
  if (!it || typeof it !== 'object' || !normalizeWarehouseCode(it.code)) return false;
  const qty = Number(it.value);
  return Number.isFinite(qty) && qty > 0;
}
// Returns a list of permission GROUPS; every group must be satisfied
// by at least one of its alternatives (normally a single permission,
// PDA scan records also accept warehouse.pda).
function requiredPushPerms(change, existing) {
  const exists = !!existing;
  if (change.table === 'warehouse_sessions') {
    const permFor = (type) => type === 'stockout'
      ? ['warehouse', 'outbound']
      : type === 'stockin'
        ? ['warehouse', 'inbound']
        : ['warehouse', exists ? 'edit' : 'add'];
    const groupFor = (type) => {
      // A PDA scan movement needs warehouse.pda itself — inbound /
      // outbound alone (or being admin) no longer substitutes, so
      // turning the PDA switch off really turns scanning off.
      if ((type === 'stockin' || type === 'stockout') && isPdaMovement(change)) {
        return [['warehouse', 'pda']];
      }
      return [permFor(type)];
    };
    const newType = warehouseSessionType(change.data);
    if (!exists) return [groupFor(newType)];
    const oldType = warehouseSessionType(existing.data);
    // Changing a record's type needs BOTH permissions, so relabelling
    // a stock-out as a count sheet (or vice versa) cannot bypass the
    // outbound/inbound gate.
    return oldType === newType ? [groupFor(newType)] : [groupFor(oldType), groupFor(newType)];
  }
  if (change.table === 'warehouse_checks') {
    const groupFor = (data) => {
      if (dataKind(data) === 'domestic') return [['warehouse', 'inbound']];
      // PDA accounts may run the warehouse stock check （查货）.
      return [['warehouse', 'check'], ['warehouse', 'pda']];
    };
    if (!exists) return [groupFor(change.data)];
    const a = groupFor(existing.data), b = groupFor(change.data);
    return a[0][1] === b[0][1] ? [b] : [a, b];
  }
  if (change.table === 'suit_orders') return [[exists ? ['suit', 'edit'] : ['suit', 'create']]];
  if (change.table === 'bulk_orders' || change.table === 'customers') {
    return [[exists ? ['bulk', 'edit'] : ['bulk', 'create']]];
  }
  return [[exists ? ['procurement', 'edit'] : ['procurement', 'create']]];
}

// Canonical JSON (sorted keys) for comparing order data.
function canonicalJson(v) {
  if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort()
      .filter((k) => v[k] !== undefined)
      .map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k])).join(',') + '}';
  }
  return JSON.stringify(v ?? null);
}
// True when new order data differs from old only in payments /
// deposit (and client-local bookkeeping fields).
function isPaymentOnlyChange(oldData, newData) {
  const a = parseDataObject(oldData);
  const b = parseDataObject(newData);
  if (!a || !b) return false;
  const strip = (o) => {
    const c = { ...o };
    delete c.payments; delete c.deposit; delete c.payments_hidden;
    delete c._dirty; delete c.updated_at;
    return c;
  };
  return canonicalJson(strip(a)) === canonicalJson(strip(b));
}
// Remove payment detail from an order object for a user without
// bulk.payment_view: payments[] and the deposit amount both reveal
// how much was paid. payments_hidden marks the strip so clients
// know the absence is a permission, not missing data; push merges
// the server values back (see handlePush).
function stripPaymentsForView(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  const c = { ...obj };
  delete c.payments;
  if ('deposit' in c) c.deposit = 0;
  c.payments_hidden = true;
  return c;
}

async function handlePush(req, env, user) {
  const body = await readJson(req);
  const changes = body.changes;
  if (!Array.isArray(changes)) throw new HttpError(400, 'invalid_request');
  if (changes.length > MAX_PUSH_CHANGES) {
    throw new HttpError(400, 'invalid_request', `too many changes (max ${MAX_PUSH_CHANGES})`);
  }
  // v41: old warehouse quantity writes are rejected wholesale
  // (including catalog-only rows and tombstones) so the old tables
  // can never become a second source of stock truth. Pull/history
  // of the old tables stays available.
  if (changes.some((c) => c && (c.table === 'warehouse_sessions' ||
      c.table === 'warehouse_checks'))) {
    throw warehouseV2RequiredError();
  }
  const now = Date.now();
  for (const c of changes) {
    if (!c || typeof c !== 'object' || typeof c.table !== 'string' || typeof c.id !== 'string' ||
        !c.id || c.id.length > MAX_ROW_ID_LENGTH) {
      throw new HttpError(400, 'invalid_request', 'invalid change id');
    }
    if (!TABLE_PERMS[c.table]) throw new HttpError(400, 'unknown_table');
    const serialized = typeof c.data === 'string' ? c.data : JSON.stringify(c.data ?? null);
    if (enc.encode(serialized).length > MAX_CHANGE_DATA_BYTES) {
      throw new HttpError(400, 'invalid_request', 'change data too large');
    }
    c._serialized = serialized;
  }
  // Existing rows, queried in chunks so a large push cannot blow the
  // D1 bound-parameter limit with one giant IN (...).
  const idsByTable = {};
  for (const c of changes) (idsByTable[c.table] ||= []).push(c.id);
  const existingByTable = {};
  for (const [table, ids] of Object.entries(idsByTable)) {
    const map = new Map();
    const unique = [...new Set(ids)];
    for (let i = 0; i < unique.length; i += 90) {
      const chunk = unique.slice(i, i + 90);
      const placeholders = chunk.map(() => '?').join(',');
      const res = await env.DB.prepare(
        `SELECT id, data, deleted, updated_at FROM ${table} WHERE id IN (${placeholders})`,
      ).bind(...chunk).all();
      for (const r of res.results || []) map.set(r.id, r);
    }
    existingByTable[table] = map;
  }
  const activeChanges = [];
  const skippedDeleted = [];
  const simulated = new Map(); // table:id -> row as this push leaves it
  // Clear guard: a record created on a device before an admin clear
  // of its module must not revive cleared data when finally uploaded
  // (it may never have reached the server, so no tombstone exists).
  const clearEpochs = await readClearEpochs(env.DB);
  const TABLE_CLEAR_SCOPE = {
    bulk_orders: 'bulk', customers: 'bulk', suit_orders: 'suit',
    warehouse_sessions: 'warehouse', warehouse_checks: 'warehouse',
    purchase_orders: 'procurement',
  };
  for (const c of changes) {
    const key = c.table + ':' + c.id;
    const existing = simulated.has(key) ? simulated.get(key) : existingByTable[c.table].get(c.id);
    const isDelete = c.deleted === 1 || c.deleted === true;
    if (existing && existing.deleted === 1 && !isDelete) {
      skippedDeleted.push({ table: c.table, id: c.id });
      continue;
    }
    if (!isDelete && !existing) {
      const epoch = clearEpochs[TABLE_CLEAR_SCOPE[c.table]] || 0;
      const dataObj = parseDataObject(c.data);
      const born = Number(dataObj?.created_at) || 0;
      if (epoch && born && born <= epoch) {
        skippedDeleted.push({ table: c.table, id: c.id });
        continue;
      }
    }
    // Optimistic lock: clients that send the updated_at they based
    // their edit on get a clear 409 instead of silently overwriting
    // someone else's newer version. Older clients that send no base
    // keep the historical last-writer-wins behaviour.
    const base = c.base_updated_at ?? c.expected_updated_at ?? c.if_updated_at;
    if (base !== undefined && base !== null) {
      const baseNum = Number(base);
      if (!Number.isFinite(baseNum) || baseNum < 0) throw new HttpError(400, 'invalid_request', 'invalid base_updated_at');
      c._baseUpdatedAt = baseNum;
      const current = existing ? existing.updated_at : 0;
      if (baseNum !== current) {
        const err = new HttpError(409, 'conflict', `row changed on server: ${c.table}:${c.id}`);
        err.extra = { table: c.table, id: c.id, server_updated_at: current };
        throw err;
      }
    }
    activeChanges.push(c);
    simulated.set(key, {
      id: c.id,
      data: c._serialized,
      deleted: isDelete ? 1 : 0,
      updated_at: now,
      _existedBeforePush: !!(existingByTable[c.table] && existingByTable[c.table].has(c.id)),
    });
  }
  // Permission + visibility check for ALL active changes before
  // anything is written.
  const seenForPerm = new Map();
  for (const c of activeChanges) {
    const key = c.table + ':' + c.id;
    const existing = seenForPerm.has(key) ? seenForPerm.get(key) : existingByTable[c.table].get(c.id);
    const isDelete = c.deleted === 1 || c.deleted === true;
    if (isDelete) {
      if (user.role !== 'admin') {
        throw new HttpError(403, 'forbidden', 'deletes must go through delete-requests');
      }
      requireAdminPerm(user, 'clear');
    } else {
      for (const group of requiredPushPerms(c, existing)) {
        const perm = group[0];
        if (!group.some(([s, k]) => hasPerm(user.permissions, s, k))) {
          // v19: a 收款 (payment_add) holder without bulk.edit (the
          // boss preset) may still push an existing order when the
          // ONLY change is payments/deposit — adding a payment must
          // not require full order-edit rights, and nothing else in
          // the order may change under this exception.
          if (perm[0] === 'bulk' && perm[1] === 'edit' && existing &&
              hasPerm(user.permissions, 'bulk', 'payment_add') &&
              isPaymentOnlyChange(existing.data, c.data)) {
            continue;
          }
          throw new HttpError(403, 'forbidden', `missing permission ${perm[0]}.${perm[1]}`);
        }
      }
      if (c.table === 'purchase_orders') {
        if (!validVisibleTo(c.data)) {
          throw new HttpError(400, 'invalid_request', 'purchase order visible_to must be an array of user ids');
        }
        // Visibility gates writes too, not just pull: a PO you cannot
        // see cannot be overwritten or have its audience changed.
        if (existing && !canSeePurchaseOrder(user, existing.data)) {
          throw new HttpError(403, 'forbidden', 'purchase order is not visible to you');
        }
      }
      if (c.table === 'bulk_orders') {
        // v19 payment permissions: 查看收款 (payment_view) gates
        // seeing paid/owing + payment records; 收款 (payment_add)
        // gates adding a payment (incl. the deposit first payment).
        const canViewPay = hasPerm(user.permissions, 'bulk', 'payment_view');
        const canAddPay = hasPerm(user.permissions, 'bulk', 'payment_add');
        const newObj0 = parseDataObject(c.data);
        if (!existing) {
          const pays = Array.isArray(newObj0?.payments) ? newObj0.payments : [];
          if ((pays.length > 0 || Number(newObj0?.deposit) > 0) && !canAddPay) {
            throw new HttpError(403, 'forbidden', 'adding a payment needs permission bulk.payment_add （收款）');
          }
          if (newObj0 && 'payments_hidden' in newObj0) {
            delete newObj0.payments_hidden;
            c.data = newObj0;
            c._serialized = JSON.stringify(newObj0);
          }
        } else if (newObj0) {
          const oldObj0 = parseDataObject(existing.data);
          if (!canViewPay && oldObj0) {
            // Client never received the payments (pull strips them):
            // merge the server's payments/deposit back so this push
            // cannot wipe them, whatever the client sent.
            if (Array.isArray(oldObj0.payments)) newObj0.payments = oldObj0.payments;
            else delete newObj0.payments;
            if ('deposit' in oldObj0) newObj0.deposit = oldObj0.deposit;
            delete newObj0.payments_hidden;
            c.data = newObj0;
            c._serialized = JSON.stringify(newObj0);
          } else {
            delete newObj0.payments_hidden;
            c.data = newObj0;
            c._serialized = JSON.stringify(newObj0);
            if (!canAddPay) {
              const oldIds = new Set((Array.isArray(oldObj0?.payments) ? oldObj0.payments : [])
                .filter((x) => x && x.id).map((x) => String(x.id)));
              const added = (Array.isArray(newObj0.payments) ? newObj0.payments : [])
                .some((x) => x && x.id && !oldIds.has(String(x.id)));
              if (added || Number(newObj0.deposit || 0) !== Number(oldObj0?.deposit || 0)) {
                throw new HttpError(403, 'forbidden', 'adding a payment needs permission bulk.payment_add （收款）');
              }
            }
          }
        }
      }
      if (c.table === 'bulk_orders' && existing) {
        // Status changes are approval-gated: a clerk without
        // bulk.approve cannot move an existing order to another
        // status by pushing edited data (or by dropping the status
        // field). They must use POST /api/bulk/:id/status, which
        // files an approval request. New orders (initial status
        // 'pending') are fine for any bulk.edit user, and approvers
        // may push status changes directly.
        const oldObj = parseDataObject(existing.data);
        const oldStatus = oldObj && ORDER_STATUSES.includes(oldObj.status) ? oldObj.status : 'pending';
        const newObj = parseDataObject(c.data);
        const newStatus = newObj ? newObj.status : undefined;
        if (newStatus !== oldStatus && !hasApprove(user, 'bulk_edit')) {
          throw new HttpError(403, 'forbidden', 'changing order status needs approval (missing permission approve.bulk_edit 订单修改审批); use the status request flow');
        }
        // Payment records (v18): an uploaded payment cannot be
        // removed or have its money fields changed by a clerk
        // without bulk.approve via a sync push — deletion goes
        // through POST /api/bulk/:id/payments/:paymentId/delete-request.
        // Adding new payments is fine for bulk.edit.
        if (!hasApprove(user, 'payment_delete')) {
          const oldPayments = Array.isArray(oldObj?.payments) ? oldObj.payments : [];
          const newPayments = Array.isArray(newObj?.payments) ? newObj.payments : [];
          const newById = new Map(newPayments.filter((x) => x && x.id).map((x) => [String(x.id), x]));
          for (const op of oldPayments) {
            if (!op || !op.id) continue;
            const np = newById.get(String(op.id));
            if (!np) {
              throw new HttpError(403, 'forbidden', 'deleting a payment needs approval (missing permission approve.payment_delete 付款删除审批); use the payment delete request flow');
            }
            for (const f of ['amount', 'currency', 'rate', 'converted']) {
              if (String(op[f] ?? '') !== String(np[f] ?? '')) {
                throw new HttpError(403, 'forbidden', 'changing a payment amount needs approval (missing permission approve.payment_delete 付款删除审批)');
              }
            }
          }
        }
      }
    }
    seenForPerm.set(key, { id: c.id, data: c._serialized, deleted: isDelete ? 1 : 0, updated_at: now });
  }
  // Code registry: renames are decided now, inserts ride in the same
  // batch(es) as the business rows. Failures surface as warnings.
  let renamedCodes = [];
  const registryStmts = [];
  const warnings = [];
  try {
    renamedCodes = await reconcileWarehouseCodes(env.DB, activeChanges, registryStmts, warnings);
    for (const c of activeChanges) {
      c._serialized = typeof c.data === 'string' ? c.data : JSON.stringify(c.data ?? null);
    }
  } catch (err) {
    registryStmts.length = 0;
    renamedCodes = [];
    warnings.push('code registry unavailable; codes were not reconciled');
  }
  const stmts = activeChanges.map((c) => {
    const deleted = c.deleted === 1 || c.deleted === true ? 1 : 0;
    if (c._baseUpdatedAt !== undefined && c._baseUpdatedAt > 0) {
      return env.DB.prepare(
        `INSERT INTO ${c.table} (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at,
           deleted = excluded.deleted, updated_by = excluded.updated_by
         WHERE ${c.table}.updated_at = ?`,
      ).bind(c.id, c._serialized, now, deleted, user.id, c._baseUpdatedAt);
    }
    return env.DB.prepare(
      `INSERT INTO ${c.table} (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at,
         deleted = excluded.deleted, updated_by = excluded.updated_by`,
    ).bind(c.id, c._serialized, now, deleted, user.id);
  });
  const results = await runBatches(env.DB, [...stmts, ...registryStmts]);
  for (let i = 0; i < activeChanges.length; i++) {
    const c = activeChanges[i];
    if (c._baseUpdatedAt > 0 && results[i] && results[i].meta && results[i].meta.changes === 0) {
      const err = new HttpError(409, 'conflict', `row changed on server: ${c.table}:${c.id}`);
      err.extra = { table: c.table, id: c.id };
      throw err;
    }
  }
  try {
    const auditStmts = activeChanges.map((c) =>
      env.DB.prepare(
        'INSERT INTO audit_log (id, user_id, username, action, table_name, row_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      ).bind(crypto.randomUUID(), user.id, user.username, 'push', c.table, c.id, c.table + ':' + c.id, Date.now()),
    );
    await runBatches(env.DB, auditStmts);
  } catch { /* push already succeeded */ }
  const seenPOIds = new Set();
  for (const c of activeChanges) {
    if (c.table !== 'purchase_orders' || c.deleted === 1 || c.deleted === true) continue;
    if (seenPOIds.has(c.id)) continue;
    seenPOIds.add(c.id);
    const existed = !!existingByTable.purchase_orders && existingByTable.purchase_orders.has(c.id);
    if (!existed) await notifyNewPurchaseOrder(env.DB, user, c);
  }
  if (activeChanges.some((c) =>
    c.table === 'warehouse_sessions' || c.table === 'warehouse_checks' || c.table === 'purchase_orders')) {
    await evaluateLowStock(env.DB, {});
  }
  for (const c of changes) { delete c._serialized; delete c._baseUpdatedAt; }
  return json(
    { ok: true, server_time: now, applied: activeChanges.length, skipped_deleted: skippedDeleted, renamed_codes: renamedCodes, warnings },
    200,
    req,
  );
}

// Admin clears stamp a per-scope epoch in settings. Pull returns the
// epochs so a phone can drop local-only records from before a clear
// even when those records never reached the server (and therefore
// have no tombstone row to pull). Missing settings table / keys just
// means no clear has been recorded yet.
async function readClearEpochs(db) {
  const epochs = {};
  try {
    const res = await db
      .prepare(
        "SELECT key, value FROM settings WHERE key LIKE 'clear_epoch_%'",
      )
      .all();
    for (const r of res.results || []) {
      const scope = String(r.key).replace('clear_epoch_', '');
      const value = Number.parseInt(r.value, 10);
      if (Number.isFinite(value) && value > 0) epochs[scope] = value;
    }
  } catch {
    // ignore: epochs are an aid to clients, never a reason to fail pull
  }
  return epochs;
}

async function handlePull(req, env, user) {
  const url = new URL(req.url);
  const since = Number.parseInt(url.searchParams.get('since') || '0', 10) || 0;
  let limit = Number.parseInt(url.searchParams.get('limit') || String(MAX_PULL_ROWS), 10);
  if (!Number.isFinite(limit)) limit = MAX_PULL_ROWS;
  limit = Math.min(MAX_PULL_ROWS, Math.max(1, limit));
  const rows = [];
  let hasMore = false;
  for (const table of Object.keys(TABLE_PERMS)) {
    const [section, key] = TABLE_PERMS[table].view;
    const alt = TABLE_PERMS[table].altView;
    if (!hasPerm(user.permissions, section, key) &&
        !(alt && hasPerm(user.permissions, alt[0], alt[1])) &&
        !(TABLE_PERMS[table].pdaView &&
          (hasPerm(user.permissions, 'warehouse', 'pda') ||
           wh2Perm(user, 'pdaDevice') || wh2Perm(user, 'query') ||
           wh2Perm(user, 'records')))) continue;
    // Fetch one extra row per table to detect truncation. >=, not >:
    // a tombstone stamped in the same millisecond as the client's
    // watermark must not be skipped forever.
    const res = await env.DB.prepare(
      `SELECT id, data, updated_at, deleted, updated_by FROM ${table} WHERE updated_at >= ? ORDER BY updated_at ASC, id ASC LIMIT ?`,
    ).bind(since, limit + 1).all();
    const fetched = res.results || [];
    if (fetched.length > limit) hasMore = true;
    for (const r of fetched.slice(0, limit)) {
      let data = r.data;
      try { data = JSON.parse(r.data); } catch { /* keep raw string */ }
      if (table === 'purchase_orders' && !canSeePurchaseOrder(user, data, r.deleted === 1)) continue;
      if (table === 'bulk_orders' && r.deleted !== 1 &&
          !hasPerm(user.permissions, 'bulk', 'payment_view') &&
          data && typeof data === 'object' && !Array.isArray(data)) {
        data = stripPaymentsForView(data);
      }
      rows.push({ table, id: r.id, data, updated_at: r.updated_at, deleted: r.deleted, updated_by: r.updated_by });
    }
  }
  rows.sort((a, b) => a.updated_at - b.updated_at || String(a.id).localeCompare(String(b.id)));
  let page = rows;
  if (rows.length > limit) { page = rows.slice(0, limit); hasMore = true; }
  // When truncated, server_time is the last delivered row's stamp so
  // the next pull (since=server_time, >=) resumes without losing the
  // remainder; boundary rows may repeat and clients merge by id.
  const serverTime = hasMore && page.length ? page[page.length - 1].updated_at : Date.now();
  return json(
    { rows: page, server_time: serverTime, has_more: hasMore, clear_epochs: await readClearEpochs(env.DB) },
    200,
    req,
  );
}

function sniffImageType(bytes) {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return 'image/jpeg';
  if (bytes.length >= 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return 'image/png';
  if (bytes.length >= 12 && String.fromCharCode(...bytes.slice(0, 4)) === 'RIFF' &&
      String.fromCharCode(...bytes.slice(8, 12)) === 'WEBP') return 'image/webp';
  if (bytes.length >= 6 && ['GIF87a', 'GIF89a'].includes(String.fromCharCode(...bytes.slice(0, 6)))) return 'image/gif';
  return null;
}
const IMAGE_EXT = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif' };

async function handlePhotoUpload(req, env, user) {
  const site = req.headers.get('X-Photo-Site');
  if (!site || !SITE_PHOTO_PERMS[site]) throw new HttpError(400, 'invalid_request', 'unknown photo site');
  const allowed = SITE_PHOTO_PERMS[site].some(([section, key]) => hasPerm(user.permissions, section, key));
  if (!allowed) throw new HttpError(403, 'forbidden', `missing photo upload permission for ${site}`);
  const photoId = req.headers.get('X-Photo-Id');
  if (!photoId || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(photoId)) {
    throw new HttpError(400, 'invalid_request', 'invalid photo id');
  }
  const declared = Number.parseInt(req.headers.get('Content-Length') || '', 10);
  if (Number.isFinite(declared) && declared > MAX_PHOTO_BYTES) {
    throw new HttpError(400, 'invalid_request', 'photo too large');
  }
  const body = await req.arrayBuffer();
  if (body.byteLength === 0 || body.byteLength > MAX_PHOTO_BYTES) {
    throw new HttpError(400, 'invalid_request', 'photo size out of range');
  }
  // Trust the bytes, not the client's Content-Type claim.
  const contentType = sniffImageType(new Uint8Array(body));
  if (!contentType) throw new HttpError(400, 'invalid_request', 'not a supported image');
  await ensureAuxTables(env.DB);
  const objectKey = `photos/${site}/${photoId}/${Date.now()}-${crypto.randomUUID()}.${IMAGE_EXT[contentType]}`;
  await env.PHOTOS.put(objectKey, body, { httpMetadata: { contentType } });
  try {
    await env.DB.prepare(
      'INSERT INTO photo_objects (key, site, owner_id, content_type, size, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    ).bind(objectKey, site, user.id, contentType, body.byteLength, Date.now()).run();
  } catch (err) {
    try { await env.PHOTOS.delete(objectKey); } catch { /* best effort */ }
    throw err;
  }
  return json({ key: objectKey, content_type: contentType }, 200, req);
}

async function handlePhotoDownload(req, env, user) {
  const url = new URL(req.url);
  const site = url.searchParams.get('site');
  if (!site || !SITE_VIEW_PERM[site]) throw new HttpError(400, 'invalid_request', 'unknown photo site');
  const [section, key] = SITE_VIEW_PERM[site];
  const photoViewOk = hasPerm(user.permissions, section, key) ||
    (site === 'warehouse' &&
      (wh2Perm(user, 'query') || wh2Perm(user, 'pdaDevice')));
  if (!photoViewOk) {
    throw new HttpError(403, 'forbidden', `missing permission ${section}.${key}`);
  }
  let objectKey;
  try {
    objectKey = decodeURIComponent(url.pathname.slice('/api/photos/'.length));
  } catch {
    throw new HttpError(400, 'invalid_request', 'invalid photo key');
  }
  if (!objectKey.startsWith('photos/') || objectKey.includes('..') || objectKey.length > 512) {
    throw new HttpError(400, 'invalid_request', 'invalid photo key');
  }
  await ensureAuxTables(env.DB);
  const meta = await env.DB.prepare('SELECT site, content_type FROM photo_objects WHERE key = ?').bind(objectKey).first();
  if (meta) {
    // Registered photos are bound to their site: knowing a warehouse
    // key does not let a suit-only viewer read it via site=suit.
    if (meta.site !== site && user.role !== 'admin') {
      throw new HttpError(403, 'forbidden', 'photo belongs to another site');
    }
  } else {
    // Legacy keys (photos/<id>/<ts>.jpg) have no registry row. New
    // keys embed the site segment and are checked against it even
    // without a row; legacy keys keep working for any site viewer.
    const seg = objectKey.split('/')[1];
    if (SITE_VIEW_PERM[seg] && seg !== site && user.role !== 'admin') {
      throw new HttpError(403, 'forbidden', 'photo belongs to another site');
    }
  }
  const obj = await env.PHOTOS.get(objectKey);
  if (!obj) throw new HttpError(404, 'not_found');
  const ext = objectKey.split('.').pop().toLowerCase();
  const byExt = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif' };
  const contentType = (meta && meta.content_type) || byExt[ext] || 'image/jpeg';
  return new Response(obj.body, {
    status: 200,
    headers: { 'Content-Type': contentType, ...corsHeaders(req) },
  });
}

// ---------- admin: users ----------

async function handleAdminCreateUser(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'users');
  const body = await readJson(req);
  if (body.permissions !== undefined) requireAdminPerm(user, 'permissions');
  validateLearnPermInput(body.permissions);
  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = body.password;
  const role = body.role === 'admin' ? 'admin' : 'staff';
  if (!username || username.length > 64) throw new HttpError(400, 'invalid_request', 'invalid username');
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    throw new HttpError(400, 'password_too_short', `password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const existing = await env.DB.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE')
    .bind(username)
    .first();
  if (existing) throw new HttpError(400, 'username_taken', 'username already exists (case-insensitive)');
  const duty = typeof body.duty === 'string' ? body.duty : '';
  if (duty.length > 64) throw new HttpError(400, 'invalid_request', 'invalid duty');
  const salt = bytesToBase64(randomBytes(16));
  const passwordHash = await hashPassword(password, salt);
  const id = crypto.randomUUID();
  // New accounts get least privilege: supplied permissions are stored
  // as a COMPLETE object with every omitted key explicitly false, so
  // a missing outbound (or anything else) never defaults to allowed.
  // A new admin with no permissions object keeps the historical
  // all-true admin defaults; a supplied object is honoured as-is.
  const permissions = body.permissions === undefined
    ? (role === 'admin' ? defaultPermissions('admin') : blankPermissions())
    : completePermissions(role, body.permissions);
  await env.DB.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  )
    .bind(id, username, passwordHash, salt, role, duty, JSON.stringify(permissions), Date.now())
    .run();
  const row = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'user_create',
    tableName: 'users', rowId: id, detail: username,
  });
  return json({ user: publicUser(row) }, 201, req);
}

async function handleAdminListUsers(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'users');
  const res = await env.DB.prepare(
    'SELECT id, username, role, duty, permissions, disabled, created_at FROM users ORDER BY created_at ASC',
  ).all();
  return json({ users: (res.results || []).map(publicUser) }, 200, req);
}

async function handleAdminPatchUser(req, env, user, targetId) {
  requireAdmin(user);
  requireAdminPerm(user, 'users');
  const body = await readJson(req);
  if (body.permissions !== undefined || body.role !== undefined) requireAdminPerm(user, 'permissions');
  validateLearnPermInput(body.permissions);
  const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
  if (!target) throw new HttpError(404, 'not_found');
  // Usernames never change (learning certificates and audit history
  // carry the name). Reject a rename attempt outright instead of
  // silently ignoring it, so callers do not believe it was saved.
  if (body.username !== undefined &&
      (typeof body.username !== 'string' || body.username.trim() !== target.username)) {
    throw new HttpError(400, 'username_immutable', 'username cannot be changed');
  }

  const sets = [];
  const params = [];
  let newRole = target.role;
  let disabling = false;
  let demoting = false;
  let revokeSessions = false;

  if (body.password !== undefined) {
    if (typeof body.password !== 'string' || body.password.length < MIN_PASSWORD_LENGTH) {
      throw new HttpError(400, 'password_too_short', `password must be at least ${MIN_PASSWORD_LENGTH} characters`);
    }
    const salt = bytesToBase64(randomBytes(16));
    sets.push('salt = ?', 'password_hash = ?');
    params.push(salt, await hashPassword(body.password, salt));
    revokeSessions = true; // old tokens die with the old password
  }
  if (body.role !== undefined) {
    if (body.role !== 'admin' && body.role !== 'staff') {
      throw new HttpError(400, 'invalid_request', 'invalid role');
    }
    newRole = body.role;
    if (target.role === 'admin' && body.role === 'staff') demoting = true;
    if (body.role !== target.role) revokeSessions = true;
    sets.push('role = ?');
    params.push(body.role);
  }
  if (body.disabled !== undefined) {
    const disabled = body.disabled === true || body.disabled === 1 ? 1 : 0;
    if (target.role === 'admin' && target.disabled === 0 && disabled === 1) disabling = true;
    if (disabled === 1) revokeSessions = true;
    sets.push('disabled = ?');
    params.push(disabled);
  }
  if (body.duty !== undefined) {
    if (typeof body.duty !== 'string' || body.duty.length > 64) {
      throw new HttpError(400, 'invalid_request', 'invalid duty');
    }
    sets.push('duty = ?');
    params.push(body.duty);
  }
  if (body.permissions !== undefined) {
    // Merge over the account's CURRENT permissions: keys the caller
    // did not send keep their current value (an old account's
    // default-allowed outbound is not silently switched off by an
    // unrelated edit), explicit booleans win.
    const perms = normalizePermissions(newRole, body.permissions, parsePermissions(target.permissions, target.role, typeof body.duty === 'string' ? body.duty : target.duty || '', target.username || ''));
    sets.push('permissions = ?');
    params.push(JSON.stringify(perms));
  } else if (body.role !== undefined && body.role !== target.role) {
    const perms = newRole === 'admin' ? defaultPermissions('admin') : blankPermissions();
    sets.push('permissions = ?');
    params.push(JSON.stringify(perms));
  }

  if (sets.length === 0) throw new HttpError(400, 'nothing_to_update');
  if ((demoting || disabling) && target.id === user.id) {
    throw new HttpError(400, 'cannot_change_self');
  }
  if (demoting || disabling) {
    if ((await countEnabledAdmins(env.DB)) <= 1) throw new HttpError(400, 'last_admin');
  }

  const stmts = [
    env.DB.prepare(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`).bind(...params, targetId),
  ];
  if (revokeSessions) {
    stmts.push(env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId));
    stmts.push(env.DB.prepare('DELETE FROM auth_codes WHERE user_id = ?').bind(targetId));
  }
  await env.DB.batch(stmts);
  const updated = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'user_patch',
    tableName: 'users', rowId: targetId, detail: target.username,
  });
  return json({ user: publicUser(updated) }, 200, req);
}

// ---------- edit requests (v6) ----------

// Which item fields a data-edit request may change. The warehouse
// code itself is never editable through this flow (the site shows it
// read-only); identity fields (colour/size/composition/...) may
// change, in which case approve refreshes the v5 code registry key
// so a later push does not mistake the edited goods for different
// goods sharing the code and rename it.
const EDITABLE_FIELDS = ['value', 'color', 'size', 'composition', 'remark'];
const EDIT_FIELD_ALIASES = { qty: 'value', quantity: 'value', remarks: 'remark' };

// Validate + normalise a client-supplied changes object. Returns the
// normalised object, or null when it is missing, empty, or carries an
// unknown field or a bad value. Quantity accepts a number or a numeric
// string and must be finite and >= 0; text fields are capped so a bad
// client cannot store junk.
function normalizeEditChanges(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const out = {};
  for (const [rawKey, rawVal] of Object.entries(input)) {
    const key = EDIT_FIELD_ALIASES[rawKey] || rawKey;
    if (!EDITABLE_FIELDS.includes(key)) return null;
    if (key === 'value') {
      const n =
        typeof rawVal === 'number'
          ? rawVal
          : typeof rawVal === 'string' && rawVal.trim() !== ''
            ? Number(rawVal)
            : NaN;
      if (!Number.isFinite(n) || n < 0) return null;
      out.value = n;
    } else {
      if (typeof rawVal !== 'string') return null;
      const max = key === 'remark' ? 500 : key === 'composition' ? 200 : 100;
      if (rawVal.length > max) return null;
      out[key] = rawVal;
    }
  }
  if (Object.keys(out).length === 0) return null;
  return out;
}

// Find the warehouse session holding the item with this code, newest
// first — the same "latest wins" order as collectLatestStock (by count
// date, then by server time), so an edit always lands on the record
// the goods lookup actually displays. Returns
// { sessionId, data, item } or null when no live session holds the code.
async function findLatestSessionWithCode(db, code) {
  const res = await db
    .prepare('SELECT id, data, updated_at FROM warehouse_sessions WHERE deleted = 0')
    .all();
  const rows = [];
  for (const r of res.results || []) {
    let data = null;
    try {
      data = typeof r.data === 'string' ? JSON.parse(r.data) : r.data;
    } catch {
      // ignore rows with unparseable data
    }
    if (data && Array.isArray(data.items)) rows.push({ id: r.id, data, updated_at: r.updated_at });
  }
  rows.sort((a, b) =>
    sessionEventTime(b.data, b.updated_at) - sessionEventTime(a.data, a.updated_at) ||
    b.updated_at - a.updated_at);
  const want = code.trim().toLowerCase();
  for (const row of rows) {
    const item = row.data.items.find(
      (it) =>
        it &&
        typeof it === 'object' &&
        typeof it.code === 'string' &&
        it.code.trim().toLowerCase() === want,
    );
    if (item) return { sessionId: row.id, data: row.data, item };
  }
  return null;
}

// An edit_requests row with old_values / new_values parsed into
// objects (they are stored as JSON text, like the session data).
function publicEditRequest(row) {
  if (!row) return row;
  let oldValues = {};
  let newValues = {};
  try {
    oldValues = JSON.parse(row.old_values || '{}');
  } catch {
    oldValues = {};
  }
  try {
    newValues = JSON.parse(row.new_values || '{}');
  } catch {
    newValues = {};
  }
  return { ...row, old_values: oldValues, new_values: newValues };
}

// ---------- warehouse item identity (v27 item delete) ----------
// Mirrors the warehouse site's itemKeyFor(): the same kind of goods
// (category, type, colour, size/spec — fabric also composition, GSM,
// count, density, warp/weft, width — name, ownership) is one goods
// row in Goods Lookup even when an older sheet gave it a different
// code. Deleting that row must therefore match by identity as well
// as by code/id, or the older copy would resurface after approval.
function warehouseItemIdentity(item, categories) {
  if (!item || typeof item !== 'object') return '';
  let cat = null;
  let sub = null;
  for (const c of categories || []) {
    if (c && c.id === item.catId) cat = c;
  }
  if (cat && Array.isArray(cat.subs)) {
    for (const x of cat.subs) if (x && x.id === item.subId) sub = x;
  }
  const nrm = (v) => (v === undefined || v === null ? '' : String(v)).trim().toLowerCase();
  const subName = sub ? sub.zh : '';
  if (cat && cat.kind === 'fabric') {
    return ['fabric', nrm(subName), nrm(item.color), nrm(item.composition),
      nrm(item.gsm), nrm(item.count), nrm(item.density), nrm(item.warp),
      nrm(item.weft), nrm(item.width), nrm(item.name), item.ownership || ''].join('|');
  }
  let size = nrm(item.size);
  if (size === '均码' || size === 'free size' || size === 'freesize' ||
      size === '均码 free size' || size === '均码 / free size' ||
      size === '均码free size' || size === '均码freesize') size = '均码';
  return ['std', cat ? (cat.code || '') : (item.catId || ''), nrm(subName),
    nrm(item.color), size, nrm(item.name), item.ownership || ''].join('|');
}
// Every live warehouse session, parsed. Sessions are the unit sync
// moves around; a goods item lives inside one or more of them.
async function liveWarehouseSessions(db) {
  const res = await db.prepare(
    'SELECT id, data, updated_at FROM warehouse_sessions WHERE deleted = 0').all();
  const out = [];
  for (const r of res.results || []) {
    const data = parseDataObject(r.data);
    if (data && Array.isArray(data.items)) out.push({ id: r.id, data, updated_at: r.updated_at });
  }
  return out;
}
// Find the goods an item delete request points at: by code first
// (newest session holding it), else by item id. Returns
// { sessionId, item, identity } or null.
async function findWarehouseItem(db, itemCode, itemId) {
  const sessions = await liveWarehouseSessions(db);
  sessions.sort((a, b) =>
    sessionEventTime(b.data, b.updated_at) - sessionEventTime(a.data, a.updated_at) ||
    b.updated_at - a.updated_at);
  for (const sess of sessions) {
    for (const item of sess.data.items) {
      if (!item || typeof item !== 'object') continue;
      const codeHit = itemCode && normalizeWarehouseCode(item.code) === itemCode;
      const idHit = !itemCode && itemId && item.id === itemId;
      if (codeHit || idHit) {
        return { sessionId: sess.id, item, identity: warehouseItemIdentity(item, sess.data.categories) };
      }
    }
  }
  return null;
}
function publicDeleteRequest(row) {
  if (!row) return row;
  const out = { ...row };
  if (row.item_code || row.item_id) {
    out.code = row.item_code || '';
    out.label = '货品 ' + (row.item_name || row.item_code || row.item_id || '');
  }
  return out;
}

// ---------- delete requests ----------

// Any logged-in user may ask for a row to be deleted; only an admin
// with admin.approveDelete may approve or reject it — except
// bulk_orders rows, which any bulk.approve holder （老板 / 文员A /
// admin) may also decide via /api/bulk/delete-requests*. Users can
// no longer delete rows via sync push.
const TABLE_WRITE_PERMS = {
  warehouse_sessions: [['warehouse', 'edit'], ['warehouse', 'manage']],
  warehouse_checks: [['warehouse', 'check'], ['warehouse', 'manage']],
  suit_orders: [['suit', 'edit']],
  purchase_orders: [['procurement', 'edit']],
  bulk_orders: [['bulk', 'edit'], ['bulk', 'create']],
  customers: [['bulk', 'edit'], ['bulk', 'create']],
};
async function handleDeleteRequestCreate(req, env, user) {
  const body = await readJson(req);
  const table = body.table;
  if (table === 'warehouse_sessions' || table === 'warehouse_checks') {
    throw warehouseV2RequiredError();
  }
  if (typeof table !== 'string' || !TABLE_PERMS[table]) {
    throw new HttpError(400, 'invalid_request', 'unknown table');
  }
  const rowId = body.row_id;
  if (typeof rowId !== 'string' || !rowId || rowId.length > MAX_ROW_ID_LENGTH) {
    throw new HttpError(400, 'invalid_request', 'invalid row_id');
  }
  const reason = body.reason === undefined ? '' : body.reason;
  if (typeof reason !== 'string' || reason.length > 500) {
    throw new HttpError(400, 'invalid_request', 'invalid reason');
  }
  // v27 item-level delete: one goods row from Warehouse Goods Lookup,
  // identified by item_code (preferred) or item_id, inside a
  // warehouse_sessions row. row_id stays the session the client saw
  // the goods in; approval removes the goods from every session.
  let itemCode = '';
  let itemId = '';
  let itemName = '';
  const wantsItem = body.item_code !== undefined || body.item_id !== undefined;
  if (wantsItem) {
    if (table !== 'warehouse_sessions') {
      throw new HttpError(400, 'invalid_request', 'item delete is warehouse only');
    }
    itemCode = normalizeWarehouseCode(typeof body.item_code === 'string' ? body.item_code : '');
    itemId = typeof body.item_id === 'string' ? body.item_id.trim() : '';
    itemName = typeof body.item_name === 'string' ? body.item_name.trim().slice(0, 200) : '';
    if ((!itemCode && !itemId) || itemCode.length > 64 || itemId.length > 128) {
      throw new HttpError(400, 'invalid_request', 'invalid item_code/item_id');
    }
  }
  // A delete request needs real business access to that table:
  // view plus a write/manage permission (admins bypass).
  if (user.role !== 'admin') {
    const [vSection, vKey] = TABLE_PERMS[table].view;
    const canWrite = TABLE_WRITE_PERMS[table].some(([a, b]) => hasPerm(user.permissions, a, b));
    if (!hasPerm(user.permissions, vSection, vKey) || !canWrite) {
      throw new HttpError(403, 'forbidden', `missing permission to request deletion in ${table}`);
    }
  }
  const row = await env.DB.prepare(`SELECT id, data, deleted FROM ${table} WHERE id = ?`)
    .bind(rowId)
    .first();
  if (!row || row.deleted === 1) throw new HttpError(404, 'row_not_found');
  if (table === 'purchase_orders' && !canSeePurchaseOrder(user, row.data)) {
    throw new HttpError(403, 'forbidden', 'purchase order is not visible to you');
  }
  if (wantsItem) {
    // The goods must really be on the server — a local-only item is
    // deleted on the device without approval and never reaches here.
    const found = await findWarehouseItem(env.DB, itemCode, itemId);
    if (!found) throw new HttpError(404, 'row_not_found', 'item not found on server');
    if (!itemCode) itemCode = normalizeWarehouseCode(found.item.code);
    if (!itemId && typeof found.item.id === 'string') itemId = found.item.id;
    if (!itemName && typeof found.item.name === 'string') itemName = found.item.name.slice(0, 200);
  }
  // Rate limits: at most 10 pending requests per user and 20 created
  // in the last hour, so one account cannot flood the admin queue.
  const hourAgo = Date.now() - 60 * 60 * 1000;
  const counts = await env.DB.prepare(
    `SELECT
       SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
       SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS recent
     FROM delete_requests WHERE requested_by = ?`,
  ).bind(hourAgo, user.id).first();
  if ((counts?.pending || 0) >= 10 || (counts?.recent || 0) >= 20) {
    throw new HttpError(429, 'too_many_attempts', 'too many delete requests; wait for review');
  }
  // Only the SAME user's duplicate is blocked. Another user's pending
  // request for the same row does not lock this user out (and cannot
  // be used to squat the row); admins see both.
  const mine = wantsItem
    ? await env.DB.prepare(
        `SELECT id FROM delete_requests WHERE table_name = ? AND status = 'pending'
           AND requested_by = ? AND ((item_code <> '' AND UPPER(item_code) = ?) OR (item_id <> '' AND item_id = ?))`,
      ).bind(table, user.id, itemCode, itemId).first()
    : await env.DB.prepare(
        "SELECT id FROM delete_requests WHERE table_name = ? AND row_id = ? AND status = 'pending' AND requested_by = ?",
      ).bind(table, rowId, user.id).first();
  if (mine) throw new HttpError(400, 'request_pending', 'you already have a pending request for this row');
  const id = crypto.randomUUID();
  const now = Date.now();
  await ensureAuxTables(env.DB);
  await env.DB.prepare(
    'INSERT INTO delete_requests (id, table_name, row_id, requested_by, requested_by_name, reason, status, created_at, decided_by, decided_at, item_code, item_id, item_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)',
  )
    .bind(id, table, rowId, user.id, user.username, reason, 'pending', now,
      wantsItem ? itemCode : null, wantsItem ? itemId : null, wantsItem ? itemName : null)
    .run();
  const request = await env.DB.prepare('SELECT * FROM delete_requests WHERE id = ?')
    .bind(id)
    .first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'delete_request_create',
    tableName: table, rowId, detail: id,
  });
  const tableName = TABLE_DISPLAY_NAMES[table] || table;
  // Bulk-order deletions can be decided by any bulk.approve holder
  // （老板 / 文员A / admin), not only admins, so those approvers get
  // the bell too; an admin who also holds bulk.approve is notified
  // once (notifyAdmins reports who it already told).
  const notifyBody = wantsItem
    ? `${user.username} 申请删除仓库货品 ${itemName || itemCode}${itemCode ? '（货号 ' + itemCode + '）' : ''}${reason ? '，原因：' + reason : ''}，请审批。`
    : table === 'bulk_orders'
      ? `${user.username} 申请删除大货订单 ${orderDisplayNo(row.data, rowId)}${reason ? '，原因：' + reason : ''}，请审批。`
      : reason
        ? `${user.username} 申请删除${tableName}的一行数据，原因：${reason}`
        : `${user.username} 申请删除${tableName}的一行数据`;
  const adminIds = await notifyAdmins(env.DB, {
    type: 'delete_request', title: '有新的删除申请', body: notifyBody,
    link: 'admin-delete-requests', tableName: table,
  });
  // v22: holders of the matching approval switch get the bell too
  // （大货删除审批 for bulk orders, 删除审批 for everything else).
  await notifyApprovers(env.DB, table === 'bulk_orders' ? 'bulk_delete' : 'delete', {
    type: 'delete_request', title: '有新的删除申请', body: notifyBody,
    link: 'admin-delete-requests', tableName: table,
    excludeIds: adminIds,
  });
  return json({ request: publicDeleteRequest(request) }, 201, req);
}

async function handleAdminListDeleteRequests(req, env, user) {
  requireApprove(user, 'delete');
  await ensureAuxTables(env.DB);
  const res = await env.DB.prepare(
    "SELECT * FROM delete_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 500",
  ).all();
  return json({ requests: (res.results || []).map(publicDeleteRequest) }, 200, req);
}

// Display summary of a bulk order for the delete-approval list. The
// orders site owns the data shape, so read the plausible spellings
// defensively and null out anything unusable.
function bulkOrderSummary(data, fallbackId) {
  const obj = parseDataObject(data) || {};
  const customer = obj.customer && typeof obj.customer === 'object' ? obj.customer : {};
  const pick = (...values) => {
    for (const v of values) {
      if (typeof v === 'string' && v.trim()) return v.trim();
      if (typeof v === 'number' && Number.isFinite(v)) return v;
    }
    return null;
  };
  return {
    order_no: orderDisplayNo(obj, fallbackId),
    customer_name: pick(customer.name, obj.customer_name, obj.customerName, obj.name),
    company: pick(customer.company, obj.company, obj.company_name, obj.companyName),
    phone: pick(customer.phone, obj.customer_phone, obj.phone),
    delivery_date: pick(obj.delivery_date, obj.deliveryDate, obj.due_date, obj.dueDate),
    status: typeof obj.status === 'string' && obj.status ? obj.status : null,
    total: pick(obj.total, obj.total_amount, obj.totalAmount, obj.amount),
    deposit: pick(obj.deposit),
    currency: pick(obj.currency),
  };
}

function publicBulkDeleteRequest(row, summary) {
  return { ...row, order_no: summary.order_no, order_summary: summary };
}

// GET /api/bulk/delete-requests
// Bulk-order delete requests only: bulk.approve holders （老板 /
// 文员A / admin) see every pending one; other bulk.view users see
// their own (all states, so they can track the outcome).
async function handleListBulkDeleteRequests(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  const isApprover = hasApprove(user, 'bulk_delete');
  const res = isApprover
    ? await env.DB.prepare(
        "SELECT * FROM delete_requests WHERE table_name = 'bulk_orders' AND status = 'pending' ORDER BY created_at DESC LIMIT 500",
      ).all()
    : await env.DB.prepare(
        "SELECT * FROM delete_requests WHERE table_name = 'bulk_orders' AND requested_by = ? ORDER BY created_at DESC LIMIT 500",
      ).bind(user.id).all();
  const summaries = new Map();
  const requests = [];
  for (const r of res.results || []) {
    if (!summaries.has(r.row_id)) {
      const row = await env.DB.prepare('SELECT data FROM bulk_orders WHERE id = ?')
        .bind(r.row_id).first();
      summaries.set(r.row_id, bulkOrderSummary(row?.data, r.row_id));
    }
    requests.push(publicBulkDeleteRequest(r, summaries.get(r.row_id)));
  }
  return json({ requests }, 200, req);
}

// Shared approve/reject core for delete requests. The admin routes
// decide any table; the bulk routes (bulkOnly) decide bulk_orders
// only and answer 404 for anything else, so a bulk.approve holder
// can never delete warehouse/suit/procurement rows through them.
// Returns the updated request plus, for bulk orders, the order
// number/summary captured before the payload is scrubbed.
async function decideDeleteRequest(env, user, requestId, approve, { bulkOnly = false } = {}) {
  const request = await env.DB.prepare('SELECT * FROM delete_requests WHERE id = ?')
    .bind(requestId)
    .first();
  if (!request || (bulkOnly && request.table_name !== 'bulk_orders')) {
    throw new HttpError(404, 'not_found');
  }
  if (approve && (request.table_name === 'warehouse_sessions' ||
      request.table_name === 'warehouse_checks')) {
    throw warehouseV2RequiredError();
  }
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const row = await env.DB.prepare(`SELECT id, data, deleted FROM ${request.table_name} WHERE id = ?`)
    .bind(request.row_id)
    .first();
  const isBulk = request.table_name === 'bulk_orders';
  const isItem = request.table_name === 'warehouse_sessions' &&
    !!(request.item_code || request.item_id);
  const orderSummary = isBulk ? bulkOrderSummary(row?.data, request.row_id) : null;
  const now = Date.now();
  if (approve && isItem) {
    // v27: delete ONE goods from the warehouse. It may sit in several
    // sessions (count sheet, stock-in, stock-out, PDA movements) and
    // an older sheet may carry a different code for the same goods,
    // so removal matches code OR item id OR goods identity. The
    // sessions themselves stay (other goods on them are untouched);
    // their updated_at bump makes the next pull carry the removal to
    // every device. Goods already gone approves as a no-op rather
    // than leaving the request stuck pending.
    const itemCode = normalizeWarehouseCode(request.item_code || '');
    const itemId = typeof request.item_id === 'string' ? request.item_id : '';
    const found = await findWarehouseItem(env.DB, itemCode, itemId);
    const pendingGuard = "EXISTS (SELECT 1 FROM delete_requests WHERE id = ? AND status = 'pending')";
    const stmts = [
      env.DB.prepare(
        "UPDATE delete_requests SET status = status WHERE id = ? AND status = 'pending'",
      ).bind(requestId),
      env.DB.prepare(
        "UPDATE delete_requests SET status = 'approved', decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
      ).bind(user.id, now, requestId),
    ];
    // Session updates must run BEFORE the status flip inside the same
    // batch (their guard checks the request is still pending), so
    // they are spliced in front of the two statements above.
    const sessionStmts = [];
    const removedCodes = new Set();
    if (itemCode) removedCodes.add(itemCode);
    if (found) {
      const sessions = await liveWarehouseSessions(env.DB);
      for (const sess of sessions) {
        const kept = [];
        let changed = false;
        for (const item of sess.data.items) {
          const hit = item && typeof item === 'object' && (
            (itemCode && normalizeWarehouseCode(item.code) === itemCode) ||
            (itemId && item.id === itemId) ||
            (found.identity && warehouseItemIdentity(item, sess.data.categories) === found.identity));
          if (hit) {
            changed = true;
            const c = normalizeWarehouseCode(item.code);
            if (c) removedCodes.add(c);
          } else kept.push(item);
        }
        if (changed) {
          const data = { ...sess.data, items: kept };
          sessionStmts.push(env.DB.prepare(
            `UPDATE warehouse_sessions SET data = ?, updated_at = ?, updated_by = ?
             WHERE id = ? AND deleted = 0 AND ${pendingGuard}`,
          ).bind(JSON.stringify(data), now, user.id, sess.id, requestId));
        }
      }
    }
    // Code-registry / low-stock cleanup also runs before the status
    // flip, guarded the same way, so a concurrent reject cannot lose
    // the registry rows while keeping the goods.
    const codes = [...removedCodes];
    for (let i = 0; i < codes.length; i += 90) {
      const chunk = codes.slice(i, i + 90);
      const marks = chunk.map(() => '?').join(',');
      sessionStmts.push(env.DB.prepare(
        `DELETE FROM codes WHERE UPPER(code) IN (${marks}) AND ${pendingGuard}`,
      ).bind(...chunk, requestId));
      sessionStmts.push(env.DB.prepare(
        `DELETE FROM low_stock_alerts WHERE UPPER(code) IN (${marks}) AND ${pendingGuard}`,
      ).bind(...chunk, requestId));
    }
    const all = [...sessionStmts, ...stmts];
    const results = await runBatches(env.DB, all);
    if (!results[sessionStmts.length + 1]?.meta?.changes) {
      throw new HttpError(400, 'not_pending', 'request was already decided');
    }
  } else if (approve) {
    if (!row) throw new HttpError(404, 'row_not_found');
    const pendingGuard = "EXISTS (SELECT 1 FROM delete_requests WHERE id = ? AND status = 'pending')";
    const stmts = [
      // Scrub the payload like an admin clear does; the tombstone that
      // pull delivers carries no business data. The EXISTS guard makes
      // a concurrent reject win cleanly: no claim, no deletion.
      env.DB.prepare(
        `UPDATE ${request.table_name} SET data = '{}', deleted = 1, updated_at = ?, updated_by = ? WHERE id = ? AND ${pendingGuard}`,
      ).bind(now, user.id, request.row_id, requestId),
      env.DB.prepare(
        "UPDATE delete_requests SET status = 'approved', decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
      ).bind(user.id, now, requestId),
    ];
    // Derived state tied to the deleted row goes with it.
    const data = parseDataObject(row.data);
    if (request.table_name === 'warehouse_sessions') {
      stmts.push(env.DB.prepare('DELETE FROM codes WHERE session_id = ?').bind(request.row_id));
      stmts.push(env.DB.prepare('DELETE FROM po_stocked_in WHERE session_id = ?').bind(request.row_id));
      const codes = [...new Set((data?.items || []).map((it) => normalizeWarehouseCode(it?.code)).filter(Boolean))];
      for (let i = 0; i < codes.length; i += 90) {
        const chunk = codes.slice(i, i + 90);
        stmts.push(env.DB.prepare(
          `DELETE FROM low_stock_alerts WHERE UPPER(code) IN (${chunk.map(() => '?').join(',')})`,
        ).bind(...chunk));
      }
    } else if (request.table_name === 'warehouse_checks') {
      stmts.push(env.DB.prepare('DELETE FROM po_stocked_in WHERE session_id = ?').bind(request.row_id));
    } else if (request.table_name === 'purchase_orders') {
      stmts.push(env.DB.prepare('DELETE FROM po_stocked_in WHERE po_id = ?').bind(request.row_id));
    }
    const results = await runBatches(env.DB, stmts);
    if (!results[1]?.meta?.changes) throw new HttpError(400, 'not_pending', 'request was already decided');
  } else {
    const result = await env.DB.prepare(
      "UPDATE delete_requests SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
    ).bind(user.id, now, requestId).run();
    if (!result?.meta?.changes) throw new HttpError(400, 'not_pending', 'request was already decided');
  }
  const updated = await env.DB.prepare('SELECT * FROM delete_requests WHERE id = ?')
    .bind(requestId)
    .first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: approve ? 'delete_request_approve' : 'delete_request_reject',
    tableName: request.table_name, rowId: request.row_id, detail: requestId,
  });
  const tableName = TABLE_DISPLAY_NAMES[request.table_name] || request.table_name;
  await notifyUser(env.DB, {
    userId: request.requested_by, type: 'delete_decision',
    title: approve ? '删除申请已通过' : '删除申请被驳回',
    body: isItem
      ? `你申请删除仓库货品 ${request.item_name || request.item_code || ''}${request.item_code ? '（货号 ' + request.item_code + '）' : ''}${approve ? '已通过，货品已从仓库删除' : '已被驳回'}。`
      : isBulk
        ? `你申请删除大货订单 ${orderSummary.order_no} ${approve ? '已通过' : '已被驳回'}。`
        : `你申请删除${tableName}的一行数据${approve ? '已通过' : '已被驳回'}。`,
    link: tableLink(request.table_name), tableName: request.table_name,
  });
  if (approve &&
      (request.table_name.startsWith('warehouse') || request.table_name === 'purchase_orders')) {
    await evaluateLowStock(env.DB, {});
  }
  return { updated, orderSummary };
}

async function handleAdminApproveDeleteRequest(req, env, user, requestId) {
  requireApprove(user, 'delete');
  const { updated } = await decideDeleteRequest(env, user, requestId, true);
  return json({ request: publicDeleteRequest(updated) }, 200, req);
}

async function handleAdminRejectDeleteRequest(req, env, user, requestId) {
  requireApprove(user, 'delete');
  const { updated } = await decideDeleteRequest(env, user, requestId, false);
  return json({ request: publicDeleteRequest(updated) }, 200, req);
}

// POST /api/bulk/delete-requests/:id/approve|reject
// Any bulk.approve holder （老板 / 文员A / admin) may decide a
// bulk-order delete request; other tables are 404 here.
async function handleDecideBulkDeleteRequest(req, env, user, requestId, approve) {
  requireApprove(user, 'bulk_delete');
  const { updated, orderSummary } = await decideDeleteRequest(
    env, user, requestId, approve, { bulkOnly: true });
  return json({ request: publicBulkDeleteRequest(updated, orderSummary) }, 200, req);
}

// ---------- edit requests (v6) ----------

// A clerk asks to change a warehouse item's data (quantity / colour /
// size / composition / remark) in 货物查询; an admin approves or
// rejects it in the hub, like delete requests. Same protocol shape as
// delete requests (201 {request}, 409 request_pending, 404
// row_not_found), except creating needs warehouse.edit and the
// duplicate-pending answer is 409, not 400.
async function handleEditRequestCreate(req, env, user) {
  throw warehouseV2RequiredError();
  if (!hasPerm(user.permissions, 'warehouse', 'edit') &&
      !hasPerm(user.permissions, 'warehouse', 'pda')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse.edit');
  }
  const body = await readJson(req);
  // v26 PDA 扫码查货 quantity report: the scanner counted a different
  // quantity than the system total. Stored as an edit request whose
  // approval inserts ONE adjustment movement (delta), never by
  // rewriting an existing record's quantity (that would double-count
  // the other records feeding the total). The system total snapshot
  // is computed server-side, not trusted from the client.
  const pdaCount = body.pda_count && typeof body.pda_count === 'object' && !Array.isArray(body.pda_count)
    ? body.pda_count : null;
  // Scan-check quantity reports need warehouse.pda itself, admins
  // included — warehouse.edit alone does not substitute.
  if (pdaCount && !hasPerm(user.permissions, 'warehouse', 'pda')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse.pda （巴枪专用）');
  }
  // Field aliases from the warehouse client: it sends item_id for the
  // goods code and row_id for the session id (and may send code as an
  // empty string when the item has no code yet). Prefer the canonical
  // names, fall back to the aliases.
  let code = typeof body.code === 'string' ? body.code.trim() : '';
  if (!code && typeof body.item_id === 'string') code = body.item_id.trim();
  code = normalizeWarehouseCode(code);
  if (!code || code.length > 64) throw new HttpError(400, 'invalid_request', 'invalid code');
  let changes = null;
  if (pdaCount) {
    const actual = Number(pdaCount.actual_qty);
    if (!Number.isFinite(actual) || actual < 0) {
      throw new HttpError(400, 'invalid_request', 'pda_count.actual_qty must be a number >= 0');
    }
    changes = { pda_count_qty: Math.round(actual * 1000) / 1000 };
    if (typeof pdaCount.unit === 'string' && pdaCount.unit.length <= 20) changes.pda_unit = pdaCount.unit;
    if (typeof pdaCount.person === 'string' && pdaCount.person.length <= 100) changes.pda_person = pdaCount.person;
  } else {
    if (!hasPerm(user.permissions, 'warehouse', 'edit')) {
      throw new HttpError(403, 'forbidden', 'missing permission warehouse.edit');
    }
    changes = normalizeEditChanges(body.changes);
    if (!changes) throw new HttpError(400, 'invalid_request');
  }
  const reason = body.reason === undefined ? '' : body.reason;
  if (typeof reason !== 'string' || reason.length > 500) {
    throw new HttpError(400, 'invalid_request');
  }
  const sessionId =
    typeof body.session_id === 'string' && body.session_id
      ? body.session_id
      : typeof body.row_id === 'string' && body.row_id
        ? body.row_id
        : null;
  // The item must exist in the server's warehouse data. The edit
  // always lands on the latest session holding the code (see
  // findLatestSessionWithCode); a supplied session_id is only a hint
  // and must at least hold the code, otherwise the client's premise
  // is wrong.
  const found = await findLatestSessionWithCode(env.DB, code);
  if (!found) throw new HttpError(404, 'row_not_found');
  if (sessionId) {
    const hinted = await env.DB.prepare(
      'SELECT id, data FROM warehouse_sessions WHERE id = ? AND deleted = 0',
    )
      .bind(sessionId)
      .first();
    let hintHasCode = false;
    if (hinted) {
      try {
        const d = typeof hinted.data === 'string' ? JSON.parse(hinted.data) : hinted.data;
        hintHasCode =
          Array.isArray(d.items) &&
          d.items.some(
            (it) =>
              it &&
              typeof it === 'object' &&
              typeof it.code === 'string' &&
              it.code.trim().toLowerCase() === code.toLowerCase(),
          );
      } catch {
        hintHasCode = false;
      }
    }
    if (!hintHasCode) throw new HttpError(404, 'row_not_found');
  }
  const hourAgo = Date.now() - 60 * 60 * 1000;
  const counts = await env.DB.prepare(
    `SELECT SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
            SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS recent
     FROM edit_requests WHERE requested_by = ?`,
  ).bind(hourAgo, user.id).first();
  if ((counts?.pending || 0) >= 10 || (counts?.recent || 0) >= 20) {
    throw new HttpError(429, 'too_many_attempts', 'too many edit requests; wait for review');
  }
  const pending = await env.DB.prepare(
    "SELECT id FROM edit_requests WHERE UPPER(code) = ? AND status = 'pending'",
  )
    .bind(code)
    .first();
  if (pending) throw new HttpError(409, 'request_pending');
  // Old values are snapshotted server-side from the stored item, so
  // the record never depends on what the client claims they were.
  const oldValues = {};
  if (pdaCount) {
    const stock = await collectLatestStock(env.DB);
    const info = stock.get(code);
    oldValues.pda_count_qty = info ? info.qty : 0;
    if (changes.pda_count_qty === oldValues.pda_count_qty) {
      throw new HttpError(400, 'invalid_request', 'counted quantity matches the system quantity');
    }
  }
  for (const key of Object.keys(changes)) {
    if (pdaCount) break;
    if (key === 'value') {
      const n = parseFloat(found.item.value);
      oldValues.value = Number.isFinite(n) ? n : null;
    } else {
      oldValues[key] =
        typeof found.item[key] === 'string' ? found.item[key] : (found.item[key] ?? null);
    }
  }
  const id = crypto.randomUUID();
  const now = Date.now();
  await env.DB.prepare(
    'INSERT INTO edit_requests (id, code, session_id, old_values, new_values, requested_by, requested_by_name, reason, status, created_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)',
  )
    .bind(
      id,
      code,
      found.sessionId,
      JSON.stringify(oldValues),
      JSON.stringify(changes),
      user.id,
      user.username,
      reason,
      'pending',
      now,
    )
    .run();
  const request = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(id)
    .first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'edit_request_create',
    tableName: 'warehouse_sessions',
    rowId: found.sessionId,
    detail: id,
  });
  // Notify all admins (v3 pattern): an edit request is waiting for review.
  const notifyBody = reason
    ? `${user.username} 申请修改货号 ${code} 的数据，原因：${reason}`
    : `${user.username} 申请修改货号 ${code} 的数据`;
  const editAdminIds = await notifyAdmins(env.DB, {
    type: 'edit_request',
    title: '有新的修改申请',
    body: notifyBody,
    link: 'admin-edit-requests', tableName: 'warehouse_sessions',
  });
  await notifyApprovers(env.DB, 'edit', {
    type: 'edit_request', title: '有新的修改申请', body: notifyBody,
    link: 'admin-edit-requests', tableName: 'warehouse_sessions',
    excludeIds: editAdminIds,
  });
  return json({ request: publicEditRequest(request) }, 201, req);
}

// List edit requests, pending first, then newest first. Admins and
// users with warehouse.manage may read it (the hub approval page and
// the warehouse manage view); a plain clerk tracks their own request
// from the create response.
async function handleListEditRequests(req, env, user) {
  if (!hasApprove(user, 'edit') && !hasPerm(user.permissions, 'warehouse', 'manage')) {
    throw new HttpError(403, 'forbidden', 'missing permission approve.edit （修改审批）');
  }
  const res = await env.DB.prepare(
    "SELECT * FROM edit_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 500",
  ).all();
  return json({ requests: (res.results || []).map(publicEditRequest) }, 200, req);
}

async function handleAdminApproveEditRequest(req, env, user, requestId) {
  throw warehouseV2RequiredError();
  requireApprove(user, 'edit');
  const request = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(requestId)
    .first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const pub = publicEditRequest(request);
  const changes = pub.new_values;
  const found = await findLatestSessionWithCode(env.DB, request.code);
  if (!found) throw new HttpError(404, 'row_not_found');
  // v26 PDA count report approval: insert one adjustment movement so
  // the replayed total becomes the counted quantity. Deterministic
  // row id + pending guard make a double approval harmless.
  if (changes && Number.isFinite(Number(changes.pda_count_qty))) {
    const code2 = normalizeWarehouseCode(request.code);
    const stock = await collectLatestStock(env.DB);
    const info = stock.get(code2);
    const current = info ? info.qty : 0;
    const delta = Math.round((Number(changes.pda_count_qty) - current) * 1000) / 1000;
    const now2 = Date.now();
    const stmts2 = [
      env.DB.prepare(
        "UPDATE edit_requests SET status = 'approved', decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
      ).bind(user.id, now2, requestId),
    ];
    if (delta !== 0) {
      const item = JSON.parse(JSON.stringify(found.item || {}));
      item.id = 'pda-adjust-item-' + requestId;
      item.code = code2;
      item.value = Math.abs(delta);
      item.confirmed = true;
      item.photos = [];
      if (info && info.unit) item.unit = info.unit;
      const d = new Date(now2);
      const p2 = (n) => (n < 10 ? '0' : '') + n;
      const adj = {
        id: 'pda-adjust-' + requestId,
        date: `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`,
        time: `${p2(d.getHours())}:${p2(d.getMinutes())}`,
        at: now2,
        manager: changes.pda_person || request.requested_by_name || '',
        source: delta > 0 ? 'stockin' : 'stockout',
        fileName: '',
        remark: 'PDA count adjustment 扫码查货数量调整',
        pdaAdjustment: true,
        categories: (found.data && found.data.categories) || [],
        items: [item],
      };
      stmts2.push(env.DB.prepare(
        `INSERT OR IGNORE INTO warehouse_sessions (id, data, updated_at, deleted, updated_by)
         VALUES (?, ?, ?, 0, ?)`,
      ).bind(adj.id, JSON.stringify(adj), now2, user.id));
    }
    const results2 = await runBatches(env.DB, stmts2);
    if (!results2[0]?.meta?.changes) throw new HttpError(400, 'not_pending', 'request was already decided');
    const updated2 = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
      .bind(requestId).first();
    await logAudit(env.DB, {
      userId: user.id, username: user.username,
      action: 'edit_request_approve', tableName: 'warehouse_sessions',
      rowId: found.sessionId, detail: requestId,
    });
    await notifyUser(env.DB, {
      userId: request.requested_by, type: 'edit_decision', title: '修改申请已通过',
      body: `你申请修改货号 ${code2} 的数据已通过。`,
      link: 'warehouse', tableName: 'warehouse_sessions',
    });
    await evaluateLowStock(env.DB, {});
    return json({ request: publicEditRequest(updated2) }, 200, req);
  }
  // Optimistic check: if the live values no longer match the snapshot
  // the requester saw, someone changed the row in between. Refuse
  // rather than silently overwriting that newer change.
  for (const key of Object.keys(changes)) {
    const expected = pub.old_values ? pub.old_values[key] : undefined;
    if (expected === undefined) continue;
    const current = found.item[key] === undefined ? null : found.item[key];
    if (JSON.stringify(current) !== JSON.stringify(expected)) {
      const err = new HttpError(409, 'conflict', `value changed since request: ${key}`);
      err.extra = { field: key, expected, current };
      throw err;
    }
  }
  for (const [key, value] of Object.entries(changes)) found.item[key] = value;
  const now = Date.now();
  const code = normalizeWarehouseCode(request.code);
  found.item.code = code;
  const guard = "EXISTS (SELECT 1 FROM edit_requests WHERE id = ? AND status = 'pending')";
  const stmts = [
    env.DB.prepare(
      `UPDATE warehouse_sessions SET data = ?, updated_at = ?, updated_by = ? WHERE id = ? AND ${guard}`,
    ).bind(JSON.stringify(found.data), now, user.id, found.sessionId, requestId),
    env.DB.prepare(
      "UPDATE edit_requests SET status = 'approved', decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
    ).bind(user.id, now, requestId),
    env.DB.prepare(
      `INSERT INTO codes (code, item_key, session_id, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(code) DO UPDATE SET item_key = excluded.item_key, updated_at = excluded.updated_at`,
    ).bind(code, itemKeyForServer(found.item), found.sessionId, now),
  ];
  const results = await runBatches(env.DB, stmts);
  if (!results[1]?.meta?.changes) throw new HttpError(400, 'not_pending', 'request was already decided');
  const updated = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(requestId)
    .first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'edit_request_approve',
    tableName: 'warehouse_sessions', rowId: found.sessionId, detail: requestId,
  });
  await notifyUser(env.DB, {
    userId: request.requested_by, type: 'edit_decision', title: '修改申请已通过',
    body: `你申请修改货号 ${code} 的数据已通过。`,
    link: 'warehouse', tableName: 'warehouse_sessions',
  });
  await evaluateLowStock(env.DB, {});
  return json({ request: publicEditRequest(updated) }, 200, req);
}

async function handleAdminRejectEditRequest(req, env, user, requestId) {
  requireApprove(user, 'edit');
  const request = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(requestId)
    .first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const now = Date.now();
  const result = await env.DB.prepare(
    "UPDATE edit_requests SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending'",
  ).bind(user.id, now, requestId).run();
  if (!result?.meta?.changes) throw new HttpError(400, 'not_pending', 'request was already decided');
  const updated = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(requestId)
    .first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'edit_request_reject',
    tableName: 'warehouse_sessions', rowId: request.session_id, detail: requestId,
  });
  await notifyUser(env.DB, {
    userId: request.requested_by, type: 'edit_decision', title: '修改申请被驳回',
    body: `你申请修改货号 ${normalizeWarehouseCode(request.code)} 的数据已被驳回。`,
    link: 'warehouse', tableName: 'warehouse_sessions',
  });
  return json({ request: publicEditRequest(updated) }, 200, req);
}

// ---------- bulk orders: status approval (v10) ----------

// Order display number for notification bodies. The orders site owns
// the data shape; accept the plausible field spellings and fall back
// to the row id so the bell always names the order somehow.
function orderDisplayNo(data, fallbackId) {
  const obj = parseDataObject(data);
  if (obj) {
    for (const key of ['order_no', 'orderNo', 'no', 'number', 'code']) {
      const v = obj[key];
      if (typeof v === 'string' && v.trim()) return v.trim();
      if (typeof v === 'number' && Number.isFinite(v)) return String(v);
    }
  }
  return fallbackId;
}
function orderStatusOf(data) {
  const obj = parseDataObject(data);
  return obj && ORDER_STATUSES.includes(obj.status) ? obj.status : 'pending';
}

// Everyone who may approve a status change: enabled users whose
// effective permissions carry bulk.approve (boss preset, a senior
// clerk ticked per-account, and admins unless explicitly limited).
async function notifyApprovers(db, approveKey, {
  type, title, body, link = 'bulk', tableName = 'bulk_orders', excludeIds = [],
}) {
  const excluded = new Set(excludeIds);
  try {
    const res = await db
      .prepare('SELECT id, username, role, duty, permissions FROM users WHERE disabled = 0')
      .all();
    for (const r of res.results || []) {
      if (excluded.has(r.id)) continue;
      if (r.role === 'admin' ||
          hasPerm(parsePermissions(r.permissions, r.role, r.duty || '', r.username || ''), 'approve', approveKey)) {
        await notifyUser(db, { userId: r.id, type, title, body, link, tableName });
      }
    }
  } catch {
    // swallow: notifications must never break the request
  }
}

// POST /api/bulk/:id/status {status}
// Approvers change the status directly; everyone else with
// bulk.edit files a request (one pending per order) and the
// approvers get a bell notification.
async function handleOrderStatusChange(req, env, user, orderId) {
  if (!hasPerm(user.permissions, 'bulk', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.edit');
  }
  const body = await readJson(req);
  const toStatus = body.status;
  if (!ORDER_STATUSES.includes(toStatus)) {
    throw new HttpError(400, 'invalid_request', 'status must be pending, producing or delivered');
  }
  const row = await env.DB.prepare(
    'SELECT id, data, deleted FROM bulk_orders WHERE id = ?',
  ).bind(orderId).first();
  if (!row || row.deleted === 1) throw new HttpError(404, 'row_not_found');
  const data = parseDataObject(row.data);
  if (!data) throw new HttpError(400, 'invalid_request', 'order data is not an object');
  const fromStatus = orderStatusOf(data);
  const orderNo = orderDisplayNo(data, orderId);
  if (toStatus === fromStatus) {
    return json({ ok: true, applied: true, status: toStatus, order_id: orderId }, 200, req);
  }
  const now = Date.now();
  if (hasApprove(user, 'bulk_edit')) {
    data.status = toStatus;
    const result = await env.DB.prepare(
      'UPDATE bulk_orders SET data = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted = 0',
    ).bind(JSON.stringify(data), now, user.id, orderId).run();
    if (!result?.meta?.changes) throw new HttpError(404, 'row_not_found');
    await logAudit(env.DB, {
      userId: user.id, username: user.username, action: 'order_status_change',
      tableName: 'bulk_orders', rowId: orderId,
      detail: `${orderNo}: ${fromStatus} -> ${toStatus}`,
    });
    return json({ ok: true, applied: true, status: toStatus, order_id: orderId }, 200, req);
  }
  const pending = await env.DB.prepare(
    "SELECT id FROM order_status_requests WHERE order_id = ? AND status = 'pending'",
  ).bind(orderId).first();
  if (pending) throw new HttpError(409, 'request_pending', 'this order already has a pending status request');
  const id = crypto.randomUUID();
  await env.DB.prepare(
    'INSERT INTO order_status_requests (id, order_id, from_status, to_status, requested_by, requested_by_name, status, created_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)',
  ).bind(id, orderId, fromStatus, toStatus, user.id, user.username, 'pending', now).run();
  const request = await env.DB.prepare('SELECT * FROM order_status_requests WHERE id = ?')
    .bind(id).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'order_status_request',
    tableName: 'bulk_orders', rowId: orderId,
    detail: `${orderNo}: ${fromStatus} -> ${toStatus} (${id})`,
  });
  await notifyApprovers(env.DB, 'bulk_edit', {
    type: 'order_status_request',
    title: '有新的订单状态审批',
    body: `${user.username} 申请把大货订单 ${orderNo} 改为「${ORDER_STATUS_LABELS[toStatus]}」，请审批。`,
  });
  return json({ ok: true, applied: false, request: { ...request, order_no: orderNo } }, 201, req);
}

// GET /api/bulk/status-requests
// Approvers see every pending request; everyone else sees their own
// requests (all states, so they can track the outcome).
async function handleListOrderStatusRequests(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  const isApprover = hasApprove(user, 'bulk_edit');
  const res = isApprover
    ? await env.DB.prepare(
        "SELECT * FROM order_status_requests WHERE status = 'pending' ORDER BY created_at DESC LIMIT 500",
      ).all()
    : await env.DB.prepare(
        'SELECT * FROM order_status_requests WHERE requested_by = ? ORDER BY created_at DESC LIMIT 500',
      ).bind(user.id).all();
  const requests = res.results || [];
  // Attach the order number for display (one lookup per distinct order).
  const orderNos = new Map();
  for (const r of requests) {
    if (!orderNos.has(r.order_id)) {
      const row = await env.DB.prepare('SELECT data FROM bulk_orders WHERE id = ?')
        .bind(r.order_id).first();
      orderNos.set(r.order_id, row ? orderDisplayNo(row.data, r.order_id) : r.order_id);
    }
    r.order_no = orderNos.get(r.order_id);
  }
  return json({ requests }, 200, req);
}

async function handleDecideOrderStatusRequest(req, env, user, requestId, approve) {
  requireApprove(user, 'bulk_edit');
  const request = await env.DB.prepare('SELECT * FROM order_status_requests WHERE id = ?')
    .bind(requestId).first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const now = Date.now();
  const row = await env.DB.prepare(
    'SELECT id, data, deleted FROM bulk_orders WHERE id = ?',
  ).bind(request.order_id).first();
  if (approve && (!row || row.deleted === 1)) throw new HttpError(404, 'row_not_found');
  const orderNo = row ? orderDisplayNo(row.data, request.order_id) : request.order_id;
  const stmts = [];
  if (approve) {
    const data = parseDataObject(row.data);
    if (!data) throw new HttpError(400, 'invalid_request', 'order data is not an object');
    data.status = request.to_status;
    const guard = "EXISTS (SELECT 1 FROM order_status_requests WHERE id = ? AND status = 'pending')";
    stmts.push(env.DB.prepare(
      `UPDATE bulk_orders SET data = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted = 0 AND ${guard}`,
    ).bind(JSON.stringify(data), now, user.id, request.order_id, requestId));
  }
  stmts.push(env.DB.prepare(
    'UPDATE order_status_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ? AND status = ?',
  ).bind(approve ? 'approved' : 'rejected', user.id, now, requestId, 'pending'));
  const results = await runBatches(env.DB, stmts);
  const decisionResult = results[results.length - 1];
  if (!decisionResult?.meta?.changes) {
    throw new HttpError(400, 'not_pending', 'request was already decided');
  }
  const updated = await env.DB.prepare('SELECT * FROM order_status_requests WHERE id = ?')
    .bind(requestId).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: approve ? 'order_status_approve' : 'order_status_reject',
    tableName: 'bulk_orders', rowId: request.order_id,
    detail: `${orderNo}: ${request.from_status} -> ${request.to_status} (${requestId})`,
  });
  await notifyUser(env.DB, {
    userId: request.requested_by,
    type: 'order_status_decision',
    title: approve ? '订单状态申请已通过' : '订单状态申请被驳回',
    body: approve
      ? `你申请把大货订单 ${orderNo} 改为「${ORDER_STATUS_LABELS[request.to_status]}」已通过。`
      : `你申请把大货订单 ${orderNo} 改为「${ORDER_STATUS_LABELS[request.to_status]}」已被驳回。`,
    link: 'bulk', tableName: 'bulk_orders',
  });
  return json({ request: { ...updated, order_no: orderNo } }, 200, req);
}


// ---------- bulk orders: data-edit approval (v11) ----------

// Editing an existing order's data (customer, lines, quantities,
// prices, deposit, delivery date, ...) goes through approval: a
// clerk with bulk.edit files the full proposed new data, and a
// bulk.approve holder （老板 / 文员A / admin) approves or rejects it.
// Until approved the stored order is untouched. Identity fields
// (order number, status, taken-by, created-at) can never be changed
// through an edit: on approve they are forced back to the order's
// current values, so an edit cannot renumber an order or smuggle a
// status change past the status-approval flow.
const BULK_EDIT_PROTECTED_FIELDS = [
  'order_no', 'orderNo', 'status', 'taken_by', 'takenBy',
  'created_at', 'createdAt',
];
const MAX_CHANGES_SUMMARY_LENGTH = 2000;

function publicBulkEditRequest(row, orderNo, hidePayments = false) {
  const oldData = parseDataObject(row.old_data) ?? {};
  const newData = parseDataObject(row.new_data) ?? {};
  return {
    ...row,
    old_data: hidePayments ? stripPaymentsForView(oldData) : oldData,
    new_data: hidePayments ? stripPaymentsForView(newData) : newData,
    order_no: orderNo,
  };
}

// POST /api/bulk/:id/edit-request {new_data, changes_summary?}
async function handleCreateBulkEditRequest(req, env, user, orderId) {
  if (!hasPerm(user.permissions, 'bulk', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.edit');
  }
  const body = await readJson(req);
  const newData = body.new_data;
  if (!newData || typeof newData !== 'object' || Array.isArray(newData)) {
    throw new HttpError(400, 'invalid_request', 'new_data must be an object');
  }
  let changesSummary = null;
  if (body.changes_summary !== undefined && body.changes_summary !== null) {
    if (typeof body.changes_summary !== 'string' ||
        body.changes_summary.length > MAX_CHANGES_SUMMARY_LENGTH) {
      throw new HttpError(400, 'invalid_request', 'changes_summary must be a short string');
    }
    changesSummary = body.changes_summary.trim() || null;
  }
  await ensureAuxTables(env.DB);
  const row = await env.DB.prepare(
    'SELECT id, data, deleted FROM bulk_orders WHERE id = ?',
  ).bind(orderId).first();
  if (!row || row.deleted === 1) throw new HttpError(404, 'row_not_found');
  const current = parseDataObject(row.data);
  if (!current) throw new HttpError(400, 'invalid_request', 'order data is not an object');
  // v19: a requester without 查看收款 never received payments[]
  // (pull strips it), so their proposed data must not wipe the
  // server's payments/deposit when approved — merge them back.
  // Without 收款 they also may not add a payment or change the
  // deposit through an edit request.
  if (!hasPerm(user.permissions, 'bulk', 'payment_view')) {
    if (Array.isArray(current.payments)) newData.payments = current.payments;
    else delete newData.payments;
    if ('deposit' in current) newData.deposit = current.deposit;
    delete newData.payments_hidden;
  } else if (!hasPerm(user.permissions, 'bulk', 'payment_add')) {
    const curIds = new Set((Array.isArray(current.payments) ? current.payments : [])
      .filter((x) => x && x.id).map((x) => String(x.id)));
    const added = (Array.isArray(newData.payments) ? newData.payments : [])
      .some((x) => x && x.id && !curIds.has(String(x.id)));
    if (added || Number(newData.deposit || 0) !== Number(current.deposit || 0)) {
      throw new HttpError(403, 'forbidden', 'adding a payment needs permission bulk.payment_add （收款）');
    }
    delete newData.payments_hidden;
  } else {
    delete newData.payments_hidden;
  }
  const serialized = JSON.stringify(newData);
  if (enc.encode(serialized).length > MAX_CHANGE_DATA_BYTES) {
    throw new HttpError(400, 'invalid_request', 'new_data too large');
  }
  const orderNo = orderDisplayNo(current, orderId);
  const pending = await env.DB.prepare(
    "SELECT id FROM bulk_edit_requests WHERE order_id = ? AND status = 'pending'",
  ).bind(orderId).first();
  if (pending) throw new HttpError(409, 'request_pending', 'this order already has a pending edit request');
  const id = crypto.randomUUID();
  const now = Date.now();
  await env.DB.prepare(
    'INSERT INTO bulk_edit_requests (id, order_id, old_data, new_data, changes_summary, requested_by, requested_by_name, status, created_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)',
  ).bind(id, orderId, JSON.stringify(current), serialized, changesSummary,
    user.id, user.username, 'pending', now).run();
  const request = await env.DB.prepare('SELECT * FROM bulk_edit_requests WHERE id = ?')
    .bind(id).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'order_edit_request',
    tableName: 'bulk_orders', rowId: orderId,
    detail: `${orderNo}${changesSummary ? ': ' + changesSummary : ''} (${id})`,
  });
  await notifyApprovers(env.DB, 'bulk_edit', {
    type: 'order_edit_request',
    title: '有新的订单修改审批',
    body: `${user.username} 申请修改大货订单 ${orderNo} 的数据${changesSummary ? '（' + changesSummary + '）' : ''}，请审批。`,
  });
  return json({ request: publicBulkEditRequest(request, orderNo,
    !hasApprove(user, 'bulk_edit') && !hasPerm(user.permissions, 'bulk', 'payment_view')) }, 201, req);
}

// GET /api/bulk/edit-requests
// Approvers see every pending request; everyone else sees their own
// requests (all states, so they can track the outcome).
async function handleListBulkEditRequests(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  await ensureAuxTables(env.DB);
  const isApprover = hasApprove(user, 'bulk_edit');
  const res = isApprover
    ? await env.DB.prepare(
        "SELECT * FROM bulk_edit_requests WHERE status = 'pending' ORDER BY created_at DESC LIMIT 500",
      ).all()
    : await env.DB.prepare(
        'SELECT * FROM bulk_edit_requests WHERE requested_by = ? ORDER BY created_at DESC LIMIT 500',
      ).bind(user.id).all();
  const rows = res.results || [];
  const orderNos = new Map();
  const requests = [];
  for (const r of rows) {
    if (!orderNos.has(r.order_id)) {
      const row = await env.DB.prepare('SELECT data FROM bulk_orders WHERE id = ?')
        .bind(r.order_id).first();
      orderNos.set(r.order_id, row
        ? orderDisplayNo(row.data, r.order_id)
        : orderDisplayNo(r.old_data, r.order_id));
    }
    requests.push(publicBulkEditRequest(r, orderNos.get(r.order_id),
      !isApprover && !hasPerm(user.permissions, 'bulk', 'payment_view')));
  }
  return json({ requests }, 200, req);
}

// POST /api/bulk/edit-requests/:id/approve|reject
async function handleDecideBulkEditRequest(req, env, user, requestId, approve) {
  requireApprove(user, 'bulk_edit');
  await ensureAuxTables(env.DB);
  const request = await env.DB.prepare('SELECT * FROM bulk_edit_requests WHERE id = ?')
    .bind(requestId).first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const now = Date.now();
  const row = await env.DB.prepare(
    'SELECT id, data, deleted FROM bulk_orders WHERE id = ?',
  ).bind(request.order_id).first();
  if (approve && (!row || row.deleted === 1)) throw new HttpError(404, 'row_not_found');
  const orderNo = row
    ? orderDisplayNo(row.data, request.order_id)
    : orderDisplayNo(request.old_data, request.order_id);
  const stmts = [];
  if (approve) {
    const current = parseDataObject(row.data);
    if (!current) throw new HttpError(400, 'invalid_request', 'order data is not an object');
    const proposed = parseDataObject(request.new_data);
    if (!proposed) throw new HttpError(400, 'invalid_request', 'new_data is not an object');
    const merged = { ...proposed };
    delete merged.payments_hidden;
    // Payments are server-current at approval time: ones added after
    // the edit was requested survive, ones deleted after it (present
    // in the request snapshot, gone from current) must NOT come back
    // from the stale proposed data. Only payments the edit itself
    // introduces (not in the snapshot) are taken from proposed.
    const snapshot = parseDataObject(request.old_data) ?? {};
    const snapshotIds = new Set((Array.isArray(snapshot.payments) ? snapshot.payments : [])
      .filter((x) => x && x.id).map((x) => String(x.id)));
    const currentPays = Array.isArray(current.payments) ? current.payments : [];
    const currentIds = new Set(currentPays.filter((x) => x && x.id).map((x) => String(x.id)));
    const proposedPays = Array.isArray(proposed.payments) ? proposed.payments : [];
    if (Array.isArray(current.payments) || Array.isArray(proposed.payments)) {
      merged.payments = currentPays.concat(proposedPays.filter(
        (x) => x && x.id && !snapshotIds.has(String(x.id)) && !currentIds.has(String(x.id))));
    }
    // Deposit changed meanwhile (e.g. deposit payment deleted) wins
    // over the stale proposed value.
    if (Number(current.deposit || 0) !== Number(snapshot.deposit || 0) &&
        'deposit' in current) {
      merged.deposit = current.deposit;
    }
    for (const field of BULK_EDIT_PROTECTED_FIELDS) {
      if (field in current) merged[field] = current[field];
      else delete merged[field];
    }
    const guard = "EXISTS (SELECT 1 FROM bulk_edit_requests WHERE id = ? AND status = 'pending')";
    stmts.push(env.DB.prepare(
      `UPDATE bulk_orders SET data = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted = 0 AND ${guard}`,
    ).bind(JSON.stringify(merged), now, user.id, request.order_id, requestId));
  }
  stmts.push(env.DB.prepare(
    'UPDATE bulk_edit_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ? AND status = ?',
  ).bind(approve ? 'approved' : 'rejected', user.id, now, requestId, 'pending'));
  const results = await runBatches(env.DB, stmts);
  const decisionResult = results[results.length - 1];
  if (!decisionResult?.meta?.changes) {
    throw new HttpError(400, 'not_pending', 'request was already decided');
  }
  const updated = await env.DB.prepare('SELECT * FROM bulk_edit_requests WHERE id = ?')
    .bind(requestId).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: approve ? 'order_edit_approve' : 'order_edit_reject',
    tableName: 'bulk_orders', rowId: request.order_id,
    detail: `${orderNo}${request.changes_summary ? ': ' + request.changes_summary : ''} (${requestId})`,
  });
  await notifyUser(env.DB, {
    userId: request.requested_by,
    type: 'order_edit_decision',
    title: approve ? '订单修改申请已通过' : '订单修改申请被驳回',
    body: approve
      ? `你申请修改大货订单 ${orderNo} 的数据已通过。`
      : `你申请修改大货订单 ${orderNo} 的数据已被驳回。`,
    link: 'bulk', tableName: 'bulk_orders',
  });
  return json({ request: publicBulkEditRequest(updated, orderNo) }, 200, req);
}


// ---------- bulk orders: payment records (v18) ----------
//
// Payments live inside the order JSON as payments[]:
// {id, amount, currency (ZMW/USD/CNY/EUR), rate (to order currency),
//  converted (in order currency), date, method, received_by,
//  received_by_name, remark, receipt_key, receipt_name, created_at,
//  is_deposit}. Adding a payment is a normal order edit synced by
// the manual one-tap upload. Deleting an UPLOADED payment needs
// bulk.approve （文员A / 老板 / admin): approvers delete directly
// here, ordinary clerks file a request and approvers decide.
// The sync-push guard above stops clerks removing/changing uploaded
// payments by pushing edited order data.

function paymentSummaryText(pay) {
  if (!pay || typeof pay !== 'object') return '';
  const amt = Number(pay.amount);
  const cur = typeof pay.currency === 'string' ? pay.currency : '';
  return (Number.isFinite(amt) ? amt : 0) + (cur ? ' ' + cur : '');
}

function publicPaymentDeleteRequest(row, orderNo) {
  return {
    ...row,
    payment: parseDataObject(row.payment_snapshot) ?? {},
    order_no: orderNo,
  };
}

// POST /api/bulk/:id/payments/:paymentId/delete-request {reason?}
// Approvers: deletes immediately ({applied:true}). Others: files a
// pending request ({applied:false, request}) and notifies approvers.
async function handleCreatePaymentDeleteRequest(req, env, user, orderId, paymentId) {
  if (!hasPerm(user.permissions, 'bulk', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.edit');
  }
  if (!hasPerm(user.permissions, 'bulk', 'payment_view') &&
      !hasApprove(user, 'payment_delete')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.payment_view （查看收款）');
  }
  const body = await readJson(req).catch(() => ({}));
  let reason = null;
  if (body && body.reason !== undefined && body.reason !== null) {
    if (typeof body.reason !== 'string' || body.reason.length > 500) {
      throw new HttpError(400, 'invalid_request', 'reason must be a short string');
    }
    reason = body.reason.trim() || null;
  }
  await ensureAuxTables(env.DB);
  const row = await env.DB.prepare(
    'SELECT id, data, deleted FROM bulk_orders WHERE id = ?',
  ).bind(orderId).first();
  if (!row || row.deleted === 1) throw new HttpError(404, 'row_not_found');
  const data = parseDataObject(row.data);
  if (!data) throw new HttpError(400, 'invalid_request', 'order data is not an object');
  const payments = Array.isArray(data.payments) ? data.payments : [];
  const payment = payments.find((x) => x && String(x.id) === String(paymentId));
  if (!payment) throw new HttpError(404, 'payment_not_found', 'payment not found on this order (upload the order first)');
  const orderNo = orderDisplayNo(data, orderId);
  const now = Date.now();
  if (hasApprove(user, 'payment_delete')) {
    data.payments = payments.filter((x) => !(x && String(x.id) === String(paymentId)));
    // Keep the legacy deposit field in step when the deposit
    // payment itself is removed, so old displays stay truthful.
    if (payment.is_deposit) data.deposit = 0;
    const result = await env.DB.prepare(
      'UPDATE bulk_orders SET data = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted = 0',
    ).bind(JSON.stringify(data), now, user.id, orderId).run();
    if (!result?.meta?.changes) throw new HttpError(404, 'row_not_found');
    await logAudit(env.DB, {
      userId: user.id, username: user.username, action: 'payment_delete',
      tableName: 'bulk_orders', rowId: orderId,
      detail: `${orderNo}: ${paymentSummaryText(payment)} (${paymentId})`,
    });
    return json({ ok: true, applied: true, order_id: orderId, payment_id: paymentId }, 200, req);
  }
  const pending = await env.DB.prepare(
    "SELECT id FROM bulk_payment_delete_requests WHERE order_id = ? AND payment_id = ? AND status = 'pending'",
  ).bind(orderId, String(paymentId)).first();
  if (pending) throw new HttpError(409, 'request_pending', 'this payment already has a pending delete request');
  const id = crypto.randomUUID();
  await env.DB.prepare(
    'INSERT INTO bulk_payment_delete_requests (id, order_id, payment_id, payment_snapshot, reason, requested_by, requested_by_name, status, created_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)',
  ).bind(id, orderId, String(paymentId), JSON.stringify(payment), reason,
    user.id, user.username, 'pending', now).run();
  const request = await env.DB.prepare('SELECT * FROM bulk_payment_delete_requests WHERE id = ?')
    .bind(id).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'payment_delete_request',
    tableName: 'bulk_orders', rowId: orderId,
    detail: `${orderNo}: ${paymentSummaryText(payment)} (${id})`,
  });
  await notifyApprovers(env.DB, 'payment_delete', {
    type: 'payment_delete_request',
    title: '有新的付款删除审批',
    body: `${user.username} 申请删除大货订单 ${orderNo} 的一笔付款 ${paymentSummaryText(payment)}${reason ? '（' + reason + '）' : ''}，请审批。`,
  });
  return json({ ok: true, applied: false, request: publicPaymentDeleteRequest(request, orderNo) }, 201, req);
}

// GET /api/bulk/payment-delete-requests
// Approvers see every pending request; everyone else sees their own.
async function handleListPaymentDeleteRequests(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  await ensureAuxTables(env.DB);
  const isApprover = hasApprove(user, 'payment_delete');
  if (!isApprover && !hasPerm(user.permissions, 'bulk', 'payment_view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.payment_view （查看收款）');
  }
  const res = isApprover
    ? await env.DB.prepare(
        "SELECT * FROM bulk_payment_delete_requests WHERE status = 'pending' ORDER BY created_at DESC LIMIT 500",
      ).all()
    : await env.DB.prepare(
        'SELECT * FROM bulk_payment_delete_requests WHERE requested_by = ? ORDER BY created_at DESC LIMIT 500',
      ).bind(user.id).all();
  const rows = res.results || [];
  const orderNos = new Map();
  const requests = [];
  for (const r of rows) {
    if (!orderNos.has(r.order_id)) {
      const row = await env.DB.prepare('SELECT data FROM bulk_orders WHERE id = ?')
        .bind(r.order_id).first();
      orderNos.set(r.order_id, row ? orderDisplayNo(row.data, r.order_id) : r.order_id);
    }
    requests.push(publicPaymentDeleteRequest(r, orderNos.get(r.order_id)));
  }
  return json({ requests }, 200, req);
}

// POST /api/bulk/payment-delete-requests/:id/approve|reject
async function handleDecidePaymentDeleteRequest(req, env, user, requestId, approve) {
  requireApprove(user, 'payment_delete');
  await ensureAuxTables(env.DB);
  const request = await env.DB.prepare('SELECT * FROM bulk_payment_delete_requests WHERE id = ?')
    .bind(requestId).first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const now = Date.now();
  const row = await env.DB.prepare(
    'SELECT id, data, deleted FROM bulk_orders WHERE id = ?',
  ).bind(request.order_id).first();
  if (approve && (!row || row.deleted === 1)) throw new HttpError(404, 'row_not_found');
  const orderNo = row ? orderDisplayNo(row.data, request.order_id) : request.order_id;
  const payment = parseDataObject(request.payment_snapshot) || {};
  const stmts = [];
  if (approve) {
    const data = parseDataObject(row.data);
    if (!data) throw new HttpError(400, 'invalid_request', 'order data is not an object');
    const payments = Array.isArray(data.payments) ? data.payments : [];
    data.payments = payments.filter((x) => !(x && String(x.id) === String(request.payment_id)));
    if (payment.is_deposit) data.deposit = 0;
    const guard = "EXISTS (SELECT 1 FROM bulk_payment_delete_requests WHERE id = ? AND status = 'pending')";
    stmts.push(env.DB.prepare(
      `UPDATE bulk_orders SET data = ?, updated_at = ?, updated_by = ? WHERE id = ? AND deleted = 0 AND ${guard}`,
    ).bind(JSON.stringify(data), now, user.id, request.order_id, requestId));
  }
  stmts.push(env.DB.prepare(
    'UPDATE bulk_payment_delete_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ? AND status = ?',
  ).bind(approve ? 'approved' : 'rejected', user.id, now, requestId, 'pending'));
  const results = await runBatches(env.DB, stmts);
  const decisionResult = results[results.length - 1];
  if (!decisionResult?.meta?.changes) {
    throw new HttpError(400, 'not_pending', 'request was already decided');
  }
  const updated = await env.DB.prepare('SELECT * FROM bulk_payment_delete_requests WHERE id = ?')
    .bind(requestId).first();
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: approve ? 'payment_delete_approve' : 'payment_delete_reject',
    tableName: 'bulk_orders', rowId: request.order_id,
    detail: `${orderNo}: ${paymentSummaryText(payment)} (${requestId})`,
  });
  await notifyUser(env.DB, {
    userId: request.requested_by,
    type: 'payment_delete_decision',
    title: approve ? '付款删除申请已通过' : '付款删除申请被驳回',
    body: approve
      ? `你申请删除大货订单 ${orderNo} 的一笔付款 ${paymentSummaryText(payment)} 已通过。`
      : `你申请删除大货订单 ${orderNo} 的一笔付款 ${paymentSummaryText(payment)} 已被驳回。`,
    link: 'bulk', tableName: 'bulk_orders',
  });
  return json({ request: publicPaymentDeleteRequest(updated, orderNo) }, 200, req);
}

// ---------- CRM + hardware/furniture factory orders (v33) ----------
//
// One shared customer pool (crm_customers) for the garment /
// hardware / furniture factories plus foreign trade
// (foreign_trade is a customer/NPS category only — no order
// module), product libraries + orders for
// the two new factories (garment orders stay in bulk_orders /
// suit_orders), post-delivery NPS surveys (crm_surveys) for all
// four categories, and one approval queue (factory_approval_requests) for
// protected order edits, order/payment deletes and survey score
// edits. Rows are document-per-entity like the rest of the system:
// the full object lives in `data` JSON, with factory/customer/order
// columns duplicated for filtering. Amounts are masked server-side
// in bootstrap for accounts without factory.payment_view and
// without crm.amount_view — never only hidden by the UI.

const FACTORY_ORDER_FACTORIES = ['hardware', 'furniture'];
const CRM_FACTORIES = ['garment', 'hardware', 'furniture', 'foreign_trade'];
const FACTORY_ORDER_STATUSES = [
  'pending',
  'producing',
  'ready',
  'partial',
  'delivered',
  'cancelled',
];
const SURVEY_ORDER_SOURCES = ['bulk', 'suit', 'hardware', 'furniture', 'foreign_trade'];
const SURVEY_CONTACT_RESULTS = ['contacted', 'no_answer', 'wrong_number', 'refused'];
const FACTORY_APPROVAL_KINDS = {
  order_edit: 'factory_edit',
  order_delete: 'factory_delete',
  payment_delete: 'factory_payment_delete',
  survey_edit: 'survey_edit',
};

function factoryPerm(user, key) {
  return user.role === 'admin' || hasPerm(user.permissions, 'factory', key);
}
function crmPerm(user, key) {
  return user.role === 'admin' || hasPerm(user.permissions, 'crm', key);
}
function canSeeAmounts(user) {
  return factoryPerm(user, 'payment_view') || crmPerm(user, 'amount_view');
}
function requireFactoryPerm(user, key) {
  if (!factoryPerm(user, key)) {
    throw new HttpError(403, 'forbidden', `missing permission factory.${key}`);
  }
}
function requireCrmPerm(user, key) {
  if (!crmPerm(user, key)) {
    throw new HttpError(403, 'forbidden', `missing permission crm.${key}`);
  }
}
function round2(n) {
  const v = Number(n);
  return Number.isFinite(v) ? Math.round(v * 100) / 100 : 0;
}
function numOr(v, fallback = 0) {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}
function cloneObj(o) {
  return o && typeof o === 'object' ? JSON.parse(JSON.stringify(o)) : o;
}
// Accepts epoch ms, epoch seconds, 'YYYY-MM-DD' or an ISO datetime.
function parseDateMs(v) {
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
    return v < 1e11 ? v * 1000 : v;
  }
  if (typeof v === 'string' && v.trim()) {
    const s = v.trim();
    const t = Date.parse(/^\d{4}-\d{2}-\d{2}$/.test(s) ? s + 'T00:00:00Z' : s);
    return Number.isFinite(t) ? t : null;
  }
  return null;
}
// delivered_at + N days, keeping the caller's representation
// (date string stays a date string, epoch stays epoch).
function addDaysValue(v, days) {
  const ms = parseDateMs(v);
  const out = (ms == null ? Date.now() : ms) + days * 24 * 60 * 60 * 1000;
  if (typeof v === 'number' && Number.isFinite(v)) return v < 1e11 ? Math.floor(out / 1000) : out;
  if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v.trim())) {
    return new Date(out).toISOString().slice(0, 10);
  }
  if (typeof v === 'string' && v.trim()) return new Date(out).toISOString();
  return out;
}
function todayDateString() {
  return new Date().toISOString().slice(0, 10);
}

async function crmTableRow(db, table, id) {
  const row = await db.prepare(`SELECT * FROM ${table} WHERE id =?`).bind(id).first();
  if (!row || row.deleted === 1) return null;
  const data = parseDataObject(row.data);
  if (!data) return null;
  data.id = row.id;
  return { row, data };
}
async function crmTableList(db, table) {
  const res = await db
    .prepare(`SELECT * FROM ${table} WHERE deleted = 0 ORDER BY updated_at DESC LIMIT 5000`)
    .all();
  const out = [];
  for (const row of res.results || []) {
    const data = parseDataObject(row.data);
    if (!data) continue;
    data.id = row.id;
    out.push(data);
  }
  return out;
}
// v34 offline-queue idempotency: CRM / hardware / furniture
// entries are queued on the device and uploaded item by item, so
// a create whose response was lost is retried with the same
// client-supplied id. That id is the idempotency key: if a row
// with it already exists (even soft-deleted — a replay must not
// resurrect it), the create returns the existing entity as
// success instead of minting a fresh id and duplicating it.
// `table` is only ever one of the hardcoded CRM/factory tables.
function clientSuppliedId(input) {
  return input && typeof input.id === 'string' && input.id.trim() ? input.id.trim() : null;
}
async function existingEntityByClientId(db, table, id) {
  if (!id) return null;
  const row = await db.prepare(`SELECT * FROM ${table} WHERE id =?`).bind(id).first();
  if (!row) return null;
  const data = parseDataObject(row.data);
  if (!data) return null;
  data.id = row.id;
  return data;
}
async function guardNotCleared(db, scope, entity, table) {
  const born = Number(entity?.created_at) || 0;
  if (!born || !entity?.id) return;
  // A live row stays editable even if a skewed device clock stamped
  // created_at before the epoch; only absent/tombstoned rows block.
  try {
    const row = await db.prepare(`SELECT deleted FROM ${table} WHERE id = ?`).bind(entity.id).first();
    if (row && row.deleted !== 1) return;
  } catch { /* table may not exist yet */ }
  const epochs = await readClearEpochs(db);
  if (epochs[scope] && born <= epochs[scope]) {
    throw new HttpError(410, 'cleared', '管理员已清空这批数据，清空前的旧记录不能再上传。This data was cleared by an admin — pre-clear records cannot be uploaded again.');
  }
}
async function saveCrmCustomer(db, customer, user) {
  await guardNotCleared(db, 'customers', customer, 'crm_customers');
  customer.updated_at = Date.now();
  await db
    .prepare(
      `INSERT INTO crm_customers (id, data, updated_at, deleted, updated_by)
VALUES (?,?,?, 0,?)
ON CONFLICT(id) DO UPDATE SET data = excluded.data,
updated_at = excluded.updated_at, deleted = 0,
updated_by = excluded.updated_by`,
    )
    .bind(customer.id, JSON.stringify(customer), customer.updated_at, user.id)
    .run();
  return customer;
}
async function saveFactoryProduct(db, product, user) {
  product.updated_at = Date.now();
  await db
    .prepare(
      `INSERT INTO factory_products (id, factory, data, updated_at, deleted, updated_by)
VALUES (?,?,?,?, 0,?)
ON CONFLICT(id) DO UPDATE SET factory = excluded.factory,
data = excluded.data, updated_at = excluded.updated_at,
deleted = 0, updated_by = excluded.updated_by`,
    )
    .bind(product.id, product.factory, JSON.stringify(product), product.updated_at, user.id)
    .run();
  return product;
}
async function saveFactoryOrder(db, order, user) {
  await guardNotCleared(db, order.factory, order, 'factory_orders');
  order.updated_at = Date.now();
  await db
    .prepare(
      `INSERT INTO factory_orders (id, factory, customer_id, data, updated_at, deleted, updated_by)
VALUES (?,?,?,?,?, 0,?)
ON CONFLICT(id) DO UPDATE SET factory = excluded.factory,
customer_id = excluded.customer_id, data = excluded.data,
updated_at = excluded.updated_at, deleted = 0,
updated_by = excluded.updated_by`,
    )
    .bind(
      order.id,
      order.factory,
      order.customer_id || null,
      JSON.stringify(order),
      order.updated_at,
      user.id,
    )
    .run();
  return order;
}
async function saveCrmSurvey(db, survey, user) {
  await guardNotCleared(db, 'surveys', survey, 'crm_surveys');
  survey.updated_at = Date.now();
  await db
    .prepare(
      `INSERT INTO crm_surveys (id, customer_id, order_source, order_id, factory, data, updated_at, deleted, updated_by)
VALUES (?,?,?,?,?,?,?, 0,?)
ON CONFLICT(id) DO UPDATE SET customer_id = excluded.customer_id,
order_source = excluded.order_source, order_id = excluded.order_id,
factory = excluded.factory, data = excluded.data,
updated_at = excluded.updated_at, deleted = 0,
updated_by = excluded.updated_by`,
    )
    .bind(
      survey.id,
      survey.customer_id || null,
      survey.order_source || null,
      survey.order_id || null,
      survey.factory || null,
      JSON.stringify(survey),
      survey.updated_at,
      user.id,
    )
    .run();
  return survey;
}

// ----- customers -----

function normalizePhoneKey(v) {
  let d = String(v || '').replace(/\D/g, '');
  // +260 977… / 0977… / 977… are the same Zambian number.
  if (d.length > 9) d = d.slice(-9);
  return d;
}
function normalizeNameKey(v) {
  return String(v || '')
    .trim()
    .toLowerCase()
    .replace(/[\s\-_.,'’"()（）[\]]+/g, '');
}
function findDuplicateCustomers(customers, candidate, excludeId = null) {
  const phones = new Set(
    [candidate.phone, candidate.whatsapp].map(normalizePhoneKey).filter(Boolean),
  );
  const name = normalizeNameKey(candidate.name);
  const company = normalizeNameKey(candidate.company);
  return customers.filter((c) => {
    if (excludeId && c.id === excludeId) return false;
    const cPhones = [c.phone, c.whatsapp].map(normalizePhoneKey).filter(Boolean);
    if (cPhones.some((p) => phones.has(p))) return true;
    if (name && normalizeNameKey(c.name) === name) return true;
    if (company && normalizeNameKey(c.company) === company) return true;
    return false;
  });
}
// Mutates `customer` into its stored shape. `source: 'order'` is
// the auto-create path from an order form: area may be blank and
// interested_factories defaults to that order's factory.
function prepareCustomer(input, body, user, existing = null) {
  const now = Date.now();
  const c = { ...(existing ? cloneObj(existing) : {}), ...cloneObj(input) };
  c.id = existing
    ? existing.id
    : typeof input.id === 'string' && input.id.trim()
      ? input.id.trim()
      : crypto.randomUUID();
  c.name = String(c.name || '').trim();
  c.phone = String(c.phone || '').trim();
  c.area = String(c.area || '').trim();
  const source = c.source || (body && body.source) || '';
  const sourceFactory = c.factory || (body && body.factory) || '';
  let interested = Array.isArray(c.interested_factories)
    ? c.interested_factories.filter((f) => CRM_FACTORIES.includes(f))
    : CRM_FACTORIES.includes(c.interested_factories)
      ? [c.interested_factories]
      : [];
  if (!interested.length && source === 'order' && CRM_FACTORIES.includes(sourceFactory)) {
    interested = [sourceFactory];
  }
  c.interested_factories = interested;
  if (!c.name) throw new HttpError(400, 'invalid_request', 'customer name is required');
  if (!c.phone) throw new HttpError(400, 'invalid_request', 'customer phone is required');
  if (source !== 'order' && !c.area) {
    throw new HttpError(400, 'invalid_request', 'customer area is required');
  }
  if (!interested.length) {
    throw new HttpError(400, 'invalid_request', 'customer interested_factories is required');
  }
  c.status = c.status || 'potential';
  c.owner = c.owner || user.username;
  c.owner_id = c.owner_id || user.id;
  c.owner_name = c.owner_name || c.owner;
  c.created_at = (existing && existing.created_at) || c.created_at || now;
  c.updated_at = now;
  delete c.force;
  return c;
}
function duplicateCustomerError(duplicates) {
  const err = new HttpError(
    409,
    'duplicate_customer',
    'a customer with the same phone or name/company already exists',
  );
  err.extra = { duplicates };
  return err;
}

async function handleCreateCrmCustomer(req, env, user) {
  requireCrmPerm(user, 'create');
  const body = await readJson(req);
  const input = body.customer;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'customer must be an object');
  }
  await ensureAuxTables(env.DB);
  // Idempotent replay (v34): same client id = same queued create,
  // return the stored customer. It must not trip the duplicate
  // check against itself; a different id with the same phone /
  // name / company is still a real duplicate and 409s below.
  const existingCustomer = await existingEntityByClientId(
    env.DB,
    'crm_customers',
    clientSuppliedId(input),
  );
  if (existingCustomer) {
    return json({ ok: true, customer: existingCustomer, idempotent: true }, 201, req);
  }
  const customer = prepareCustomer(input, body, user);
  const force = body.force === true || input.force === true;
  if (!force) {
    const duplicates = findDuplicateCustomers(
      await crmTableList(env.DB, 'crm_customers'),
      customer,
      customer.id,
    );
    if (duplicates.length) throw duplicateCustomerError(duplicates);
  }
  await saveCrmCustomer(env.DB, customer, user);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'crm_customer_create',
    tableName: 'crm_customers',
    rowId: customer.id,
    detail: customer.name,
  });
  return json({ ok: true, customer }, 201, req);
}

async function handlePatchCrmCustomer(req, env, user, customerId) {
  requireCrmPerm(user, 'edit');
  const body = await readJson(req);
  const input = body.customer;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'customer must be an object');
  }
  await ensureAuxTables(env.DB);
  const found = await crmTableRow(env.DB, 'crm_customers', customerId);
  if (!found) throw new HttpError(404, 'not_found', 'customer not found');
  const customer = prepareCustomer(input, body, user, found.data);
  const force = body.force === true || input.force === true;
  if (!force) {
    const duplicates = findDuplicateCustomers(
      await crmTableList(env.DB, 'crm_customers'),
      customer,
      customerId,
    );
    if (duplicates.length) throw duplicateCustomerError(duplicates);
  }
  await saveCrmCustomer(env.DB, customer, user);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'crm_customer_edit',
    tableName: 'crm_customers',
    rowId: customer.id,
    detail: customer.name,
  });
  return json({ ok: true, customer }, 200, req);
}

// POST /api/crm/export {filters:{factory,area,type,status,consent_only}}
// Marketing export: do_not_contact customers are always excluded.
async function handleCrmExport(req, env, user) {
  requireCrmPerm(user, 'export');
  const body = await readJson(req).catch(() => ({}));
  const filters = body.filters && typeof body.filters === 'object' ? body.filters : body;
  await ensureAuxTables(env.DB);
  const customers = await crmTableList(env.DB, 'crm_customers');
  const consentOf = (c) => [c.consent, c.marketing_consent, c.consent_marketing, c.agree_marketing].some((v) => v === true || v === 'yes' || v === 1);
  // Categories are multi-select on the customer
  // (interested_factories: garment / hardware / furniture /
  // foreign_trade) and multi-select in the filter: a customer
  // matches when any selected category is in their list.
  // filters.factory accepts one category or an array;
  // filters.factories / filters.interested_factories are aliases.
  const selectedFactories = []
    .concat(filters.factory || [], filters.factories || [], filters.interested_factories || [])
    .filter((f) => CRM_FACTORIES.includes(f));
  const rows = customers
    .filter((c) => !(c.do_not_contact === true || c.status === 'do_not_contact'))
    .filter(
      (c) =>
        !selectedFactories.length ||
        (Array.isArray(c.interested_factories) &&
          c.interested_factories.some((f) => selectedFactories.includes(f))),
    )
    .filter(
      (c) =>
        !filters.area ||
        String(c.area || '')
          .toLowerCase()
          .includes(String(filters.area).toLowerCase()),
    )
    .filter(
      (c) =>
        !filters.type || String(c.type || '').toLowerCase() === String(filters.type).toLowerCase(),
    )
    .filter((c) => !filters.status || c.status === filters.status)
    .filter((c) => !filters.consent_only || consentOf(c))
    .map((c) => ({
      name: c.name || '',
      company: c.company || '',
      contact: c.contact || '',
      phone: c.phone || '',
      whatsapp: c.whatsapp || '',
      area: c.area || '',
      type: c.type || '',
      status: c.status || '',
      interested_factories: Array.isArray(c.interested_factories) ? c.interested_factories : [],
      consent: consentOf(c),
    }));
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'crm_export',
    tableName: 'crm_customers',
    rowId: null,
    detail: `${rows.length} rows`,
  });
  return json({ ok: true, rows }, 200, req);
}

// ----- factory products -----

function prepareFactoryProduct(input, user, existing = null) {
  const now = Date.now();
  const p = { ...(existing ? cloneObj(existing) : {}), ...cloneObj(input) };
  p.id = existing
    ? existing.id
    : typeof input.id === 'string' && input.id.trim()
      ? input.id.trim()
      : crypto.randomUUID();
  if (!FACTORY_ORDER_FACTORIES.includes(p.factory)) {
    throw new HttpError(400, 'invalid_request', 'product factory must be hardware or furniture');
  }
  if (p.reference_price !== undefined && p.reference_price !== null) {
    p.reference_price = round2(numOr(p.reference_price));
  }
  if (p.active === undefined) p.active = true;
  p.created_at = (existing && existing.created_at) || p.created_at || now;
  p.updated_at = now;
  p.created_by = p.created_by || user.id;
  p.created_by_name = p.created_by_name || user.username;
  return p;
}

async function handleCreateFactoryProduct(req, env, user) {
  requireFactoryPerm(user, 'product_manage');
  const body = await readJson(req);
  const input = body.product;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'product must be an object');
  }
  await ensureAuxTables(env.DB);
  // Idempotent replay (v34): same client id returns the stored
  // product; an id already used by the other factory is a clash.
  if (FACTORY_ORDER_FACTORIES.includes(input.factory)) {
    const existingProduct = await existingEntityByClientId(
      env.DB,
      'factory_products',
      clientSuppliedId(input),
    );
    if (existingProduct) {
      if (existingProduct.factory !== input.factory) {
        throw new HttpError(409, 'id_conflict', 'product id already exists for another factory');
      }
      return json({ ok: true, product: existingProduct, idempotent: true }, 201, req);
    }
  }
  const product = prepareFactoryProduct(input, user);
  await saveFactoryProduct(env.DB, product, user);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'factory_product_create',
    tableName: 'factory_products',
    rowId: product.id,
    detail: `${product.factory}: ${product.name || product.id}`,
  });
  return json({ ok: true, product }, 201, req);
}

async function handlePatchFactoryProduct(req, env, user, productId) {
  requireFactoryPerm(user, 'product_manage');
  const body = await readJson(req);
  const input = body.product;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'product must be an object');
  }
  await ensureAuxTables(env.DB);
  const found = await crmTableRow(env.DB, 'factory_products', productId);
  if (!found) throw new HttpError(404, 'not_found', 'product not found');
  const product = prepareFactoryProduct(input, user, found.data);
  await saveFactoryProduct(env.DB, product, user);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'factory_product_edit',
    tableName: 'factory_products',
    rowId: product.id,
    detail: `${product.factory}: ${product.name || product.id}`,
  });
  return json({ ok: true, product }, 200, req);
}

// ----- factory orders -----

function normalizeFactoryStatus(v) {
  const aliases = {
    待生产: 'pending',
    生产中: 'producing',
    待交货: 'ready',
    部分交货: 'partial',
    已交货: 'delivered',
    已交付: 'delivered',
    已取消: 'cancelled',
  };
  if (FACTORY_ORDER_STATUSES.includes(v)) return v;
  return aliases[v] || 'pending';
}
function normalizeFactoryPayment(p, order, user) {
  const pay = { ...(p && typeof p === 'object' ? cloneObj(p) : {}) };
  pay.id = typeof pay.id === 'string' && pay.id.trim() ? pay.id.trim() : crypto.randomUUID();
  pay.amount = round2(numOr(pay.amount));
  pay.currency = pay.currency || order.currency || 'ZMW';
  let rate = numOr(pay.rate, 0);
  if (!(rate > 0)) rate = 1;
  pay.rate = rate;
  const converted =
    pay.amount_converted !== undefined && pay.amount_converted !== null
      ? pay.amount_converted
      : pay.converted;
  pay.amount_converted =
    converted !== undefined && converted !== null
      ? round2(numOr(converted))
      : round2(pay.amount * rate);
  pay.converted = pay.amount_converted;
  pay.date = pay.date || todayDateString();
  pay.created_at = pay.created_at || Date.now();
  pay.received_by = pay.received_by || user.id;
  pay.received_by_name = pay.received_by_name || user.username;
  return pay;
}
// Server-side money/status truth: line amounts, total, paid,
// balance and the delivered/partial derivation from delivered_qty.
// autoDeposit only on create (or a deposit change with no payments
// yet) so deleting the deposit payment never resurrects it.
function recomputeFactoryOrder(order, user, { autoDeposit = false } = {}) {
  order.currency = order.currency || 'ZMW';
  const items = (Array.isArray(order.items) ? order.items : []).map((raw) => {
    const item = { ...(raw && typeof raw === 'object' ? cloneObj(raw) : {}) };
    item.qty = numOr(item.qty !== undefined ? item.qty : item.quantity);
    item.unit_price = round2(numOr(item.unit_price !== undefined ? item.unit_price : item.price));
    item.delivered_qty = numOr(
      item.delivered_qty !== undefined ? item.delivered_qty : item.deliveredQty,
    );
    item.amount = round2(item.qty * item.unit_price);
    return item;
  });
  order.items = items;
  order.total = items.length
    ? round2(items.reduce((sum, it) => sum + it.amount, 0))
    : round2(numOr(order.total));
  order.deposit = round2(numOr(order.deposit));
  let payments = (Array.isArray(order.payments) ? order.payments : []).map((p) =>
    normalizeFactoryPayment(p, order, user),
  );
  if (autoDeposit && order.deposit > 0 && payments.length === 0) {
    payments = [
      normalizeFactoryPayment(
        {
          amount: order.deposit,
          currency: order.currency,
          rate: 1,
          amount_converted: order.deposit,
          is_deposit: true,
          method: order.deposit_method || '',
          date: order.order_date || todayDateString(),
        },
        order,
        user,
      ),
    ];
  }
  order.payments = payments;
  const paid = round2(payments.reduce((sum, p) => sum + numOr(p.amount_converted), 0));
  order.paid = paid;
  order.paid_amount = paid;
  order.balance = round2(order.total - paid);
  const incoming = normalizeFactoryStatus(order.status);
  const hasQty = items.some((it) => it.qty > 0);
  const allDelivered =
    items.length > 0 && hasQty && items.every((it) => it.delivered_qty >= it.qty);
  const someDelivered = items.some((it) => it.delivered_qty > 0);
  if (incoming === 'cancelled') order.status = 'cancelled';
  else if (allDelivered) order.status = 'delivered';
  else if (someDelivered) order.status = 'partial';
  else order.status = incoming;
  if (order.status === 'delivered') {
    if (!order.delivered_at) order.delivered_at = Date.now();
    if (!order.survey_due_date) {
      order.survey_due_date = addDaysValue(order.delivered_at, 2);
    }
  }
  if (order.delivery_date && !order.due_date) order.due_date = order.delivery_date;
  if (order.due_date && !order.delivery_date) order.delivery_date = order.due_date;
  return order;
}
function maskFactoryOrder(order) {
  const o = cloneObj(order);
  o.total = null;
  o.deposit = null;
  o.balance = null;
  o.paid = null;
  o.paid_amount = null;
  o.payments = [];
  o.items = (Array.isArray(o.items) ? o.items : []).map((it) => ({
    ...it,
    unit_price: null,
    amount: null,
  }));
  return o;
}
function maskFactoryProduct(product) {
  const p = cloneObj(product);
  p.reference_price = null;
  if ('price' in p) p.price = null;
  return p;
}
async function notifyFollowup(env, order) {
  const target = order.owner_id || order.created_by;
  if (!target) return;
  await notifyUser(env.DB, {
    userId: target,
    type: 'crm_followup',
    title: '订单已交货，待回访 Follow-up due',
    body:
      `订单 ${order.order_no || order.id} 已交货，请回访客户做满意度调查。` +
      (order.survey_due_date ? ` 回访日期：${order.survey_due_date}` : ''),
    link: 'bulk',
    tableName: 'factory_orders',
  });
}
// Ordering moves the customer to 'ordered' and records the factory
// interest, whichever stage they were at before.
async function touchCustomerForOrder(env, order, user) {
  try {
    const found = await crmTableRow(env.DB, 'crm_customers', order.customer_id);
    if (!found) return;
    const c = found.data;
    let changed = false;
    if (['potential', 'visited', 'interested', 'quoted', ''].includes(c.status || '')) {
      c.status = 'ordered';
      changed = true;
    }
    const interested = Array.isArray(c.interested_factories) ? c.interested_factories : [];
    if (!interested.includes(order.factory)) {
      interested.push(order.factory);
      c.interested_factories = interested;
      changed = true;
    }
    if (changed) await saveCrmCustomer(env.DB, c, user);
  } catch {
    /* customer bookkeeping must not fail the order */
  }
}
// Apply a full proposed order over the current one: recompute,
// save, and on the delivered transition set the survey due date
// (+2 days) and bell the responsible clerk.
async function applyFactoryOrderUpdate(env, user, current, proposed) {
  const wasDelivered = current.status === 'delivered';
  const merged = {
    ...cloneObj(current),
    ...cloneObj(proposed),
    id: current.id,
    order_no: current.order_no || proposed.order_no,
    created_at: current.created_at,
  };
  const depositChanged = round2(numOr(merged.deposit)) !== round2(numOr(current.deposit));
  const order = recomputeFactoryOrder(merged, user, { autoDeposit: depositChanged });
  const becameDelivered = !wasDelivered && order.status === 'delivered';
  if (becameDelivered) {
    order.survey_due_date = addDaysValue(order.delivered_at, 2);
  }
  await saveFactoryOrder(env.DB, order, user);
  if (becameDelivered) await notifyFollowup(env, order);
  await touchCustomerForOrder(env, order, user);
  return order;
}

async function handleCreateFactoryOrder(req, env, user) {
  const body = await readJson(req);
  const input = body.order;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'order must be an object');
  }
  const factory = input.factory;
  if (!FACTORY_ORDER_FACTORIES.includes(factory)) {
    throw new HttpError(400, 'invalid_request', 'order factory must be hardware or furniture');
  }
  requireFactoryPerm(user, `${factory}_create`);
  await ensureAuxTables(env.DB);
  // Idempotent replay (v34): same client id returns the stored
  // order untouched — no second order, no re-run deposit payment
  // or customer side effects. An id already used by the other
  // factory is a clash (and must not leak that factory's order
  // to someone who only holds this factory's create permission).
  const existingOrder = await existingEntityByClientId(
    env.DB,
    'factory_orders',
    clientSuppliedId(input),
  );
  if (existingOrder) {
    if (existingOrder.factory !== factory) {
      throw new HttpError(409, 'id_conflict', 'order id already exists for another factory');
    }
    return json({ ok: true, order: existingOrder, idempotent: true }, 201, req);
  }
  const customerId = input.customer_id || input.customerId || '';
  if (!customerId) {
    throw new HttpError(400, 'invalid_request', 'order customer_id is required');
  }
  const customer = await crmTableRow(env.DB, 'crm_customers', customerId);
  if (!customer) throw new HttpError(400, 'invalid_request', 'customer not found');
  const now = Date.now();
  const order = { ...cloneObj(input) };
  order.id = clientSuppliedId(input) || crypto.randomUUID();
  order.factory = factory;
  order.customer_id = customerId;
  order.customer_name = order.customer_name || customer.data.name || '';
  order.order_no =
    order.order_no ||
    `${factory === 'hardware' ? 'HW' : 'FU'}-${todayDateString().replace(/-/g, '')}-` +
      crypto.randomUUID().slice(0, 4).toUpperCase();
  order.owner = order.owner || user.username;
  order.owner_id = order.owner_id || user.id;
  order.owner_name = order.owner_name || order.owner;
  order.created_by = order.created_by || user.id;
  order.created_by_name = order.created_by_name || user.username;
  order.created_at = order.created_at || now;
  recomputeFactoryOrder(order, user, { autoDeposit: true });
  await saveFactoryOrder(env.DB, order, user);
  await touchCustomerForOrder(env, order, user);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'factory_order_create',
    tableName: 'factory_orders',
    rowId: order.id,
    detail: `${factory} ${order.order_no}`,
  });
  return json({ ok: true, order }, 201, req);
}

function factoryItemProtectedSignature(items) {
  return (Array.isArray(items) ? items : [])
    .map((it) =>
      [
        it.product_id || it.productId || '',
        it.product_name || it.name || '',
        it.spec || it.specification || it.size || '',
        numOr(it.qty !== undefined ? it.qty : it.quantity),
        round2(numOr(it.unit_price !== undefined ? it.unit_price : it.price)),
      ].join('|'),
    )
    .join(';;');
}
function factoryPaymentsSignature(payments) {
  return (Array.isArray(payments) ? payments : [])
    .map(
      (p) =>
        `${p.id || ''}:${round2(numOr(p.amount))}:${round2(
          numOr(p.amount_converted !== undefined ? p.amount_converted : p.converted),
        )}`,
    )
    .join(';;');
}
// Protected = money / commitment fields. Status, delivered_qty,
// delivery_records, attachments and notes may change directly.
function factoryOrderProtectedChanged(current, proposed) {
  if ((current.customer_id || '') !== (proposed.customer_id || '')) return true;
  if (current.factory !== proposed.factory) return true;
  if ((current.currency || 'ZMW') !== (proposed.currency || 'ZMW')) return true;
  const curDate = String(current.delivery_date || current.due_date || '');
  const newDate = String(proposed.delivery_date || proposed.due_date || '');
  if (curDate !== newDate) return true;
  if (round2(numOr(current.deposit)) !== round2(numOr(proposed.deposit))) return true;
  if (
    factoryItemProtectedSignature(current.items) !== factoryItemProtectedSignature(proposed.items)
  )
    return true;
  if (factoryPaymentsSignature(current.payments) !== factoryPaymentsSignature(proposed.payments))
    return true;
  const curItems = Array.isArray(current.items) ? current.items : [];
  const newItems = Array.isArray(proposed.items) ? proposed.items : [];
  if (
    !curItems.length &&
    !newItems.length &&
    round2(numOr(current.total)) !== round2(numOr(proposed.total))
  )
    return true;
  return false;
}

async function handlePatchFactoryOrder(req, env, user, orderId) {
  await ensureAuxTables(env.DB);
  const found = await crmTableRow(env.DB, 'factory_orders', orderId);
  if (!found) throw new HttpError(404, 'not_found', 'order not found');
  const current = found.data;
  requireFactoryPerm(user, `${current.factory}_edit`);
  const body = await readJson(req);
  const input = body.order;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'order must be an object');
  }
  const proposed = { ...cloneObj(current), ...cloneObj(input), id: current.id };
  proposed.customer_id = proposed.customer_id || proposed.customerId || current.customer_id;
  // An editor without amount view only ever saw masked prices
  // (null in bootstrap). A null/missing money field in their
  // payload is the mask coming back and must not wipe the real
  // value; a real number is an attempted protected change and
  // goes through approval like anyone else's.
  if (!canSeeAmounts(user)) {
    const curItems = Array.isArray(current.items) ? current.items : [];
    proposed.items = (Array.isArray(proposed.items) ? proposed.items : []).map((it, idx) => {
      if (it.unit_price !== null && it.unit_price !== undefined) return it;
      const match =
        curItems.find(
          (c) =>
            (c.product_id && it.product_id && c.product_id === it.product_id) ||
            ((c.product_name || c.name) &&
              (c.product_name || c.name) === (it.product_name || it.name)),
        ) || curItems[idx];
      return match ? { ...it, unit_price: match.unit_price } : it;
    });
    if (proposed.total === null || proposed.total === undefined) {
      proposed.total = current.total;
    }
    if (proposed.deposit === null || proposed.deposit === undefined) {
      proposed.deposit = current.deposit;
    }
    const curPayments = Array.isArray(current.payments) ? current.payments : [];
    const newPayments = Array.isArray(proposed.payments) ? proposed.payments : [];
    if (curPayments.length &&
        (!newPayments.length ||
          newPayments.some((pay) => !pay || pay.amount === null || pay.amount === undefined))) {
      proposed.payments = cloneObj(curPayments);
    }
  }
  if (factoryOrderProtectedChanged(current, proposed) && !hasApprove(user, 'factory_edit')) {
    const approval = await createFactoryApproval(env, user, {
      kind: 'order_edit',
      factory: current.factory,
      order_id: current.id,
      old_data: current,
      new_data: proposed,
      reason: typeof body.reason === 'string' ? body.reason : input.reason || null,
    });
    return json({ ok: true, approval_required: true, approval }, 202, req);
  }
  const order = await applyFactoryOrderUpdate(env, user, current, proposed);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'factory_order_edit',
    tableName: 'factory_orders',
    rowId: order.id,
    detail: `${order.factory} ${order.order_no || order.id}: ${order.status}`,
  });
  return json({ ok: true, order }, 200, req);
}

async function handleAddFactoryPayment(req, env, user, orderId) {
  requireFactoryPerm(user, 'payment_add');
  const body = await readJson(req);
  const input = body.payment;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'payment must be an object');
  }
  await ensureAuxTables(env.DB);
  const found = await crmTableRow(env.DB, 'factory_orders', orderId);
  if (!found) throw new HttpError(404, 'not_found', 'order not found');
  const order = cloneObj(found.data);
  // Idempotent replay (v34): the queued payment carries its own
  // client id; if it is already on the order, return it as-is
  // instead of adding (and charging) it a second time.
  const clientPaymentId = clientSuppliedId(input);
  if (clientPaymentId) {
    const existingPayment = (Array.isArray(order.payments) ? order.payments : []).find(
      (p) => p && String(p.id) === clientPaymentId,
    );
    if (existingPayment) {
      return json(
        { ok: true, order, payment: existingPayment, idempotent: true },
        201,
        req,
      );
    }
  }
  if (!(numOr(input.amount) > 0)) {
    throw new HttpError(400, 'invalid_request', 'payment amount must be greater than 0');
  }
  const payment = normalizeFactoryPayment(input, order, user);
  order.payments = [...(Array.isArray(order.payments) ? order.payments : []), payment];
  recomputeFactoryOrder(order, user);
  await saveFactoryOrder(env.DB, order, user);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'factory_payment_add',
    tableName: 'factory_orders',
    rowId: order.id,
    detail: `${order.order_no || order.id}: ${payment.amount} ${payment.currency}`,
  });
  return json({ ok: true, order, payment }, 201, req);
}

// v34: a queued delete request retried after a lost response
// must not file a second approval (or re-notify approvers). The
// first pending request of the same kind for the same order
// (and, for payment deletes, the same payment) is the answer,
// whoever filed it.
async function findPendingFactoryApproval(env, kind, orderId, paymentId = null) {
  const res = await env.DB.prepare(
    `SELECT * FROM factory_approval_requests
WHERE kind =? AND order_id =? AND status = 'pending'
ORDER BY created_at ASC`,
  )
    .bind(kind, orderId)
    .all();
  for (const row of res.results || []) {
    if (paymentId === null) return row;
    const newData = parseDataObject(row.new_data);
    if (newData && String(newData.payment_id) === String(paymentId)) return row;
  }
  return null;
}

async function handleFactoryOrderDeleteRequest(req, env, user, orderId) {
  await ensureAuxTables(env.DB);
  const found = await crmTableRow(env.DB, 'factory_orders', orderId);
  if (!found) {
    // Already deleted (e.g. an approver's direct delete whose
    // response was lost, then the queue retried): the desired
    // end state holds, so answer success instead of 404. A
    // never-existing order still 404s.
    const raw = await env.DB.prepare('SELECT * FROM factory_orders WHERE id =?')
      .bind(orderId)
      .first();
    const gone = raw && raw.deleted === 1 ? parseDataObject(raw.data) : null;
    if (gone && FACTORY_ORDER_FACTORIES.includes(gone.factory)) {
      requireFactoryPerm(user, `${gone.factory}_edit`);
      return json(
        { ok: true, deleted: true, order_id: orderId, idempotent: true },
        200,
        req,
      );
    }
    throw new HttpError(404, 'not_found', 'order not found');
  }
  const order = found.data;
  requireFactoryPerm(user, `${order.factory}_edit`);
  const body = await readJson(req).catch(() => ({}));
  const reason = typeof body.reason === 'string' ? body.reason : null;
  if (hasApprove(user, 'factory_delete')) {
    await env.DB.prepare(
      'UPDATE factory_orders SET deleted = 1, updated_at =?, updated_by =? WHERE id =? AND deleted = 0',
    )
      .bind(Date.now(), user.id, orderId)
      .run();
    await logAudit(env.DB, {
      userId: user.id,
      username: user.username,
      action: 'factory_order_delete',
      tableName: 'factory_orders',
      rowId: orderId,
      detail: `${order.factory} ${order.order_no || orderId}`,
    });
    return json({ ok: true, deleted: true, order_id: orderId }, 200, req);
  }
  const pending = await findPendingFactoryApproval(env, 'order_delete', order.id);
  if (pending) {
    return json(
      {
        ok: true,
        approval_required: true,
        approval: publicFactoryApproval(pending, user),
        idempotent: true,
      },
      202,
      req,
    );
  }
  const approval = await createFactoryApproval(env, user, {
    kind: 'order_delete',
    factory: order.factory,
    order_id: order.id,
    old_data: order,
    new_data: null,
    reason,
  });
  return json({ ok: true, approval_required: true, approval }, 202, req);
}

async function deleteFactoryPayment(env, user, order, paymentId) {
  const payments = Array.isArray(order.payments) ? order.payments : [];
  const payment = payments.find((p) => p && String(p.id) === String(paymentId));
  if (!payment) throw new HttpError(404, 'payment_not_found', 'payment not found on this order');
  const next = cloneObj(order);
  next.payments = payments.filter((p) => !(p && String(p.id) === String(paymentId)));
  if (payment.is_deposit) next.deposit = 0;
  recomputeFactoryOrder(next, user);
  await saveFactoryOrder(env.DB, next, user);
  return next;
}

async function handleFactoryPaymentDeleteRequest(req, env, user, orderId, paymentId) {
  await ensureAuxTables(env.DB);
  const found = await crmTableRow(env.DB, 'factory_orders', orderId);
  if (!found) throw new HttpError(404, 'not_found', 'order not found');
  const order = found.data;
  requireFactoryPerm(user, `${order.factory}_edit`);
  const payments = Array.isArray(order.payments) ? order.payments : [];
  const payment = payments.find((p) => p && String(p.id) === String(paymentId));
  if (!payment) throw new HttpError(404, 'payment_not_found', 'payment not found on this order');
  const body = await readJson(req).catch(() => ({}));
  const reason = typeof body.reason === 'string' ? body.reason : null;
  if (hasApprove(user, 'factory_payment_delete')) {
    const updated = await deleteFactoryPayment(env, user, order, paymentId);
    await logAudit(env.DB, {
      userId: user.id,
      username: user.username,
      action: 'factory_payment_delete',
      tableName: 'factory_orders',
      rowId: orderId,
      detail: `${order.order_no || orderId}: ${payment.amount} ${payment.currency || ''}`,
    });
    return json({ ok: true, deleted: true, order: updated }, 200, req);
  }
  const pending = await findPendingFactoryApproval(
    env,
    'payment_delete',
    order.id,
    paymentId,
  );
  if (pending) {
    return json(
      {
        ok: true,
        approval_required: true,
        approval: publicFactoryApproval(pending, user),
        idempotent: true,
      },
      202,
      req,
    );
  }
  const approval = await createFactoryApproval(env, user, {
    kind: 'payment_delete',
    factory: order.factory,
    order_id: order.id,
    old_data: order,
    new_data: { payment_id: String(paymentId), payment },
    reason,
  });
  return json({ ok: true, approval_required: true, approval }, 202, req);
}

// ----- surveys / NPS -----

function computeNps(surveys) {
  const vals = (surveys || [])
    .filter(
      (s) =>
        s.contact_result === 'contacted' && typeof s.nps === 'number' && Number.isFinite(s.nps),
    )
    .map((s) => s.nps);
  if (!vals.length) return { nps: null, count: 0, average: null };
  const promoters = vals.filter((v) => v >= 9).length;
  const detractors = vals.filter((v) => v <= 6).length;
  return {
    nps: Math.round(((promoters - detractors) / vals.length) * 100),
    count: vals.length,
    average: round2(vals.reduce((a, b) => a + b, 0) / vals.length),
  };
}
function prepareSurvey(input, user, existing = null) {
  const now = Date.now();
  const s = { ...(existing ? cloneObj(existing) : {}), ...cloneObj(input) };
  s.id = existing
    ? existing.id
    : typeof input.id === 'string' && input.id.trim()
      ? input.id.trim()
      : crypto.randomUUID();
  if (existing) {
    // Identity never moves through an edit.
    s.customer_id = existing.customer_id;
    s.order_source = existing.order_source;
    s.order_id = existing.order_id;
    s.factory = existing.factory;
  }
  s.customer_id = String(s.customer_id || '').trim();
  if (!s.customer_id) {
    throw new HttpError(400, 'invalid_request', 'survey customer_id is required');
  }
  if (!SURVEY_ORDER_SOURCES.includes(s.order_source)) {
    throw new HttpError(
      400,
      'invalid_request',
      'survey order_source must be bulk, suit, hardware, furniture or foreign_trade',
    );
  }
  if (!s.factory) {
    s.factory = s.order_source === 'bulk' || s.order_source === 'suit' ? 'garment' : s.order_source;
  }
  if (!CRM_FACTORIES.includes(s.factory)) {
    throw new HttpError(
      400,
      'invalid_request',
      'survey factory must be garment, hardware, furniture or foreign_trade',
    );
  }
  s.order_id = s.order_id === undefined || s.order_id === null ? '' : String(s.order_id);
  if (!SURVEY_CONTACT_RESULTS.includes(s.contact_result)) {
    throw new HttpError(
      400,
      'invalid_request',
      'survey contact_result must be contacted, no_answer, wrong_number or refused',
    );
  }
  s.attempts = Math.max(0, Math.floor(numOr(s.attempts, 1)));
  if (s.contact_result === 'contacted') {
    const nps = Number(s.nps);
    if (
      s.nps === undefined ||
      s.nps === null ||
      s.nps === '' ||
      !Number.isInteger(nps) ||
      nps < 0 ||
      nps > 10
    ) {
      throw new HttpError(
        400,
        'invalid_request',
        'survey nps must be an integer 0-10 when contacted',
      );
    }
    s.nps = nps;
  } else if (s.nps === undefined || s.nps === null || s.nps === '') {
    s.nps = null;
  } else {
    const nps = Number(s.nps);
    if (!Number.isInteger(nps) || nps < 0 || nps > 10) {
      throw new HttpError(400, 'invalid_request', 'survey nps must be an integer 0-10');
    }
    s.nps = nps;
  }
  s.tags = Array.isArray(s.tags) ? s.tags : [];
  s.ratings =
    s.ratings && typeof s.ratings === 'object' && !Array.isArray(s.ratings) ? s.ratings : {};
  for (const key of ['quality', 'delivery', 'service', 'price', 'after_sales']) {
    if (s.ratings[key] !== undefined && s.ratings[key] !== null) {
      const v = Number(s.ratings[key]);
      if (!Number.isFinite(v) || v < 1 || v > 5) {
        throw new HttpError(400, 'invalid_request', `survey ratings.${key} must be 1-5`);
      }
      s.ratings[key] = v;
    }
  }
  s.has_issue = s.has_issue === true;
  s.issue_resolved = s.issue_resolved === true;
  s.unreachable = s.contact_result !== 'contacted' && s.attempts >= 3;
  const isLow = s.contact_result === 'contacted' && typeof s.nps === 'number' && s.nps <= 6;
  if (isLow) {
    if (s.low_status !== 'closed') s.low_status = 'open';
  } else if (s.low_status === 'open') {
    s.low_status = null;
  }
  if (s.low_status !== 'open' && s.low_status !== 'closed') s.low_status = null;
  if (s.low_status === 'closed' && !String(s.low_handling || '').trim()) {
    throw new HttpError(
      400,
      'invalid_request',
      'low_handling is required to close a low-score survey',
    );
  }
  s.owner = s.owner || user.username;
  s.owner_id = s.owner_id || user.id;
  s.owner_name = s.owner_name || s.owner;
  s.created_at = (existing && existing.created_at) || s.created_at || now;
  s.updated_at = now;
  return s;
}
async function notifyLowNps(env, survey) {
  try {
    const res = await env.DB.prepare('SELECT id, role, duty FROM users WHERE disabled = 0').all();
    for (const r of res.results || []) {
      if (r.role !== 'admin' && r.duty !== '老板') continue;
      await notifyUser(env.DB, {
        userId: r.id,
        type: 'crm_low_nps',
        title: '客户低分评价 Low NPS score',
        body:
          `${survey.factory} 订单 ${survey.order_id || ''} NPS ${survey.nps} 分` +
          (survey.reason ? `：${survey.reason}` : '') +
          '，请跟进处理。',
        link: 'bulk',
        tableName: 'crm_surveys',
      });
    }
  } catch {
    /* notifications must never break the request */
  }
}

async function handleCreateCrmSurvey(req, env, user) {
  requireCrmPerm(user, 'survey');
  const body = await readJson(req);
  const input = body.survey;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'survey must be an object');
  }
  await ensureAuxTables(env.DB);
  // Idempotent replay (v34): same client id returns the stored
  // survey instead of tripping duplicate_survey against itself
  // (a different id for an already-surveyed order still 409s).
  const existingSurvey = await existingEntityByClientId(
    env.DB,
    'crm_surveys',
    clientSuppliedId(input),
  );
  if (existingSurvey) {
    return json({ ok: true, survey: existingSurvey, idempotent: true }, 201, req);
  }
  const survey = prepareSurvey(input, user);
  if (survey.order_id) {
    const existing = (await crmTableList(env.DB, 'crm_surveys')).find(
      (s) =>
        s.order_source === survey.order_source &&
        String(s.order_id) === String(survey.order_id) &&
        s.contact_result === 'contacted',
    );
    if (existing) {
      const err = new HttpError(
        409,
        'duplicate_survey',
        'this order already has a contacted survey; edit it through approval',
      );
      err.extra = { survey: existing, duplicates: [existing] };
      throw err;
    }
  }
  await saveCrmSurvey(env.DB, survey, user);
  if (survey.low_status === 'open') await notifyLowNps(env, survey);
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'crm_survey_create',
    tableName: 'crm_surveys',
    rowId: survey.id,
    detail:
      `${survey.factory} ${survey.order_source}:${survey.order_id} ${survey.contact_result}` +
      (survey.nps !== null ? ` NPS ${survey.nps}` : ''),
  });
  return json({ ok: true, survey }, 201, req);
}

function surveyProtectedChanged(current, proposed) {
  if ((current.nps ?? null) !== (proposed.nps ?? null)) return true;
  if (String(current.reason || '') !== String(proposed.reason || '')) return true;
  if (current.contact_result !== proposed.contact_result) return true;
  if (JSON.stringify(current.ratings || {}) !== JSON.stringify(proposed.ratings || {})) return true;
  return false;
}

async function handlePatchCrmSurvey(req, env, user, surveyId) {
  if (!crmPerm(user, 'survey') && !hasApprove(user, 'survey_edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission crm.survey');
  }
  const body = await readJson(req);
  const input = body.survey;
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError(400, 'invalid_request', 'survey must be an object');
  }
  await ensureAuxTables(env.DB);
  const found = await crmTableRow(env.DB, 'crm_surveys', surveyId);
  if (!found) throw new HttpError(404, 'not_found', 'survey not found');
  const current = found.data;
  const proposed = prepareSurvey(input, user, current);
  if (surveyProtectedChanged(current, proposed) && !hasApprove(user, 'survey_edit')) {
    const approval = await createFactoryApproval(env, user, {
      kind: 'survey_edit',
      factory: current.factory,
      order_id: current.order_id || null,
      survey_id: current.id,
      old_data: current,
      new_data: proposed,
      reason: typeof body.reason === 'string' ? body.reason : null,
    });
    return json({ ok: true, approval_required: true, approval }, 202, req);
  }
  await saveCrmSurvey(env.DB, proposed, user);
  if (current.low_status !== 'open' && proposed.low_status === 'open') {
    await notifyLowNps(env, proposed);
  }
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'crm_survey_edit',
    tableName: 'crm_surveys',
    rowId: proposed.id,
    detail: `${proposed.factory} ${proposed.order_source}:${proposed.order_id}`,
  });
  return json({ ok: true, survey: proposed }, 200, req);
}

// ----- approvals -----

function publicFactoryApproval(row, user = null) {
  const approval = {
    ...row,
    old_data: row.old_data ? parseDataObject(row.old_data) : null,
    new_data: row.new_data ? parseDataObject(row.new_data) : null,
  };
  // The applicant without amount view only ever saw masked money;
  // approvers see the full snapshot they are deciding on.
  if (user && !canSeeAmounts(user) && !hasApprove(user, FACTORY_APPROVAL_KINDS[row.kind])) {
    for (const key of ['old_data', 'new_data']) {
      const data = approval[key];
      if (data && (Array.isArray(data.items) || 'total' in data)) {
        approval[key] = maskFactoryOrder(data);
      }
    }
  }
  return approval;
}
async function createFactoryApproval(
  env,
  user,
  {
    kind,
    factory = null,
    order_id = null,
    survey_id = null,
    old_data = null,
    new_data = null,
    reason = null,
  },
) {
  const id = crypto.randomUUID();
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO factory_approval_requests
(id, kind, factory, order_id, survey_id, old_data, new_data, reason,
requested_by, requested_by_name, status, created_at, decided_by, decided_at)
VALUES (?,?,?,?,?,?,?,?,?,?, 'pending',?, NULL, NULL)`,
  )
    .bind(
      id,
      kind,
      factory,
      order_id,
      survey_id,
      old_data ? JSON.stringify(old_data) : null,
      new_data ? JSON.stringify(new_data) : null,
      reason ? String(reason).slice(0, 1000) : null,
      user.id,
      user.username,
      now,
    )
    .run();
  const row = await env.DB.prepare('SELECT * FROM factory_approval_requests WHERE id =?')
    .bind(id)
    .first();
  const labels = {
    order_edit: '订单修改',
    order_delete: '订单删除',
    payment_delete: '付款删除',
    survey_edit: '调查修改',
  };
  await notifyApprovers(env.DB, FACTORY_APPROVAL_KINDS[kind], {
    type: 'factory_approval',
    title: '有新的待审批 New approval request',
    body:
      `${user.username} 申请${labels[kind] || kind}` +
      (factory ? `（${factory}）` : '') +
      '，请在待审批里处理。',
    link: 'bulk',
    tableName: kind === 'survey_edit' ? 'crm_surveys' : 'factory_orders',
    excludeIds: [user.id],
  });
  return publicFactoryApproval(row, user);
}
// Approvers see pending requests of the kinds they may decide;
// applicants see their own requests in every state.
async function listVisibleFactoryApprovals(env, user) {
  const res = await env.DB.prepare(
    'SELECT * FROM factory_approval_requests ORDER BY created_at DESC LIMIT 1000',
  ).all();
  return (res.results || [])
    .filter(
      (row) =>
        row.requested_by === user.id ||
        (row.status === 'pending' && hasApprove(user, FACTORY_APPROVAL_KINDS[row.kind])),
    )
    .map((row) => publicFactoryApproval(row, user));
}

async function handleListFactoryApprovals(req, env, user) {
  await ensureAuxTables(env.DB);
  const approvals = await listVisibleFactoryApprovals(env, user);
  return json({ ok: true, approvals, count: approvals.length }, 200, req);
}

async function handleDecideFactoryApproval(req, env, user, approvalId) {
  const body = await readJson(req);
  let approve;
  if (typeof body.approve === 'boolean') approve = body.approve;
  else if (body.decision === 'approve' || body.action === 'approve') approve = true;
  else if (body.decision === 'reject' || body.action === 'reject') approve = false;
  else throw new HttpError(400, 'invalid_request', 'approve must be a boolean');
  await ensureAuxTables(env.DB);
  const row = await env.DB.prepare('SELECT * FROM factory_approval_requests WHERE id =?')
    .bind(approvalId)
    .first();
  if (!row) throw new HttpError(404, 'not_found', 'approval not found');
  const approveKey = FACTORY_APPROVAL_KINDS[row.kind];
  if (!approveKey) throw new HttpError(400, 'invalid_request', 'unknown approval kind');
  requireApprove(user, approveKey);
  // No self-approval, checked before the idempotent replay
  // below: the applicant never gets a success out of decide,
  // even after someone else has decided their request.
  if (row.requested_by === user.id && user.role !== 'admin') {
    throw new HttpError(403, 'forbidden', 'you cannot decide your own approval request');
  }
  if (row.status !== 'pending') {
    // v34 idempotent decide: a queued decision retried after a
    // lost response succeeds again if it is the decision already
    // recorded (effects are NOT re-applied); the opposite
    // decision is a real conflict.
    const decided = approve ? 'approved' : 'rejected';
    if (row.status !== decided) {
      const err = new HttpError(
        409,
        'already_decided',
        `approval already ${row.status}`,
      );
      err.extra = { approval: publicFactoryApproval(row, user) };
      throw err;
    }
    const out = {
      ok: true,
      approval: publicFactoryApproval(row, user),
      idempotent: true,
    };
    if (approve && (row.kind === 'order_edit' || row.kind === 'payment_delete')) {
      const found = await crmTableRow(env.DB, 'factory_orders', row.order_id);
      if (found) out.order = found.data;
    } else if (approve && row.kind === 'survey_edit') {
      const found = await crmTableRow(env.DB, 'crm_surveys', row.survey_id);
      if (found) out.survey = found.data;
    }
    return json(out, 200, req);
  }
  let order = null;
  let survey = null;
  if (approve && row.kind === 'order_edit') {
    const found = await crmTableRow(env.DB, 'factory_orders', row.order_id);
    if (!found) throw new HttpError(404, 'not_found', 'order not found');
    const current = found.data;
    const proposed = parseDataObject(row.new_data) || {};
    const snapshot = parseDataObject(row.old_data) || {};
    // Payments added after the request survive; payments deleted
    // after it do not come back from the stale snapshot (same rule
    // as bulk edit approvals).
    const snapshotIds = new Set(
      (Array.isArray(snapshot.payments) ? snapshot.payments : [])
        .filter((p) => p && p.id)
        .map((p) => String(p.id)),
    );
    const currentPays = Array.isArray(current.payments) ? current.payments : [];
    const currentIds = new Set(currentPays.filter((p) => p && p.id).map((p) => String(p.id)));
    const proposedPays = Array.isArray(proposed.payments) ? proposed.payments : [];
    proposed.payments = currentPays.concat(
      proposedPays.filter(
        (p) => p && p.id && !snapshotIds.has(String(p.id)) && !currentIds.has(String(p.id)),
      ),
    );
    if (round2(numOr(current.deposit)) !== round2(numOr(snapshot.deposit))) {
      proposed.deposit = current.deposit;
    }
    order = await applyFactoryOrderUpdate(env, user, current, proposed);
  } else if (approve && row.kind === 'order_delete') {
    await env.DB.prepare(
      'UPDATE factory_orders SET deleted = 1, updated_at =?, updated_by =? WHERE id =? AND deleted = 0',
    )
      .bind(Date.now(), user.id, row.order_id)
      .run();
  } else if (approve && row.kind === 'payment_delete') {
    const found = await crmTableRow(env.DB, 'factory_orders', row.order_id);
    if (!found) throw new HttpError(404, 'not_found', 'order not found');
    const newData = parseDataObject(row.new_data) || {};
    order = await deleteFactoryPayment(env, user, found.data, newData.payment_id);
  } else if (approve && row.kind === 'survey_edit') {
    const found = await crmTableRow(env.DB, 'crm_surveys', row.survey_id);
    if (!found) throw new HttpError(404, 'not_found', 'survey not found');
    const proposed = prepareSurvey(parseDataObject(row.new_data) || {}, user, found.data);
    await saveCrmSurvey(env.DB, proposed, user);
    if (found.data.low_status !== 'open' && proposed.low_status === 'open') {
      await notifyLowNps(env, proposed);
    }
    survey = proposed;
  }
  const now = Date.now();
  const result = await env.DB.prepare(
    `UPDATE factory_approval_requests SET status =?, decided_by =?, decided_at =?
WHERE id =? AND status = 'pending'`,
  )
    .bind(approve ? 'approved' : 'rejected', user.id, now, approvalId)
    .run();
  if (!result?.meta?.changes) throw new HttpError(400, 'not_pending');
  const updated = await env.DB.prepare('SELECT * FROM factory_approval_requests WHERE id =?')
    .bind(approvalId)
    .first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: approve ? 'factory_approval_approve' : 'factory_approval_reject',
    tableName: row.kind === 'survey_edit' ? 'crm_surveys' : 'factory_orders',
    rowId: row.order_id || row.survey_id,
    detail: `${row.kind} (${approvalId})`,
  });
  await notifyUser(env.DB, {
    userId: row.requested_by,
    type: 'factory_approval',
    title: approve ? '审批已通过 Approval approved' : '审批被驳回 Approval rejected',
    body: `你申请的${row.kind}已${approve ? '通过' : '被驳回'}。`,
    link: 'bulk',
    tableName: row.kind === 'survey_edit' ? 'crm_surveys' : 'factory_orders',
  });
  const out = { ok: true, approval: publicFactoryApproval(updated, user) };
  if (order) out.order = order;
  if (survey) out.survey = survey;
  return json(out, 200, req);
}

// ----- bootstrap -----

async function handleCrmBootstrap(req, env, user) {
  const anyFactoryView = factoryPerm(user, 'hardware_view') || factoryPerm(user, 'furniture_view');
  if (!crmPerm(user, 'view') && !anyFactoryView && !hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission crm.view, factory view or bulk.view');
  }
  await ensureAuxTables(env.DB);
  const [allCustomers, allProducts, allOrders, allSurveys] = await Promise.all([
    crmTableList(env.DB, 'crm_customers'),
    crmTableList(env.DB, 'factory_products'),
    crmTableList(env.DB, 'factory_orders'),
    crmTableList(env.DB, 'crm_surveys'),
  ]);
  const amountVisible = canSeeAmounts(user);
  const canSeeCustomers =
    crmPerm(user, 'view') ||
    anyFactoryView ||
    factoryPerm(user, 'hardware_create') ||
    factoryPerm(user, 'furniture_create') ||
    hasPerm(user.permissions, 'bulk', 'view');
  const customers = canSeeCustomers ? allCustomers : [];
  const products = allProducts
    .filter((p) => factoryPerm(user, `${p.factory}_view`) || factoryPerm(user, 'product_manage'))
    .map((p) => (amountVisible ? p : maskFactoryProduct(p)));
  const visibleOrders = allOrders.filter((o) => factoryPerm(user, `${o.factory}_view`));
  const orders = visibleOrders.map((o) => (amountVisible ? o : maskFactoryOrder(o)));
  const surveys = crmPerm(user, 'view') || crmPerm(user, 'survey') ? allSurveys : [];
  const approvals = await listVisibleFactoryApprovals(env, user);

  const factoryNps = {};
  for (const factory of CRM_FACTORIES) {
    factoryNps[factory] = computeNps(allSurveys.filter((s) => s.factory === factory));
  }
  // Follow-ups: delivered factory orders whose survey is due and
  // which have no contacted survey yet. CRM viewers cover all
  // factories; factory viewers only their own.
  const contactedKeys = new Set(
    allSurveys
      .filter((s) => s.contact_result === 'contacted')
      .map((s) => `${s.order_source}:${s.order_id}`),
  );
  const followupScopeAll = crmPerm(user, 'view') || crmPerm(user, 'survey');
  const nowMs = Date.now();
  const pendingFollowups = allOrders.filter((o) => {
    if (o.status !== 'delivered') return false;
    if (!followupScopeAll && !factoryPerm(user, `${o.factory}_view`)) return false;
    if (contactedKeys.has(`${o.factory}:${o.id}`)) return false;
    const dueMs = parseDateMs(o.survey_due_date);
    return dueMs == null || dueMs <= nowMs;
  }).length;
  const lowOpen = allSurveys.filter((s) => s.low_status === 'open').length;

  let overdueBalances = [];
  if (amountVisible) {
    const customerById = new Map(allCustomers.map((c) => [c.id, c]));
    const scopeAll = crmPerm(user, 'amount_view');
    const todayStart = Date.parse(todayDateString() + 'T00:00:00Z');
    overdueBalances = allOrders
      .filter((o) => scopeAll || factoryPerm(user, `${o.factory}_view`))
      .filter((o) => o.status !== 'cancelled' && numOr(o.balance) > 0)
      .map((o) => {
        const dueRaw = o.delivery_date || o.due_date || null;
        const dueMs = parseDateMs(dueRaw);
        if (dueMs == null) return null;
        const dueStart = Date.parse(new Date(dueMs).toISOString().slice(0, 10) + 'T00:00:00Z');
        const overdueDays = Math.floor((todayStart - dueStart) / (24 * 60 * 60 * 1000));
        if (overdueDays < 1) return null;
        const customer = customerById.get(o.customer_id);
        return {
          order_id: o.id,
          factory: o.factory,
          order_no: o.order_no || o.id,
          customer_id: o.customer_id || '',
          customer_name: o.customer_name || (customer ? customer.name || '' : ''),
          balance: round2(numOr(o.balance)),
          currency: o.currency || 'ZMW',
          due_date: dueRaw,
          overdue_days: overdueDays,
          owner_name: o.owner_name || o.owner || '',
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.overdue_days - a.overdue_days);
  }

  return json(
    {
      ok: true,
      customers,
      products,
      orders,
      surveys,
      approvals,
      factory_options: await readFactoryOptions(env.DB),
      clear_epochs: await readClearEpochs(env.DB),
      stats: {
        factory_nps: factoryNps,
        pending_followups: pendingFollowups,
        low_open: lowOpen,
        overdue_balances: overdueBalances,
      },
    },
    200,
    req,
  );
}

// ---------- bulk orders: generic file upload (v10) ----------

// Attachments and patterns are arbitrary files (renders, logos,
// CAD patterns), unlike photos which are magic-byte checked images.
// Executable / web-page types are refused so an uploaded file can
// never be served back as a page or program; downloads are always
// attachments with nosniff on top of that.
const BLOCKED_FILE_EXTS = new Set([
  'html', 'htm', 'xhtml', 'shtml', 'js', 'mjs', 'cjs', 'php', 'phtml',
  'jsp', 'asp', 'aspx', 'exe', 'bat', 'cmd', 'sh', 'bash', 'zsh',
  'ps1', 'vbs', 'jar', 'com', 'msi', 'dll', 'svg',
]);
const BLOCKED_FILE_TYPES = new Set([
  'text/html', 'application/xhtml+xml', 'text/javascript',
  'application/javascript', 'application/x-javascript',
  'application/x-msdownload', 'application/x-executable',
  'application/x-sh', 'application/x-httpd-php', 'image/svg+xml',
]);
function sanitizeFileName(name) {
  const base = String(name).split(/[\\/]/).pop().trim();
  // Strip control characters; keep everything else (Chinese names,
  // spaces, dots) so the original filename survives in the key.
  return base.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 200);
}
function fileExtension(name) {
  const m = /\.([A-Za-z0-9]{1,16})$/.exec(name);
  return m ? m[1].toLowerCase() : '';
}

// POST /api/files {name, content_type, data_base64}
async function handleFileUpload(req, env, user) {
  const body = await readJson(req);
  // v16: evidence photos for FSA deductions upload with site:'fsa'
  // and need fsa.deduct; bulk attachments keep the bulk gate.
  const site = body.site === 'fsa' ? 'fsa'
    : (body.site === 'bulk-style' ? 'bulk-style'
    : (body.site === 'crm' ? 'crm'
    : (body.site === 'factory' ? 'factory' : 'bulk')));
  if (site === 'crm' || site === 'factory') {
    // v33 customer/factory attachments: anyone who can create or
    // edit customers or factory orders/products may attach files.
    const canUpload = crmPerm(user, 'create') || crmPerm(user, 'edit') ||
      factoryPerm(user, 'hardware_create') || factoryPerm(user, 'furniture_create') ||
      factoryPerm(user, 'hardware_edit') || factoryPerm(user, 'furniture_edit') ||
      factoryPerm(user, 'product_manage');
    if (!canUpload) {
      throw new HttpError(403, 'forbidden',
        'missing permission crm.create/edit or factory create/edit/product_manage');
    }
  } else if (site === 'fsa') {
    if (!hasPerm(user.permissions, 'fsa', 'deduct')) {
      throw new HttpError(403, 'forbidden', 'missing permission fsa.deduct');
    }
  } else if (site === 'bulk-style') {
    // Style-library photos / patterns: only 文员A (bulk.approve) or
    // admin may add them, same as editing the library itself.
    if (user.role !== 'admin' && !hasPerm(user.permissions, 'bulk', 'approve')) {
      throw new HttpError(403, 'forbidden', 'missing permission bulk.approve');
    }
  } else if (!hasPerm(user.permissions, 'bulk', 'create') && !hasPerm(user.permissions, 'bulk', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.create or bulk.edit');
  }
  // v34 offline-queue idempotency: a queued upload carries a
  // client_id; the same user re-uploading the same client_id
  // (lost response, queue retry) gets the original key back
  // instead of storing another copy. All name/type/size checks
  // below still run first, so limits are unchanged.
  const rawClientId = body.client_id !== undefined ? body.client_id : body.clientId;
  let clientId = null;
  if (rawClientId !== undefined && rawClientId !== null && rawClientId !== '') {
    if (typeof rawClientId !== 'string' || rawClientId.trim().length > 128) {
      throw new HttpError(400, 'invalid_request', 'invalid client_id');
    }
    clientId = rawClientId.trim();
  }
  const name = typeof body.name === 'string' ? sanitizeFileName(body.name) : '';
  if (!name || name === '.' || name === '..') {
    throw new HttpError(400, 'invalid_request', 'invalid file name');
  }
  if (BLOCKED_FILE_EXTS.has(fileExtension(name))) {
    throw new HttpError(400, 'invalid_request', 'file type not allowed');
  }
  let contentType = typeof body.content_type === 'string' && body.content_type.trim()
    ? body.content_type.trim().toLowerCase()
    : 'application/octet-stream';
  if (contentType.length > 100 || !/^[\w.+-]+\/[\w.+-]+$/.test(contentType)) {
    throw new HttpError(400, 'invalid_request', 'invalid content_type');
  }
  if (BLOCKED_FILE_TYPES.has(contentType)) {
    throw new HttpError(400, 'invalid_request', 'file type not allowed');
  }
  const b64 = body.data_base64;
  if (typeof b64 !== 'string' || !b64) {
    throw new HttpError(400, 'invalid_request', 'data_base64 is required');
  }
  // 10MB of bytes is ~13.4M base64 chars; reject longer payloads
  // before decoding anything.
  if (b64.length > Math.ceil(MAX_FILE_BYTES / 3) * 4 + 4) {
    throw new HttpError(400, 'invalid_request', 'file too large');
  }
  let bytes;
  try {
    bytes = base64ToBytes(b64.replace(/\s+/g, ''));
  } catch {
    throw new HttpError(400, 'invalid_request', 'data_base64 is not valid base64');
  }
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_FILE_BYTES) {
    throw new HttpError(400, 'invalid_request', 'file size out of range');
  }
  if (body.size !== undefined && Number(body.size) !== bytes.byteLength) {
    throw new HttpError(400, 'invalid_request', 'size does not match data_base64');
  }
  await ensureAuxTables(env.DB);
  // Deterministic key per (user, site, client_id): the digest
  // prefix is what a retry looks up, so even a renamed retry
  // finds the original row. No schema change needed.
  let clientPrefix = null;
  if (clientId) {
    const digest = await sha256Hex(`${user.id}\n${site}\n${clientId}`);
    clientPrefix = `files/${site}/cid-${digest}/`;
    const existing = await env.DB.prepare(
      'SELECT key, name, content_type, size FROM file_objects WHERE owner_id = ? AND key LIKE ?',
    ).bind(user.id, clientPrefix + '%').first();
    if (existing) {
      // Repair a registry row whose object vanished; otherwise
      // the stored copy stands and nothing is re-uploaded.
      const head = typeof env.PHOTOS.head === 'function'
        ? await env.PHOTOS.head(existing.key).catch(() => null)
        : true;
      if (!head) {
        await env.PHOTOS.put(existing.key, bytes, {
          httpMetadata: { contentType: existing.content_type },
        });
      }
      return json(
        {
          key: existing.key,
          name: existing.name,
          content_type: existing.content_type,
          size: existing.size,
          client_id: clientId,
          idempotent: true,
        },
        201,
        req,
      );
    }
  }
  const objectKey = clientPrefix
    ? clientPrefix + name
    : `files/${site}/${crypto.randomUUID()}/${name}`;
  await env.PHOTOS.put(objectKey, bytes, { httpMetadata: { contentType } });
  try {
    await env.DB.prepare(
      'INSERT INTO file_objects (key, site, owner_id, name, content_type, size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).bind(objectKey, site, user.id, name, contentType, bytes.byteLength, Date.now()).run();
  } catch (err) {
    // A concurrent retry with the same client_id won the insert:
    // its key (the same deterministic key) is the answer, and the
    // object must not be deleted from under it.
    if (clientPrefix) {
      const existing = await env.DB.prepare(
        'SELECT key, name, content_type, size FROM file_objects WHERE owner_id = ? AND key LIKE ?',
      ).bind(user.id, clientPrefix + '%').first();
      if (existing) {
        return json(
          {
            key: existing.key,
            name: existing.name,
            content_type: existing.content_type,
            size: existing.size,
            client_id: clientId,
            idempotent: true,
          },
          201,
          req,
        );
      }
    }
    try { await env.PHOTOS.delete(objectKey); } catch { /* best effort */ }
    throw err;
  }
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'file_upload',
    tableName: site === 'fsa' ? 'fsa_deductions'
      : (site === 'bulk-style' ? 'bulk_styles'
      : (site === 'crm' ? 'crm_customers'
      : (site === 'factory' ? 'factory_orders' : 'bulk_orders'))),
    rowId: null, detail: objectKey,
  });
  return json(
    {
      key: objectKey,
      name,
      content_type: contentType,
      size: bytes.byteLength,
      ...(clientId ? { client_id: clientId } : {}),
    },
    201,
    req,
  );
}

// GET /api/files/<key>
async function handleFileDownload(req, env, user) {
  const url = new URL(req.url);
  let objectKey;
  try {
    objectKey = decodeURIComponent(url.pathname.slice('/api/files/'.length));
  } catch {
    throw new HttpError(400, 'invalid_request', 'invalid file key');
  }
  if (objectKey.startsWith('files/fsa/')) {
    if (!hasPerm(user.permissions, 'fsa', 'view')) {
      throw new HttpError(403, 'forbidden', 'missing permission fsa.view');
    }
  } else if (objectKey.startsWith('files/crm/') || objectKey.startsWith('files/factory/')) {
    // v33 customer/factory attachments.
    if (!crmPerm(user, 'view') && !factoryPerm(user, 'hardware_view') &&
        !factoryPerm(user, 'furniture_view') &&
        !hasPerm(user.permissions, 'bulk', 'view')) {
      throw new HttpError(403, 'forbidden',
        'missing permission crm.view, factory view or bulk.view');
    }
  } else if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  if (!objectKey.startsWith('files/') || objectKey.includes('..') || objectKey.length > 512) {
    throw new HttpError(400, 'invalid_request', 'invalid file key');
  }
  const meta = await env.DB.prepare(
    'SELECT key, name, content_type, size FROM file_objects WHERE key = ?',
  ).bind(objectKey).first();
  if (!meta) throw new HttpError(404, 'not_found');
  const obj = await env.PHOTOS.get(objectKey);
  if (!obj) throw new HttpError(404, 'not_found');
  return new Response(obj.body, {
    status: 200,
    headers: {
      'Content-Type': meta.content_type || 'application/octet-stream',
      'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(meta.name)}`,
      'X-Content-Type-Options': 'nosniff',
      ...corsHeaders(req),
    },
  });
}


// ---------- bulk orders: style library 款式库 (v17) ----------
//
// Factory styles keyed by style_no. Anyone with bulk.view may read
// (order form auto-fill + pick list); only 文员A (bulk.approve) or
// admin may create/edit/deactivate — enforced here, not just in UI.
// Photos/patterns upload via POST /api/files with site 'bulk-style'
// (same approve gate) and download with bulk.view.

function requireBulkStyleWrite(user) {
  if (user.role !== 'admin' && !hasPerm(user.permissions, 'bulk', 'approve')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.approve');
  }
}
function bulkStyleOut(r) {
  let patterns = [];
  try {
    const v = JSON.parse(r.pattern_files || '[]');
    if (Array.isArray(v)) {
      patterns = v.filter((f) => f && typeof f.key === 'string')
        .map((f) => ({ key: f.key, name: f.name || '', content_type: f.content_type || '', size: f.size || 0 }));
    }
  } catch { patterns = []; }
  return {
    id: r.id, style_no: r.style_no, name: r.name, category: r.category || '',
    fabric: r.fabric || '', accessories: r.accessories || '',
    customer: r.customer || '', company: r.company || '', remark: r.remark || '',
    photo_key: r.photo_key || null, photo_name: r.photo_name || '',
    photo_type: r.photo_type || '', pattern_files: patterns,
    default_price: r.default_price == null ? null : Number(r.default_price),
    fabric_per_piece: r.fabric_per_piece == null ? null : Number(r.fabric_per_piece),
    currency: r.currency || 'K', active: r.active !== 0,
    created_by_name: r.created_by_name || '',
    created_at: r.created_at, updated_at: r.updated_at,
  };
}
function likeEscape(s) { return s.replace(/[\\%_]/g, (m) => '\\' + m); }

// GET /api/bulk/styles?q=&category=&active=1|0|all&limit=&offset=
async function handleListBulkStyles(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  const url = new URL(req.url);
  const q = (url.searchParams.get('q') || '').trim();
  const category = (url.searchParams.get('category') || '').trim();
  const activeParam = url.searchParams.get('active');
  let limit = Number.parseInt(url.searchParams.get('limit') || '500', 10);
  if (!Number.isFinite(limit)) limit = 500;
  limit = Math.min(1000, Math.max(1, limit));
  let offset = Number.parseInt(url.searchParams.get('offset') || '0', 10);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  const where = [];
  const params = [];
  if (activeParam === '0') where.push('active = 0');
  else if (activeParam !== 'all') where.push('active = 1');
  if (category) { where.push('category = ?'); params.push(category); }
  if (q) {
    const like = '%' + likeEscape(q) + '%';
    where.push("(style_no LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR customer LIKE ? ESCAPE '\\' OR company LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\')");
    params.push(like, like, like, like, like);
  }
  const whereSql = where.length ? 'WHERE ' + where.join(' AND ') : '';
  const totalRow = await env.DB.prepare(`SELECT COUNT(*) AS n FROM bulk_styles ${whereSql}`)
    .bind(...params).first();
  const res = await env.DB.prepare(
    `SELECT * FROM bulk_styles ${whereSql} ORDER BY style_no ASC LIMIT ? OFFSET ?`,
  ).bind(...params, limit, offset).all();
  const catRes = await env.DB.prepare(
    "SELECT DISTINCT category FROM bulk_styles WHERE category != '' ORDER BY category ASC",
  ).all();
  return json({
    styles: (res.results || []).map(bulkStyleOut),
    total: totalRow ? Number(totalRow.n) || 0 : 0,
    categories: (catRes.results || []).map((r) => r.category),
    can_write: user.role === 'admin' || hasPerm(user.permissions, 'bulk', 'approve'),
  }, 200, req);
}

// GET /api/bulk/styles/lookup?no=60603-2 — exact style-no match
// (case-insensitive) for order-form auto-fill.
async function handleLookupBulkStyle(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  const no = (new URL(req.url).searchParams.get('no') || '').trim();
  if (!no) throw new HttpError(400, 'invalid_request', 'no is required');
  const row = await env.DB.prepare(
    'SELECT * FROM bulk_styles WHERE style_no = ? COLLATE NOCASE',
  ).bind(no).first();
  if (!row) return json({ found: false, style_no: no }, 200, req);
  return json({ found: true, style: bulkStyleOut(row) }, 200, req);
}

const BULK_STYLE_CURRENCIES = new Set(['K', 'USD', 'CNY', 'EUR']);
function validStyleFileRef(f) {
  return f && typeof f === 'object' && typeof f.key === 'string' &&
    f.key.startsWith('files/bulk-style/') && !f.key.includes('..') && f.key.length <= 512;
}

// POST /api/bulk/styles — upsert by id (edit) or style_no (create /
// re-activate). 文员A (bulk.approve) or admin only.
async function handleUpsertBulkStyle(req, env, user) {
  requireBulkStyleWrite(user);
  const body = await readJson(req);
  const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const id = str(body.id, 64);
  const styleNo = str(body.style_no, 64);
  const name = str(body.name, 200);
  if (!styleNo) throw new HttpError(400, 'invalid_request', 'style_no is required');
  if (!name) throw new HttpError(400, 'invalid_request', 'name is required');
  const category = str(body.category, 80);
  const fabric = str(body.fabric, 200);
  const accessories = str(body.accessories, 500);
  const customer = str(body.customer, 200);
  const company = str(body.company, 200);
  const remark = str(body.remark, 1000);
  let defaultPrice = null;
  if (body.default_price !== undefined && body.default_price !== null && body.default_price !== '') {
    defaultPrice = Number(body.default_price);
    if (!Number.isFinite(defaultPrice) || defaultPrice < 0 || defaultPrice > 1e9) {
      throw new HttpError(400, 'invalid_request', 'default_price must be a number >= 0');
    }
  }
  let fabricPerPiece = null;
  if (body.fabric_per_piece !== undefined && body.fabric_per_piece !== null && body.fabric_per_piece !== '') {
    fabricPerPiece = Number(body.fabric_per_piece);
    if (!Number.isFinite(fabricPerPiece) || fabricPerPiece < 0 || fabricPerPiece > 1000) {
      throw new HttpError(400, 'invalid_request', 'fabric_per_piece must be a number >= 0 (metres per piece)');
    }
  }
  const currency = str(body.currency, 8) || 'K';
  if (!BULK_STYLE_CURRENCIES.has(currency)) {
    throw new HttpError(400, 'invalid_request', 'currency must be K, USD, CNY or EUR');
  }
  const photoKey = body.photo_key == null || body.photo_key === '' ? null : str(body.photo_key, 512);
  if (photoKey && !validStyleFileRef({ key: photoKey })) {
    throw new HttpError(400, 'invalid_request', 'photo_key must be a files/bulk-style/ key');
  }
  const photoName = str(body.photo_name, 200);
  const photoType = str(body.photo_type, 100);
  const patternsIn = Array.isArray(body.pattern_files) ? body.pattern_files : [];
  if (patternsIn.length > 20 || !patternsIn.every(validStyleFileRef)) {
    throw new HttpError(400, 'invalid_request', 'pattern_files must be files/bulk-style/ keys, at most 20');
  }
  const patterns = patternsIn.map((f) => ({
    key: f.key, name: str(f.name, 200),
    content_type: str(f.content_type, 100), size: Number(f.size) || 0,
  }));
  const active = body.active === false || body.active === 0 ? 0 : 1;
  const now = Date.now();

  let existing = null;
  if (id) {
    existing = await env.DB.prepare('SELECT * FROM bulk_styles WHERE id = ?').bind(id).first();
    if (!existing) throw new HttpError(404, 'not_found', 'style not found');
    const clash = await env.DB.prepare(
      'SELECT id FROM bulk_styles WHERE style_no = ? COLLATE NOCASE AND id != ?',
    ).bind(styleNo, id).first();
    if (clash) throw new HttpError(409, 'style_no_exists', `style_no ${styleNo} already exists in the style library`);
  } else {
    existing = await env.DB.prepare(
      'SELECT * FROM bulk_styles WHERE style_no = ? COLLATE NOCASE',
    ).bind(styleNo).first();
  }
  const rowId = existing ? existing.id : crypto.randomUUID();
  await env.DB.prepare(
    `INSERT INTO bulk_styles (id, style_no, name, category, fabric, accessories,
       customer, company, remark, photo_key, photo_name, photo_type, pattern_files,
       default_price, currency, fabric_per_piece, active, created_by, created_by_name, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET style_no = excluded.style_no, name = excluded.name,
       category = excluded.category, fabric = excluded.fabric,
       accessories = excluded.accessories, customer = excluded.customer,
       company = excluded.company, remark = excluded.remark,
       photo_key = excluded.photo_key, photo_name = excluded.photo_name,
       photo_type = excluded.photo_type, pattern_files = excluded.pattern_files,
       default_price = excluded.default_price, currency = excluded.currency,
       fabric_per_piece = excluded.fabric_per_piece,
       active = excluded.active, updated_at = excluded.updated_at`,
  ).bind(rowId, styleNo, name, category, fabric, accessories, customer, company,
    remark, photoKey, photoName, photoType, JSON.stringify(patterns),
    defaultPrice, currency, fabricPerPiece, active, user.id, user.username,
    existing ? existing.created_at : now, now).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: existing ? 'bulk_style_update' : 'bulk_style_create',
    tableName: 'bulk_styles', rowId,
    detail: `${styleNo} ${name}${active ? '' : ' (inactive)'}`,
  });
  const row = await env.DB.prepare('SELECT * FROM bulk_styles WHERE id = ?').bind(rowId).first();
  return json({ style: bulkStyleOut(row), created: !existing }, existing ? 200 : 201, req);
}

// POST /api/bulk/styles/:id/delete — deactivate （停用）; the row and
// its history stay, order-form lookup still finds it but flags it.
// Re-activate by saving the style with active:true.
async function handleDeleteBulkStyle(req, env, user, id) {
  requireBulkStyleWrite(user);
  const row = await env.DB.prepare('SELECT * FROM bulk_styles WHERE id = ?').bind(id).first();
  if (!row) throw new HttpError(404, 'not_found', 'style not found');
  await env.DB.prepare('UPDATE bulk_styles SET active = 0, updated_at = ? WHERE id = ?')
    .bind(Date.now(), id).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'bulk_style_deactivate',
    tableName: 'bulk_styles', rowId: id, detail: `${row.style_no} ${row.name}`,
  });
  const fresh = await env.DB.prepare('SELECT * FROM bulk_styles WHERE id = ?').bind(id).first();
  return json({ ok: true, style: bulkStyleOut(fresh) }, 200, req);
}

// ---------- bulk orders: pick-list config (v10) ----------

function validBulkConfigList(value) {
  if (!Array.isArray(value) || value.length > 100) return null;
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string') return null;
    const s = item.trim();
    if (!s || s.length > 40) return null;
    if (!out.includes(s)) out.push(s);
  }
  return out;
}
async function readBulkConfig(db) {
  const config = {};
  let stored = {};
  try {
    const res = await db.prepare(
      'SELECT key, value FROM settings WHERE key IN (?, ?, ?)',
    ).bind(...Object.values(BULK_CONFIG_KEYS)).all();
    for (const r of res.results || []) stored[r.key] = r.value;
  } catch { /* settings table absent: defaults apply */ }
  for (const [field, settingKey] of Object.entries(BULK_CONFIG_KEYS)) {
    let list = null;
    if (stored[settingKey] !== undefined) {
      try { list = validBulkConfigList(JSON.parse(stored[settingKey])); } catch { list = null; }
    }
    config[field] = list && list.length ? list : [...DEFAULT_BULK_CONFIG[field]];
  }
  return config;
}
async function handleGetBulkConfig(req, env, user) {
  // Shared sizes/styles/colours config: readable by anyone who can view
  // bulk orders, warehouse, procurement or suit (hub Settings edits it,
  // the other sites read it for their dropdowns).
  const p = user.permissions;
  if (!hasPerm(p, 'bulk', 'view') && !hasPerm(p, 'warehouse', 'view') &&
      !hasPerm(p, 'procurement', 'view') && !hasPerm(p, 'suit', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission to view shared config');
  }
  return json(await readBulkConfig(env.DB), 200, req);
}
async function handlePostBulkConfig(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.edit');
  }
  const body = await readJson(req);
  const updates = [];
  for (const field of Object.keys(BULK_CONFIG_KEYS)) {
    if (body[field] === undefined) continue;
    const list = validBulkConfigList(body[field]);
    if (!list || list.length === 0) {
      throw new HttpError(400, 'invalid_request', `invalid ${field}: array of non-empty strings, each <= 40 chars, at most 100 items`);
    }
    updates.push([field, list]);
  }
  if (updates.length === 0) throw new HttpError(400, 'invalid_request', 'nothing to update');
  const now = Date.now();
  await runBatches(env.DB, updates.map(([field, list]) =>
    env.DB.prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    ).bind(BULK_CONFIG_KEYS[field], JSON.stringify(list), now),
  ));
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'bulk_config_update',
    tableName: 'settings', rowId: null,
    detail: updates.map(([f, l]) => `${f}=[${l.length}]`).join(', '),
  });
  return json(await readBulkConfig(env.DB), 200, req);
}

// ---------- factory dropdown options （五金/家具下单选项） ----------
// Shared option lists for hardware/furniture order + product fields,
// edited in hub Settings > Master Data (same bulk.edit gate as the
// garment sizes/styles/colours), stored as one JSON settings row.
// Orders bootstrap carries them so the orders site caches them on
// device and ordering never needs a live connection for options.
const FACTORY_OPTION_FIELDS = {
  hardware: ['category', 'material', 'color', 'surface_treatment', 'unit'],
  furniture: ['category', 'board_material', 'fabric', 'color', 'unit'],
};
function optPair(zh, en) { return { zh, en }; }
const DEFAULT_FACTORY_OPTIONS = {
  hardware: {
    category: [optPair('门锁', 'Door Lock'), optPair('合页', 'Hinge'), optPair('把手', 'Handle'), optPair('滑轨', 'Drawer Slide'), optPair('螺丝', 'Screw'), optPair('其他', 'Other')],
    material: [optPair('铁', 'Iron'), optPair('钢', 'Steel'), optPair('不锈钢', 'Stainless Steel'), optPair('铝合金', 'Aluminium Alloy'), optPair('铜', 'Copper'), optPair('塑料', 'Plastic')],
    color: [optPair('银色', 'Silver'), optPair('黑色', 'Black'), optPair('金色', 'Gold'), optPair('白色', 'White'), optPair('灰色', 'Grey')],
    surface_treatment: [optPair('喷漆', 'Spray Paint'), optPair('电镀', 'Electroplated'), optPair('拉丝', 'Brushed'), optPair('抛光', 'Polished'), optPair('镀锌', 'Galvanized')],
    unit: [optPair('个', 'pcs'), optPair('套', 'set'), optPair('箱', 'box'), optPair('公斤', 'kg'), optPair('米', 'm')],
  },
  furniture: {
    category: [optPair('桌', 'Table'), optPair('椅', 'Chair'), optPair('床', 'Bed'), optPair('柜', 'Cabinet'), optPair('沙发', 'Sofa'), optPair('其他', 'Other')],
    board_material: [optPair('实木', 'Solid Wood'), optPair('密度板', 'MDF'), optPair('刨花板', 'Particle Board'), optPair('多层板', 'Plywood'), optPair('金属', 'Metal'), optPair('玻璃', 'Glass')],
    fabric: [optPair('布艺', 'Fabric'), optPair('皮革', 'Leather'), optPair('科技布', 'Tech Fabric'), optPair('无', 'None')],
    color: [optPair('原木色', 'Natural Wood'), optPair('白色', 'White'), optPair('黑色', 'Black'), optPair('灰色', 'Grey'), optPair('胡桃色', 'Walnut')],
    unit: [optPair('件', 'pcs'), optPair('套', 'set'), optPair('张', 'piece'), optPair('个', 'pc')],
  },
};
// One option list: array of {zh, en} (plain strings accepted, zh = string).
// Returns null when malformed; empty array is valid (all options removed).
function validFactoryOptionList(v) {
  if (!Array.isArray(v) || v.length > 100) return null;
  const out = [];
  const seen = new Set();
  for (const item of v) {
    let zh = '', en = '';
    if (typeof item === 'string') zh = item.trim();
    else if (item && typeof item === 'object') {
      zh = String(item.zh == null ? '' : item.zh).trim();
      en = String(item.en == null ? '' : item.en).trim();
    } else return null;
    if (!zh && !en) return null;
    if (zh.length > 40 || en.length > 40) return null;
    const key = (zh || en).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ zh: zh || en, en });
  }
  return out;
}
function mergeFactoryOptions(stored) {
  const out = {};
  for (const factory of Object.keys(FACTORY_OPTION_FIELDS)) {
    out[factory] = {};
    for (const field of FACTORY_OPTION_FIELDS[factory]) {
      const list = stored && stored[factory] ? validFactoryOptionList(stored[factory][field]) : null;
      out[factory][field] = list !== null && stored[factory][field] !== undefined
        ? list
        : DEFAULT_FACTORY_OPTIONS[factory][field].map((o) => ({ ...o }));
    }
  }
  return out;
}
async function readFactoryOptions(db) {
  let stored = null;
  try {
    const row = await db.prepare('SELECT value FROM settings WHERE key = ?')
      .bind('factory_options').first();
    if (row) stored = JSON.parse(row.value);
  } catch { /* settings table absent: defaults apply */ }
  return mergeFactoryOptions(stored);
}
async function handleGetFactoryOptions(req, env, user) {
  const p = user.permissions;
  if (!factoryPerm(user, 'hardware_view') && !factoryPerm(user, 'furniture_view') &&
      !factoryPerm(user, 'hardware_create') && !factoryPerm(user, 'furniture_create') &&
      !hasPerm(p, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission to view factory options');
  }
  return json({ factory_options: await readFactoryOptions(env.DB) }, 200, req);
}
async function handlePostFactoryOptions(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.edit');
  }
  const body = await readJson(req);
  const input = (body && body.factory_options) || body || {};
  const current = await readFactoryOptions(env.DB);
  let changed = 0;
  for (const factory of Object.keys(FACTORY_OPTION_FIELDS)) {
    if (!input[factory] || typeof input[factory] !== 'object') continue;
    for (const field of FACTORY_OPTION_FIELDS[factory]) {
      if (input[factory][field] === undefined) continue;
      const list = validFactoryOptionList(input[factory][field]);
      if (list === null) {
        throw new HttpError(400, 'invalid_request',
          `invalid ${factory}.${field}: array of {zh, en}, each <= 40 chars, at most 100 items`);
      }
      current[factory][field] = list;
      changed++;
    }
  }
  if (!changed) throw new HttpError(400, 'invalid_request', 'nothing to update');
  await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
  ).bind('factory_options', JSON.stringify(current), Date.now()).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'factory_options_update',
    tableName: 'settings', rowId: null,
    detail: 'factory dropdown options updated',
  });
  return json({ factory_options: current }, 200, req);
}

// ---------- admin: audit log / clear / backup ----------

async function handleAdminAuditLog(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'users');
  const url = new URL(req.url);
  let limit = Number.parseInt(url.searchParams.get('limit') || '100', 10);
  if (!Number.isFinite(limit)) limit = 100;
  limit = Math.min(200, Math.max(1, limit));
  let offset = Number.parseInt(url.searchParams.get('offset') || '0', 10);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  const res = await env.DB.prepare('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ? OFFSET ?')
    .bind(limit, offset)
    .all();
  const totalRow = await env.DB.prepare('SELECT COUNT(*) AS n FROM audit_log').first();
  return json({ entries: res.results || [], total: totalRow ? totalRow.n : 0 }, 200, req);
}

// Login records for Settings → 登录记录： who logged in when, success
// or failure, from what device. Admins with admin.users only (same
// gate as the audit log). Optional ?username= filters to one account.
async function handleAdminLoginLogs(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'users');
  await ensureAuxTables(env.DB);
  const url = new URL(req.url);
  let limit = Number.parseInt(url.searchParams.get('limit') || '200', 10);
  if (!Number.isFinite(limit)) limit = 200;
  limit = Math.min(500, Math.max(1, limit));
  let offset = Number.parseInt(url.searchParams.get('offset') || '0', 10);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  const filterName = (url.searchParams.get('username') || '').trim();
  const where = filterName ? 'WHERE username = ? COLLATE NOCASE' : '';
  const binds = filterName ? [filterName] : [];
  const res = await env.DB.prepare(
    `SELECT id, user_id, username, success, ip, device, created_at
     FROM login_logs ${where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`,
  ).bind(...binds, limit, offset).all();
  const totalRow = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM login_logs ${where}`,
  ).bind(...binds).first();
  const names = await env.DB.prepare(
    'SELECT DISTINCT username FROM login_logs ORDER BY username ASC',
  ).all();
  return json({
    entries: res.results || [],
    total: totalRow ? totalRow.n : 0,
    usernames: (names.results || []).map((r) => r.username),
  }, 200, req);
}

const CLEAR_SCOPE_TABLES = {
  warehouse: ['warehouse_sessions', 'warehouse_checks'],
  suit: ['suit_orders'],
  procurement: ['purchase_orders'],
  bulk: ['bulk_orders', 'customers'],
};
const ALL_BUSINESS_TABLES = [
  'warehouse_sessions',
  'warehouse_checks',
  'suit_orders',
  'purchase_orders',
  'bulk_orders',
  'customers',
];
// v36 clear scopes. Legacy scopes tombstone sync tables; the new
// scopes clear one module at a time:
//   hardware / furniture — that factory's orders (+ payments inside
//     the order JSON, attachment refs, linked surveys & approvals);
//     customers and the product library stay.
//   customers — CRM customers + all surveys/NPS; factory orders stay
//     (their customer snapshot fields are inside the order JSON).
//   surveys — surveys/NPS only; customers and orders stay.
//   fsa — deduction records only; employee list + standards stay.
//   approvals — every approval queue (pending + history); the
//     business data itself stays.
//   notifications — bell notifications only; push subscriptions stay.
//   all — everything above plus legacy tables and all notifications.
// Never cleared by any scope: accounts/permissions, bulk style
// library, factory product library, FSA employees, master-data
// options/settings, learning progress/certificates.
const CLEAR_SCOPES = new Set([
  'all', 'warehouse', 'suit', 'procurement', 'bulk',
  'hardware', 'furniture', 'customers', 'surveys', 'fsa',
  'approvals', 'notifications', 'attendance',
]);
const CLEAR_EPOCH_SCOPES = [
  'warehouse', 'suit', 'procurement', 'bulk', 'hardware', 'furniture',
  'customers', 'surveys', 'fsa', 'approvals', 'notifications', 'attendance',
];
const APPROVAL_TABLES = [
  'delete_requests', 'edit_requests', 'order_status_requests',
  'bulk_edit_requests', 'bulk_payment_delete_requests',
  'factory_approval_requests', 'wh2_approvals', 'wh2_exceptions',
];
// v41 warehouse v2 business tables cleared with the warehouse (and
// all) scope. wh2_items (catalog) and wh2_people (personal cards)
// are kept, like accounts and the style library.
const WH2_CLEAR_TABLES = [
  'wh2_rolls', 'wh2_bags', 'wh2_movements', 'wh2_grants',
  'wh2_purchase_checks', 'wh2_pickups', 'wh2_counts',
  'wh2_approvals', 'wh2_exceptions', 'wh2_operations',
];

async function handleAdminClear(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'clear');
  const body = await readJson(req);
  const scope = body.scope;
  if (!CLEAR_SCOPES.has(scope)) {
    throw new HttpError(400, 'invalid_request', 'invalid clear scope');
  }
  if (body.confirm !== true) throw new HttpError(400, 'confirm_required', 'clear requires confirm:true');
  const isAll = scope === 'all';
  const tables = isAll ? ALL_BUSINESS_TABLES : (CLEAR_SCOPE_TABLES[scope] || []);
  const factories = isAll ? ['hardware', 'furniture']
    : (scope === 'hardware' || scope === 'furniture' ? [scope] : []);
  const clearCustomers = isAll || scope === 'customers';
  const clearAllSurveys = isAll || scope === 'customers' || scope === 'surveys';
  const clearFsa = isAll || scope === 'fsa';
  const clearAttendance = isAll || scope === 'attendance';
  const clearApprovals = isAll || scope === 'approvals';
  const clearAllNotifications = isAll || scope === 'notifications';
  const clearWarehouseV2 = isAll || scope === 'warehouse';
  // Epoch must strictly increase even for two clears in one
  // millisecond, so phones can always tell a new clear happened.
  const prevEpochs = await readClearEpochs(env.DB);
  const now = Math.max(Date.now(),
    ...CLEAR_EPOCH_SCOPES.map((k) => (prevEpochs[k] || 0) + 1));
  await ensureAuxTables(env.DB);
  const optional = async (name) => tableExists(env.DB, name);
  const has = {};
  for (const t of ['low_stock_alerts', 'codes', 'po_stocked_in', 'delete_requests', 'edit_requests', 'notifications', 'audit_log', 'photo_objects', 'order_status_requests', 'bulk_edit_requests', 'bulk_payment_delete_requests', 'file_objects', 'crm_customers', 'factory_orders', 'factory_products', 'crm_surveys', 'factory_approval_requests', 'fsa_deductions', 'bulk_styles', 'wh2_items', 'wh2_people', 'attendance_punches', 'attendance_records', 'attendance_imports', 'attendance_audit', ...WH2_CLEAR_TABLES]) {
    has[t] = await optional(t);
  }
  const rowsOf = async (table, where = '', binds = []) => {
    // Legacy sync tables are not in the `has` probe list; querying
    // them must still work or clear counts report 0 for rows that
    // were really tombstoned. Missing table -> empty, never fail.
    try {
      const r = await env.DB.prepare(`SELECT * FROM ${table} ${where}`).bind(...binds).all();
      return r.results || [];
    } catch { return []; }
  };

  // Candidate attachment keys from everything being cleared, minus
  // keys still referenced by data that stays (product/style library,
  // the other factory, kept customers/orders/surveys/deductions).
  const candidateKeys = new Set();
  const keptKeys = new Set();
  const newlyTombstoned = {};
  for (const table of tables) {
    const rows = await rowsOf(table);
    let fresh = 0;
    for (const r of rows) {
      collectPhotoKeys(r.data, candidateKeys);
      if (r.deleted !== 1) fresh += 1;
    }
    newlyTombstoned[table] = fresh;
  }
  for (const table of ALL_BUSINESS_TABLES) {
    if (tables.includes(table)) continue;
    for (const r of await rowsOf(table)) {
      if (r.deleted !== 1) collectPhotoKeys(r.data, keptKeys);
    }
  }

  // Factory orders in scope + their linked surveys / approvals.
  const factoryOrderRows = has.factory_orders ? await rowsOf('factory_orders') : [];
  const clearedOrderIds = new Set();
  const clearedOrderNos = [];
  let factoryOrdersCleared = 0;
  for (const r of factoryOrderRows) {
    if (factories.includes(r.factory)) {
      if (r.deleted !== 1) {
        factoryOrdersCleared += 1;
        clearedOrderIds.add(r.id);
        collectPhotoKeys(r.data, candidateKeys);
        try {
          const d = JSON.parse(r.data || '{}');
          if (d && d.order_no) clearedOrderNos.push(String(d.order_no));
        } catch { /* ignore */ }
      }
    } else if (r.deleted !== 1) {
      collectPhotoKeys(r.data, keptKeys);
    }
  }
  const surveyRows = has.crm_surveys ? await rowsOf('crm_surveys') : [];
  const clearedSurveyIds = new Set();
  let surveysCleared = 0;
  for (const r of surveyRows) {
    if (r.deleted === 1) continue;
    const linked = clearAllSurveys ||
      factories.includes(r.factory) || factories.includes(r.order_source) ||
      (r.order_id && clearedOrderIds.has(r.order_id));
    if (linked) {
      surveysCleared += 1;
      clearedSurveyIds.add(r.id);
      collectPhotoKeys(r.data, candidateKeys);
    } else {
      collectPhotoKeys(r.data, keptKeys);
    }
  }
  const customerRows = has.crm_customers ? await rowsOf('crm_customers') : [];
  let customersCleared = 0;
  for (const r of customerRows) {
    if (r.deleted === 1) continue;
    if (clearCustomers) {
      customersCleared += 1;
      collectPhotoKeys(r.data, candidateKeys);
    } else {
      collectPhotoKeys(r.data, keptKeys);
    }
  }
  const deductionRows = has.fsa_deductions ? await rowsOf('fsa_deductions') : [];
  for (const r of deductionRows) {
    collectPhotoKeys(r.photos, clearFsa ? candidateKeys : keptKeys);
  }
  // Libraries always stay: their files are never deleted by a clear.
  if (has.factory_products) {
    for (const r of await rowsOf('factory_products')) {
      if (r.deleted !== 1) collectPhotoKeys(r.data, keptKeys);
    }
  }
  if (has.bulk_styles) {
    for (const r of await rowsOf('bulk_styles')) {
      if (r.photo_key) keptKeys.add(r.photo_key);
      collectPhotoKeys(r.pattern_files, keptKeys);
    }
  }
  // Warehouse v2: signature/bag photos of cleared entities are
  // candidates; catalog item photos and card records stay.
  if (clearWarehouseV2) {
    for (const t of WH2_CLEAR_TABLES) {
      if (!has[t]) continue;
      for (const r of await rowsOf(t)) collectPhotoKeys(r.data, candidateKeys);
    }
  }
  for (const t of ['wh2_items', 'wh2_people']) {
    if (has[t]) {
      for (const r of await rowsOf(t)) {
        if (r.deleted !== 1) collectPhotoKeys(r.data, keptKeys);
      }
    }
  }
  // Orphan sweeps for single-owner file sites, still minus kept keys.
  const orphanSites = [];
  if (isAll || scope === 'bulk') orphanSites.push('bulk');
  if (clearCustomers) orphanSites.push('crm');
  if (clearFsa) orphanSites.push('fsa');
  if (has.file_objects && orphanSites.length) {
    const ph = orphanSites.map(() => '?').join(',');
    for (const r of await rowsOf('file_objects', `WHERE site IN (${ph})`, orphanSites)) {
      if (r.key) candidateKeys.add(r.key);
    }
  }
  const deleteKeys = [...candidateKeys].filter((k) => !keptKeys.has(k));

  const stmts = [];
  const labels = [];
  const countOverrides = {};
  const add = (label, stmt) => { labels.push(label); stmts.push(stmt); };
  const addChunkedIn = (label, sqlPrefix, values, extraBinds = []) => {
    for (let i = 0; i < values.length; i += 80) {
      const chunk = values.slice(i, i + 80);
      add(label, env.DB.prepare(
        `${sqlPrefix} (${chunk.map(() => '?').join(',')})`,
      ).bind(...extraBinds, ...chunk));
    }
  };
  for (const table of tables) {
    add(table, env.DB.prepare(
      `UPDATE ${table} SET data = '{}', deleted = 1, updated_at = ?, updated_by = ?`,
    ).bind(now, user.id));
  }
  if (clearWarehouseV2) {
    for (const t of WH2_CLEAR_TABLES) {
      if (has[t]) add(t, env.DB.prepare(`DELETE FROM ${t}`));
    }
  }
  if (factories.length && has.factory_orders) {
    const ph = factories.map(() => '?').join(',');
    add('factory_orders', env.DB.prepare(
      `UPDATE factory_orders SET data = '{}', deleted = 1, updated_at = ?, updated_by = ? WHERE factory IN (${ph})`,
    ).bind(now, user.id, ...factories));
    countOverrides.factory_orders = factoryOrdersCleared;
  }
  if (clearCustomers && has.crm_customers) {
    add('crm_customers', env.DB.prepare(
      "UPDATE crm_customers SET data = '{}', deleted = 1, updated_at = ?, updated_by = ?",
    ).bind(now, user.id));
    countOverrides.crm_customers = customersCleared;
  }
  if ((clearAllSurveys || factories.length) && has.crm_surveys) {
    if (clearAllSurveys) {
      add('crm_surveys', env.DB.prepare(
        "UPDATE crm_surveys SET data = '{}', deleted = 1, updated_at = ?, updated_by = ?",
      ).bind(now, user.id));
    } else if (clearedSurveyIds.size) {
      addChunkedIn('crm_surveys',
        "UPDATE crm_surveys SET data = '{}', deleted = 1, updated_at = ?, updated_by = ? WHERE id IN",
        [...clearedSurveyIds], [now, user.id]);
    }
    countOverrides.crm_surveys = surveysCleared;
  }
  if (clearFsa && has.fsa_deductions) {
    add('fsa_deductions', env.DB.prepare('DELETE FROM fsa_deductions'));
  }
  // v44 attendance: punches / records / imports / audit go; the FSA
  // employee list and attendance settings (incl. API key) stay.
  if (clearAttendance) {
    for (const t of ['attendance_punches', 'attendance_records', 'attendance_imports', 'attendance_audit']) {
      if (has[t]) add(t, env.DB.prepare(`DELETE FROM ${t}`));
    }
  }
  // Approvals: full clear for approvals/all; linked rows for factory,
  // customer and survey clears; legacy scope filtering otherwise.
  if (clearApprovals) {
    for (const t of APPROVAL_TABLES) {
      if (has[t]) add(t, env.DB.prepare(`DELETE FROM ${t}`));
    }
  } else {
    if (has.factory_approval_requests && (factories.length || clearedSurveyIds.size)) {
      if (factories.length) {
        const ph = factories.map(() => '?').join(',');
        add('factory_approval_requests', env.DB.prepare(
          `DELETE FROM factory_approval_requests WHERE factory IN (${ph})`,
        ).bind(...factories));
      }
      if (clearedOrderIds.size) {
        addChunkedIn('factory_approval_requests',
          'DELETE FROM factory_approval_requests WHERE order_id IN', [...clearedOrderIds]);
      }
      if (clearedSurveyIds.size) {
        addChunkedIn('factory_approval_requests',
          'DELETE FROM factory_approval_requests WHERE survey_id IN', [...clearedSurveyIds]);
      }
    }
    if (has.delete_requests && tables.length) {
      const placeholders = tables.map(() => '?').join(',');
      add('delete_requests', env.DB.prepare(
        `DELETE FROM delete_requests WHERE table_name IN (${placeholders})`,
      ).bind(...tables));
    }
    if (scope === 'warehouse' && has.edit_requests) {
      add('edit_requests', env.DB.prepare('DELETE FROM edit_requests'));
    }
    if (scope === 'bulk') {
      if (has.order_status_requests) add('order_status_requests', env.DB.prepare('DELETE FROM order_status_requests'));
      if (has.bulk_edit_requests) add('bulk_edit_requests', env.DB.prepare('DELETE FROM bulk_edit_requests'));
      if (has.bulk_payment_delete_requests) add('bulk_payment_delete_requests', env.DB.prepare('DELETE FROM bulk_payment_delete_requests'));
    }
  }
  if ((isAll || scope === 'warehouse') && has.low_stock_alerts) {
    add('low_stock_alerts', env.DB.prepare('DELETE FROM low_stock_alerts'));
  }
  if ((isAll || scope === 'warehouse') && has.codes) {
    add('codes', env.DB.prepare('DELETE FROM codes'));
  }
  if ((isAll || scope === 'warehouse' || scope === 'procurement') && has.po_stocked_in) {
    add('po_stocked_in', env.DB.prepare('DELETE FROM po_stocked_in'));
  }
  if (has.notifications) {
    if (clearAllNotifications) {
      add('notifications', env.DB.prepare('DELETE FROM notifications'));
    } else if (scope === 'approvals') {
      add('notifications', env.DB.prepare(
        "DELETE FROM notifications WHERE type LIKE '%approval%' OR type LIKE '%_request' OR type LIKE '%_decision'",
      ));
    } else {
      const legacySql = {
        warehouse: "type IN ('edit_request', 'edit_decision', 'low_stock', 'warehouse2_approval', 'warehouse2_approval_decision') OR link IN ('warehouse', 'warehouse-lookup', 'admin-edit-requests') OR (type = 'delete_request' AND body LIKE '%申请删除仓库盘点的一行数据%')",
        suit: "link = 'suit' OR (type = 'delete_request' AND body LIKE '%申请删除西装定制的一行数据%')",
        procurement: "type = 'po_new' OR link = 'procurement' OR (type = 'delete_request' AND body LIKE '%申请删除采购单的一行数据%')",
        bulk: "type IN ('order_status_request', 'order_status_decision', 'order_edit_request', 'order_edit_decision', 'payment_delete_request', 'payment_delete_decision') OR link = 'bulk' OR (type = 'delete_request' AND (body LIKE '%申请删除大货订单的一行数据%' OR body LIKE '%申请删除客户的一行数据%'))",
      };
      if (legacySql[scope]) {
        const notifTables = scope === 'warehouse'
          ? [...tables, 'wh2_items', 'wh2_approvals', 'wh2_exceptions']
          : tables;
        const placeholders = notifTables.map(() => '?').join(',');
        add('notifications', env.DB.prepare(
          `DELETE FROM notifications WHERE table_name IN (${placeholders}) OR (table_name IS NULL AND (${legacySql[scope]}))`,
        ).bind(...notifTables));
      } else if (scope === 'customers') {
        add('notifications', env.DB.prepare(
          "DELETE FROM notifications WHERE table_name IN ('crm_customers', 'crm_surveys') OR type IN ('crm_followup', 'crm_low_nps')",
        ));
      } else if (scope === 'surveys') {
        add('notifications', env.DB.prepare(
          "DELETE FROM notifications WHERE table_name = 'crm_surveys' OR type IN ('crm_followup', 'crm_low_nps')",
        ));
      } else if (scope === 'fsa') {
        add('notifications', env.DB.prepare(
          "DELETE FROM notifications WHERE table_name = 'fsa_deductions'",
        ));
      } else if (factories.length) {
        // Factory notifications carry the order number / id in the
        // body; match those so the other factory's bell stays.
        const needles = [...clearedOrderIds, ...clearedOrderNos].filter(Boolean);
        for (let i = 0; i < needles.length; i += 40) {
          const chunk = needles.slice(i, i + 40);
          const cond = chunk.map(() => 'instr(body, ?) > 0').join(' OR ');
          add('notifications', env.DB.prepare(
            `DELETE FROM notifications WHERE table_name IN ('factory_orders', 'crm_surveys') AND (${cond})`,
          ).bind(...chunk));
        }
      }
    }
  }
  if (has.audit_log && (isAll || CLEAR_SCOPE_TABLES[scope])) {
    const auditSql = {
      all: "table_name IN ('warehouse_sessions', 'warehouse_checks', 'wh2_items', 'wh2_people', 'wh2_rolls', 'wh2_bags', 'wh2_movements', 'wh2_grants', 'wh2_purchase_checks', 'wh2_pickups', 'wh2_counts', 'wh2_approvals', 'wh2_exceptions', 'wh2_operations', 'suit_orders', 'purchase_orders', 'bulk_orders', 'customers', 'crm_customers', 'factory_orders', 'crm_surveys', 'fsa_deductions', 'factory_approval_requests') OR action IN ('edit_request_create', 'edit_request_approve', 'edit_request_reject', 'po_stock_in', 'po_stock_in_duplicate', 'settings_update', 'order_status_change', 'order_status_request', 'order_status_approve', 'order_status_reject', 'order_edit_request', 'order_edit_approve', 'order_edit_reject', 'payment_delete', 'payment_delete_request', 'payment_delete_approve', 'payment_delete_reject', 'file_upload', 'bulk_config_update', 'clear') OR action LIKE 'crm_%' OR action LIKE 'factory_%' OR action LIKE 'warehouse2_%' OR action IN ('fsa_deduct', 'fsa_deduction_cancel', 'fsa_deduction_uphold')",
      warehouse: "table_name IN ('warehouse_sessions', 'warehouse_checks', 'wh2_items', 'wh2_people', 'wh2_rolls', 'wh2_bags', 'wh2_movements', 'wh2_grants', 'wh2_purchase_checks', 'wh2_pickups', 'wh2_counts', 'wh2_approvals', 'wh2_exceptions', 'wh2_operations') OR action LIKE 'warehouse2_%' OR action IN ('edit_request_create', 'edit_request_approve', 'edit_request_reject', 'po_stock_in', 'po_stock_in_duplicate', 'settings_update') OR (action = 'clear' AND (detail LIKE 'warehouse:%' OR detail LIKE 'all:%'))",
      suit: "table_name = 'suit_orders' OR (action = 'clear' AND (detail LIKE 'suit:%' OR detail LIKE 'all:%'))",
      procurement: "table_name = 'purchase_orders' OR action IN ('po_stock_in', 'po_stock_in_duplicate') OR (action = 'clear' AND (detail LIKE 'procurement:%' OR detail LIKE 'all:%'))",
      bulk: "table_name IN ('bulk_orders', 'customers') OR action IN ('order_status_change', 'order_status_request', 'order_status_approve', 'order_status_reject', 'order_edit_request', 'order_edit_approve', 'order_edit_reject', 'payment_delete', 'payment_delete_request', 'payment_delete_approve', 'payment_delete_reject', 'file_upload', 'bulk_config_update') OR (action = 'clear' AND (detail LIKE 'orders:%' OR detail LIKE 'all:%'))",
    };
    if (auditSql[scope]) {
      add('audit_log', env.DB.prepare(`DELETE FROM audit_log WHERE ${auditSql[scope]}`));
    }
  }
  if (deleteKeys.length) {
    if (has.file_objects) {
      addChunkedIn('file_objects', 'DELETE FROM file_objects WHERE key IN', deleteKeys);
    }
    if (has.photo_objects) {
      addChunkedIn('photo_objects', 'DELETE FROM photo_objects WHERE key IN', deleteKeys);
    }
  }
  // Epoch stamps ride in the same batch: if they cannot be written
  // the clear fails loudly instead of reporting success while phones
  // keep their pre-clear local records and pending uploads.
  const epochScopes = isAll ? CLEAR_EPOCH_SCOPES : [scope];
  for (const epochScope of epochScopes) {
    add('clear_epoch_' + epochScope, env.DB.prepare(
      'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
    ).bind('clear_epoch_' + epochScope, String(now), now));
  }
  let results;
  try {
    results = await runBatches(env.DB, stmts);
  } catch (err) {
    // Batches apply in order; earlier batches may already be
    // committed. Clearing is idempotent, so report the scope and
    // let the admin safely retry.
    const e = new HttpError(500, 'clear_failed', `clear of scope ${scope} failed part-way; safe to retry`);
    e.extra = { scope, retryable: true };
    throw e;
  }
  const cleared = {};
  labels.forEach((label, i) => {
    if (label.startsWith('clear_epoch_')) return;
    if (label in countOverrides) { cleared[label] = countOverrides[label]; return; }
    const changes = results[i]?.meta?.changes || 0;
    if (tables.includes(label)) cleared[label] = newlyTombstoned[label];
    else cleared[label] = (cleared[label] || 0) + changes;
  });
  for (const k of Object.keys(countOverrides)) {
    if (!(k in cleared)) cleared[k] = countOverrides[k];
  }
  const warnings = [];
  let photosDeleted = 0;
  let filesDeleted = 0;
  for (const key of deleteKeys) {
    try {
      await env.PHOTOS.delete(key);
      if (key.startsWith('photos/')) photosDeleted += 1;
      else filesDeleted += 1;
    } catch { warnings.push(`file delete failed: ${key}`); }
  }
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'clear',
    tableName: null, rowId: null,
    detail: scope + ':' + JSON.stringify(cleared),
  });
  if (isAll || scope === 'warehouse' || scope === 'procurement') {
    await evaluateLowStock(env.DB, {});
  }
  return json({ ok: true, scope, cleared_at: now, cleared, photos_deleted: photosDeleted, files_deleted: filesDeleted, warnings }, 200, req);
}

async function handleAdminBackup(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'users');
  requireAdminPerm(user, 'permissions');
  const exportObj = await buildExport(env.DB);
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'backup_download',
    tableName: null, rowId: null, detail: JSON.stringify(exportObj.manifest.counts),
  });
  return json(exportObj, 200, req);
}

// ---------- low-stock settings (v4) ----------

// Any logged-in user may read the effective settings: the warehouse
// site calls this on the goods-lookup page to learn the threshold
// (it falls back to 10 when the call fails, e.g. before migrate-v4).
async function handleGetSettings(req, env, user) {
  if (user.role !== 'admin' && !hasPerm(user.permissions, 'warehouse', 'view') &&
      !wh2Perm(user, 'query') && !wh2Perm(user, 'pdaDevice')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse2.query');
  }
  const settings = await getLowStockSettings(env.DB);
  // Recipient ids are account metadata: only admins / warehouse
  // managers see them; plain warehouse viewers get the threshold.
  const canSeeRecipients = user.role === 'admin' ||
    hasPerm(user.permissions, 'warehouse', 'manage') ||
    wh2Perm(user, 'catalogManage') || wh2Perm(user, 'approve');
  return json(
    {
      low_stock_threshold: settings.threshold,
      low_stock_recipients: canSeeRecipients ? settings.recipients : null,
      low_stock_recipients_default: canSeeRecipients ? settings.recipientsIsDefault : null,
      default_threshold: settings.threshold,
      recipient_ids: canSeeRecipients ? settings.recipients : null,
      recipients_is_default: canSeeRecipients ? settings.recipientsIsDefault : null,
    },
    200,
    req,
  );
}

async function handlePostSettings(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'permissions');
  const body = await readJson(req);
  const hasThreshold = body.low_stock_threshold !== undefined || body.default_threshold !== undefined;
  const hasRecipients = body.low_stock_recipients !== undefined || body.recipient_ids !== undefined;
  if (!hasThreshold && !hasRecipients) throw new HttpError(400, 'invalid_request', 'nothing to update');
  // Validate EVERYTHING before writing anything: an invalid recipient
  // list must not leave a half-applied threshold behind.
  let threshold;
  if (hasThreshold) {
    threshold = parseThresholdValue(body.low_stock_threshold !== undefined ? body.low_stock_threshold : body.default_threshold);
    if (threshold === null) {
      throw new HttpError(400, 'invalid_request', 'invalid low_stock_threshold');
    }
  }
  let recipientIds;
  if (hasRecipients) {
    recipientIds = body.low_stock_recipients !== undefined ? body.low_stock_recipients : body.recipient_ids;
    if (!Array.isArray(recipientIds) || recipientIds.length > 100 ||
        recipientIds.some((id) => typeof id !== 'string' || !id || id.length > 128)) {
      throw new HttpError(400, 'invalid_request', 'invalid recipient_ids');
    }
    recipientIds = [...new Set(recipientIds)];
    if (recipientIds.length) {
      let found = 0;
      for (let i = 0; i < recipientIds.length; i += 90) {
        const chunk = recipientIds.slice(i, i + 90);
        const res = await env.DB.prepare(
          `SELECT COUNT(*) AS n FROM users WHERE id IN (${chunk.map(() => '?').join(',')})`,
        ).bind(...chunk).first();
        found += res?.n || 0;
      }
      if (found !== recipientIds.length) throw new HttpError(400, 'unknown_recipient', 'one or more recipient ids do not exist');
    }
  }
  const now = Date.now();
  const stmts = [];
  if (hasThreshold) {
    stmts.push(env.DB.prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    ).bind('low_stock_threshold', String(threshold), now));
  }
  if (hasRecipients) {
    stmts.push(env.DB.prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    ).bind('low_stock_recipients', JSON.stringify(recipientIds), now));
  }
  await runBatches(env.DB, stmts);
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'settings_update',
    tableName: 'settings', rowId: null,
    detail: [hasThreshold ? 'low_stock_threshold=' + threshold : null,
             hasRecipients ? 'low_stock_recipients=[' + recipientIds.length + ']' : null].filter(Boolean).join(', '),
  });
  await evaluateLowStock(env.DB, {});
  const settings = await getLowStockSettings(env.DB);
  return json(
    { low_stock_threshold: settings.threshold, low_stock_recipients: settings.recipients, low_stock_recipients_default: settings.recipientsIsDefault, default_threshold: settings.threshold, recipient_ids: settings.recipients, recipients_is_default: settings.recipientsIsDefault },
    200,
    req,
  );
}

async function handleListNotifications(req, env, user) {
  const url = new URL(req.url);
  let limit = Number.parseInt(url.searchParams.get('limit') || '50', 10);
  if (!Number.isFinite(limit)) limit = 50;
  limit = Math.min(100, Math.max(1, limit));
  let offset = Number.parseInt(url.searchParams.get('offset') || '0', 10);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  // ?site=hub|learn scopes the bell to one system (workbench
  // sites pass hub, learning site passes learn). No site = all
  // (old clients).
  const siteParam = url.searchParams.get('site');
  const siteSql = siteParam === 'hub' || siteParam === 'learn'
    ? ` AND ${notificationSiteSql(siteParam)}` : '';
  const res = await env.DB.prepare(
    `SELECT id, type, title, body, link, created_at, read_at FROM notifications WHERE user_id = ?${siteSql} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
  )
    .bind(user.id, limit, offset)
    .all();
  const unreadRow = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND read_at IS NULL${siteSql}`,
  )
    .bind(user.id)
    .first();
  return json(
    {
      notifications: res.results || [],
      unread_count: unreadRow ? unreadRow.n : 0,
    },
    200,
    req,
  );
}

// Mark the caller's own notifications as read: either a list of ids
// ({ids: [...]}) or all of them ({all: true}). Rows belonging to
// another user are never touched (the UPDATE is scoped by user_id),
// so passing someone else's id simply marks nothing.
async function handleMarkNotificationsRead(req, env, user) {
  const body = await readJson(req);
  const now = Date.now();
  let result;
  if (body.all === true) {
    // {all:true, site:'hub'|'learn'} only clears that system's
    // bell; no site clears everything (old clients).
    const siteSql = body.site === 'hub' || body.site === 'learn'
      ? ` AND ${notificationSiteSql(body.site)}` : '';
    result = await env.DB.prepare(
      `UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL${siteSql}`,
    )
      .bind(now, user.id)
      .run();
  } else if (Array.isArray(body.ids) && body.ids.length > 0) {
    const ids = [...new Set(body.ids.filter((id) => typeof id === 'string' && id && id.length <= 128))];
    if (ids.length === 0 || ids.length > 500) throw new HttpError(400, 'invalid_request', 'invalid ids');
    let read = 0;
    for (let i = 0; i < ids.length; i += 90) {
      const chunk = ids.slice(i, i + 90);
      const r = await env.DB.prepare(
        `UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL AND id IN (${chunk.map(() => '?').join(',')})`,
      ).bind(now, user.id, ...chunk).run();
      read += r?.meta?.changes || 0;
    }
    return json({ read }, 200, req);
  } else {
    throw new HttpError(400, 'invalid_request');
  }
  const read = result && result.meta ? result.meta.changes : 0;
  return json({ read }, 200, req);
}

// ---------- learning site (v13) ----------
//
// Courses, durations and the question bank are static config in code;
// per-user state (assignments / progress / quiz / certificates) is in
// the learn_* D1 tables (migrate-v13.sql), videos in R2 under
// learn/videos/<course_id>.mp4. Answers exist ONLY here on the
// server: question payloads never carry the correct index, quiz
// option order is shuffled per session and stored in D1, and grading
// is server-side. A quiz passes only with a perfect score, which
// issues the course certificate (one per user/course).
//
// Access: every learn route needs learn.access (admins always pass),
// except certificate verification, which any logged-in user may use
// (that is its point — a boss without learn access can check a cert).
// Watching / progress / quiz for a course additionally need that
// course assigned to the user; admins may preview unassigned.

const LEARN_COURSES = [
  { id: 'overview', title_zh: '总介绍', title_en: 'Overview', duration_seconds: 348 },
  { id: 'bulk', title_zh: '大货下单', title_en: 'Bulk Orders', duration_seconds: 286 },
  { id: 'suit', title_zh: '西装定制', title_en: 'Suit Customisation', duration_seconds: 212 },
  { id: 'warehouse', title_zh: '仓储系统', title_en: 'Warehouse', duration_seconds: 278 },
  { id: 'procurement', title_zh: '采购', title_en: 'Procurement', duration_seconds: 137,
    // One course, two video versions (same quiz, same certificate,
    // one shared progress row). The learner picks a version when
    // opening the course; each version has its own duration, R2
    // object and furthest-position record (see variant_progress).
    variants: [
      { id: 'en', label_zh: '英文版', label_en: 'English Version',
        duration_seconds: 137, video_key: 'learn/videos/procurement.mp4' },
      { id: 'zh', label_zh: '中文版', label_en: 'Chinese Version',
        duration_seconds: 103, video_key: 'learn/videos/procurement-zh.mp4' },
    ] },
  { id: 'fsa', title_zh: 'FSA稽核', title_en: 'FSA Audit', duration_seconds: 173 },
  { id: 'hardware', title_zh: '五金厂下单', title_en: 'Hardware Factory Orders', duration_seconds: 268 },
  { id: 'furniture', title_zh: '家具厂下单', title_en: 'Furniture Factory Orders', duration_seconds: 261 },
  { id: 'customers', title_zh: '客户管理', title_en: 'Customers', duration_seconds: 265 },
  { id: 'nps', title_zh: '电话回访与NPS', title_en: 'Follow-up Calls & NPS', duration_seconds: 283 },
];
const LEARN_COURSE_BY_ID = Object.fromEntries(LEARN_COURSES.map((c) => [c.id, c]));
const LEARN_QUIZ_SIZE = 10;
const LEARN_COMPLETE_RATIO = 0.98;
const LEARN_HEARTBEAT_TOLERANCE_SECONDS = 3;
// Furthest a first heartbeat (or a spammed one) can claim beyond the
// real watched time the server has actually seen elapse. Bounds the
// +3s tolerance so rapid-fire heartbeats cannot skip the video:
// max_position can never run more than this far ahead of real time.
const LEARN_POSITION_SLACK_SECONDS = 15;
// Real-time credit per heartbeat is capped, so pausing for an hour
// does not bank an hour of seek allowance. The learning site should
// heartbeat every few seconds while playing (well under this cap).
const LEARN_HEARTBEAT_MAX_CREDIT_SECONDS = 30;
const LEARN_DEADLINE_WARN_MS = 3 * 24 * 60 * 60 * 1000;
// Lifetime of the ?vt= stream token minted by the course detail.
// Long enough for one sitting (pause/resume included); the detail is
// re-fetched on every player open, which mints a fresh one.
const LEARN_VIDEO_TOKEN_TTL_MS = 2 * 60 * 60 * 1000;

// Question bank: per course 20 quiz questions (single-choice /
// true-false, bilingual) drawn from the video scripts, plus 6
// in-video checkpoint questions pinned at at_seconds (20%-80% of the
// duration, only covering content before that point). `answer` is
// the index into `options` and never leaves the server.
const LEARN_QUESTIONS = {
  "overview": [
    {"id": "overview-q1", "question_zh": "ZPTB 系统一共有哪几个业务系统（不含工作台）？", "question_en": "How many business systems are there besides the hub?", "options": [{"zh": "两个", "en": "Two"}, {"zh": "五个：大货下单、西装定制、仓储、采购、FSA稽核", "en": "Five: Bulk Orders, Suit, Warehouse, Procurement, FSA"}, {"zh": "六个", "en": "Six"}, {"zh": "只有一个", "en": "One"}], "answer": 1},
    {"id": "overview-q2", "question_zh": "登录 ZPTB 系统应该从哪里进？", "question_en": "Where do you log in to the ZPTB system?", "options": [{"zh": "每个系统单独注册账号", "en": "Register separately on each system"}, {"zh": "不用登录直接用", "en": "No login needed"}, {"zh": "从工作台登录，一个账号通用", "en": "Log in at the hub; one account for all"}, {"zh": "用微信扫码", "en": "Scan with WeChat"}], "answer": 2},
    {"id": "overview-q3", "question_zh": "工作台首页的卡片为什么每个人看到的不一样？", "question_en": "Why does everyone see different cards on the hub home page?", "options": [{"zh": "按账号权限显示，没权限的系统不显示", "en": "Cards follow account permissions; no permission, no card"}, {"zh": "随机显示", "en": "They are random"}, {"zh": "按手机型号显示", "en": "They depend on the phone model"}, {"zh": "先到先得", "en": "First come, first served"}], "answer": 0},
    {"id": "overview-q4", "question_zh": "没登录时能看到系统里的业务数据。", "question_en": "You can see business data before logging in.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "overview-q5", "question_zh": "黄金法则：做完事情之后要点什么？", "question_en": "Golden rule: what do you tap after finishing work?", "options": [{"zh": "刷新", "en": "Refresh"}, {"zh": "一键上传服务器", "en": "One-tap upload to server"}, {"zh": "退出登录", "en": "Log out"}, {"zh": "删除", "en": "Delete"}], "answer": 1},
    {"id": "overview-q6", "question_zh": "一键上传按钮变成黄色是什么意思？", "question_en": "What does a yellow upload button mean?", "options": [{"zh": "系统坏了", "en": "The system is broken"}, {"zh": "有数据还没上传", "en": "There is data not yet uploaded"}, {"zh": "已经上传完了", "en": "Upload is finished"}, {"zh": "要充电了", "en": "Charge your phone"}], "answer": 1},
    {"id": "overview-q7", "question_zh": "「刷新拉取」的作用是什么？", "question_en": "What does Refresh / Pull do?", "options": [{"zh": "把自己的数据上传", "en": "Uploads your data"}, {"zh": "删除旧数据", "en": "Deletes old data"}, {"zh": "只下载别人上传的新数据，不上传", "en": "Downloads others' new data only; it does not upload"}, {"zh": "重启手机", "en": "Restarts the phone"}], "answer": 2},
    {"id": "overview-q8", "question_zh": "数据先存在自己手机上，点了一键上传，别人才能看到。", "question_en": "Data is saved on your phone first; others see it only after you upload.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 0},
    {"id": "overview-q9", "question_zh": "为什么同步要手动点，不做实时自动同步？", "question_en": "Why is sync manual instead of real-time?", "options": [{"zh": "赞比亚网络慢，手动上传更可靠", "en": "Internet in Zambia is slow; manual upload is more reliable"}, {"zh": "为了省电", "en": "To save battery"}, {"zh": "管理员忘了做", "en": "The admin forgot"}, {"zh": "手机不支持", "en": "Phones do not support it"}], "answer": 0},
    {"id": "overview-q10", "question_zh": "哪个系统打开页面会自动同步？", "question_en": "Which system auto-syncs when opened?", "options": [{"zh": "仓储", "en": "Warehouse"}, {"zh": "采购", "en": "Procurement"}, {"zh": "大货下单", "en": "Bulk Orders"}, {"zh": "西装定制历史订单", "en": "Suit order history"}], "answer": 3},
    {"id": "overview-q11", "question_zh": "右上角铃铛是做什么的？", "question_en": "What is the bell at the top right for?", "options": [{"zh": "闹钟", "en": "An alarm clock"}, {"zh": "通知：审批、低库存、新采购单等消息", "en": "Notifications: approvals, low stock, new POs"}, {"zh": "拍照", "en": "Taking photos"}, {"zh": "打电话", "en": "Making calls"}], "answer": 1},
    {"id": "overview-q12", "question_zh": "工作台首页订单进度里，红色标记的订单是什么意思？", "question_en": "On the hub order progress, what does a red order mean?", "options": [{"zh": "已交货", "en": "Delivered"}, {"zh": "逾期或 3 天内到期", "en": "Overdue or due within 3 days"}, {"zh": "金额最大", "en": "Largest amount"}, {"zh": "新订单", "en": "New order"}], "answer": 1},
    {"id": "overview-q13", "question_zh": "黄色标记的订单是什么意思？", "question_en": "What does a yellow order mean?", "options": [{"zh": "7 天内到期", "en": "Due within 7 days"}, {"zh": "已取消", "en": "Cancelled"}, {"zh": "没付订金", "en": "No deposit paid"}, {"zh": "客户是老客户", "en": "Returning customer"}], "answer": 0},
    {"id": "overview-q14", "question_zh": "上传到服务器的数据，自己可以随便删掉。", "question_en": "Once uploaded, you can delete data freely by yourself.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "overview-q15", "question_zh": "普通文员改订单状态、删订单，要经过什么？", "question_en": "What must happen when a clerk changes order status or deletes an order?", "options": [{"zh": "不用管，直接生效", "en": "Nothing; it applies at once"}, {"zh": "提交审批，老板/文员A/管理员批准才生效", "en": "Approval by boss / Clerk A / admin"}, {"zh": "等第二天自动生效", "en": "It applies the next day"}, {"zh": "重启系统", "en": "Restart the system"}], "answer": 1},
    {"id": "overview-q16", "question_zh": "尺码、款式、颜色这些基础资料在哪里改？", "question_en": "Where are sizes, styles and colours edited?", "options": [{"zh": "每个系统里各改各的", "en": "Separately in each system"}, {"zh": "工作台设置里改，各系统共用一份", "en": "In hub Settings; shared by all systems"}, {"zh": "不能改", "en": "They cannot be changed"}, {"zh": "在 Excel 里改", "en": "In Excel"}], "answer": 1},
    {"id": "overview-q17", "question_zh": "账号和权限由谁管理？", "question_en": "Who manages accounts and permissions?", "options": [{"zh": "每个人自己管", "en": "Each person manages their own"}, {"zh": "管理员在工作台设置里管", "en": "The admin, in hub Settings"}, {"zh": "客户管", "en": "Customers"}, {"zh": "不用管", "en": "Nobody needs to"}], "answer": 1},
    {"id": "overview-q18", "question_zh": "退出登录和账号显示只在工作台，其它系统页眉只有系统名、铃铛和返回工作台。", "question_en": "Account display and logout are only on the hub; other systems show the system name, bell and back-to-hub.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 0},
    {"id": "overview-q19", "question_zh": "货少到设定数量时，铃铛会通知谁？", "question_en": "When stock falls to the set level, who gets the bell notification?", "options": [{"zh": "所有客户", "en": "All customers"}, {"zh": "老板和采购（管理员可改通知人）", "en": "Boss and procurement (admin can change recipients)"}, {"zh": "没人", "en": "Nobody"}, {"zh": "车间工人", "en": "Workshop workers"}], "answer": 1},
    {"id": "overview-q20", "question_zh": "遇到不会用或系统出问题，应该找谁？", "question_en": "Who do you ask if you cannot use the system or something goes wrong?", "options": [{"zh": "客户", "en": "The customer"}, {"zh": "自己乱改数据", "en": "Change data at random"}, {"zh": "管理员", "en": "The admin"}, {"zh": "等它自己好", "en": "Wait for it to fix itself"}], "answer": 2},
  ],
  "bulk": [
    {"id": "bulk-q1", "question_zh": "大货下单系统是接什么订单用的？", "question_en": "What orders is Bulk Orders for?", "options": [{"zh": "西装单件定制", "en": "Single custom suits"}, {"zh": "校服、军装这类大单", "en": "Large orders such as school uniforms and military uniforms"}, {"zh": "仓库盘点", "en": "Warehouse stocktaking"}, {"zh": "国内采购", "en": "Purchasing in China"}], "answer": 1},
    {"id": "bulk-q2", "question_zh": "大货下单有哪四个入口？", "question_en": "What are the four entries in Bulk Orders?", "options": [{"zh": "新客户、老客户、查订单、待审批", "en": "New customer, Returning customer, Orders, Pending approvals"}, {"zh": "入库、查货、出库、查询", "en": "In, Check, Out, Lookup"}, {"zh": "开始定制、历史订单", "en": "Start, History"}, {"zh": "采购、运输、到货、入库", "en": "Purchase, Ship, Arrive, Stock in"}], "answer": 0},
    {"id": "bulk-q3", "question_zh": "新客户下单第一步要填什么？", "question_en": "What do you fill in first for a new customer?", "options": [{"zh": "量体数据", "en": "Measurements"}, {"zh": "姓名、公司、电话、交货日期、币种、订金", "en": "Name, company, phone, delivery date, currency, deposit"}, {"zh": "柜号", "en": "Container number"}, {"zh": "货号", "en": "Item code"}], "answer": 1},
    {"id": "bulk-q4", "question_zh": "币种可以选择哪几种？", "question_en": "Which currencies can you choose?", "options": [{"zh": "只有克瓦查", "en": "Kwacha only"}, {"zh": "克瓦查/美金/人民币/欧元", "en": "Kwacha / USD / CNY / EUR"}, {"zh": "只有美金", "en": "USD only"}, {"zh": "英镑/日元", "en": "GBP / JPY"}], "answer": 1},
    {"id": "bulk-q5", "question_zh": "一单只能做一款衣服。", "question_en": "One order can only contain one style.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "bulk-q6", "question_zh": "款式或颜色不够选时怎么办？", "question_en": "What if a style or colour is missing from the list?", "options": [{"zh": "随便选一个差不多的", "en": "Pick a similar one"}, {"zh": "找管理员在工作台设置里加", "en": "Ask the admin to add it in hub Settings"}, {"zh": "写在备注里就行不用管", "en": "Ignore it"}, {"zh": "取消订单", "en": "Cancel the order"}], "answer": 1},
    {"id": "bulk-q7", "question_zh": "选布料辅料时能看到什么数量？", "question_en": "What quantities do you see when picking fabric/accessories?", "options": [{"zh": "只看到总数量", "en": "Total only"}, {"zh": "剩余、已预留、可用数量", "en": "Remaining, reserved and available"}, {"zh": "看不到数量", "en": "No quantities"}, {"zh": "只看到价格", "en": "Price only"}], "answer": 1},
    {"id": "bulk-q8", "question_zh": "客户自己带布料时应该选什么？", "question_en": "What do you select if the customer brings their own fabric?", "options": [{"zh": "从仓库选一款", "en": "Pick one from the warehouse"}, {"zh": "选「自带」", "en": "Select customer-supplied (自带）"}, {"zh": "不填", "en": "Leave it blank"}, {"zh": "选最贵的", "en": "Pick the most expensive"}], "answer": 1},
    {"id": "bulk-q9", "question_zh": "填各码件数时，总件数怎么来？", "question_en": "How is the total quantity worked out?", "options": [{"zh": "自己手算填", "en": "You calculate it yourself"}, {"zh": "逐码填，系统自动算总件数", "en": "Fill each size; the system totals it"}, {"zh": "固定 100 件", "en": "Fixed at 100"}, {"zh": "客户说了算", "en": "The customer decides"}], "answer": 1},
    {"id": "bulk-q10", "question_zh": "填了单价之后，系统自动算什么？", "question_en": "After entering the unit price, what does the system calculate?", "options": [{"zh": "总价和尾款", "en": "Total price and balance due"}, {"zh": "交货日期", "en": "Delivery date"}, {"zh": "布料用量", "en": "Fabric usage"}, {"zh": "工人工资", "en": "Worker wages"}], "answer": 0},
    {"id": "bulk-q11", "question_zh": "特殊工艺要求应该写在哪里？", "question_en": "Where do special process requirements go?", "options": [{"zh": "不用写", "en": "Nowhere"}, {"zh": "工艺说明里，图片文件可以作附件附上", "en": "In the process notes; images/files can be attached"}, {"zh": "写在客户姓名里", "en": "In the customer name"}, {"zh": "口头告诉车间", "en": "Tell the workshop verbally"}], "answer": 1},
    {"id": "bulk-q12", "question_zh": "提交订单后生成什么？订单号怎么来？", "question_en": "What is generated on submit, and where does the order number come from?", "options": [{"zh": "生成排产单可打印导出，订单号自动生成", "en": "A production sheet to print/export; order number is automatic"}, {"zh": "什么都不生成", "en": "Nothing"}, {"zh": "生成发票，订单号手写", "en": "An invoice; write the number by hand"}, {"zh": "生成证书", "en": "A certificate"}], "answer": 0},
    {"id": "bulk-q13", "question_zh": "老客户下单怎么找老客户资料？", "question_en": "How do you find a returning customer's details?", "options": [{"zh": "重新填一遍", "en": "Type everything again"}, {"zh": "搜电话或姓名，资料自动带出来", "en": "Search phone or name; details fill in automatically"}, {"zh": "翻纸质本子", "en": "Search a paper notebook"}, {"zh": "问客户要订单号", "en": "Ask for an order number"}], "answer": 1},
    {"id": "bulk-q14", "question_zh": "布料用量必须在下单时填好，不能后补。", "question_en": "Fabric usage must be entered when ordering and cannot be added later.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "bulk-q15", "question_zh": "用量和纸样文件在哪里补？", "question_en": "Where do you add usage and pattern files?", "options": [{"zh": "查订单里，生产前补用量、上传纸样", "en": "In Orders, before production"}, {"zh": "工作台设置里", "en": "In hub Settings"}, {"zh": "采购系统里", "en": "In Procurement"}, {"zh": "不能补", "en": "They cannot be added"}], "answer": 0},
    {"id": "bulk-q16", "question_zh": "普通文员改订单或删订单，怎么才生效？", "question_en": "How do a clerk's edit or delete take effect?", "options": [{"zh": "直接生效", "en": "Immediately"}, {"zh": "提交审批，老板/文员A/管理员批准才生效", "en": "After approval by boss / Clerk A / admin"}, {"zh": "第二天生效", "en": "The next day"}, {"zh": "客户批准", "en": "Customer approval"}], "answer": 1},
    {"id": "bulk-q17", "question_zh": "订单状态有哪几个？", "question_en": "What are the order statuses?", "options": [{"zh": "待生产、生产中、已交货", "en": "Pending, Producing, Delivered"}, {"zh": "已付款、未付款", "en": "Paid, Unpaid"}, {"zh": "入库、出库", "en": "In, Out"}, {"zh": "新客户、老客户", "en": "New, Returning"}], "answer": 0},
    {"id": "bulk-q18", "question_zh": "普通文员改订单状态不用审批。", "question_en": "A clerk can change order status without approval.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "bulk-q19", "question_zh": "下完单的黄金法则是什么？", "question_en": "What is the golden rule after placing an order?", "options": [{"zh": "关掉页面", "en": "Close the page"}, {"zh": "点一键上传服务器，黄色就是有待上传", "en": "Tap upload; yellow means pending upload"}, {"zh": "打印十份", "en": "Print ten copies"}, {"zh": "等别人上传", "en": "Wait for others"}], "answer": 1},
    {"id": "bulk-q20", "question_zh": "「刷新」在大货系统里是做什么？", "question_en": "What does Refresh do in Bulk Orders?", "options": [{"zh": "上传自己的订单", "en": "Uploads your orders"}, {"zh": "只下载别人的新单", "en": "Downloads others' new orders only"}, {"zh": "删除订单", "en": "Deletes orders"}, {"zh": "改状态", "en": "Changes status"}], "answer": 1},
  ],
  "suit": [
    {"id": "suit-q1", "question_zh": "西装定制系统有两个入口，是哪两个？", "question_en": "What are the two entries in Suit Customisation?", "options": [{"zh": "新客户、老客户", "en": "New, Returning"}, {"zh": "开始定制衣服、查看历史订单", "en": "Start customising, Order history"}, {"zh": "入库、出库", "en": "In, Out"}, {"zh": "采购、查货", "en": "Purchase, Check"}], "answer": 1},
    {"id": "suit-q2", "question_zh": "第一步客户信息要填什么？", "question_en": "What goes in step 1, customer info?", "options": [{"zh": "姓名、电话、交货日期，选做什么衣服", "en": "Name, phone, delivery date, garment types"}, {"zh": "柜号和船期", "en": "Container and shipping date"}, {"zh": "各码件数", "en": "Quantities per size"}, {"zh": "货号", "en": "Item code"}], "answer": 0},
    {"id": "suit-q3", "question_zh": "西装、夹克、裤子可以多选，一单做几件。", "question_en": "Suit, jacket and trousers can be multi-selected in one order.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 0},
    {"id": "suit-q4", "question_zh": "订单号是怎么来的？", "question_en": "Where does the order number come from?", "options": [{"zh": "手写编一个", "en": "Make one up"}, {"zh": "系统自动生成", "en": "Generated automatically"}, {"zh": "客户提供", "en": "From the customer"}, {"zh": "用客户电话当单号", "en": "Use the phone number"}], "answer": 1},
    {"id": "suit-q5", "question_zh": "第二步量体一共有多少个数据？", "question_en": "How many measurements are there in step 2?", "options": [{"zh": "10 个", "en": "10"}, {"zh": "20 个", "en": "20"}, {"zh": "31 个", "en": "31"}, {"zh": "50 个", "en": "50"}], "answer": 2},
    {"id": "suit-q6", "question_zh": "量体应该怎么填？", "question_en": "How should measurements be entered?", "options": [{"zh": "量一个填一个", "en": "Measure one, enter one"}, {"zh": "全部量完凭记忆填", "en": "Measure all, then fill from memory"}, {"zh": "抄上一单的", "en": "Copy the last order"}, {"zh": "估算就行", "en": "Estimate them"}], "answer": 0},
    {"id": "suit-q7", "question_zh": "体型特点怎么记录？", "question_en": "How are body features recorded?", "options": [{"zh": "不用记录", "en": "Not recorded"}, {"zh": "点标签选", "en": "Tap the tags"}, {"zh": "画图", "en": "Draw a picture"}, {"zh": "写在姓名里", "en": "In the name field"}], "answer": 1},
    {"id": "suit-q8", "question_zh": "第三步选材料，面料和纽扣按什么选？", "question_en": "In step 3, how are fabric and buttons chosen?", "options": [{"zh": "按颜色随便选", "en": "By colour at random"}, {"zh": "按仓库货号选，拍照附上，备注写清", "en": "By warehouse code, with photos and clear remarks"}, {"zh": "客户自己去买", "en": "Customer buys them"}, {"zh": "不用选", "en": "No need to choose"}], "answer": 1},
    {"id": "suit-q9", "question_zh": "款式细节（比如领型、口袋）怎么选？", "question_en": "How are style details chosen?", "options": [{"zh": "点标签选", "en": "Tap the tags"}, {"zh": "不用选", "en": "Skip them"}, {"zh": "写在电话号码里", "en": "In the phone field"}, {"zh": "版师自己猜", "en": "The pattern maker guesses"}], "answer": 0},
    {"id": "suit-q10", "question_zh": "第四步订单单要做什么？", "question_en": "What do you do in step 4, the order sheet?", "options": [{"zh": "直接提交不用看", "en": "Submit without checking"}, {"zh": "核对全部信息再生成订单单", "en": "Check everything, then generate the sheet"}, {"zh": "只看价格", "en": "Check price only"}, {"zh": "删掉照片", "en": "Delete photos"}], "answer": 1},
    {"id": "suit-q11", "question_zh": "导出 Word 打印出来是给谁用的？", "question_en": "Who is the printed Word export for?", "options": [{"zh": "客户收藏", "en": "The customer"}, {"zh": "版师照着做的单，两页双面打印", "en": "The pattern maker; two pages, double-sided"}, {"zh": "仓库入库", "en": "Warehouse stock-in"}, {"zh": "采购对单", "en": "Procurement checking"}], "answer": 1},
    {"id": "suit-q12", "question_zh": "导出的 Word 还能导入回来继续改。", "question_en": "The exported Word file can be imported back to continue editing.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 0},
    {"id": "suit-q13", "question_zh": "历史订单里能看到谁的订单？", "question_en": "Whose orders appear in Order history?", "options": [{"zh": "只有自己的", "en": "Only your own"}, {"zh": "所有人的，自动同步汇到这里", "en": "Everyone's; they sync here automatically"}, {"zh": "只有老板的", "en": "Only the boss's"}, {"zh": "只有今天的", "en": "Only today's"}], "answer": 1},
    {"id": "suit-q14", "question_zh": "西装订单状态有哪几个？", "question_en": "What are the suit order statuses?", "options": [{"zh": "待生产、生产中、已交货", "en": "Pending, Producing, Delivered"}, {"zh": "已付款、未付款", "en": "Paid, Unpaid"}, {"zh": "入库、出库", "en": "In, Out"}, {"zh": "新、老", "en": "New, Returning"}], "answer": 0},
    {"id": "suit-q15", "question_zh": "快到期的西装订单会在哪里提醒？", "question_en": "Where are soon-due suit orders flagged?", "options": [{"zh": "采购系统", "en": "Procurement"}, {"zh": "工作台订单进度", "en": "Hub order progress"}, {"zh": "仓库查询", "en": "Warehouse lookup"}, {"zh": "哪里都不提醒", "en": "Nowhere"}], "answer": 1},
    {"id": "suit-q16", "question_zh": "量体数据填错了不用改，版师会自己看出来。", "question_en": "Wrong measurements do not need fixing; the pattern maker will notice.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "suit-q17", "question_zh": "照片什么时候同步到服务器？", "question_en": "When do photos sync to the server?", "options": [{"zh": "永远不同步", "en": "Never"}, {"zh": "联网后自动同步", "en": "Automatically when online"}, {"zh": "打印时同步", "en": "When printing"}, {"zh": "月底同步", "en": "At month end"}], "answer": 1},
    {"id": "suit-q18", "question_zh": "西装系统的黄金法则是什么？", "question_en": "What is the golden rule for the suit system?", "options": [{"zh": "打开页面自动同步，但做完确认一下同步成功", "en": "It auto-syncs on open; still confirm sync succeeded"}, {"zh": "永远不用联网", "en": "Never go online"}, {"zh": "每天删一次订单", "en": "Delete orders daily"}, {"zh": "只用纸质单", "en": "Paper only"}], "answer": 0},
    {"id": "suit-q19", "question_zh": "交货日期应该填在哪里？", "question_en": "Where is the delivery date entered?", "options": [{"zh": "第一步客户信息里", "en": "Step 1, customer info"}, {"zh": "量体里", "en": "In measurements"}, {"zh": "备注里随便写", "en": "Anywhere in remarks"}, {"zh": "不用填", "en": "Not needed"}], "answer": 0},
    {"id": "suit-q20", "question_zh": "遇到问题找谁？", "question_en": "Who do you ask when there is a problem?", "options": [{"zh": "客户", "en": "The customer"}, {"zh": "管理员", "en": "The admin"}, {"zh": "版师", "en": "The pattern maker"}, {"zh": "没人", "en": "Nobody"}], "answer": 1},
  ],
  "warehouse": [
    {"id": "warehouse-q1", "question_zh": "新版仓储布料怎么管理？", "question_en": "How is fabric managed in the new Warehouse?", "options": [{"zh": "按总数记一个数", "en": "One total number"}, {"zh": "按每一卷管理，每卷有自己的标签和唯一码", "en": "Roll by roll; every roll has its own label and code"}, {"zh": "不用记", "en": "Not recorded"}, {"zh": "只记颜色", "en": "Colour only"}], "answer": 1},
    {"id": "warehouse-q2", "question_zh": "手机或电脑上仓储有哪四个入口？", "question_en": "What are the four entries on phone/computer?", "options": [{"zh": "入库、领料、提货、盘点查货", "en": "Stock In, Issue, Pickup, Count/Check"}, {"zh": "货品资料、仓库货物查询、出入库记录、设置", "en": "Goods Catalog, Goods Lookup, Stock Movements, Settings"}, {"zh": "下单、客户、采购、FSA", "en": "Orders, Customers, Procurement, FSA"}, {"zh": "只有一个入口", "en": "Only one entry"}], "answer": 1},
    {"id": "warehouse-q3", "question_zh": "巴枪主页四个大入口是什么？", "question_en": "What are the four big PDA entries?", "options": [{"zh": "入库、领料、提货、盘点查货", "en": "Stock In, Issue, Pickup, Count/Check"}, {"zh": "货品资料、查询、记录、设置", "en": "Catalog, Lookup, Records, Settings"}, {"zh": "下单、收款、交货、回访", "en": "Order, Pay, Deliver, Follow-up"}, {"zh": "打印、拍照、签字、上传", "en": "Print, Photo, Sign, Upload"}], "answer": 0},
    {"id": "warehouse-q4", "question_zh": "全仓有几台巴枪？", "question_en": "How many PDAs does the warehouse have?", "options": [{"zh": "每人一台", "en": "One per person"}, {"zh": "一台，全仓共用", "en": "One, shared by the whole warehouse"}, {"zh": "三台", "en": "Three"}, {"zh": "不用巴枪", "en": "No PDA"}], "answer": 1},
    {"id": "warehouse-q5", "question_zh": "扫一次个人卡之后，同一件事还要反复扫卡吗？", "question_en": "After scanning your card once, must you scan it again for the same task?", "options": [{"zh": "要，每扫一件货扫一次卡", "en": "Yes, before every item"}, {"zh": "不用，一直做同一件事，换人点一下就行", "en": "No; keep working, switch person in one tap"}, {"zh": "要扫客户的卡", "en": "Scan the customer's card"}, {"zh": "不用卡也能改数量", "en": "Quantities can change without a card"}], "answer": 1},
    {"id": "warehouse-q6", "question_zh": "没有有权限的个人卡，能改库存数量吗？", "question_en": "Without a permitted personal card, can quantities be changed?", "options": [{"zh": "能", "en": "Yes"}, {"zh": "不能", "en": "No"}], "answer": 1},
    {"id": "warehouse-q7", "question_zh": "布卷入库要填什么？", "question_en": "What do you enter for a fabric roll stock-in?", "options": [{"zh": "只填颜色", "en": "Colour only"}, {"zh": "扫册子码，填这一卷的米数和缸号", "en": "Scan the book code; enter metres and lot number"}, {"zh": "填客户电话", "en": "Customer phone"}, {"zh": "什么都不填", "en": "Nothing"}], "answer": 1},
    {"id": "warehouse-q8", "question_zh": "布卷什么时候才算入库、库存才增加？", "question_en": "When does a roll count as stocked in?", "options": [{"zh": "打印标签时", "en": "When the label prints"}, {"zh": "把标签贴好、点确认之后", "en": "After sticking the label on and confirming"}, {"zh": "货到门口时", "en": "When goods reach the door"}, {"zh": "上传之后才算", "en": "Only after upload"}], "answer": 1},
    {"id": "warehouse-q9", "question_zh": "标签没打出来怎么办？", "question_en": "The label did not print. What do you do?", "options": [{"zh": "重新入库一次", "en": "Stock in again"}, {"zh": "补打同一张标签，不要重复入库", "en": "Reprint the same label; do not stock in again"}, {"zh": "手写一张", "en": "Write one by hand"}, {"zh": "不管了", "en": "Ignore it"}], "answer": 1},
    {"id": "warehouse-q10", "question_zh": "辅料入库怎么管？", "question_en": "How are accessories stocked in?", "options": [{"zh": "每一颗一个码", "en": "One code per piece"}, {"zh": "按数量入库，同一种辅料共用一个袋子标签", "en": "By quantity; one shared bag label per item"}, {"zh": "不用入库", "en": "No stock-in"}, {"zh": "按米数", "en": "By metres"}], "answer": 1},
    {"id": "warehouse-q11", "question_zh": "成品袋入库要写清什么？", "question_en": "What must a finished bag stock-in record?", "options": [{"zh": "只写总件数", "en": "Total pieces only"}, {"zh": "每一袋每个码多少件", "en": "How many pieces of each size in the bag"}, {"zh": "客户电话", "en": "Customer phone"}, {"zh": "布料缸号", "en": "Fabric lot"}], "answer": 1},
    {"id": "warehouse-q12", "question_zh": "领布的正确顺序是什么？", "question_en": "What is the correct issue order?", "options": [{"zh": "先拿布再扫码", "en": "Take fabric, scan later"}, {"zh": "扫负责人个人卡→扫排产单订单码→逐卷扫标签整卷领", "en": "Head's card → order code on production sheet → scan each roll whole"}, {"zh": "文员账号直接领", "en": "Clerk account issues directly"}, {"zh": "扫客户卡→拿布", "en": "Customer card, then take fabric"}], "answer": 1},
    {"id": "warehouse-q13", "question_zh": "领布时要填领多少米吗？", "question_en": "When issuing fabric, do you enter metres?", "options": [{"zh": "要，填领的米数", "en": "Yes, enter metres taken"}, {"zh": "不用，整卷领走", "en": "No; rolls are issued whole"}], "answer": 1},
    {"id": "warehouse-q14", "question_zh": "文员账号自己能领布吗？", "question_en": "Can a clerk account issue fabric by itself?", "options": [{"zh": "能", "en": "Yes"}, {"zh": "不能，要扫裁床/工厂负责人卡，文员跟着核对", "en": "No; the head's card is needed, clerk follows to check"}], "answer": 1},
    {"id": "warehouse-q15", "question_zh": "裁完剩下的余布怎么退？", "question_en": "How is leftover fabric returned?", "options": [{"zh": "扔掉", "en": "Throw it away"}, {"zh": "裁床负责人扫原卷标签，填剩余米数退回", "en": "Cutting head scans the original roll label and enters remaining metres"}, {"zh": "重新入库成新卷", "en": "Stock in as a new roll"}, {"zh": "放车间不用管", "en": "Leave it in the workshop"}], "answer": 1},
    {"id": "warehouse-q16", "question_zh": "客户提货的正确做法是什么？", "question_en": "What is the correct pickup process?", "options": [{"zh": "客户自己拿走就行", "en": "Customer just takes the bags"}, {"zh": "扫提货码→逐袋扫码→扫齐后客户签字", "en": "Scan pickup code → scan every bag → customer signs"}, {"zh": "只扫一袋代表全部", "en": "Scan one bag for all"}, {"zh": "先签字再找货", "en": "Sign first, find goods later"}], "answer": 1},
    {"id": "warehouse-q17", "question_zh": "国内货查货在哪里做、怎么做？", "question_en": "Where and how are domestic goods checked?", "options": [{"zh": "直接入库不用查", "en": "Stock in directly, no check"}, {"zh": "在盘点查货里对着采购单逐行查，可分批到分批入库", "en": "In Count/Check, line by line against the PO; batches are OK"}, {"zh": "在客户管理里查", "en": "In Customers"}, {"zh": "打电话问采购", "en": "Phone purchasing"}], "answer": 1},
    {"id": "warehouse-q18", "question_zh": "盘点发现数量有差异怎么办？", "question_en": "Count shows a difference. What happens?", "options": [{"zh": "自己改掉", "en": "Fix it yourself"}, {"zh": "提交等审批，审批人核对调账，自己不能批自己", "en": "Submit for approval; approver adjusts; never approve your own"}, {"zh": "不管", "en": "Ignore it"}, {"zh": "清零重来", "en": "Reset to zero"}], "answer": 1},
    {"id": "warehouse-q19", "question_zh": "仓库货物查询里同一种布怎么显示？", "question_en": "How does the same fabric show in Goods Lookup?", "options": [{"zh": "每一卷一条，排很多条", "en": "One row per roll, many rows"}, {"zh": "只显示一条汇总，点进去看每一卷；已领走的不显示", "en": "One summary row; tap to see each roll; issued rolls hidden"}, {"zh": "不显示布料", "en": "Fabric is hidden"}, {"zh": "只显示已领走的", "en": "Only issued rolls show"}], "answer": 1},
    {"id": "warehouse-q20", "question_zh": "没网时扫码记录怎么办？", "question_en": "No network: what happens to scan records?", "options": [{"zh": "不能干活", "en": "Work must stop"}, {"zh": "先存巴枪本机，黄色待上传，有网点上传；冲突不覆盖、记异常", "en": "Saved on the PDA, yellow pending; upload when back; conflicts never overwrite"}, {"zh": "记在纸上", "en": "Write on paper"}, {"zh": "自动删除", "en": "Auto-deleted"}], "answer": 1},
  ],
  "procurement": [
    {"id": "procurement-q1", "question_zh": "采购系统是给谁用的？", "question_en": "Who is the Procurement system for?", "options": [{"zh": "赞比亚车间", "en": "Zambia workshop"}, {"zh": "国内采购填采购单，赞比亚仓储查货入库", "en": "China purchasing writes POs; Zambia warehouse checks and stocks in"}, {"zh": "客户下单", "en": "Customers ordering"}, {"zh": "版师", "en": "Pattern makers"}], "answer": 1},
    {"id": "procurement-q2", "question_zh": "新建采购单逐行填什么？", "question_en": "What goes in each PO row?", "options": [{"zh": "货品、数量、颜色尺码、拍照", "en": "Item, quantity, colour/size, photo"}, {"zh": "量体数据", "en": "Measurements"}, {"zh": "各码件数", "en": "Quantities per size"}, {"zh": "客户电话", "en": "Customer phone"}], "answer": 0},
    {"id": "procurement-q3", "question_zh": "采购单的货品种类跟仓储是同一种类。", "question_en": "PO item kinds are the same kinds as in Warehouse.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 0},
    {"id": "procurement-q4", "question_zh": "运输信息要填什么？", "question_en": "What transport info is entered?", "options": [{"zh": "海运还是空运、发货日期、预计到货、柜号", "en": "Sea/air, ship date, ETA, container number"}, {"zh": "司机姓名", "en": "Driver name"}, {"zh": "车牌号", "en": "Plate number"}, {"zh": "不用填", "en": "Nothing"}], "answer": 0},
    {"id": "procurement-q5", "question_zh": "采购单导出 Excel 是给谁对单的？", "question_en": "Who is the exported PO Excel for?", "options": [{"zh": "客户", "en": "The customer"}, {"zh": "文员对单", "en": "The clerk to check against"}, {"zh": "版师", "en": "The pattern maker"}, {"zh": "老板收藏", "en": "The boss"}], "answer": 1},
    {"id": "procurement-q6", "question_zh": "上传采购单时要选什么？", "question_en": "What do you choose when uploading a PO?", "options": [{"zh": "谁能看这张单", "en": "Who can see this PO"}, {"zh": "交货日期", "en": "Delivery date"}, {"zh": "币种", "en": "Currency"}, {"zh": "款式", "en": "Style"}], "answer": 0},
    {"id": "procurement-q7", "question_zh": "采购单默认谁能看？", "question_en": "Who can see a PO by default?", "options": [{"zh": "只有自己", "en": "Only you"}, {"zh": "所有人，也可以只选几个人", "en": "Everyone, or only selected people"}, {"zh": "只有客户", "en": "Only customers"}, {"zh": "没人", "en": "Nobody"}], "answer": 1},
    {"id": "procurement-q8", "question_zh": "管理员能看到全部采购单。", "question_en": "The admin can see all purchase orders.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 0},
    {"id": "procurement-q9", "question_zh": "上传后，赞比亚文员在哪里看到这张单？", "question_en": "After upload, where does the Zambia clerk see the PO?", "options": [{"zh": "西装历史订单", "en": "Suit history"}, {"zh": "仓储查货里自动出现", "en": "It appears automatically in Warehouse checking"}, {"zh": "大货查订单", "en": "Bulk orders"}, {"zh": "看不到", "en": "Nowhere"}], "answer": 1},
    {"id": "procurement-q10", "question_zh": "赞比亚文员对采购单做什么之后才能入库？", "question_en": "What must the Zambia clerk do before stocking in?", "options": [{"zh": "逐行确认数量后一键入库", "en": "Confirm quantities row by row, then one-tap stock-in"}, {"zh": "直接入库", "en": "Stock in directly"}, {"zh": "删掉采购单", "en": "Delete the PO"}, {"zh": "等一个月", "en": "Wait a month"}], "answer": 0},
    {"id": "procurement-q11", "question_zh": "同一张采购单可以重复入库多次。", "question_en": "The same PO can be stocked in repeatedly.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "procurement-q12", "question_zh": "两个人同时改同一张采购单会怎样？", "question_en": "What if two people edit the same PO at once?", "options": [{"zh": "系统会提醒，以最新上传为准", "en": "The system warns; the latest upload wins"}, {"zh": "两份都保留合并", "en": "Both merge"}, {"zh": "单子被删除", "en": "The PO is deleted"}, {"zh": "没影响", "en": "No effect"}], "answer": 0},
    {"id": "procurement-q13", "question_zh": "改采购单之前应该先做什么？", "question_en": "What should you do before editing a PO?", "options": [{"zh": "先刷新拿到最新版", "en": "Refresh to get the latest version"}, {"zh": "先删除", "en": "Delete it first"}, {"zh": "先导出十份", "en": "Export ten copies"}, {"zh": "什么都不用", "en": "Nothing"}], "answer": 0},
    {"id": "procurement-q14", "question_zh": "采购的黄金法则是什么？", "question_en": "What is the procurement golden rule?", "options": [{"zh": "填完点一键上传，黄色待上传，刷新只下载", "en": "Upload when done; yellow = pending; refresh only downloads"}, {"zh": "填完关页面", "en": "Close the page"}, {"zh": "只发微信照片", "en": "Send WeChat photos only"}, {"zh": "月底一起传", "en": "Upload monthly"}], "answer": 0},
    {"id": "procurement-q15", "question_zh": "预计到货时间填在哪里？", "question_en": "Where is the ETA entered?", "options": [{"zh": "运输信息里", "en": "In the transport info"}, {"zh": "备注里随便写", "en": "Anywhere in remarks"}, {"zh": "不用填", "en": "Not needed"}, {"zh": "货品名称里", "en": "In the item name"}], "answer": 0},
    {"id": "procurement-q16", "question_zh": "柜号是填什么的？", "question_en": "What is the container number for?", "options": [{"zh": "记录这批货装在哪个柜子", "en": "Which container the goods are in"}, {"zh": "客户编号", "en": "Customer number"}, {"zh": "订单号", "en": "Order number"}, {"zh": "货号", "en": "Item code"}], "answer": 0},
    {"id": "procurement-q17", "question_zh": "采购单不用拍照，写名字就行。", "question_en": "PO rows do not need photos; names are enough.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 1},
    {"id": "procurement-q18", "question_zh": "海运和空运在哪里选？", "question_en": "Where do you choose sea or air freight?", "options": [{"zh": "运输信息里", "en": "In the transport info"}, {"zh": "工作台设置", "en": "Hub Settings"}, {"zh": "仓储查询", "en": "Warehouse lookup"}, {"zh": "不用选", "en": "No need to choose"}], "answer": 0},
    {"id": "procurement-q19", "question_zh": "只想让某几个文员看一张采购单，怎么做？", "question_en": "How do you limit a PO to a few clerks?", "options": [{"zh": "上传时只选那几个人", "en": "Select only those people at upload"}, {"zh": "把单子藏起来", "en": "Hide the PO"}, {"zh": "改个名字", "en": "Rename it"}, {"zh": "做不到", "en": "Impossible"}], "answer": 0},
    {"id": "procurement-q20", "question_zh": "遇到问题找谁？", "question_en": "Who do you ask when there is a problem?", "options": [{"zh": "客户", "en": "The customer"}, {"zh": "管理员", "en": "The admin"}, {"zh": "船公司", "en": "The shipping line"}, {"zh": "没人", "en": "Nobody"}], "answer": 1},
  ],
  "fsa": [
    {"id": "fsa-q1", "question_zh": "FSA 是什么？", "question_en": "What does FSA stand for?", "options": [{"zh": "工厂标准稽核员", "en": "Factory Standards Auditor"}, {"zh": "仓库管理员", "en": "Warehouse keeper"}, {"zh": "客户代表", "en": "Customer representative"}, {"zh": "机器维修员", "en": "Machine repairer"}], "answer": 0},
    {"id": "fsa-q2", "question_zh": "稽核的原则是什么？", "question_en": "What are the audit principles?", "options": [{"zh": "看心情", "en": "Depends on mood"}, {"zh": "公平、看得见、马上兑现，所有人同一套规矩", "en": "Fair, visible and immediate; same rules for everyone"}, {"zh": "只查新人", "en": "Only new staff are checked"}, {"zh": "月底才算", "en": "Settled at month end"}], "answer": 1},
    {"id": "fsa-q3", "question_zh": "新员工上岗前要做什么？", "question_en": "What must new staff do before starting work?", "options": [{"zh": "先学员工守则，签字知晓后再上岗", "en": "Learn the code of conduct and sign before starting"}, {"zh": "先做一个月再学", "en": "Work a month first"}, {"zh": "不用学", "en": "Nothing"}, {"zh": "只学机器", "en": "Only learn the machine"}], "answer": 0},
    {"id": "fsa-q4", "question_zh": "订单信息可以拍照发到外面吗？", "question_en": "Can order information be photographed and sent outside?", "options": [{"zh": "可以", "en": "Yes"}, {"zh": "不可以，订单信息不能外传", "en": "No; order information must not be shared outside"}, {"zh": "只发朋友圈可以", "en": "Only on social media"}, {"zh": "下班后可以", "en": "After work it is fine"}], "answer": 1},
    {"id": "fsa-q5", "question_zh": "每月满分是多少分，怎样重算？", "question_en": "What is the full monthly score and how does it reset?", "options": [{"zh": "100 分，每月重算", "en": "100 points, reset every month"}, {"zh": "50 分，不重算", "en": "50 points, never resets"}, {"zh": "1000 分", "en": "1000 points"}, {"zh": "没有分数", "en": "There are no points"}], "answer": 0},
    {"id": "fsa-q6", "question_zh": "桌面不整齐、衣服乱放扣几分？", "question_en": "How many points for an untidy desk or clothes left around?", "options": [{"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 20 分", "en": "Minus 20"}], "answer": 0},
    {"id": "fsa-q7", "question_zh": "对扣分不服怎么办？", "question_en": "What if you disagree with a deduction?", "options": [{"zh": "找稽核吵架", "en": "Argue with the auditor"}, {"zh": "可向管理层申诉一次，管理层决定维持或取消", "en": "Appeal once to management, who decide to keep or cancel it"}, {"zh": "不来上班", "en": "Stay away from work"}, {"zh": "改掉记录", "en": "Change the record"}], "answer": 1},
    {"id": "fsa-q8", "question_zh": "下班桌面没整理、机器未关机扣几分？", "question_en": "How many points for leaving the desk untidy or the machine on after work?", "options": [{"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 20 分", "en": "Minus 20"}, {"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 10 分", "en": "Minus 10"}], "answer": 2},
    {"id": "fsa-q9", "question_zh": "干活时玩手机扣几分？", "question_en": "How many points for using a phone while working?", "options": [{"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 20 分", "en": "Minus 20"}, {"zh": "不扣分", "en": "No deduction"}], "answer": 0},
    {"id": "fsa-q10", "question_zh": "在吃饭区域外吃东西、饭盒进车间扣几分？", "question_en": "How many points for eating outside the eating area or bringing food boxes into the workshop?", "options": [{"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 20 分", "en": "Minus 20"}], "answer": 1},
    {"id": "fsa-q11", "question_zh": "QC 查漏扣几分？", "question_en": "How many points when QC misses a defect?", "options": [{"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 20 分", "en": "Minus 20"}], "answer": 2},
    {"id": "fsa-q12", "question_zh": "返工没复查就放行扣几分？", "question_en": "How many points for sending rework out without a re-check?", "options": [{"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "不扣分", "en": "No deduction"}], "answer": 0},
    {"id": "fsa-q13", "question_zh": "断针没找回、机器问题瞒报扣几分？", "question_en": "How many points for a broken needle not found or hiding a machine problem?", "options": [{"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 20 分", "en": "Minus 20"}], "answer": 1},
    {"id": "fsa-q14", "question_zh": "组长包庇组员扣几分？", "question_en": "How many points for a team leader covering up for members?", "options": [{"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 20 分", "en": "Minus 20"}, {"zh": "扣 2 分", "en": "Minus 2"}], "answer": 2},
    {"id": "fsa-q15", "question_zh": "偷布料边角料、拍照外发款式价格扣几分？", "question_en": "How many points for stealing fabric/offcuts or sending out photos of styles/prices?", "options": [{"zh": "扣 20 分", "en": "Minus 20"}, {"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 2 分", "en": "Minus 2"}], "answer": 0},
    {"id": "fsa-q16", "question_zh": "喝酒上班、打架、带外人进车间扣几分？", "question_en": "How many points for drinking at work, fighting, or bringing outsiders into the workshop?", "options": [{"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 20 分", "en": "Minus 20"}, {"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 2 分", "en": "Minus 2"}], "answer": 1},
    {"id": "fsa-q17", "question_zh": "座位自检表什么时候签，写什么？", "question_en": "When is the seat self-check form signed and what goes on it?", "options": [{"zh": "只早上签，写姓名", "en": "Morning only, name"}, {"zh": "早上和下午都签，员工编号加签字", "en": "Morning and afternoon, employee number and signature"}, {"zh": "下班签，写电话", "en": "After work, phone number"}, {"zh": "不用签", "en": "No signing needed"}], "answer": 1},
    {"id": "fsa-q18", "question_zh": "系统里扣分先输什么？", "question_en": "In the system, what is entered first for a deduction?", "options": [{"zh": "座位号", "en": "Seat number"}, {"zh": "员工编号，再填座位号和条款、拍照确认", "en": "Employee number, then seat number and clause, photos and confirm"}, {"zh": "客户姓名", "en": "Customer name"}, {"zh": "订单号", "en": "Order number"}], "answer": 1},
    {"id": "fsa-q19", "question_zh": "电视通报什么时候播，播什么？", "question_en": "When is the TV notice shown and what does it show?", "options": [{"zh": "当晚播，只播分数", "en": "Same night, score only"}, {"zh": "第二天早上播，姓名、座位号、照片和原因", "en": "Next morning; name, seat number, photo and reason"}, {"zh": "月底播排名", "en": "Month end, rankings"}, {"zh": "不播", "en": "Never shown"}], "answer": 1},
    {"id": "fsa-q20", "question_zh": "扣分影响什么，奖金档位以什么为准？", "question_en": "What do deductions affect, and what decides the bonus levels?", "options": [{"zh": "扣计件工资，档位口头定", "en": "Piece-rate pay; levels decided verbally"}, {"zh": "只影响奖金，档位以 FSA 系统设置为准", "en": "Bonus only; levels follow the FSA system settings"}, {"zh": "扣底薪", "en": "Base salary"}, {"zh": "什么都不影响", "en": "Nothing"}], "answer": 1},
  ],
  "hardware": [
    {"id": "hardware-q1", "question_zh": "五金厂下单从哪里进？", "question_en": "Where do you start a hardware order?", "options": [{"zh": "工作台→订单下单→五金厂", "en": "Hub → Place Order → Hardware Factory"}, {"zh": "仓储系统", "en": "Warehouse"}, {"zh": "采购", "en": "Procurement"}, {"zh": "学习网站", "en": "Learning site"}], "answer": 0},
    {"id": "hardware-q2", "question_zh": "五金厂页面有哪四个入口？", "question_en": "What are the four entries on the Hardware page?", "options": [{"zh": "入库/出库/查货/记录", "en": "Inbound/Outbound/Check/Records"}, {"zh": "新客户下单/老客户下单/产品库/查订单", "en": "New Customer / Existing Customer / Product Library / Search Orders"}, {"zh": "扣分/记录/排名/通报", "en": "Deduct/Records/Ranking/Notice"}, {"zh": "只有查订单", "en": "Search Orders only"}], "answer": 1},
    {"id": "hardware-q3", "question_zh": "新客户下单保存客户后，客户会自动进客户管理。", "question_en": "After saving a new customer on an order, the customer is added to Customer Management automatically.", "options": [{"zh": "对", "en": "True"}, {"zh": "错", "en": "False"}], "answer": 0},
    {"id": "hardware-q4", "question_zh": "老客户下单的好处是什么？", "question_en": "Why use Existing Customer Order for a returning customer?", "options": [{"zh": "价格自动减半", "en": "Price is halved"}, {"zh": "不用填数量", "en": "No quantity needed"}, {"zh": "搜客户带出资料和历史订单，不用重填", "en": "Search loads their details and order history"}, {"zh": "不用上传", "en": "No upload needed"}], "answer": 2},
    {"id": "hardware-q5", "question_zh": "产品库选了产品会怎样？", "question_en": "What happens when you pick a product from the library?", "options": [{"zh": "自动带出名称规格等资料，还可以改", "en": "Name, spec and other details fill in and can still be edited"}, {"zh": "订单直接提交", "en": "Order submits itself"}, {"zh": "库存被扣掉", "en": "Stock is deducted"}, {"zh": "客户被删除", "en": "Customer is deleted"}], "answer": 0},
    {"id": "hardware-q6", "question_zh": "产品库没有这个产品、你又有权限时怎么办？", "question_en": "The product is not in the library and you have permission. What do you do?", "options": [{"zh": "不能下单", "en": "You cannot order"}, {"zh": "在产品库新增产品，或下单时手填并勾保存到产品库", "en": "Add it in the Product Library, or type it on the order and tick Save to Product Library"}, {"zh": "打电话给客户", "en": "Call the customer"}, {"zh": "随便选一个别的", "en": "Pick any other product"}], "answer": 1},
    {"id": "hardware-q7", "question_zh": "类别、材质、颜色、表面处理、单位怎么填？", "question_en": "How do you fill category, material, colour, surface treatment and unit?", "options": [{"zh": "只能手打", "en": "Type only"}, {"zh": "只能选不能改", "en": "Select only, cannot change"}, {"zh": "下拉选择，也可以选自定义自己填", "en": "Pick from the dropdown, or choose Custom and type your own"}, {"zh": "不用填", "en": "Leave blank"}], "answer": 2},
    {"id": "hardware-q8", "question_zh": "下拉选项不够用，想长期加一个新材质，在哪里加？", "question_en": "Where do you add a new material option for everyone?", "options": [{"zh": "工作台设置→基础资料→下单选项→五金厂", "en": "Hub Settings → Master Data → Order Options → Hardware"}, {"zh": "仓储系统", "en": "Warehouse"}, {"zh": "客户页", "en": "Customer page"}, {"zh": "不能加", "en": "It cannot be added"}], "answer": 0},
    {"id": "hardware-q9", "question_zh": "一单里现货和定制可以混在一起吗？", "question_en": "Can one order mix in-stock and custom items?", "options": [{"zh": "可以，每行选现货或定制", "en": "Yes, choose per line"}, {"zh": "不可以", "en": "No"}, {"zh": "只能全是定制", "en": "Custom only"}, {"zh": "只能全是现货", "en": "Stock only"}], "answer": 0},
    {"id": "hardware-q10", "question_zh": "数量和单价填好后金额怎么办？", "question_en": "After quantity and unit price, what about the amount?", "options": [{"zh": "自己用计算器算", "en": "Calculate it yourself"}, {"zh": "系统自动算每行金额和总金额", "en": "The system calculates line and total amounts"}, {"zh": "客户算", "en": "The customer calculates"}, {"zh": "不用金额", "en": "No amount needed"}], "answer": 1},
    {"id": "hardware-q11", "question_zh": "订金在下单时填了，之后录付款要注意什么？", "question_en": "Deposit was entered on the order. What when recording payments later?", "options": [{"zh": "订金再录一次", "en": "Record the deposit again"}, {"zh": "订金已算第一笔付款，不要重复录", "en": "Deposit already counts as the first payment; do not record it twice"}, {"zh": "把订金删掉", "en": "Delete the deposit"}, {"zh": "不用管", "en": "Ignore it"}], "answer": 1},
    {"id": "hardware-q12", "question_zh": "图纸和样品照片怎么加到订单？", "question_en": "How do you add drawings and sample photos?", "options": [{"zh": "发微信给老板", "en": "Send by chat to the boss"}, {"zh": "点添加附件图片/文件，拍照或选相册，可多张", "en": "Tap Add Photos / Files, camera or album, multiple allowed"}, {"zh": "打印出来贴上", "en": "Print and stick them on"}, {"zh": "不能加", "en": "Cannot add"}], "answer": 1},
    {"id": "hardware-q13", "question_zh": "附件照片保存后马上就传到服务器了吗？", "question_en": "Are attachment photos sent to the server immediately after saving?", "options": [{"zh": "是，实时上传", "en": "Yes, real-time"}, {"zh": "不是，先存本机，点一键上传才传", "en": "No, saved on device first, sent on Upload"}, {"zh": "照片不用传", "en": "Photos never upload"}, {"zh": "关机才传", "en": "Sent when phone is off"}], "answer": 1},
    {"id": "hardware-q14", "question_zh": "保存订单后别人看不到，最常见原因是什么？", "question_en": "Others cannot see your saved order. Most common reason?", "options": [{"zh": "没点一键上传服务器", "en": "You have not tapped Upload to server"}, {"zh": "手机没电", "en": "Phone battery"}, {"zh": "客户没付款", "en": "Customer has not paid"}, {"zh": "订单太小", "en": "Order too small"}], "answer": 0},
    {"id": "hardware-q15", "question_zh": "刷新拉取是做什么的？", "question_en": "What does Refresh / Pull do?", "options": [{"zh": "上传自己的数据", "en": "Uploads your data"}, {"zh": "删除订单", "en": "Deletes orders"}, {"zh": "拉服务器最新数据下来合并", "en": "Pulls the latest server data and merges it"}, {"zh": "重启手机", "en": "Restarts the phone"}], "answer": 2},
    {"id": "hardware-q16", "question_zh": "五金下单页面会显示库存数量吗？", "question_en": "Does the hardware order page show stock quantities?", "options": [{"zh": "会", "en": "Yes"}, {"zh": "不会，仓储系统是制衣厂用的，五金不显示库存", "en": "No. Warehouse is for the garment factory; hardware shows no stock"}, {"zh": "只显示红色", "en": "Only in red"}, {"zh": "付了订金才显示", "en": "Only after deposit"}], "answer": 1},
    {"id": "hardware-q17", "question_zh": "交了一部分货，订单状态应该是什么？", "question_en": "Part of the order is delivered. What status?", "options": [{"zh": "已交货", "en": "Delivered"}, {"zh": "部分交货，记已交和剩余数量", "en": "Partially Delivered, record delivered and remaining quantities"}, {"zh": "待处理", "en": "Pending"}, {"zh": "已取消", "en": "Cancelled"}], "answer": 1},
    {"id": "hardware-q18", "question_zh": "什么时候才能标已交货？", "question_en": "When can an order be marked Delivered?", "options": [{"zh": "付了订金", "en": "Deposit paid"}, {"zh": "开始生产", "en": "Production started"}, {"zh": "全部交完", "en": "Everything has been delivered"}, {"zh": "客户打电话", "en": "Customer called"}], "answer": 2},
    {"id": "hardware-q19", "question_zh": "交货时客户签字怎么留底？", "question_en": "How do you keep the customer's delivery signature?", "options": [{"zh": "交货签字拍照上传到订单", "en": "Photograph the signed delivery note and attach it to the order"}, {"zh": "不用留", "en": "No need"}, {"zh": "记在脑子里", "en": "Remember it"}, {"zh": "发朋友圈", "en": "Post it"}], "answer": 0},
    {"id": "hardware-q20", "question_zh": "报价/订单确认单有什么用？", "question_en": "What is the quotation / order confirmation for?", "options": [{"zh": "给客户确认产品数量价格再生产", "en": "Customer confirms items, quantities and price before production"}, {"zh": "内部扣分", "en": "Internal deductions"}, {"zh": "查库存", "en": "Stock check"}, {"zh": "派课程", "en": "Assigning courses"}], "answer": 0},
  ],
  "furniture": [
    {"id": "furniture-q1", "question_zh": "家具厂下单从哪里进？", "question_en": "Where do you start a furniture order?", "options": [{"zh": "工作台→订单下单→家具厂", "en": "Hub → Place Order → Furniture Factory"}, {"zh": "FSA稽核", "en": "FSA Audit"}, {"zh": "仓储", "en": "Warehouse"}, {"zh": "采购", "en": "Procurement"}], "answer": 0},
    {"id": "furniture-q2", "question_zh": "家具厂页面四个入口是？", "question_en": "The four entries on the Furniture page are?", "options": [{"zh": "新客户/老客户/产品库/查订单", "en": "New / Existing Customer / Product Library / Search Orders"}, {"zh": "入库/出库/查货/记录", "en": "Inbound/Outbound/Check/Records"}, {"zh": "扣分/排名/通报/记录", "en": "Deduct/Ranking/Notice/Records"}, {"zh": "只有产品库", "en": "Product Library only"}], "answer": 0},
    {"id": "furniture-q3", "question_zh": "家具每行哪些字段可以下拉加自定义？", "question_en": "Which furniture fields are dropdown plus Custom?", "options": [{"zh": "类别、板材/木材、颜色、面料/皮料、单位", "en": "Category, board/wood, colour, fabric/leather, unit"}, {"zh": "客户电话", "en": "Customer phone"}, {"zh": "交货日期", "en": "Delivery date"}, {"zh": "订金", "en": "Deposit"}], "answer": 0},
    {"id": "furniture-q4", "question_zh": "长宽高尺寸在哪里填？", "question_en": "Where do length, width and height go?", "options": [{"zh": "备注里随便写", "en": "Anywhere in remarks"}, {"zh": "每行尺寸栏，写清长宽高", "en": "The size field on each line, with L x W x H"}, {"zh": "客户名称里", "en": "In the customer name"}, {"zh": "不用填", "en": "Leave blank"}], "answer": 1},
    {"id": "furniture-q5", "question_zh": "定制要求应该怎么写？", "question_en": "How should custom requirements be written?", "options": [{"zh": "写清客户要的改动，如颜色、尺寸、款式细节", "en": "Clearly: changes wanted, colour, size, style details"}, {"zh": "写一个字：好", "en": "One word: good"}, {"zh": "不用写，工厂猜", "en": "Leave blank, factory guesses"}, {"zh": "写客户电话", "en": "Write the phone number"}], "answer": 0},
    {"id": "furniture-q6", "question_zh": "送货安装要在哪里选？", "question_en": "Where do you choose delivery and installation?", "options": [{"zh": "下单时选是否送货安装，写清地址", "en": "On the order: choose delivery/installation and write the address"}, {"zh": "交货后补", "en": "After delivery"}, {"zh": "客户自己想", "en": "Customer decides alone"}, {"zh": "不用选", "en": "No need"}], "answer": 0},
    {"id": "furniture-q7", "question_zh": "产品库选了沙发，资料带出来后还能改吗？", "question_en": "After picking a sofa from the library, can you edit the details?", "options": [{"zh": "能，按这个客户的要求改", "en": "Yes, adjust for this customer"}, {"zh": "不能", "en": "No"}, {"zh": "改了产品库就删了", "en": "Editing deletes the library"}, {"zh": "要管理员密码", "en": "Needs admin password"}], "answer": 0},
    {"id": "furniture-q8", "question_zh": "新款家具产品库没有，有权限时怎么办？", "question_en": "New furniture not in the library and you have permission?", "options": [{"zh": "在产品库新增，或下单手填勾保存到产品库", "en": "Add in Product Library, or type on order and tick Save to Product Library"}, {"zh": "不能卖", "en": "Cannot sell it"}, {"zh": "用五金产品代替", "en": "Use a hardware product"}, {"zh": "等明年", "en": "Wait a year"}], "answer": 0},
    {"id": "furniture-q9", "question_zh": "现货桌子和定制沙发能下在同一单吗？", "question_en": "Can a stock table and a custom sofa be on one order?", "options": [{"zh": "可以，每行选现货或定制", "en": "Yes, choose per line"}, {"zh": "不可以", "en": "No"}, {"zh": "要分两个客户", "en": "Two customers needed"}, {"zh": "只能定制", "en": "Custom only"}], "answer": 0},
    {"id": "furniture-q10", "question_zh": "数量单价填好，金额和尾款怎么算？", "question_en": "How are amount and balance calculated?", "options": [{"zh": "手算", "en": "By hand"}, {"zh": "系统自动算总金额，减已付订金/付款得尾款", "en": "System totals it; balance is total minus deposit/payments"}, {"zh": "客户算", "en": "Customer calculates"}, {"zh": "不用算", "en": "No need"}], "answer": 1},
    {"id": "furniture-q11", "question_zh": "家具照片和图纸怎么加？", "question_en": "How do you add furniture photos and drawings?", "options": [{"zh": "点添加附件图片/文件，拍照或选相册多张", "en": "Add Photos / Files, camera or album, multiple"}, {"zh": "只能加一张", "en": "One only"}, {"zh": "发给客户就行", "en": "Send to customer only"}, {"zh": "不能加", "en": "Cannot"}], "answer": 0},
    {"id": "furniture-q12", "question_zh": "没网的时候能下家具单吗？", "question_en": "Can you place a furniture order with no network?", "options": [{"zh": "不能", "en": "No"}, {"zh": "能，先存本机，有网点一键上传", "en": "Yes, saved on device first, upload when online"}, {"zh": "只能打电话", "en": "Phone only"}, {"zh": "要等月底", "en": "Wait till month end"}], "answer": 1},
    {"id": "furniture-q13", "question_zh": "保存后没点上传，会发生什么？", "question_en": "Saved but not uploaded. What happens?", "options": [{"zh": "别人看不到这单", "en": "Others cannot see the order"}, {"zh": "自动上传", "en": "It uploads automatically"}, {"zh": "订单删除", "en": "Order is deleted"}, {"zh": "客户收到通知", "en": "Customer is notified"}], "answer": 0},
    {"id": "furniture-q14", "question_zh": "没上传前清浏览器数据有什么风险？", "question_en": "Risk of clearing browser data before uploading?", "options": [{"zh": "没风险", "en": "None"}, {"zh": "本机没上传的订单会丢", "en": "Un-uploaded orders on the device are lost"}, {"zh": "手机变快", "en": "Phone gets faster"}, {"zh": "客户更满意", "en": "Customer happier"}], "answer": 1},
    {"id": "furniture-q15", "question_zh": "家具下单显示库存吗？", "question_en": "Does furniture ordering show stock?", "options": [{"zh": "显示", "en": "Yes"}, {"zh": "不显示，仓储是制衣厂用的", "en": "No, warehouse is for garments"}, {"zh": "只显示沙发", "en": "Sofas only"}, {"zh": "周末显示", "en": "Weekends only"}], "answer": 1},
    {"id": "furniture-q16", "question_zh": "查订单里能看到什么？", "question_en": "What can you see in Search Orders?", "options": [{"zh": "订单状态、交货日期、已交/剩余、付款", "en": "Status, delivery date, delivered/remaining, payments"}, {"zh": "员工分数", "en": "Staff scores"}, {"zh": "采购单", "en": "Purchase orders"}, {"zh": "课程", "en": "Courses"}], "answer": 0},
    {"id": "furniture-q17", "question_zh": "先交了2张桌子、还剩2张，状态是？", "question_en": "2 of 4 tables delivered. Status?", "options": [{"zh": "已交货", "en": "Delivered"}, {"zh": "部分交货", "en": "Partially Delivered"}, {"zh": "待处理", "en": "Pending"}, {"zh": "已取消", "en": "Cancelled"}], "answer": 1},
    {"id": "furniture-q18", "question_zh": "全部家具交完并签字后应该？", "question_en": "All furniture delivered and signed. Then?", "options": [{"zh": "标已交货，签字照片传到订单", "en": "Mark Delivered and attach the signature photo"}, {"zh": "删订单", "en": "Delete the order"}, {"zh": "重新下单", "en": "Order again"}, {"zh": "不用管", "en": "Ignore"}], "answer": 0},
    {"id": "furniture-q19", "question_zh": "老客户再来买家具，最好怎么下单？", "question_en": "Returning furniture customer: best way to order?", "options": [{"zh": "老客户下单搜客户，带资料和历史", "en": "Existing Customer: search loads details and history"}, {"zh": "新建一个客户", "en": "Create a duplicate customer"}, {"zh": "用别人的名字", "en": "Use another name"}, {"zh": "不下单", "en": "Do not order"}], "answer": 0},
    {"id": "furniture-q20", "question_zh": "下拉里没有客户要的面料怎么办？", "question_en": "The fabric the customer wants is not in the dropdown?", "options": [{"zh": "选自定义自己填", "en": "Choose Custom and type it"}, {"zh": "随便选一个", "en": "Pick any"}, {"zh": "不能下单", "en": "Cannot order"}, {"zh": "改客户要求", "en": "Change the customer's request"}], "answer": 0},
  ],
  "customers": [
    {"id": "customers-q1", "question_zh": "客户管理从哪里进？", "question_en": "Where is Customer Management?", "options": [{"zh": "工作台→客户管理", "en": "Hub → Customers"}, {"zh": "订单下单里面", "en": "Inside Place Order"}, {"zh": "仓储", "en": "Warehouse"}, {"zh": "FSA", "en": "FSA"}], "answer": 0},
    {"id": "customers-q2", "question_zh": "客户列表可以怎么找客户？", "question_en": "How do you find a customer in the list?", "options": [{"zh": "搜索名字/电话/公司，也可按分类区域状态筛选", "en": "Search name/phone/company, filter by category/area/status"}, {"zh": "只能一页页翻", "en": "Page by page only"}, {"zh": "打电话问", "en": "Call and ask"}, {"zh": "不能找", "en": "Cannot"}], "answer": 0},
    {"id": "customers-q3", "question_zh": "客户页上面和下面分别是什么？", "question_en": "What is at the top and bottom of a customer page?", "options": [{"zh": "上面基本资料，下面分类订单", "en": "Basic details on top, orders by category below"}, {"zh": "上面订单，下面照片", "en": "Orders on top, photos below"}, {"zh": "上面分数，下面工资", "en": "Scores on top, wages below"}, {"zh": "只有电话", "en": "Phone only"}], "answer": 0},
    {"id": "customers-q4", "question_zh": "客户页订单分类有哪几个？", "question_en": "Which order categories are on the customer page?", "options": [{"zh": "全部/制衣/五金/家具/外贸", "en": "All / Garment / Hardware / Furniture / Foreign Trade"}, {"zh": "只有制衣", "en": "Garment only"}, {"zh": "男装/女装", "en": "Men/Women"}, {"zh": "大单/小单", "en": "Big/Small"}], "answer": 0},
    {"id": "customers-q5", "question_zh": "客户页里哪类订单排在前面？", "question_en": "Which orders come first on the customer page?", "options": [{"zh": "已交货的", "en": "Delivered"}, {"zh": "未完成的置顶", "en": "Unfinished orders first"}, {"zh": "最贵的", "en": "Most expensive"}, {"zh": "最旧的", "en": "Oldest"}], "answer": 1},
    {"id": "customers-q6", "question_zh": "线下跑客户还没下单，能先录进系统吗？", "question_en": "Can you add an offline prospect before they order?", "options": [{"zh": "能，添加客户录潜在客户资料", "en": "Yes, Add Customer for prospects"}, {"zh": "不能，下单后才行", "en": "No, only after ordering"}, {"zh": "只能录公司", "en": "Companies only"}, {"zh": "要老板录", "en": "Boss only"}], "answer": 0},
    {"id": "customers-q7", "question_zh": "添加客户必填哪几项？", "question_en": "Which fields are required when adding a customer?", "options": [{"zh": "名称、电话、区域、感兴趣分类", "en": "Name, phone, area, interested categories"}, {"zh": "只有名称", "en": "Name only"}, {"zh": "只有照片", "en": "Photo only"}, {"zh": "全部都要填满", "en": "Every field"}], "answer": 0},
    {"id": "customers-q8", "question_zh": "感兴趣分类可以多选吗？", "question_en": "Can interested categories be multi-selected?", "options": [{"zh": "可以，制衣五金家具外贸可多选", "en": "Yes, garment/hardware/furniture/foreign trade multi-select"}, {"zh": "只能选一个", "en": "One only"}, {"zh": "不能选", "en": "Cannot select"}, {"zh": "系统随机", "en": "Random"}], "answer": 0},
    {"id": "customers-q9", "question_zh": "添加客户还可以录什么？", "question_en": "What else can you record for a prospect?", "options": [{"zh": "联系人、WhatsApp、地址、类型、拜访日期、备注、门店/名片照片", "en": "Contact, WhatsApp, address, type, visit date, notes, shop/name-card photos"}, {"zh": "员工分数", "en": "Staff scores"}, {"zh": "库存", "en": "Stock"}, {"zh": "课程成绩", "en": "Course results"}], "answer": 0},
    {"id": "customers-q10", "question_zh": "录入时提示客户重复，应该怎么办？", "question_en": "Duplicate customer warning: what do you do?", "options": [{"zh": "优先用已有客户，确认是不同客户才强制新建", "en": "Use the existing customer first; force-create only if truly different"}, {"zh": "马上强制新建", "en": "Force-create at once"}, {"zh": "删掉旧客户", "en": "Delete the old one"}, {"zh": "关掉页面", "en": "Close the page"}], "answer": 0},
    {"id": "customers-q11", "question_zh": "客户状态有哪些？", "question_en": "What customer statuses are there?", "options": [{"zh": "潜在/已拜访/有兴趣/已报价/已下单", "en": "Potential / Visited / Interested / Quoted / Ordered"}, {"zh": "好/坏", "en": "Good/Bad"}, {"zh": "大/小", "en": "Big/Small"}, {"zh": "新/旧", "en": "New/Old"}], "answer": 0},
    {"id": "customers-q12", "question_zh": "下次跟进日期有什么用？", "question_en": "What is the next follow-up date for?", "options": [{"zh": "提醒自己什么时候再联系这个客户", "en": "Reminds you when to contact the customer again"}, {"zh": "交货日期", "en": "Delivery date"}, {"zh": "生日", "en": "Birthday"}, {"zh": "没用", "en": "Useless"}], "answer": 0},
    {"id": "customers-q13", "question_zh": "宣传导出是做什么的？", "question_en": "What is Marketing Export for?", "options": [{"zh": "按分类区域状态筛客户，导出同意接收宣传的名单", "en": "Filter by category/area/status and export customers who agreed to marketing"}, {"zh": "自动群发消息", "en": "Auto-send bulk messages"}, {"zh": "删客户", "en": "Delete customers"}, {"zh": "查库存", "en": "Check stock"}], "answer": 0},
    {"id": "customers-q14", "question_zh": "宣传导出会导出不同意接收宣传的客户吗？", "question_en": "Does Marketing Export include customers who did not agree?", "options": [{"zh": "会，全部导出", "en": "Yes, everyone"}, {"zh": "不会，只导同意的，不要联系的也排除", "en": "No, only consenting customers; do-not-contact excluded"}, {"zh": "只导不同意的", "en": "Only non-consenting"}, {"zh": "随机", "en": "Random"}], "answer": 1},
    {"id": "customers-q15", "question_zh": "导出名单后系统会自动发宣传吗？", "question_en": "After export, does the system send marketing automatically?", "options": [{"zh": "会", "en": "Yes"}, {"zh": "不会，自己看名单决定发不发", "en": "No, you review the list and decide"}, {"zh": "半夜自动发", "en": "Sends at midnight"}, {"zh": "客户自己发", "en": "Customers send it"}], "answer": 1},
    {"id": "customers-q16", "question_zh": "外贸在系统里怎么处理？", "question_en": "How is foreign trade handled?", "options": [{"zh": "只在客户管理分类里，订单下单没有外贸模块", "en": "Customer category only; no foreign-trade ordering module"}, {"zh": "有外贸下单页", "en": "There is a foreign-trade order page"}, {"zh": "不能录外贸客户", "en": "Cannot add trade customers"}, {"zh": "算进五金", "en": "Counted as hardware"}], "answer": 0},
    {"id": "customers-q17", "question_zh": "客户资料保存后别人马上能看到吗？", "question_en": "After saving a customer, can others see it immediately?", "options": [{"zh": "能，实时", "en": "Yes, real-time"}, {"zh": "不能，要点一键上传服务器", "en": "No, tap Upload to server first"}, {"zh": "第二天自动", "en": "Next day"}, {"zh": "只有老板能看", "en": "Boss only"}], "answer": 1},
    {"id": "customers-q18", "question_zh": "没网能录客户吗？", "question_en": "Can you add a customer offline?", "options": [{"zh": "能，先存本机，有网上传", "en": "Yes, on device first, upload when online"}, {"zh": "不能", "en": "No"}, {"zh": "只能录名字", "en": "Name only"}, {"zh": "要去办公室", "en": "Office only"}], "answer": 0},
    {"id": "customers-q19", "question_zh": "新客户下单时填的客户，之后在哪里能找到？", "question_en": "A customer created during ordering can later be found where?", "options": [{"zh": "客户管理里", "en": "In Customer Management"}, {"zh": "找不到", "en": "Nowhere"}, {"zh": "仓储里", "en": "Warehouse"}, {"zh": "FSA里", "en": "FSA"}], "answer": 0},
    {"id": "customers-q20", "question_zh": "客户电话和WhatsApp录错了怎么办？", "question_en": "Wrong phone/WhatsApp recorded. What do you do?", "options": [{"zh": "在客户页编辑改对，再上传", "en": "Edit on the customer page, fix it, upload"}, {"zh": "新建一个客户", "en": "Create another customer"}, {"zh": "不用管", "en": "Ignore"}, {"zh": "删掉客户", "en": "Delete the customer"}], "answer": 0},
  ],
  "nps": [
    {"id": "nps-q1", "question_zh": "订单什么时候进待回访？", "question_en": "When does an order enter Pending Follow-ups?", "options": [{"zh": "下单时", "en": "At ordering"}, {"zh": "全部交货后", "en": "After full delivery"}, {"zh": "付订金后", "en": "After deposit"}, {"zh": "月底", "en": "Month end"}], "answer": 1},
    {"id": "nps-q2", "question_zh": "回访默认什么时候提醒？", "question_en": "When is the follow-up reminder by default?", "options": [{"zh": "交货当天", "en": "Delivery day"}, {"zh": "交货后2天", "en": "2 days after delivery"}, {"zh": "交货后30天", "en": "30 days after"}, {"zh": "不提醒", "en": "Never"}], "answer": 1},
    {"id": "nps-q3", "question_zh": "NPS问的是什么？", "question_en": "What does the NPS question ask?", "options": [{"zh": "客户多愿意把我们推荐给朋友或同行，0到10分", "en": "How likely to recommend us to a friend or business, 0 to 10"}, {"zh": "产品价格", "en": "Product price"}, {"zh": "员工分数", "en": "Staff score"}, {"zh": "库存数量", "en": "Stock quantity"}], "answer": 0},
    {"id": "nps-q4", "question_zh": "9到10分叫什么？", "question_en": "What are scores 9-10 called?", "options": [{"zh": "不满意", "en": "Detractors"}, {"zh": "中立", "en": "Passives"}, {"zh": "推荐者", "en": "Promoters"}, {"zh": "无效", "en": "Invalid"}], "answer": 2},
    {"id": "nps-q5", "question_zh": "7到8分叫什么？", "question_en": "What are scores 7-8 called?", "options": [{"zh": "推荐者", "en": "Promoters"}, {"zh": "中立", "en": "Passives"}, {"zh": "不满意", "en": "Detractors"}, {"zh": "满分", "en": "Full marks"}], "answer": 1},
    {"id": "nps-q6", "question_zh": "0到6分叫什么？", "question_en": "What are scores 0-6 called?", "options": [{"zh": "不满意", "en": "Detractors"}, {"zh": "中立", "en": "Passives"}, {"zh": "推荐者", "en": "Promoters"}, {"zh": "没意见", "en": "No opinion"}], "answer": 0},
    {"id": "nps-q7", "question_zh": "NPS怎么算？", "question_en": "How is NPS calculated?", "options": [{"zh": "平均分乘10", "en": "Average score x 10"}, {"zh": "推荐占比减不满意占比", "en": "Promoter % minus detractor %"}, {"zh": "总分除以人数", "en": "Total divided by people"}, {"zh": "最高分减最低分", "en": "Highest minus lowest"}], "answer": 1},
    {"id": "nps-q8", "question_zh": "10个回访：6个推荐、2个中立、2个不满意，NPS是多少？", "question_en": "10 follow-ups: 6 promoters, 2 passives, 2 detractors. NPS?", "options": [{"zh": "60", "en": "60"}, {"zh": "40", "en": "40"}, {"zh": "20", "en": "20"}, {"zh": "6", "en": "6"}], "answer": 1},
    {"id": "nps-q9", "question_zh": "NPS的范围是多少？", "question_en": "What is the NPS range?", "options": [{"zh": "0到10", "en": "0 to 10"}, {"zh": "0到100", "en": "0 to 100"}, {"zh": "-100到100", "en": "-100 to 100"}, {"zh": "1到5", "en": "1 to 5"}], "answer": 2},
    {"id": "nps-q10", "question_zh": "个人NPS和整体NPS区别是？", "question_en": "Personal NPS vs overall NPS?", "options": [{"zh": "个人看单个客户，整体看每个厂全部回访", "en": "Personal is one customer; overall is all follow-ups per factory"}, {"zh": "没区别", "en": "No difference"}, {"zh": "个人是员工的", "en": "Personal is staff"}, {"zh": "整体是客户的", "en": "Overall is customer"}], "answer": 0},
    {"id": "nps-q11", "question_zh": "看NPS时为什么要一起看回访单数？", "question_en": "Why check the number of follow-ups with NPS?", "options": [{"zh": "单数少时分数波动大", "en": "Few follow-ups means the score swings a lot"}, {"zh": "单数越多分越高", "en": "More follow-ups, higher score"}, {"zh": "不用看", "en": "No need"}, {"zh": "单数是价格", "en": "Count is price"}], "answer": 0},
    {"id": "nps-q12", "question_zh": "电话开场应该怎么说？", "question_en": "How should the call open?", "options": [{"zh": "直接问分数", "en": "Ask the score at once"}, {"zh": "自我介绍、说明哪张订单、问现在方便吗", "en": "Introduce yourself, mention the order, ask if now is a good time"}, {"zh": "先报价", "en": "Quote first"}, {"zh": "问客户工资", "en": "Ask their salary"}], "answer": 1},
    {"id": "nps-q13", "question_zh": "问NPS分数时要注意什么？", "question_en": "When asking the NPS score, remember to?", "options": [{"zh": "提醒客户给10分", "en": "Tell them to give 10"}, {"zh": "不要引导分数，让客户自己打", "en": "Do not lead the score; let the customer choose"}, {"zh": "只问满意吗", "en": "Only ask satisfied or not"}, {"zh": "替客户填8分", "en": "Fill in 8 for them"}], "answer": 1},
    {"id": "nps-q14", "question_zh": "客户给了分数后接着问什么？", "question_en": "After the score, what do you ask next?", "options": [{"zh": "主要原因是什么，原话记录", "en": "The main reason, recorded in their own words"}, {"zh": "要不要再买", "en": "Buy more?"}, {"zh": "家里几口人", "en": "Family size"}, {"zh": "不用再问", "en": "Nothing"}], "answer": 0},
    {"id": "nps-q15", "question_zh": "质量、交期、服务、价格怎么打分？", "question_en": "How are quality, delivery, service and price scored?", "options": [{"zh": "0到10分", "en": "0 to 10"}, {"zh": "1到5分逐项问", "en": "1 to 5, asked one by one"}, {"zh": "对或错", "en": "True or false"}, {"zh": "不用问", "en": "Skip them"}], "answer": 1},
    {"id": "nps-q16", "question_zh": "客户说有问题，售后要问什么？", "question_en": "Customer had a problem. Ask about after-sales?", "options": [{"zh": "售后处理满不满意、问题解决没", "en": "How was after-sales handling, and is it solved now?"}, {"zh": "谁的错", "en": "Whose fault?"}, {"zh": "要不要赔钱", "en": "Compensation?"}, {"zh": "不用问", "en": "Skip"}], "answer": 0},
    {"id": "nps-q17", "question_zh": "客户给低分，电话里应该怎么做？", "question_en": "Customer gives a low score. On the call you should?", "options": [{"zh": "争辩，证明我们没错", "en": "Argue that we are right"}, {"zh": "道歉不争辩，问能否让经理跟进", "en": "Apologise, do not argue, ask if a manager may follow up"}, {"zh": "挂电话", "en": "Hang up"}, {"zh": "改成高分", "en": "Change it to high"}], "answer": 1},
    {"id": "nps-q18", "question_zh": "客户很忙没时间完整回访怎么办？", "question_en": "Customer is busy. What do you do?", "options": [{"zh": "先只问NPS分数和原因保存，约回电", "en": "Ask score and reason only, save, arrange a callback"}, {"zh": "强行问完", "en": "Force all questions"}, {"zh": "自己编答案", "en": "Make up answers"}, {"zh": "删掉回访", "en": "Delete the follow-up"}], "answer": 0},
    {"id": "nps-q19", "question_zh": "联系不上客户怎么处理？", "question_en": "Cannot reach the customer. What then?", "options": [{"zh": "记一次未联系，三次联系不上不计入NPS", "en": "Record an attempt; after three, it does not count in NPS"}, {"zh": "记0分", "en": "Record 0"}, {"zh": "记10分", "en": "Record 10"}, {"zh": "不用记", "en": "Record nothing"}], "answer": 0},
    {"id": "nps-q20", "question_zh": "调查提交后想改分数怎么办？低分关闭要什么？", "question_en": "Change a submitted score? Closing a low score needs?", "options": [{"zh": "直接改；低分不用处理", "en": "Edit directly; low scores need nothing"}, {"zh": "改分走审批；低分填处理结果才能关闭", "en": "Score changes need approval; low scores need a handling result to close"}, {"zh": "删掉重填；低分自动关闭", "en": "Delete and redo; low closes itself"}, {"zh": "打电话给客户改", "en": "Customer edits it"}], "answer": 1},
  ],
};
const LEARN_CHECKPOINTS = {
  "overview": [
    {"id": "overview-cp1", "question_zh": "刚才讲的：登录应该从哪里进？", "question_en": "Just covered: where do you log in?", "options": [{"zh": "每个系统单独登录", "en": "Each system separately"}, {"zh": "工作台，一个账号通用", "en": "The hub; one account for all"}, {"zh": "不用登录", "en": "No login"}], "answer": 1, "at_seconds": 55},
    {"id": "overview-cp2", "question_zh": "上传按钮黄色是什么意思？", "question_en": "What does a yellow upload button mean?", "options": [{"zh": "有数据还没上传", "en": "Data not yet uploaded"}, {"zh": "上传完了", "en": "Upload finished"}, {"zh": "系统坏了", "en": "System broken"}], "answer": 0, "at_seconds": 90},
    {"id": "overview-cp3", "question_zh": "「刷新拉取」会把自己的数据上传吗？", "question_en": "Does Refresh upload your data?", "options": [{"zh": "会", "en": "Yes"}, {"zh": "不会，只下载别人的新数据", "en": "No; it only downloads others' data"}], "answer": 1, "at_seconds": 125},
    {"id": "overview-cp4", "question_zh": "铃铛通知里会有什么消息？", "question_en": "What arrives in the bell?", "options": [{"zh": "审批、低库存、新采购单等", "en": "Approvals, low stock, new POs"}, {"zh": "天气预报", "en": "Weather"}, {"zh": "广告", "en": "Ads"}], "answer": 0, "at_seconds": 160},
    {"id": "overview-cp5", "question_zh": "普通文员删订单要谁批准？", "question_en": "Who approves a clerk's delete?", "options": [{"zh": "不用批准", "en": "Nobody"}, {"zh": "老板/文员A/管理员", "en": "Boss / Clerk A / admin"}, {"zh": "客户", "en": "The customer"}], "answer": 1, "at_seconds": 195},
    {"id": "overview-cp6", "question_zh": "订单进度里红色代表什么？", "question_en": "What does red mean in order progress?", "options": [{"zh": "逾期或 3 天内到期", "en": "Overdue or due within 3 days"}, {"zh": "已交货", "en": "Delivered"}, {"zh": "新订单", "en": "New order"}], "answer": 0, "at_seconds": 210},
  ],
  "bulk": [
    {"id": "bulk-cp1", "question_zh": "刚才讲的：大货下单接的是什么单？", "question_en": "Just covered: what orders is this for?", "options": [{"zh": "西装单件", "en": "Single suits"}, {"zh": "校服、军装这类大单", "en": "Large orders like uniforms"}, {"zh": "国内采购", "en": "China purchasing"}], "answer": 1, "at_seconds": 45},
    {"id": "bulk-cp2", "question_zh": "一单可以做几款？", "question_en": "How many styles per order?", "options": [{"zh": "只能一款", "en": "One only"}, {"zh": "可以多款", "en": "Multiple styles"}], "answer": 1, "at_seconds": 70},
    {"id": "bulk-cp3", "question_zh": "选布料时能看到哪几个数量？", "question_en": "Which quantities show when picking fabric?", "options": [{"zh": "剩余、已预留、可用", "en": "Remaining, reserved, available"}, {"zh": "只有价格", "en": "Price only"}, {"zh": "看不到", "en": "None"}], "answer": 0, "at_seconds": 95},
    {"id": "bulk-cp4", "question_zh": "填单价后系统自动算什么？", "question_en": "After unit price, the system calculates?", "options": [{"zh": "总价和尾款", "en": "Total and balance"}, {"zh": "交货日期", "en": "Delivery date"}, {"zh": "用量", "en": "Usage"}], "answer": 0, "at_seconds": 115},
    {"id": "bulk-cp5", "question_zh": "老客户资料怎么带出来？", "question_en": "How are returning customer details loaded?", "options": [{"zh": "重新手填", "en": "Retype them"}, {"zh": "搜电话或姓名自动带出", "en": "Search phone/name; auto-filled"}], "answer": 1, "at_seconds": 140},
    {"id": "bulk-cp6", "question_zh": "用量和纸样在哪里补？", "question_en": "Where are usage and patterns added?", "options": [{"zh": "查订单里", "en": "In Orders"}, {"zh": "下单时必须填", "en": "Must be at ordering"}, {"zh": "采购系统", "en": "Procurement"}], "answer": 0, "at_seconds": 165},
  ],
  "suit": [
    {"id": "suit-cp1", "question_zh": "刚才讲的：两个入口是哪两个？", "question_en": "Just covered: the two entries are?", "options": [{"zh": "新客户、老客户", "en": "New, Returning"}, {"zh": "开始定制衣服、查看历史订单", "en": "Start customising, Order history"}], "answer": 1, "at_seconds": 35},
    {"id": "suit-cp2", "question_zh": "西装、夹克、裤子能多选吗？", "question_en": "Can suit/jacket/trousers be multi-selected?", "options": [{"zh": "能", "en": "Yes"}, {"zh": "不能", "en": "No"}], "answer": 0, "at_seconds": 55},
    {"id": "suit-cp3", "question_zh": "量体一共多少个数据？", "question_en": "How many measurements?", "options": [{"zh": "10 个", "en": "10"}, {"zh": "31 个", "en": "31"}, {"zh": "50 个", "en": "50"}], "answer": 1, "at_seconds": 75},
    {"id": "suit-cp4", "question_zh": "面料纽扣按什么选？", "question_en": "Fabric and buttons are chosen by?", "options": [{"zh": "仓库货号", "en": "Warehouse code"}, {"zh": "随便选", "en": "At random"}, {"zh": "客户自带", "en": "Customer-supplied"}], "answer": 0, "at_seconds": 95},
    {"id": "suit-cp5", "question_zh": "导出 Word 打印是给谁的单？", "question_en": "The printed Word sheet is for?", "options": [{"zh": "版师", "en": "The pattern maker"}, {"zh": "仓库", "en": "The warehouse"}, {"zh": "客户收藏", "en": "The customer"}], "answer": 0, "at_seconds": 115},
    {"id": "suit-cp6", "question_zh": "历史订单里有谁的订单？", "question_en": "Whose orders are in history?", "options": [{"zh": "只有自己的", "en": "Only yours"}, {"zh": "所有人的，自动同步", "en": "Everyone's, auto-synced"}], "answer": 1, "at_seconds": 130},
  ],
  "warehouse": [
    {"id": "warehouse-cp1", "question_zh": "刚才讲的：手机或电脑上仓储有几个入口？", "question_en": "Just covered: how many entries on phone/computer?", "options": [{"zh": "四个：货品资料、查询、记录、设置", "en": "Four: Catalog, Lookup, Records, Settings"}, {"zh": "七个", "en": "Seven"}, {"zh": "一个", "en": "One"}], "answer": 0, "at_seconds": 55},
    {"id": "warehouse-cp2", "question_zh": "扫一次个人卡后，同一件事还要反复扫卡吗？", "question_en": "After scanning your card once, scan again for the same task?", "options": [{"zh": "要，每件货扫一次", "en": "Yes, every item"}, {"zh": "不用，一直做，换人点一下", "en": "No; keep working, switch in one tap"}], "answer": 1, "at_seconds": 75},
    {"id": "warehouse-cp3", "question_zh": "布卷什么时候库存才增加？", "question_en": "When does roll stock increase?", "options": [{"zh": "打印标签时", "en": "When label prints"}, {"zh": "贴好标签点确认后", "en": "After sticking the label and confirming"}], "answer": 1, "at_seconds": 110},
    {"id": "warehouse-cp4", "question_zh": "领布要扫谁的卡？", "question_en": "Whose card is scanned to issue fabric?", "options": [{"zh": "文员自己的账号就行", "en": "Clerk account is enough"}, {"zh": "裁床/工厂负责人卡，文员跟着核对", "en": "Cutting/factory head's card; clerk checks"}], "answer": 1, "at_seconds": 145},
    {"id": "warehouse-cp5", "question_zh": "客户提货扫齐袋子后还要做什么？", "question_en": "After scanning all pickup bags, what next?", "options": [{"zh": "客户签字，签完才算交货", "en": "Customer signs; then delivered"}, {"zh": "直接让客户走", "en": "Let the customer leave"}], "answer": 0, "at_seconds": 180},
    {"id": "warehouse-cp6", "question_zh": "盘点有差异、国内货查货，正确做法是？", "question_en": "Count differences and domestic check: correct way?", "options": [{"zh": "差异提交等审批；国内货逐行对采购单查", "en": "Submit differences for approval; check domestic goods line by line"}, {"zh": "自己改数量；国内货直接入库", "en": "Fix quantities yourself; stock domestic goods directly"}], "answer": 0, "at_seconds": 218},
  ],
  "procurement": [
    {"id": "procurement-cp1", "question_zh": "刚才讲的：采购系统是给谁用的？", "question_en": "Just covered: who uses Procurement?", "options": [{"zh": "国内采购填单，赞比亚查货入库", "en": "China writes POs; Zambia checks in"}, {"zh": "客户下单", "en": "Customers"}, {"zh": "版师", "en": "Pattern makers"}], "answer": 0, "at_seconds": 30},
    {"id": "procurement-cp2", "question_zh": "运输信息要填什么？", "question_en": "Transport info includes?", "options": [{"zh": "海运/空运、发货日期、预计到货、柜号", "en": "Sea/air, ship date, ETA, container no."}, {"zh": "司机姓名", "en": "Driver name"}, {"zh": "不用填", "en": "Nothing"}], "answer": 0, "at_seconds": 48},
    {"id": "procurement-cp3", "question_zh": "导出 Excel 给谁对单？", "question_en": "The Excel export is for?", "options": [{"zh": "文员对单", "en": "The clerk to check"}, {"zh": "客户", "en": "The customer"}, {"zh": "版师", "en": "The pattern maker"}], "answer": 0, "at_seconds": 66},
    {"id": "procurement-cp4", "question_zh": "上传时选谁能看，默认是？", "question_en": "Visibility at upload defaults to?", "options": [{"zh": "所有人，可改只选几个人", "en": "Everyone; can limit to selected people"}, {"zh": "只有自己", "en": "Only you"}, {"zh": "没人", "en": "Nobody"}], "answer": 0, "at_seconds": 84},
    {"id": "procurement-cp5", "question_zh": "上传后赞比亚文员在哪里看到单？", "question_en": "Where does the Zambia clerk see the PO?", "options": [{"zh": "仓储查货里自动出现", "en": "Automatically in Warehouse checking"}, {"zh": "西装历史", "en": "Suit history"}, {"zh": "看不到", "en": "Nowhere"}], "answer": 0, "at_seconds": 100},
    {"id": "procurement-cp6", "question_zh": "同一张采购单能重复入库吗？", "question_en": "Can the same PO be stocked in twice?", "options": [{"zh": "能", "en": "Yes"}, {"zh": "不能，入过不能再入", "en": "No; once stocked in, not again"}], "answer": 1, "at_seconds": 108},
  ],
  "fsa": [
    {"id": "fsa-cp1", "question_zh": "刚才讲的：FSA 是什么？", "question_en": "Just covered: what is FSA?", "options": [{"zh": "工厂标准稽核员", "en": "Factory Standards Auditor"}, {"zh": "仓库管理员", "en": "Warehouse keeper"}, {"zh": "客户代表", "en": "Customer representative"}], "answer": 0, "at_seconds": 20},
    {"id": "fsa-cp2", "question_zh": "桌面和物料要怎样？", "question_en": "How should desk and materials be?", "options": [{"zh": "整齐，衣服不能堆地上", "en": "Tidy; no clothes on the floor"}, {"zh": "随便堆", "en": "Piled anywhere"}, {"zh": "放过道", "en": "In the walkway"}], "answer": 0, "at_seconds": 38},
    {"id": "fsa-cp3", "question_zh": "桌面不整齐、地上堆衣服扣几分？", "question_en": "Untidy desk or clothes on the floor: how many points?", "options": [{"zh": "扣 2 分", "en": "Minus 2"}, {"zh": "扣 10 分", "en": "Minus 10"}, {"zh": "扣 20 分", "en": "Minus 20"}], "answer": 0, "at_seconds": 55},
    {"id": "fsa-cp4", "question_zh": "组长包庇、偷布料扣几分？", "question_en": "Covering up or stealing fabric: how many points?", "options": [{"zh": "扣 5 分", "en": "Minus 5"}, {"zh": "扣 20 分", "en": "Minus 20"}, {"zh": "扣 2 分", "en": "Minus 2"}], "answer": 1, "at_seconds": 80},
    {"id": "fsa-cp5", "question_zh": "座位自检表什么时候签？", "question_en": "When is the seat self-check form signed?", "options": [{"zh": "只早上", "en": "Morning only"}, {"zh": "早上和下午都签", "en": "Morning and afternoon"}, {"zh": "不用签", "en": "Never"}], "answer": 1, "at_seconds": 110},
    {"id": "fsa-cp6", "question_zh": "电视通报什么时候播？", "question_en": "When is the TV notice shown?", "options": [{"zh": "第二天早上", "en": "The next morning"}, {"zh": "当晚", "en": "Same night"}, {"zh": "月底", "en": "Month end"}], "answer": 0, "at_seconds": 135},
  ],
  "hardware": [
    {"id": "hardware-cp1", "question_zh": "五金下单从哪里进？", "question_en": "Where do you start?", "options": [{"zh": "订单下单→五金厂", "en": "Place Order → Hardware"}, {"zh": "仓储", "en": "Warehouse"}, {"zh": "采购", "en": "Procurement"}], "answer": 0, "at_seconds": 40},
    {"id": "hardware-cp2", "question_zh": "材质下拉没有想要的怎么办？", "question_en": "Material not in dropdown?", "options": [{"zh": "选自定义自己填", "en": "Choose Custom and type"}, {"zh": "随便选", "en": "Pick any"}, {"zh": "不能下单", "en": "Cannot order"}], "answer": 0, "at_seconds": 75},
    {"id": "hardware-cp3", "question_zh": "附件照片怎么加？", "question_en": "How to add photos?", "options": [{"zh": "添加附件图片/文件，拍照或选相册", "en": "Add Photos / Files, camera or album"}, {"zh": "发微信", "en": "Chat app"}, {"zh": "不能加", "en": "Cannot"}], "answer": 0, "at_seconds": 110},
    {"id": "hardware-cp4", "question_zh": "保存后别人看不到为什么？", "question_en": "Why can't others see it?", "options": [{"zh": "没点一键上传", "en": "Not uploaded yet"}, {"zh": "订单太小", "en": "Too small"}, {"zh": "没付款", "en": "Not paid"}], "answer": 0, "at_seconds": 145},
    {"id": "hardware-cp5", "question_zh": "交了一部分状态是？", "question_en": "Part delivered status?", "options": [{"zh": "已交货", "en": "Delivered"}, {"zh": "部分交货", "en": "Partially Delivered"}, {"zh": "待处理", "en": "Pending"}], "answer": 1, "at_seconds": 180},
    {"id": "hardware-cp6", "question_zh": "五金显示库存吗？", "question_en": "Does hardware show stock?", "options": [{"zh": "显示", "en": "Yes"}, {"zh": "不显示", "en": "No"}], "answer": 1, "at_seconds": 209},
  ],
  "furniture": [
    {"id": "furniture-cp1", "question_zh": "家具下单从哪里进？", "question_en": "Where do you start?", "options": [{"zh": "订单下单→家具厂", "en": "Place Order → Furniture"}, {"zh": "FSA", "en": "FSA"}, {"zh": "仓储", "en": "Warehouse"}], "answer": 0, "at_seconds": 39},
    {"id": "furniture-cp2", "question_zh": "板材面料怎么填？", "question_en": "Board and fabric fields?", "options": [{"zh": "下拉加自定义", "en": "Dropdown plus Custom"}, {"zh": "只能手打", "en": "Type only"}, {"zh": "不用填", "en": "Skip"}], "answer": 0, "at_seconds": 73},
    {"id": "furniture-cp3", "question_zh": "尺寸要写什么？", "question_en": "What size details?", "options": [{"zh": "长宽高写清", "en": "Length, width, height clearly"}, {"zh": "大概就行", "en": "Roughly"}, {"zh": "不用写", "en": "Skip"}], "answer": 0, "at_seconds": 107},
    {"id": "furniture-cp4", "question_zh": "送货安装在哪里选？", "question_en": "Delivery/installation chosen where?", "options": [{"zh": "下单时选", "en": "On the order"}, {"zh": "交货后", "en": "After delivery"}, {"zh": "不用选", "en": "No need"}], "answer": 0, "at_seconds": 141},
    {"id": "furniture-cp5", "question_zh": "没网能下单吗？", "question_en": "Order offline?", "options": [{"zh": "能，先存本机再上传", "en": "Yes, device first, upload later"}, {"zh": "不能", "en": "No"}], "answer": 0, "at_seconds": 175},
    {"id": "furniture-cp6", "question_zh": "全部交完签字后？", "question_en": "All delivered and signed?", "options": [{"zh": "标已交货，传签字照片", "en": "Mark Delivered, attach signature photo"}, {"zh": "删订单", "en": "Delete order"}, {"zh": "不用管", "en": "Ignore"}], "answer": 0, "at_seconds": 204},
  ],
  "customers": [
    {"id": "customers-cp1", "question_zh": "客户管理从哪里进？", "question_en": "Where is Customers?", "options": [{"zh": "工作台→客户管理", "en": "Hub → Customers"}, {"zh": "订单下单里", "en": "Inside Place Order"}, {"zh": "仓储", "en": "Warehouse"}], "answer": 0, "at_seconds": 40},
    {"id": "customers-cp2", "question_zh": "客户页下面是什么？", "question_en": "Bottom of customer page?", "options": [{"zh": "分类订单", "en": "Orders by category"}, {"zh": "工资", "en": "Wages"}, {"zh": "库存", "en": "Stock"}], "answer": 0, "at_seconds": 74},
    {"id": "customers-cp3", "question_zh": "添加客户必填？", "question_en": "Required fields?", "options": [{"zh": "名称电话区域感兴趣分类", "en": "Name, phone, area, categories"}, {"zh": "只有名称", "en": "Name only"}, {"zh": "只有照片", "en": "Photo only"}], "answer": 0, "at_seconds": 109},
    {"id": "customers-cp4", "question_zh": "感兴趣分类能多选吗？", "question_en": "Multi-select categories?", "options": [{"zh": "能", "en": "Yes"}, {"zh": "不能", "en": "No"}], "answer": 0, "at_seconds": 143},
    {"id": "customers-cp5", "question_zh": "重复客户怎么办？", "question_en": "Duplicate warning?", "options": [{"zh": "优先用已有", "en": "Use existing first"}, {"zh": "马上新建", "en": "Create at once"}, {"zh": "删旧的", "en": "Delete old"}], "answer": 0, "at_seconds": 178},
    {"id": "customers-cp6", "question_zh": "宣传导出导谁？", "question_en": "Marketing Export includes?", "options": [{"zh": "同意接收宣传的", "en": "Those who agreed"}, {"zh": "全部人", "en": "Everyone"}, {"zh": "不同意的", "en": "Non-consenting"}], "answer": 0, "at_seconds": 207},
  ],
  "nps": [
    {"id": "nps-cp1", "question_zh": "什么时候进待回访？", "question_en": "When pending follow-up?", "options": [{"zh": "全部交货后", "en": "After full delivery"}, {"zh": "下单时", "en": "At ordering"}, {"zh": "月底", "en": "Month end"}], "answer": 0, "at_seconds": 42},
    {"id": "nps-cp2", "question_zh": "9到10分是？", "question_en": "Scores 9-10 are?", "options": [{"zh": "推荐者", "en": "Promoters"}, {"zh": "中立", "en": "Passives"}, {"zh": "不满意", "en": "Detractors"}], "answer": 0, "at_seconds": 79},
    {"id": "nps-cp3", "question_zh": "NPS怎么算？", "question_en": "NPS formula?", "options": [{"zh": "推荐占比减不满意占比", "en": "Promoter % minus detractor %"}, {"zh": "平均分", "en": "Average"}, {"zh": "总分", "en": "Total"}], "answer": 0, "at_seconds": 116},
    {"id": "nps-cp4", "question_zh": "问分数要注意？", "question_en": "Asking the score?", "options": [{"zh": "不要引导分数", "en": "Do not lead the score"}, {"zh": "提醒给10分", "en": "Ask for 10"}, {"zh": "替客户填", "en": "Fill it yourself"}], "answer": 0, "at_seconds": 153},
    {"id": "nps-cp5", "question_zh": "客户忙怎么办？", "question_en": "Customer busy?", "options": [{"zh": "先问分数和原因，约回电", "en": "Score and reason first, arrange callback"}, {"zh": "强行问完", "en": "Force it"}, {"zh": "编答案", "en": "Make it up"}], "answer": 0, "at_seconds": 190},
    {"id": "nps-cp6", "question_zh": "三次联系不上？", "question_en": "Three failed attempts?", "options": [{"zh": "不计入NPS", "en": "Does not count in NPS"}, {"zh": "记0分", "en": "Record 0"}, {"zh": "记10分", "en": "Record 10"}], "answer": 0, "at_seconds": 221},
  ],
};

function requireLearn(user) {
  if (user.role !== 'admin' && !hasPerm(user.permissions, 'learn', 'access')) {
    throw new HttpError(403, 'forbidden', 'missing permission learn.access');
  }
}
// Course settings （课程设置）: admins, or staff holding learn.manage.
// A learn.manage holder may toggle other accounts' learn.access and
// assign courses/deadlines, but granting or revoking learn.manage
// itself stays admin-only (enforced in handleLearnAdminAccess), so
// course managers cannot mint more course managers.
function requireLearnManage(user, adminNeedsPermissions = true) {
  if (user.role === 'admin') {
    // Writes keep the historical admin.permissions gate; the
    // read-only overview was open to any admin and stays that way.
    if (adminNeedsPermissions) requireAdminPerm(user, 'permissions');
    return;
  }
  if (!hasPerm(user.permissions, 'learn', 'manage')) {
    throw new HttpError(403, 'forbidden', 'missing permission learn.manage');
  }
}
function learnCourseOr404(courseId) {
  const course = LEARN_COURSE_BY_ID[courseId];
  if (!course) throw new HttpError(404, 'not_found', 'unknown course');
  return course;
}
async function learnAssignment(db, userId, courseId) {
  return db.prepare('SELECT * FROM learn_assignments WHERE user_id = ? AND course_id = ?')
    .bind(userId, courseId).first();
}
async function requireAssignedOrAdmin(env, user, courseId) {
  if (user.role === 'admin') return null;
  const assignment = await learnAssignment(env.DB, user.id, courseId);
  if (!assignment) {
    throw new HttpError(403, 'forbidden', 'course not assigned to you');
  }
  return assignment;
}
function publicLearnQuestion(q, optionOrder = null) {
  const order = optionOrder || q.options.map((_, i) => i);
  return {
    id: q.id,
    type: q.options.length === 2 ? 'true_false' : 'single_choice',
    question_zh: q.question_zh,
    question_en: q.question_en,
    options: order.map((i) => ({ zh: q.options[i].zh, en: q.options[i].en })),
  };
}
// Video versions of a course. Courses without `variants` have one
// implicit version ('en', the original video). The default version
// is the first one, so existing clients that never send a variant
// keep getting the original English video and duration.
function learnVariants(course) {
  if (Array.isArray(course.variants) && course.variants.length) return course.variants;
  return [{
    id: 'en', label_zh: '英文版', label_en: 'English Version',
    duration_seconds: course.duration_seconds,
    video_key: `learn/videos/${course.id}.mp4`,
  }];
}
function learnVariant(course, variantId) {
  const variants = learnVariants(course);
  if (variantId === undefined || variantId === null || variantId === '') return variants[0];
  const v = variants.find((x) => x.id === variantId);
  if (!v) throw new HttpError(400, 'invalid_request', `unknown video version ${variantId}`);
  return v;
}
// Furthest accepted position per version. Rows written before v14
// have no variant_progress: their max_position was recorded against
// the default (English) video, so it counts as that version's max.
function learnVariantProgress(course, row) {
  const out = {};
  for (const v of learnVariants(course)) out[v.id] = 0;
  if (row && row.variant_progress) {
    try {
      const parsed = JSON.parse(row.variant_progress);
      if (parsed && typeof parsed === 'object') {
        for (const v of learnVariants(course)) {
          const n = Number(parsed[v.id]);
          if (Number.isFinite(n) && n > 0) out[v.id] = Math.min(n, v.duration_seconds);
        }
      }
    } catch { /* corrupt JSON: fall through to the legacy column */ }
  }
  const legacy = row ? Number(row.max_position) || 0 : 0;
  const dflt = learnVariants(course)[0];
  if (legacy > out[dflt.id]) out[dflt.id] = Math.min(legacy, dflt.duration_seconds);
  return out;
}
function publicLearnProgress(course, row, variant = null) {
  const watched = row ? Number(row.watched_seconds) || 0 : 0;
  const byVariant = learnVariantProgress(course, row);
  const v = variant || learnVariants(course)[0];
  const maxPosition = byVariant[v.id] || 0;
  // Course-list percent (no version chosen yet) reflects the furthest
  // version, so switching versions never makes progress go backwards.
  const bestPercent = Math.max(...learnVariants(course).map(
    (x) => (byVariant[x.id] || 0) / x.duration_seconds));
  return {
    course_id: course.id,
    variant: v.id,
    watched_seconds: Math.round(watched * 10) / 10,
    max_position: Math.round(maxPosition * 10) / 10,
    variant_progress: Object.fromEntries(
      Object.entries(byVariant).map(([k, n]) => [k, Math.round(n * 10) / 10])),
    duration_seconds: v.duration_seconds,
    percent: variant
      ? Math.min(100, Math.round((maxPosition / v.duration_seconds) * 1000) / 10)
      : Math.min(100, Math.round(bestPercent * 1000) / 10),
    completed: !!(row && row.completed_at),
    completed_at: row ? row.completed_at : null,
    last_heartbeat_at: row ? row.last_heartbeat_at : null,
  };
}
function publicLearnCourse(course, assignment, progressRow, certRow, variant = null) {
  const v = variant || learnVariants(course)[0];
  return {
    id: course.id,
    course_id: course.id,
    title_zh: course.title_zh,
    title_en: course.title_en,
    duration_seconds: v.duration_seconds,
    video_key: v.video_key,
    variant: v.id,
    variants: learnVariants(course).map((x) => ({
      id: x.id, label_zh: x.label_zh, label_en: x.label_en,
      duration_seconds: x.duration_seconds,
    })),
    assigned: !!assignment,
    deadline: assignment ? assignment.deadline : null,
    progress: publicLearnProgress(course, progressRow, variant),
    certificate: certRow
      ? { cert_no: certRow.cert_no, issued_at: certRow.issued_at }
      : null,
    passed: !!certRow,
  };
}
// Deadline input: ms epoch number, ISO string, or YYYY-MM-DD.
// Returns ms epoch, null for "no deadline", undefined for invalid.
function parseLearnDeadline(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') {
    return Number.isFinite(value) && value > 0 ? Math.round(value) : undefined;
  }
  if (typeof value === 'string') {
    const ms = Date.parse(value.trim());
    return Number.isFinite(ms) && ms > 0 ? ms : undefined;
  }
  return undefined;
}

// Deadline reminders: an assigned, not-yet-passed course whose
// deadline is within 3 days (or overdue) notifies the learner and
// every admin once per (user, course, deadline) — learn_deadline_
// alerts is the dedupe ledger. Runs opportunistically from
// GET /api/learn/courses and the admin overview; best-effort, never
// fails the request that triggered it.
async function checkLearnDeadlines(db) {
  try {
    await ensureAuxTables(db);
    const now = Date.now();
    const res = await db.prepare(
      `SELECT a.user_id, a.course_id, a.deadline, u.username
       FROM learn_assignments a
       JOIN users u ON u.id = a.user_id AND u.disabled = 0
       LEFT JOIN learn_certificates c
         ON c.user_id = a.user_id AND c.course_id = a.course_id
       WHERE a.deadline IS NOT NULL AND a.deadline <= ? AND c.cert_no IS NULL`,
    ).bind(now + LEARN_DEADLINE_WARN_MS).all();
    for (const row of res.results || []) {
      const course = LEARN_COURSE_BY_ID[row.course_id];
      if (!course) continue;
      const ins = await db.prepare(
        `INSERT OR IGNORE INTO learn_deadline_alerts
           (user_id, course_id, deadline, alerted_at) VALUES (?, ?, ?, ?)`,
      ).bind(row.user_id, row.course_id, row.deadline, now).run();
      if (!ins?.meta?.changes) continue; // already alerted for this deadline
      const dateText = new Date(row.deadline).toISOString().slice(0, 10);
      const title = '学习课程快到期了';
      const body = `${row.username} 的课程「${course.title_zh} ${course.title_en}」截止日期 ${dateText}，还没通过考试。`;
      const notified = new Set();
      const ok = await notifyUser(db, {
        userId: row.user_id, type: 'learn_deadline', title, body, link: 'learn',
      });
      if (!ok) {
        // Notification failed: drop the ledger row so a later check retries.
        try {
          await db.prepare(
            'DELETE FROM learn_deadline_alerts WHERE user_id = ? AND course_id = ? AND deadline = ?',
          ).bind(row.user_id, row.course_id, row.deadline).run();
        } catch { /* best effort */ }
        continue;
      }
      notified.add(row.user_id);
      const admins = await db.prepare(
        "SELECT id FROM users WHERE role = 'admin' AND disabled = 0",
      ).all();
      for (const a of admins.results || []) {
        if (notified.has(a.id)) continue;
        await notifyUser(db, {
          userId: a.id, type: 'learn_deadline', title, body, link: 'learn',
        });
        notified.add(a.id);
      }
    }
  } catch {
    // swallow: deadline reminders must never break the request
  }
}

async function learnUserCourseRows(db, userId) {
  const [assignments, progress, certs] = await Promise.all([
    db.prepare('SELECT * FROM learn_assignments WHERE user_id = ?').bind(userId).all(),
    db.prepare('SELECT * FROM learn_progress WHERE user_id = ?').bind(userId).all(),
    db.prepare('SELECT * FROM learn_certificates WHERE user_id = ?').bind(userId).all(),
  ]);
  const byCourse = (rows) => Object.fromEntries((rows.results || []).map((r) => [r.course_id, r]));
  return {
    assignments: byCourse(assignments),
    progress: byCourse(progress),
    certs: byCourse(certs),
  };
}

// GET /api/learn/courses — the caller's assigned courses with
// progress, deadline and certificate state.
async function handleLearnCourses(req, env, user) {
  requireLearn(user);
  await checkLearnDeadlines(env.DB);
  const rows = await learnUserCourseRows(env.DB, user.id);
  const courses = LEARN_COURSES
    .filter((c) => rows.assignments[c.id])
    .map((c) => publicLearnCourse(c, rows.assignments[c.id], rows.progress[c.id], rows.certs[c.id]));
  return json({ courses }, 200, req);
}

// Mint a short-lived stream token for one user/course. The token is
// bound to the course (a bulk token cannot play overview) and expires
// after LEARN_VIDEO_TOKEN_TTL_MS; expired rows are swept on mint.
async function mintLearnVideoToken(env, userId, courseId, variantId = null) {
  await ensureAuxTables(env.DB);
  const now = Date.now();
  const token = bytesToBase64Url(randomBytes(32));
  await env.DB.batch([
    env.DB.prepare('DELETE FROM learn_video_tokens WHERE expires_at <= ?').bind(now),
    env.DB.prepare(
      `INSERT INTO learn_video_tokens (token, user_id, course_id, expires_at, variant)
       VALUES (?, ?, ?, ?, ?)`,
    ).bind(token, userId, courseId, now + LEARN_VIDEO_TOKEN_TTL_MS, variantId),
  ]);
  return token;
}

// GET /api/learn/courses/:id — detail + checkpoint questions
// (no answers). Unassigned learners get 403; admins may preview.
// course.video_url is a relative stream URL carrying a 2h ?vt= token
// (the frontend prepends the API base and hands it to <video src>,
// which cannot send an Authorization header).
async function handleLearnCourseDetail(req, env, user, courseId) {
  requireLearn(user);
  const course = learnCourseOr404(courseId);
  const variant = learnVariant(course, new URL(req.url).searchParams.get('variant'));
  const assignment = await requireAssignedOrAdmin(env, user, courseId);
  const rows = await learnUserCourseRows(env.DB, user.id);
  const view = publicLearnCourse(
    course,
    assignment || rows.assignments[courseId] || null,
    rows.progress[courseId],
    rows.certs[courseId],
    variant,
  );
  // Checkpoint at_seconds are authored against the default version;
  // other versions scale them by duration so each question still
  // only covers content already shown at that point.
  const scale = variant.duration_seconds / learnVariants(course)[0].duration_seconds;
  view.checkpoints = (LEARN_CHECKPOINTS[courseId] || []).map((q) => ({
    ...publicLearnQuestion(q),
    at_seconds: Math.round(q.at_seconds * scale),
  }));
  const vt = await mintLearnVideoToken(env, user.id, course.id, variant.id);
  view.video_url = `/api/learn/video/${course.id}?vt=${vt}`;
  return json({ course: view }, 200, req);
}

// GET /api/learn/video/:courseId — stream the course video from R2
// with Range support so the player can buffer/seek within the
// watched portion. Two auth paths:
//   ?vt=<token>  short-lived stream token from the course detail
//                (no Authorization header; the router lets this path
//                through before authenticate() only when vt is
//                present — see handleLearnVideoToken).
//   Bearer       the normal session token; unassigned learners get
//                403, admins pass. No vt + no Bearer is a plain 401.
async function handleLearnVideo(req, env, user, courseId) {
  requireLearn(user);
  const course = learnCourseOr404(courseId);
  const variant = learnVariant(course, new URL(req.url).searchParams.get('variant'));
  await requireAssignedOrAdmin(env, user, courseId);
  return streamLearnVideo(req, env, course, variant);
}

// ?vt= path: the token alone authorises streaming its own course
// until it expires. Unknown / expired / wrong-course tokens are all
// 403 (no hint which check failed).
async function handleLearnVideoToken(req, env, courseId, vt) {
  await ensureAuxTables(env.DB);
  const row = vt
    ? await env.DB.prepare('SELECT * FROM learn_video_tokens WHERE token = ?').bind(vt).first()
    : null;
  if (!row || row.course_id !== courseId || row.expires_at <= Date.now()) {
    throw new HttpError(403, 'forbidden', 'video link expired; reopen the course');
  }
  const course = learnCourseOr404(courseId);
  // The token is bound to the version it was minted for; a ?variant=
  // on the stream URL cannot switch it to the other video.
  const variant = learnVariant(course, row.variant || null);
  return streamLearnVideo(req, env, course, variant);
}

async function streamLearnVideo(req, env, course, variant = null) {
  const key = (variant || learnVariants(course)[0]).video_key;
  let size = null;
  if (env.PHOTOS.head) {
    const head = await env.PHOTOS.head(key);
    if (!head) throw new HttpError(404, 'not_found', 'video not uploaded yet');
    size = head.size;
  }
  const headers = {
    'Content-Type': 'video/mp4',
    'Accept-Ranges': 'bytes',
    'Cache-Control': 'private, no-store',
    ...corsHeaders(req),
  };
  const rangeHeader = req.headers.get('Range');
  if (rangeHeader && size !== null) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
    let start = null;
    let end = null;
    if (m && (m[1] !== '' || m[2] !== '')) {
      if (m[1] === '') {
        const suffix = Number.parseInt(m[2], 10);
        if (suffix > 0) { start = Math.max(0, size - suffix); end = size - 1; }
      } else {
        start = Number.parseInt(m[1], 10);
        end = m[2] === '' ? size - 1 : Math.min(Number.parseInt(m[2], 10), size - 1);
      }
    }
    if (start === null || start >= size || end < start) {
      return new Response(null, {
        status: 416,
        headers: { ...headers, 'Content-Range': `bytes */${size}` },
      });
    }
    const obj = await env.PHOTOS.get(key, { range: { offset: start, length: end - start + 1 } });
    if (!obj) throw new HttpError(404, 'not_found', 'video not uploaded yet');
    return new Response(obj.body, {
      status: 206,
      headers: {
        ...headers,
        'Content-Range': `bytes ${start}-${end}/${size}`,
        'Content-Length': String(end - start + 1),
      },
    });
  }
  const obj = await env.PHOTOS.get(key);
  if (!obj) throw new HttpError(404, 'not_found', 'video not uploaded yet');
  if (size === null && typeof obj.size === 'number') size = obj.size;
  if (size !== null) headers['Content-Length'] = String(size);
  return new Response(obj.body, { status: 200, headers });
}

// POST /api/learn/progress/heartbeat {course_id, position}
// Anti-skip: the accepted position may advance past the previous
// max_position by at most the real seconds since the last heartbeat
// + 3s tolerance, and never more than LEARN_POSITION_SLACK_SECONDS
// ahead of the real watched time the server has seen. Over-claims
// are truncated to the corrected value (returned as position /
// max_position with corrected: true). watched_seconds grows only by
// real elapsed time, capped at the duration. Reaching 98% of the
// duration stamps completed_at (once).
async function handleLearnHeartbeat(req, env, user) {
  requireLearn(user);
  const body = await readJson(req);
  const course = learnCourseOr404(typeof body.course_id === 'string' ? body.course_id : '');
  const variant = learnVariant(course,
    typeof body.variant === 'string' ? body.variant : null);
  await requireAssignedOrAdmin(env, user, course.id);
  const claimed = Number(body.position);
  if (!Number.isFinite(claimed) || claimed < 0) {
    throw new HttpError(400, 'invalid_request', 'position must be a number >= 0');
  }
  const now = Date.now();
  const prev = await env.DB.prepare(
    'SELECT * FROM learn_progress WHERE user_id = ? AND course_id = ?',
  ).bind(user.id, course.id).first();
  // Anti-skip is per version: the furthest position is tracked
  // separately for each video version, so watching half the English
  // version does not unlock the second half of the Chinese one (or
  // vice versa). watched_seconds and completion stay shared.
  const byVariant = learnVariantProgress(course, prev);
  const prevMax = byVariant[variant.id] || 0;
  const prevWatched = prev ? Number(prev.watched_seconds) || 0 : 0;
  const elapsed = prev && prev.last_heartbeat_at
    ? Math.min(LEARN_HEARTBEAT_MAX_CREDIT_SECONDS, Math.max(0, (now - prev.last_heartbeat_at) / 1000))
    : 0;
  const cap = Math.min(
    variant.duration_seconds,
    prevMax + elapsed + (prev ? LEARN_HEARTBEAT_TOLERANCE_SECONDS : LEARN_POSITION_SLACK_SECONDS),
    prevWatched + elapsed + LEARN_POSITION_SLACK_SECONDS,
  );
  const accepted = Math.min(claimed, Math.max(prevMax, cap));
  const corrected = accepted < claimed - 0.001;
  const maxPosition = Math.max(prevMax, accepted);
  // watched_seconds grows by real elapsed time while the claimed
  // position is at/past the frontier (playing, or claiming to). A
  // paused heartbeat (position == max) or a rewind adds nothing.
  // Basing this on the claim rather than the accepted position also
  // unfreezes max_position after an over-claim: watched catches up
  // in real time and the slack cap rises with it.
  // watched_seconds is shared study time across versions, capped at
  // the longest version so switching never shrinks it.
  const watchedCap = Math.max(...learnVariants(course).map((x) => x.duration_seconds));
  const watched = prev
    ? Math.min(watchedCap,
        prevWatched + (claimed > prevMax ? Math.min(elapsed, claimed - prevMax) : 0))
    : Math.min(watchedCap, accepted);
  const completedAt = (prev && prev.completed_at) ||
    (maxPosition >= variant.duration_seconds * LEARN_COMPLETE_RATIO ? now : null);
  byVariant[variant.id] = maxPosition;
  const legacyMax = byVariant[learnVariants(course)[0].id] || 0;
  await env.DB.prepare(
    `INSERT INTO learn_progress
       (user_id, course_id, watched_seconds, max_position, completed_at, last_heartbeat_at, variant_progress)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(user_id, course_id) DO UPDATE SET
       watched_seconds = excluded.watched_seconds,
       max_position = excluded.max_position,
       completed_at = excluded.completed_at,
       last_heartbeat_at = excluded.last_heartbeat_at,
       variant_progress = excluded.variant_progress`,
  ).bind(user.id, course.id, watched, legacyMax, completedAt, now,
    JSON.stringify(byVariant)).run();
  const progress = publicLearnProgress(course, {
    watched_seconds: watched, max_position: legacyMax,
    variant_progress: JSON.stringify(byVariant),
    completed_at: completedAt, last_heartbeat_at: now,
  }, variant);
  return json({ progress, position: Math.round(accepted * 10) / 10, corrected }, 200, req);
}

// POST /api/learn/checkpoint {course_id, question_id, answer_index}
async function handleLearnCheckpoint(req, env, user) {
  requireLearn(user);
  const body = await readJson(req);
  const course = learnCourseOr404(typeof body.course_id === 'string' ? body.course_id : '');
  learnVariant(course, typeof body.variant === 'string' ? body.variant : null);
  await requireAssignedOrAdmin(env, user, course.id);
  const q = (LEARN_CHECKPOINTS[course.id] || []).find((x) => x.id === body.question_id);
  if (!q) throw new HttpError(404, 'not_found', 'unknown checkpoint question');
  const answerIndex = Number(body.answer_index);
  if (!Number.isInteger(answerIndex) || answerIndex < 0 || answerIndex >= q.options.length) {
    throw new HttpError(400, 'invalid_request', 'invalid answer_index');
  }
  return json({ correct: answerIndex === q.answer }, 200, req);
}

function shuffledIndices(n) {
  const arr = Array.from({ length: n }, (_, i) => i);
  const rand = new Uint32Array(n);
  crypto.getRandomValues(rand);
  for (let i = n - 1; i > 0; i--) {
    const j = rand[i] % (i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

// POST /api/learn/quiz/start {course_id} — needs the video completed.
// Samples 10 of the 20 questions, shuffles each question's options,
// stores the session server-side, returns questions without answers.
async function handleLearnQuizStart(req, env, user) {
  requireLearn(user);
  const body = await readJson(req);
  const course = learnCourseOr404(typeof body.course_id === 'string' ? body.course_id : '');
  await requireAssignedOrAdmin(env, user, course.id);
  const progress = await env.DB.prepare(
    'SELECT completed_at FROM learn_progress WHERE user_id = ? AND course_id = ?',
  ).bind(user.id, course.id).first();
  if (!progress || !progress.completed_at) {
    throw new HttpError(403, 'forbidden', 'finish watching the video before the quiz');
  }
  const bank = LEARN_QUESTIONS[course.id] || [];
  const picked = shuffledIndices(bank.length).slice(0, LEARN_QUIZ_SIZE);
  const questions = picked.map((i) => bank[i]);
  const optionOrders = questions.map((q) => shuffledIndices(q.options.length));
  const sessionId = crypto.randomUUID();
  await env.DB.prepare(
    `INSERT INTO learn_quiz_sessions
       (id, user_id, course_id, question_ids, option_orders, created_at, submitted_at)
     VALUES (?, ?, ?, ?, ?, ?, NULL)`,
  ).bind(
    sessionId, user.id, course.id,
    JSON.stringify(questions.map((q) => q.id)),
    JSON.stringify(optionOrders),
    Date.now(),
  ).run();
  return json({
    session_id: sessionId,
    course_id: course.id,
    total: questions.length,
    questions: questions.map((q, i) => publicLearnQuestion(q, optionOrders[i])),
  }, 200, req);
}

function learnCertNo(now) {
  // Asia/Shanghai calendar date, matching how the factory reads dates.
  const date = new Date(now + 8 * 60 * 60 * 1000).toISOString().slice(0, 10).replace(/-/g, '');
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const rand = new Uint32Array(6);
  crypto.getRandomValues(rand);
  const suffix = Array.from(rand, (r) => alphabet[r % alphabet.length]).join('');
  return `ZPTB-LEARN-${date}-${suffix}`;
}

// POST /api/learn/quiz/submit {session_id, answers}
// answers: array of chosen option indices aligned with the start
// response, or an object {question_id: index}. Perfect score passes
// and issues the certificate (existing one is returned on re-pass).
async function handleLearnQuizSubmit(req, env, user) {
  requireLearn(user);
  const body = await readJson(req);
  if (typeof body.session_id !== 'string' || !body.session_id) {
    throw new HttpError(400, 'invalid_request', 'session_id is required');
  }
  const session = await env.DB.prepare('SELECT * FROM learn_quiz_sessions WHERE id = ?')
    .bind(body.session_id).first();
  if (!session || session.user_id !== user.id) throw new HttpError(404, 'not_found');
  if (session.submitted_at) throw new HttpError(400, 'already_submitted', 'this quiz was already submitted');
  const course = learnCourseOr404(session.course_id);
  let questionIds;
  let optionOrders;
  try {
    questionIds = JSON.parse(session.question_ids);
    optionOrders = JSON.parse(session.option_orders);
  } catch {
    throw new HttpError(500, 'internal_error');
  }
  const bank = Object.fromEntries((LEARN_QUESTIONS[course.id] || []).map((q) => [q.id, q]));
  const answers = body.answers;
  if (!Array.isArray(answers) && (!answers || typeof answers !== 'object')) {
    throw new HttpError(400, 'invalid_request', 'answers must be an array or object');
  }
  let score = 0;
  const review = [];
  questionIds.forEach((qid, i) => {
    const q = bank[qid];
    if (!q) return;
    const chosen = Array.isArray(answers) ? answers[i] : answers[qid];
    const order = optionOrders[i] || q.options.map((_, k) => k);
    const correct = Number.isInteger(chosen) && order[chosen] === q.answer;
    if (correct) score += 1;
    else review.push({
      question_zh: q.question_zh, question_en: q.question_en,
      your_answer: Number.isInteger(chosen) && q.options[order[chosen]] ? q.options[order[chosen]] : null,
      correct_answer: q.options[q.answer],
    });
  });
  const total = questionIds.length;
  const passed = score === total;
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('UPDATE learn_quiz_sessions SET submitted_at = ? WHERE id = ?')
      .bind(now, session.id),
    env.DB.prepare(
      `INSERT INTO learn_quiz_attempts (id, user_id, course_id, score, total, passed, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(crypto.randomUUID(), user.id, course.id, score, total, passed ? 1 : 0, now),
  ]);
  let certNo = null;
  if (passed) {
    const existing = await env.DB.prepare(
      'SELECT cert_no FROM learn_certificates WHERE user_id = ? AND course_id = ?',
    ).bind(user.id, course.id).first();
    if (existing) {
      certNo = existing.cert_no;
    } else {
      for (let attempt = 0; attempt < 5 && !certNo; attempt++) {
        const candidate = learnCertNo(now);
        try {
          await env.DB.prepare(
            `INSERT INTO learn_certificates (cert_no, user_id, course_id, issued_at)
             VALUES (?, ?, ?, ?)`,
          ).bind(candidate, user.id, course.id, now).run();
          certNo = candidate;
        } catch { /* cert_no collision: mint another */ }
      }
      if (!certNo) throw new HttpError(500, 'internal_error', 'could not issue certificate');
      await logAudit(env.DB, {
        userId: user.id, username: user.username, action: 'learn_certificate',
        tableName: 'learn_certificates', rowId: certNo, detail: course.id,
      });
    }
  }
  return json({ score, total, passed, cert_no: certNo, course_id: course.id, review }, 200, req);
}

// GET /api/learn/certificates/:certNo — verify a certificate. Any
// logged-in user may check (no learn.access needed).
async function handleLearnCertificateVerify(req, env, user, certNo) {
  const row = await env.DB.prepare(
    `SELECT c.cert_no, c.course_id, c.issued_at, u.username
     FROM learn_certificates c JOIN users u ON u.id = c.user_id
     WHERE c.cert_no = ?`,
  ).bind(certNo).first();
  if (!row) {
    return json({ valid: false, cert_no: certNo }, 200, req);
  }
  const course = LEARN_COURSE_BY_ID[row.course_id];
  return json({
    valid: true,
    cert_no: row.cert_no,
    username: row.username,
    name: row.username,
    course_id: row.course_id,
    course_title_zh: course ? course.title_zh : row.course_id,
    course_title_en: course ? course.title_en : row.course_id,
    issued_at: row.issued_at,
  }, 200, req);
}

// GET /api/learn/admin/overview — every account's learn access and
// course-settings flag, assignments, progress, quiz results and
// certificates. Admins and learn.manage holders.
async function handleLearnAdminOverview(req, env, user) {
  requireLearnManage(user, false);
  await checkLearnDeadlines(env.DB);
  const usersRes = await env.DB.prepare(
    'SELECT id, username, role, duty, permissions, disabled, created_at FROM users ORDER BY created_at ASC',
  ).all();
  const [assignmentsRes, progressRes, attemptsRes, certsRes] = await Promise.all([
    env.DB.prepare('SELECT * FROM learn_assignments').all(),
    env.DB.prepare('SELECT * FROM learn_progress').all(),
    env.DB.prepare('SELECT * FROM learn_quiz_attempts ORDER BY created_at ASC').all(),
    env.DB.prepare('SELECT * FROM learn_certificates').all(),
  ]);
  const key = (r) => `${r.user_id}|${r.course_id}`;
  const assignments = Object.fromEntries((assignmentsRes.results || []).map((r) => [key(r), r]));
  const progress = Object.fromEntries((progressRes.results || []).map((r) => [key(r), r]));
  const certs = Object.fromEntries((certsRes.results || []).map((r) => [key(r), r]));
  const attemptsByKey = {};
  for (const a of attemptsRes.results || []) {
    (attemptsByKey[key(a)] = attemptsByKey[key(a)] || []).push(a);
  }
  const users = (usersRes.results || []).map((row) => {
    const pub = publicUser(row);
    const courses = LEARN_COURSES
      .filter((c) => assignments[`${row.id}|${c.id}`] || progress[`${row.id}|${c.id}`] || certs[`${row.id}|${c.id}`])
      .map((c) => {
        const k = `${row.id}|${c.id}`;
        const attempts = attemptsByKey[k] || [];
        const view = publicLearnCourse(c, assignments[k] || null, progress[k], certs[k]);
        view.attempts = attempts.length;
        view.best_score = attempts.length ? Math.max(...attempts.map((a) => a.score)) : null;
        view.last_attempt = attempts.length
          ? {
              score: attempts[attempts.length - 1].score,
              total: attempts[attempts.length - 1].total,
              passed: attempts[attempts.length - 1].passed === 1,
              created_at: attempts[attempts.length - 1].created_at,
            }
          : null;
        return view;
      });
    return {
      id: pub.id,
      username: pub.username,
      role: pub.role,
      duty: pub.duty,
      disabled: pub.disabled,
      learn_access: row.role === 'admin' || hasPerm(pub.permissions, 'learn', 'access'),
      learn_manage: row.role === 'admin' || hasPerm(pub.permissions, 'learn', 'manage'),
      courses,
      certificates: courses.filter((c) => c.certificate).map((c) => ({
        course_id: c.id, cert_no: c.certificate.cert_no, issued_at: c.certificate.issued_at,
      })),
    };
  });
  return json({
    courses: LEARN_COURSES.map((c) => ({
      id: c.id, course_id: c.id, title_zh: c.title_zh, title_en: c.title_en,
      duration_seconds: c.duration_seconds,
    })),
    users,
  }, 200, req);
}

// POST /api/learn/admin/access {user_id, access?, manage?} — toggle
// one account's learn.access and/or learn.manage, preserving every
// other permission. Admins and learn.manage holders may toggle
// access; only admins may grant or revoke manage itself.
async function handleLearnAdminAccess(req, env, user) {
  requireLearnManage(user);
  const body = await readJson(req);
  if (typeof body.user_id !== 'string' ||
      (body.access !== undefined && typeof body.access !== 'boolean') ||
      (body.manage !== undefined && typeof body.manage !== 'boolean') ||
      (body.access === undefined && body.manage === undefined)) {
    throw new HttpError(400, 'invalid_request', 'user_id and boolean access and/or manage are required');
  }
  const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(body.user_id).first();
  if (!target) throw new HttpError(404, 'not_found', 'unknown user');
  const perms = parsePermissions(target.permissions, target.role, target.duty || '', target.username || '');
  if (body.manage !== undefined && user.role !== 'admin' &&
      body.manage !== hasPerm(perms, 'learn', 'manage')) {
    throw new HttpError(403, 'forbidden', 'only an admin can grant or revoke learn.manage');
  }
  const changes = [];
  if (body.access !== undefined) {
    perms.learn.access = body.access;
    changes.push(`learn.access=${body.access}`);
  }
  if (body.manage !== undefined) {
    perms.learn.manage = body.manage;
    changes.push(`learn.manage=${body.manage}`);
  }
  await env.DB.prepare('UPDATE users SET permissions = ? WHERE id = ?')
    .bind(JSON.stringify(perms), target.id).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'learn_access_update',
    tableName: 'users', rowId: target.id, detail: `${target.username} ${changes.join(' ')}`,
  });
  const updated = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(target.id).first();
  const updatedPerms = parsePermissions(updated.permissions, updated.role, updated.duty || '', updated.username || '');
  return json({
    user: publicUser(updated),
    learn_access: updated.role === 'admin' || hasPerm(updatedPerms, 'learn', 'access'),
    learn_manage: updated.role === 'admin' || hasPerm(updatedPerms, 'learn', 'manage'),
  }, 200, req);
}

// POST /api/learn/admin/assignments {user_id, courses:[{course_id,
// deadline}]} — replaces the user's whole assignment set. Progress
// and certificates are kept (they are history, not assignment).
async function handleLearnAdminAssignments(req, env, user) {
  requireLearnManage(user);
  const body = await readJson(req);
  if (typeof body.user_id !== 'string' || !Array.isArray(body.courses)) {
    throw new HttpError(400, 'invalid_request', 'user_id and courses array are required');
  }
  const target = await env.DB.prepare('SELECT id, username FROM users WHERE id = ?')
    .bind(body.user_id).first();
  if (!target) throw new HttpError(404, 'not_found', 'unknown user');
  const seen = new Set();
  const rows = [];
  for (const item of body.courses) {
    const courseId = item && typeof item.course_id === 'string' ? item.course_id : '';
    if (!LEARN_COURSE_BY_ID[courseId]) {
      throw new HttpError(400, 'invalid_request', `unknown course ${courseId || '(empty)'}`);
    }
    if (seen.has(courseId)) continue;
    seen.add(courseId);
    const deadline = parseLearnDeadline(item.deadline);
    if (deadline === undefined) {
      throw new HttpError(400, 'invalid_request', `invalid deadline for ${courseId}`);
    }
    rows.push({ course_id: courseId, deadline });
  }
  const now = Date.now();
  await runBatches(env.DB, [
    env.DB.prepare('DELETE FROM learn_assignments WHERE user_id = ?').bind(target.id),
    ...rows.map((r) => env.DB.prepare(
      `INSERT INTO learn_assignments (user_id, course_id, deadline, assigned_by, created_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).bind(target.id, r.course_id, r.deadline, user.id, now)),
  ]);
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'learn_assignments_update',
    tableName: 'learn_assignments', rowId: target.id,
    detail: `${target.username}: ${rows.map((r) => r.course_id).join(',') || '(none)'}`,
  });
  return json({ user_id: target.id, assignments: rows }, 200, req);
}


// ---------- FSA audit (v16) ----------
// Factory Standards Auditor point deductions. Full score 100 per
// employee per month; rules/seats/bonus tiers are settings-backed
// config with the defaults below (approved 2026-12-10). Deductions
// are immediate (no manual sync): the auditor submits from the
// workshop and the record is on the server at once. Points are
// always taken from the server-side rule, never from the client.
const FSA_FULL_SCORE = 100;
const DEFAULT_FSA_RULES = [
  { id: 'r-desk-messy', zh: '桌面不整齐 / 衣服乱放', en: 'Messy table / garments left around', points: 2 },
  { id: 'r-floor-garments', zh: '地上堆衣服', en: 'Garments piled on the floor', points: 2 },
  { id: 'r-uniform', zh: '工服围裙没穿好 / 头发没扎', en: 'Uniform/apron not worn properly / hair not tied', points: 2 },
  { id: 'r-desk-end', zh: '下班桌面没整理', en: 'Table not tidied at end of shift', points: 5 },
  { id: 'r-phone', zh: '上班玩手机', en: 'Using phone during work', points: 5 },
  { id: 'r-late', zh: '迟到', en: 'Late for work', points: 5 },
  { id: 'r-no-sign', zh: '自检表没签字（组长）', en: 'Self-check form not signed (team leader)', points: 5 },
  { id: 'r-eating', zh: '吃饭区域外吃东西 / 饭盒进车间', en: 'Eating outside the eating area / lunch box in workshop', points: 5 },
  { id: 'r-qc-miss', zh: 'QC查漏，次品流到下一道', en: 'QC missed a defect; it reached the next process', points: 10 },
  { id: 'r-rework-no-recheck', zh: '返工没复查就放行', en: 'Rework passed on without QC re-check', points: 10 },
  { id: 'r-machine-hide', zh: '机器问题瞒报 / 自己乱修', en: 'Machine problem hidden / repaired without reporting', points: 10 },
  { id: 'r-needle', zh: '断针没找回交上', en: 'Broken needle not found and handed in', points: 10 },
  { id: 'r-quarrel', zh: '吵架', en: 'Quarrelling', points: 10 },
  { id: 'r-cover-up', zh: '组长包庇', en: 'Team leader covering up', points: 20 },
  { id: 'r-steal', zh: '偷布料边角料带走', en: 'Taking fabric / offcuts away', points: 20 },
  { id: 'r-photo-leak', zh: '拍照外发客户款式 / 纸样 / 价格', en: 'Photographing and sending out customer styles / patterns / prices', points: 20 },
  { id: 'r-drunk', zh: '喝酒来上班', en: 'Coming to work after drinking', points: 20 },
  { id: 'r-fight', zh: '打架', en: 'Fighting', points: 20 },
  { id: 'r-outsider', zh: '带外人进车间', en: 'Bringing outsiders into the workshop', points: 20 },
];
const DEFAULT_FSA_BONUS = { full: 95, half: 90, stop: 70 };
const FSA_CONFIG_KEYS = { rules: 'fsa_rules', seats: 'fsa_seats', bonus: 'fsa_bonus' };

function requireFsa(user, key) {
  if (!hasPerm(user.permissions, 'fsa', key)) {
    throw new HttpError(403, 'forbidden', `missing permission fsa.${key}`);
  }
}
// Settings writes: the split right OR manage (appeals/full manager).
function requireFsaSetting(user, key) {
  if (!hasPerm(user.permissions, 'fsa', key) && !hasPerm(user.permissions, 'fsa', 'manage')) {
    throw new HttpError(403, 'forbidden', `missing permission fsa.${key}`);
  }
}
function validFsaRules(value) {
  if (!Array.isArray(value) || value.length === 0 || value.length > 100) return null;
  const out = [];
  const seen = new Set();
  for (const item of value) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
    const zh = typeof item.zh === 'string' ? item.zh.trim() : '';
    const en = typeof item.en === 'string' ? item.en.trim() : '';
    const points = Number(item.points);
    if (!zh || zh.length > 80 || en.length > 160) return null;
    if (!Number.isInteger(points) || points < 0 || points > 100) return null;
    let id = typeof item.id === 'string' ? item.id.trim() : '';
    if (!id || id.length > 64 || seen.has(id)) id = 'r-' + crypto.randomUUID().slice(0, 8);
    seen.add(id);
    out.push({ id, zh, en, points });
  }
  return out;
}
function validFsaSeats(value) {
  if (!Array.isArray(value) || value.length > 500) return null;
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string') return null;
    const s = item.trim();
    if (!s || s.length > 20) return null;
    if (!out.includes(s)) out.push(s);
  }
  return out;
}
function validFsaBonus(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const full = Number(value.full), half = Number(value.half), stop = Number(value.stop);
  if (![full, half, stop].every((n) => Number.isFinite(n) && n >= 0 && n <= 100)) return null;
  if (!(full >= half && half >= stop)) return null;
  return { full, half, stop };
}
async function readFsaConfig(db) {
  let stored = {};
  try {
    const res = await db.prepare('SELECT key, value FROM settings WHERE key IN (?, ?, ?)')
      .bind(...Object.values(FSA_CONFIG_KEYS)).all();
    for (const r of res.results || []) stored[r.key] = r.value;
  } catch { /* settings absent: defaults */ }
  const parse = (key) => { try { return JSON.parse(stored[key]); } catch { return null; } };
  return {
    rules: validFsaRules(parse(FSA_CONFIG_KEYS.rules)) || DEFAULT_FSA_RULES.map((r) => ({ ...r })),
    seats: validFsaSeats(parse(FSA_CONFIG_KEYS.seats)) || [],
    bonus: validFsaBonus(parse(FSA_CONFIG_KEYS.bonus)) || { ...DEFAULT_FSA_BONUS },
    full_score: FSA_FULL_SCORE,
  };
}
function fsaEmployeeOut(r) {
  return { id: r.id, emp_no: r.emp_no, name: r.name, team: r.team || '', active: r.active !== 0 };
}
function fsaDeductionOut(r) {
  let photos = [];
  try { const v = JSON.parse(r.photos || '[]'); if (Array.isArray(v)) photos = v.filter((x) => typeof x === 'string'); } catch { photos = []; }
  return {
    id: r.id, employee_id: r.employee_id, emp_no: r.emp_no,
    employee_name: r.employee_name, team: r.team || '', seat_no: r.seat_no,
    date: r.date, time: r.time, rule_id: r.rule_id, rule_zh: r.rule_zh,
    rule_en: r.rule_en, points: r.points, photos, note: r.note || '',
    status: r.status, appeal_status: r.appeal_status || '',
    cancel_reason: r.cancel_reason || '',
    decided_by_name: r.decided_by_name || '', decided_at: r.decided_at,
    created_by_name: r.created_by_name || '', created_at: r.created_at,
    client_id: r.client_id || null,
  };
}
function fsaMonthOf(dateStr) { return String(dateStr || '').slice(0, 7); }
async function fsaMonthDeducted(db, empNo, month) {
  const row = await db.prepare(
    "SELECT COALESCE(SUM(points),0) AS total, COUNT(*) AS n FROM fsa_deductions WHERE emp_no = ? AND substr(date,1,7) = ? AND status = 'active'",
  ).bind(empNo, month).first();
  return { deducted: row ? Number(row.total) || 0 : 0, count: row ? Number(row.n) || 0 : 0 };
}

// GET /api/fsa/bootstrap — everything the FSA site needs on open.
async function handleFsaBootstrap(req, env, user) {
  requireFsa(user, 'view');
  const config = await readFsaConfig(env.DB);
  const res = await env.DB.prepare(
    'SELECT * FROM fsa_employees WHERE active = 1 ORDER BY emp_no ASC',
  ).all();
  const clearEpochs = await readClearEpochs(env.DB);
  return json({
    ...config,
    employees: (res.results || []).map(fsaEmployeeOut),
    permissions: user.permissions.fsa,
    clear_epochs: clearEpochs,
    clear_epoch_fsa: clearEpochs.fsa || 0,
  }, 200, req);
}

// GET /api/fsa/employee?no=..&month=YYYY-MM — lookup + remaining.
async function handleFsaEmployeeLookup(req, env, user) {
  requireFsa(user, 'view');
  const url = new URL(req.url);
  const no = (url.searchParams.get('no') || '').trim();
  if (!no) throw new HttpError(400, 'invalid_request', 'no is required');
  const month = /^\d{4}-\d{2}$/.test(url.searchParams.get('month') || '')
    ? url.searchParams.get('month') : new Date().toISOString().slice(0, 7);
  const row = await env.DB.prepare('SELECT * FROM fsa_employees WHERE emp_no = ?').bind(no).first();
  if (!row || row.active === 0) {
    return json({ found: false, emp_no: no, month }, 200, req);
  }
  const { deducted, count } = await fsaMonthDeducted(env.DB, no, month);
  return json({
    found: true, employee: fsaEmployeeOut(row), month,
    deducted, count, remaining: FSA_FULL_SCORE - deducted, full_score: FSA_FULL_SCORE,
  }, 200, req);
}

// POST /api/fsa/employees {employees:[{emp_no,name,team}]} — upsert
// by emp_no (single add/edit and paste-import share this path).
async function handleFsaUpsertEmployees(req, env, user) {
  requireFsaSetting(user, 'employees');
  const body = await readJson(req);
  const list = Array.isArray(body.employees) ? body.employees : [body];
  if (!list.length || list.length > 1000) {
    throw new HttpError(400, 'invalid_request', 'employees must be 1-1000 rows');
  }
  const now = Date.now();
  const stmts = [];
  for (const item of list) {
    const empNo = typeof item?.emp_no === 'string' ? item.emp_no.trim() : '';
    const name = typeof item?.name === 'string' ? item.name.trim() : '';
    const team = typeof item?.team === 'string' ? item.team.trim().slice(0, 40) : '';
    if (!empNo || empNo.length > 32 || !name || name.length > 80) {
      throw new HttpError(400, 'invalid_request', 'each employee needs emp_no (<=32) and name (<=80)');
    }
    stmts.push(env.DB.prepare(
      `INSERT INTO fsa_employees (id, emp_no, name, team, active, created_at, updated_at)
       VALUES (?, ?, ?, ?, 1, ?, ?)
       ON CONFLICT(emp_no) DO UPDATE SET name = excluded.name, team = excluded.team,
         active = 1, updated_at = excluded.updated_at`,
    ).bind(crypto.randomUUID(), empNo, name, team, now, now));
  }
  await runBatches(env.DB, stmts);
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'fsa_employees_upsert',
    tableName: 'fsa_employees', rowId: null, detail: `${list.length} employees`,
  });
  const res = await env.DB.prepare('SELECT * FROM fsa_employees WHERE active = 1 ORDER BY emp_no ASC').all();
  return json({ employees: (res.results || []).map(fsaEmployeeOut) }, 200, req);
}

// POST /api/fsa/employees/delete {emp_no} — soft delete (history kept).
async function handleFsaDeleteEmployee(req, env, user) {
  requireFsaSetting(user, 'employees');
  const body = await readJson(req);
  const no = typeof body.emp_no === 'string' ? body.emp_no.trim() : '';
  if (!no) throw new HttpError(400, 'invalid_request', 'emp_no is required');
  await env.DB.prepare('UPDATE fsa_employees SET active = 0, updated_at = ? WHERE emp_no = ?')
    .bind(Date.now(), no).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'fsa_employee_delete',
    tableName: 'fsa_employees', rowId: no, detail: null,
  });
  return json({ ok: true }, 200, req);
}

// GET/POST /api/fsa/config — rules / seats / bonus tiers.
async function handleGetFsaConfig(req, env, user) {
  requireFsa(user, 'view');
  return json(await readFsaConfig(env.DB), 200, req);
}
async function handlePostFsaConfig(req, env, user) {
  const body = await readJson(req);
  // 名单设置 covers seats; 扣分标准 covers rules + bonus tiers.
  // A patch touching both needs both rights (or manage).
  if (body.seats !== undefined) requireFsaSetting(user, 'employees');
  if (body.rules !== undefined || body.bonus !== undefined) requireFsaSetting(user, 'standards');
  if (body.seats === undefined && body.rules === undefined && body.bonus === undefined) {
    requireFsa(user, 'manage');
  }
  const updates = [];
  if (body.rules !== undefined) {
    const rules = validFsaRules(body.rules);
    if (!rules) throw new HttpError(400, 'invalid_request', 'invalid rules');
    updates.push([FSA_CONFIG_KEYS.rules, rules]);
  }
  if (body.seats !== undefined) {
    const seats = validFsaSeats(body.seats);
    if (!seats) throw new HttpError(400, 'invalid_request', 'invalid seats');
    updates.push([FSA_CONFIG_KEYS.seats, seats]);
  }
  if (body.bonus !== undefined) {
    const bonus = validFsaBonus(body.bonus);
    if (!bonus) throw new HttpError(400, 'invalid_request', 'invalid bonus tiers');
    updates.push([FSA_CONFIG_KEYS.bonus, bonus]);
  }
  if (!updates.length) throw new HttpError(400, 'invalid_request', 'nothing to update');
  const now = Date.now();
  await runBatches(env.DB, updates.map(([key, value]) =>
    env.DB.prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    ).bind(key, JSON.stringify(value), now)));
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'fsa_config_update',
    tableName: 'settings', rowId: null,
    detail: updates.map(([k]) => k).join(','),
  });
  return json(await readFsaConfig(env.DB), 200, req);
}

// POST /api/fsa/deductions — submit one deduction (immediate).
async function handleFsaCreateDeduction(req, env, user) {
  requireFsa(user, 'deduct');
  const body = await readJson(req);
  const empNo = typeof body.emp_no === 'string' ? body.emp_no.trim() : '';
  const seatNo = typeof body.seat_no === 'string' ? body.seat_no.trim().slice(0, 20) : '';
  const date = typeof body.date === 'string' ? body.date.trim() : '';
  const time = typeof body.time === 'string' ? body.time.trim() : '';
  const ruleId = typeof body.rule_id === 'string' ? body.rule_id.trim() : '';
  const note = typeof body.note === 'string' ? body.note.trim().slice(0, 500) : '';
  const clientId = typeof body.client_id === 'string' ? body.client_id.trim() : '';
  if (clientId && !/^[A-Za-z0-9_-]{8,80}$/.test(clientId)) {
    throw new HttpError(400, 'invalid_request', 'client_id format invalid');
  }
  if (clientId) {
    let existing = null;
    try {
      existing = await env.DB.prepare('SELECT * FROM fsa_deductions WHERE client_id = ?').bind(clientId).first();
    } catch { existing = null; }
    if (existing) {
      const m0 = fsaMonthOf(existing.date);
      const agg0 = await fsaMonthDeducted(env.DB, existing.emp_no, m0);
      return json({
        deduction: fsaDeductionOut(existing), month: m0,
        deducted: agg0.deducted, count: agg0.count,
        remaining: FSA_FULL_SCORE - agg0.deducted, full_score: FSA_FULL_SCORE,
        duplicate: true,
      }, 200, req);
    }
  }
  if (!empNo) throw new HttpError(400, 'invalid_request', 'emp_no is required');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new HttpError(400, 'invalid_request', 'date must be YYYY-MM-DD');
  if (!/^\d{2}:\d{2}$/.test(time)) throw new HttpError(400, 'invalid_request', 'time must be HH:MM');
  const photos = Array.isArray(body.photos) ? body.photos : [];
  if (photos.length > 20 || !photos.every((k) => typeof k === 'string' && k.startsWith('files/fsa/') && !k.includes('..') && k.length <= 512)) {
    throw new HttpError(400, 'invalid_request', 'photos must be files/fsa/ keys, at most 20');
  }
  const emp = await env.DB.prepare('SELECT * FROM fsa_employees WHERE emp_no = ?').bind(empNo).first();
  if (!emp || emp.active === 0) {
    throw new HttpError(400, 'employee_not_found', `employee ${empNo} not found — add them in FSA settings first`);
  }
  const config = await readFsaConfig(env.DB);
  const rule = config.rules.find((r) => r.id === ruleId);
  if (!rule) throw new HttpError(400, 'invalid_request', 'unknown rule_id');
  const id = crypto.randomUUID();
  const now = Date.now();
  try {
    await env.DB.prepare(
      `INSERT INTO fsa_deductions (id, employee_id, emp_no, employee_name, team, seat_no,
         date, time, rule_id, rule_zh, rule_en, points, photos, note, status,
         created_by, created_by_name, created_at, client_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`,
    ).bind(id, emp.id, empNo, emp.name, emp.team || '', seatNo, date, time,
      rule.id, rule.zh, rule.en, rule.points, JSON.stringify(photos), note,
      user.id, user.username, now, clientId || null).run();
  } catch (e) {
    // Unique client_id race: another upload of the same queued item won.
    if (clientId && /unique|constraint/i.test(String(e && e.message))) {
      const existing = await env.DB.prepare('SELECT * FROM fsa_deductions WHERE client_id = ?').bind(clientId).first();
      if (existing) {
        const m1 = fsaMonthOf(existing.date);
        const agg1 = await fsaMonthDeducted(env.DB, existing.emp_no, m1);
        return json({
          deduction: fsaDeductionOut(existing), month: m1,
          deducted: agg1.deducted, count: agg1.count,
          remaining: FSA_FULL_SCORE - agg1.deducted, full_score: FSA_FULL_SCORE,
          duplicate: true,
        }, 200, req);
      }
    }
    throw e;
  }
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'fsa_deduct',
    tableName: 'fsa_deductions', rowId: id,
    detail: `${empNo} ${emp.name} seat ${seatNo} ${rule.zh} -${rule.points}`,
  });
  const month = fsaMonthOf(date);
  const { deducted, count } = await fsaMonthDeducted(env.DB, empNo, month);
  const row = await env.DB.prepare('SELECT * FROM fsa_deductions WHERE id = ?').bind(id).first();
  return json({
    deduction: fsaDeductionOut(row), month, deducted, count,
    remaining: FSA_FULL_SCORE - deducted, full_score: FSA_FULL_SCORE,
  }, 201, req);
}

// GET /api/fsa/deductions?month=&q=&limit=&offset=
async function handleFsaListDeductions(req, env, user) {
  requireFsa(user, 'view');
  const url = new URL(req.url);
  const month = url.searchParams.get('month') || '';
  const q = (url.searchParams.get('q') || '').trim();
  let limit = Number.parseInt(url.searchParams.get('limit') || '200', 10);
  if (!Number.isFinite(limit)) limit = 200;
  limit = Math.min(500, Math.max(1, limit));
  let offset = Number.parseInt(url.searchParams.get('offset') || '0', 10);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  const where = [];
  const params = [];
  if (/^\d{4}-\d{2}$/.test(month)) { where.push('substr(date,1,7) = ?'); params.push(month); }
  if (q) {
    where.push('(emp_no LIKE ? OR employee_name LIKE ? OR seat_no LIKE ?)');
    params.push(`%${q}%`, `%${q}%`, `%${q}%`);
  }
  const sql = `SELECT * FROM fsa_deductions ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
    ORDER BY date DESC, time DESC, created_at DESC LIMIT ? OFFSET ?`;
  const res = await env.DB.prepare(sql).bind(...params, limit, offset).all();
  return json({ deductions: (res.results || []).map(fsaDeductionOut) }, 200, req);
}

// POST /api/fsa/deductions/:id/decide {action:'uphold'|'cancel', reason}
// Appeal handling: cancel refunds the points (status flip), the
// record stays and is marked cancelled with the reason.
async function handleFsaDecideDeduction(req, env, user, id) {
  requireFsa(user, 'manage');
  const body = await readJson(req);
  const action = body.action;
  const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 500) : '';
  if (action !== 'uphold' && action !== 'cancel') {
    throw new HttpError(400, 'invalid_request', "action must be 'uphold' or 'cancel'");
  }
  if (action === 'cancel' && !reason) {
    throw new HttpError(400, 'invalid_request', 'cancel needs a reason');
  }
  const row = await env.DB.prepare('SELECT * FROM fsa_deductions WHERE id = ?').bind(id).first();
  if (!row) throw new HttpError(404, 'not_found');
  const now = Date.now();
  if (action === 'cancel') {
    await env.DB.prepare(
      `UPDATE fsa_deductions SET status = 'cancelled', appeal_status = 'cancelled',
         cancel_reason = ?, decided_by = ?, decided_by_name = ?, decided_at = ? WHERE id = ?`,
    ).bind(reason, user.id, user.username, now, id).run();
  } else {
    await env.DB.prepare(
      `UPDATE fsa_deductions SET appeal_status = 'upheld',
         decided_by = ?, decided_by_name = ?, decided_at = ? WHERE id = ?`,
    ).bind(user.id, user.username, now, id).run();
  }
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: action === 'cancel' ? 'fsa_deduction_cancel' : 'fsa_deduction_uphold',
    tableName: 'fsa_deductions', rowId: id, detail: reason || null,
  });
  const fresh = await env.DB.prepare('SELECT * FROM fsa_deductions WHERE id = ?').bind(id).first();
  return json({ deduction: fsaDeductionOut(fresh) }, 200, req);
}

// GET /api/fsa/ranking?month=YYYY-MM — every active employee with
// the month's deducted total, remaining score and bonus tier.
async function handleFsaRanking(req, env, user) {
  requireFsa(user, 'view');
  const url = new URL(req.url);
  const month = /^\d{4}-\d{2}$/.test(url.searchParams.get('month') || '')
    ? url.searchParams.get('month') : new Date().toISOString().slice(0, 7);
  const config = await readFsaConfig(env.DB);
  const emps = await env.DB.prepare('SELECT * FROM fsa_employees WHERE active = 1 ORDER BY emp_no ASC').all();
  const sums = await env.DB.prepare(
    `SELECT emp_no, COALESCE(SUM(points),0) AS deducted, COUNT(*) AS n
     FROM fsa_deductions WHERE substr(date,1,7) = ? AND status = 'active' GROUP BY emp_no`,
  ).bind(month).all();
  const byNo = {};
  for (const r of sums.results || []) byNo[r.emp_no] = { deducted: Number(r.deducted) || 0, count: Number(r.n) || 0 };
  const rows = (emps.results || []).map((e) => {
    const s = byNo[e.emp_no] || { deducted: 0, count: 0 };
    const score = FSA_FULL_SCORE - s.deducted;
    const tier = score >= config.bonus.full ? 'full'
      : score >= config.bonus.half ? 'half' : 'none';
    return {
      emp_no: e.emp_no, name: e.name, team: e.team || '',
      deducted: s.deducted, count: s.count, score, tier,
      stop_training: score < config.bonus.stop,
    };
  }).sort((a, b) => b.score - a.score || a.emp_no.localeCompare(b.emp_no));
  return json({ month, bonus: config.bonus, full_score: FSA_FULL_SCORE, rows }, 200, req);
}

// ---------- attendance 考勤 (v44) ----------
// Exception-only attendance: late / leave / absent / early. Normal
// attendance is never confirmed person by person and overtime is not
// recorded. Two sources, double confirmation: the time clock
// (Excel/CSV import today; a keyed API push endpoint is reserved for
// when the Deli 1375CS vendor supplies push documentation — no
// direct device connection is claimed) produces a machine value,
// and the clerk's confirmed value is final. Both values, the
// difference reason and every submit/edit are kept (attendance_audit
// + the global audit_log). Employees are the FSA list.
//
// Rights (server-enforced, never UI-only):
//   attendance.view   — 查看考勤： see today's attendance + summary
//   attendance.history— 查看往日： see past days (read-only)
//   attendance.import — import clock punches (Excel/CSV rows);
//                       management-only like manage (duty-gated),
//                       clerks never import
//   attendance.edit   — 考勤登记： enter/confirm TODAY's (or future leave)
//                       exceptions; once submitted, a clerk can no
//                       longer modify or delete the record
//   attendance.manage — settings, audit, month export, past-day
//                       edits/deletes. Additionally duty-gated:
//                       only 老板 / 文员A / admin can ever manage,
//                       even if the switch is ticked for someone else.

// late/leave/absent/early are the clerk-registered exceptions.
// incomplete （打卡不完整待确认） and the break-return hints
// tea_late/lunch_late （茶歇/午休后迟到，只提示不自动扣） plus
// early_noon （中午早退待确认） are machine-derived from punches;
// clerks confirm or correct them like other machine records.
// Zambia 2027 public holidays preset (owner-supplied 2026-12-28).
// Management can add / edit / remove holidays in Attendance
// Settings; this is only the starting list.
const ATT_HOLIDAYS_2027 = [
  { date: '2027-01-01', name: '元旦 New Year' },
  { date: '2027-03-08', name: '妇女节 Women\'s Day' },
  { date: '2027-03-12', name: '青年节 Youth Day' },
  { date: '2027-03-26', name: '耶稣受难日 Good Friday' },
  { date: '2027-03-27', name: '圣周六 Holy Saturday' },
  { date: '2027-03-29', name: '复活节星期一 Easter Monday' },
  { date: '2027-04-28', name: '卡翁达日 Kaunda Day' },
  { date: '2027-05-01', name: '劳动节 Labour Day' },
  { date: '2027-05-25', name: '非洲自由日 Africa Freedom Day' },
  { date: '2027-07-05', name: '英雄日 Heroes\' Day' },
  { date: '2027-07-06', name: '团结日 Unity Day' },
  { date: '2027-08-02', name: '农民日 Farmers\' Day' },
  { date: '2027-10-24', name: '独立日 Independence Day' },
  { date: '2027-10-25', name: '独立日补休 Independence Day (observed)' },
  { date: '2027-12-25', name: '圣诞 Christmas Day' },
  { date: '2027-12-29', name: '全国祈祷日 National Day of Prayer' },
];
const ATT_TYPES = ['late', 'leave', 'absent', 'early',
  'incomplete', 'tea_late', 'lunch_late', 'early_noon'];
const ATT_CONFIG_KEY = 'attendance_config';
const ATT_API_KEY_KEY = 'attendance_api_key';
const DEFAULT_ATT_CONFIG = {
  // Factory hours confirmed by the owner 2026-12-28, management can
  // change them in Attendance Settings: 08:00 start, tea break
  // 10:00-10:10, lunch 12:00-14:00, 17:00 finish.
  work_start: '08:00', work_end: '17:00',
  tea_start: '10:00', tea_end: '10:10',
  lunch_start: '12:00', lunch_end: '14:00',
  late_grace_minutes: 5, early_grace_minutes: 5,
  rest_days: [0], // 0=Sunday .. 6=Saturday
  holidays: ATT_HOLIDAYS_2027, // [{date, name}, ...] preset below
  half_day_enabled: true,
  leave_types: ['病假 Sick Leave', '事假 Personal Leave', '年假 Annual Leave',
    '产假 Maternity Leave', '其他 Other'],
};

function attPerm(user, key) {
  return hasPerm(user.permissions, 'attendance', key);
}
function requireAtt(user, key) {
  if (!attPerm(user, key)) {
    throw new HttpError(403, 'forbidden', `missing permission attendance.${key}`);
  }
}
// Management = manage switch AND boss / Clerk A / admin duty. A clerk
// with the switch ticked by mistake still cannot manage.
function attIsManager(user) {
  return attPerm(user, 'manage') &&
    (user.role === 'admin' || user.duty === '老板' || user.duty === '文员A');
}
function requireAttManage(user) {
  if (!attIsManager(user)) {
    throw new HttpError(403, 'forbidden',
      'attendance settings / audit / month export / past edits are for the boss, Clerk A and admins only 考勤设置、审计、月导出和往日修改只限老板、文员A和管理员');
  }
}
function attCanHistory(user) {
  return attIsManager(user) || attPerm(user, 'history');
}
function requireAttViewOrEdit(user) {
  if (!attPerm(user, 'view') && !attPerm(user, 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission attendance.view');
  }
}
// Factory-local date (Chongwe, Zambia — Africa/Lusaka, UTC+2).
function attToday(now = Date.now()) {
  try {
    const parts = new Intl.DateTimeFormat('en-CA', {
      timeZone: 'Africa/Lusaka', year: 'numeric', month: '2-digit', day: '2-digit',
    }).formatToParts(new Date(now));
    const get = (t) => parts.find((p) => p.type === t).value;
    return `${get('year')}-${get('month')}-${get('day')}`;
  } catch {
    return new Date(now + 2 * 60 * 60 * 1000).toISOString().slice(0, 10);
  }
}
function attValidDate(s) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s || '')) return false;
  const d = new Date(s + 'T00:00:00Z');
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}
function attAddDays(date, n) {
  const d = new Date(date + 'T00:00:00Z');
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}
function attWeekday(date) {
  return new Date(date + 'T00:00:00Z').getUTCDay();
}
function attTimeToMin(t) {
  const m = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(String(t || '').trim());
  if (!m) return null;
  const h = Number(m[1]), mi = Number(m[2]), se = Number(m[3] || 0);
  if (h > 23 || mi > 59 || se > 59) return null;
  return h * 60 + mi + se / 60;
}
function attNormTime(t) {
  const m = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(String(t || '').trim());
  if (!m || attTimeToMin(t) === null) return null;
  return `${m[1].padStart(2, '0')}:${m[2]}`;
}
function attIsWorkday(config, date) {
  return !config.rest_days.includes(attWeekday(date)) &&
    !config.holidays.some((h) => (typeof h === 'string' ? h : h.date) === date);
}
function validAttConfig(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const workStart = attNormTime(value.work_start);
  const workEnd = attNormTime(value.work_end);
  if (!workStart || !workEnd) return null;
  if (attTimeToMin(workEnd) <= attTimeToMin(workStart)) return null;
  // Tea / lunch breaks: missing fields (config saved before breaks
  // existed) fall back to the defaults; both empty disables that
  // break; exactly one empty is invalid. Order must be
  // work_start < tea_start < tea_end <= lunch_start < lunch_end
  // < work_end for whichever breaks are enabled.
  const breakPair = (startRaw, endRaw, defStart, defEnd) => {
    if (startRaw === undefined && endRaw === undefined) return [defStart, defEnd];
    const a = typeof startRaw === 'string' ? startRaw.trim() : '';
    const b = typeof endRaw === 'string' ? endRaw.trim() : '';
    if (!a && !b) return ['', ''];
    const na = attNormTime(a), nb = attNormTime(b);
    if (!na || !nb || attTimeToMin(nb) <= attTimeToMin(na)) return null;
    return [na, nb];
  };
  const tea = breakPair(value.tea_start, value.tea_end, '10:00', '10:10');
  const lunch = breakPair(value.lunch_start, value.lunch_end, '12:00', '14:00');
  if (!tea || !lunch) return null;
  const order = [workStart, tea[0], tea[1], lunch[0], lunch[1], workEnd]
    .filter(Boolean).map(attTimeToMin);
  for (let i = 1; i < order.length; i++) {
    // tea_end may equal lunch_start; every other step must increase.
    if (order[i] < order[i - 1]) return null;
    if (order[i] === order[i - 1] &&
        !(tea[1] && lunch[0] && order[i] === attTimeToMin(tea[1]))) return null;
  }
  const lateGrace = Number(value.late_grace_minutes);
  const earlyGrace = Number(value.early_grace_minutes);
  if (!Number.isInteger(lateGrace) || lateGrace < 0 || lateGrace > 240) return null;
  if (!Number.isInteger(earlyGrace) || earlyGrace < 0 || earlyGrace > 240) return null;
  if (!Array.isArray(value.rest_days) || value.rest_days.length > 7) return null;
  const restDays = [];
  for (const d of value.rest_days) {
    const n = Number(d);
    if (!Number.isInteger(n) || n < 0 || n > 6) return null;
    if (!restDays.includes(n)) restDays.push(n);
  }
  // Holidays: [{date, name}] (plain 'YYYY-MM-DD' strings from older
  // configs / clients are accepted and upgraded). Missing field
  // (config saved before holidays existed) gets the 2027 preset;
  // an explicit empty list stays empty (management cleared it).
  const rawHolidays = value.holidays === undefined
    ? ATT_HOLIDAYS_2027 : value.holidays;
  if (!Array.isArray(rawHolidays) || rawHolidays.length > 366) return null;
  const holidays = [];
  for (const h of rawHolidays) {
    const date = typeof h === 'string' ? h.trim()
      : (h && typeof h.date === 'string' ? h.date.trim() : '');
    const name = h && typeof h === 'object' && typeof h.name === 'string'
      ? h.name.trim().slice(0, 80) : '';
    if (!attValidDate(date)) return null;
    if (!holidays.some((x) => x.date === date)) holidays.push({ date, name });
  }
  holidays.sort((a, b) => (a.date < b.date ? -1 : 1));
  if (typeof value.half_day_enabled !== 'boolean') return null;
  if (!Array.isArray(value.leave_types) || value.leave_types.length > 30) return null;
  const leaveTypes = [];
  for (const t of value.leave_types) {
    const s = typeof t === 'string' ? t.trim().slice(0, 60) : '';
    if (!s) return null;
    if (!leaveTypes.includes(s)) leaveTypes.push(s);
  }
  return {
    work_start: workStart, work_end: workEnd,
    tea_start: tea[0], tea_end: tea[1],
    lunch_start: lunch[0], lunch_end: lunch[1],
    late_grace_minutes: lateGrace, early_grace_minutes: earlyGrace,
    rest_days: restDays.sort(), holidays,
    half_day_enabled: value.half_day_enabled, leave_types: leaveTypes,
  };
}
async function readAttConfig(db) {
  try {
    const row = await db.prepare('SELECT value FROM settings WHERE key = ?')
      .bind(ATT_CONFIG_KEY).first();
    if (row) {
      const raw = JSON.parse(row.value);
      const cfg = validAttConfig(raw);
      if (cfg) {
        // Config saved before tea/lunch breaks existed never had a
        // chance to set holidays: seed the 2027 preset once. After
        // management saves from the new settings page the break
        // fields exist and an empty holiday list is respected.
        if (raw && raw.tea_start === undefined && !cfg.holidays.length) {
          cfg.holidays = JSON.parse(JSON.stringify(ATT_HOLIDAYS_2027));
        }
        return cfg;
      }
    }
  } catch { /* defaults below */ }
  return JSON.parse(JSON.stringify(DEFAULT_ATT_CONFIG));
}
async function attApiKeyState(db) {
  try {
    const row = await db.prepare('SELECT value FROM settings WHERE key = ?')
      .bind(ATT_API_KEY_KEY).first();
    if (!row) return { set: false };
    const v = JSON.parse(row.value);
    return { set: !!v.hash, hint: v.hint || '', created_at: v.created_at || null };
  } catch { return { set: false }; }
}
function attAuditStmt(db, { recordId = null, empNo = '', action, actor, before = null, after = null, diffReason = '' }) {
  return db.prepare(
      `INSERT INTO attendance_audit (id, record_id, emp_no, action, actor_id,
         actor_name, before_json, after_json, diff_reason, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(crypto.randomUUID(), recordId, empNo, action,
      actor ? actor.id : null, actor ? actor.username : 'machine',
      before ? JSON.stringify(before) : null,
      after ? JSON.stringify(after) : null,
      diffReason || '', Date.now());
}
async function attAudit(db, opts) {
  try { await attAuditStmt(db, opts).run(); }
  catch { /* audit table is created lazily; never fail the write */ }
}
function attRecordOut(r) {
  const parse = (v) => { try { return v ? JSON.parse(v) : null; } catch { return null; } };
  return {
    id: r.id, client_id: r.client_id || null,
    emp_no: r.emp_no, employee_name: r.employee_name, team: r.team || '',
    date: r.date, type: r.type, leave_type: r.leave_type || '',
    start_date: r.start_date || '', end_date: r.end_date || '',
    start_time: r.start_time || '', end_time: r.end_time || '',
    half_day: r.half_day || '', minutes: r.minutes,
    arrival_time: r.arrival_time || '', leave_time: r.leave_time || '',
    reason: r.reason || '', source: r.source,
    machine_value: parse(r.machine_value), clerk_value: parse(r.clerk_value),
    diff_reason: r.diff_reason || '', status: r.status, version: r.version,
    created_by_name: r.created_by_name || '', updated_by_name: r.updated_by_name || '',
    created_at: r.created_at, updated_at: r.updated_at,
  };
}
async function attEmployees(db) {
  const res = await db.prepare(
    'SELECT * FROM fsa_employees WHERE active = 1 ORDER BY emp_no ASC',
  ).all();
  return res.results || [];
}
async function attEmployeeByNo(db, empNo) {
  const row = await db.prepare('SELECT * FROM fsa_employees WHERE emp_no = ?')
    .bind(empNo).first();
  return row && row.active !== 0 ? row : null;
}
// Leave days inside [from, to]: workdays only; a half day counts 0.5.
function attLeaveDays(config, rec, from, to) {
  const start = rec.start_date || rec.date;
  const end = rec.end_date || rec.date;
  let days = 0;
  for (let d = start; d <= end; d = attAddDays(d, 1)) {
    if (d < from || d > to) continue;
    if (!attIsWorkday(config, d)) continue;
    days += rec.half_day ? 0.5 : 1;
  }
  return days;
}
// Validate + normalize a clerk/manager-submitted exception. Returns
// the final-value fields (also stored as clerk_value).
function attNormalizeInput(body, config) {
  const type = typeof body.type === 'string' ? body.type.trim() : '';
  if (!ATT_TYPES.includes(type)) {
    throw new HttpError(400, 'invalid_request',
      'type must be late, leave, absent, early, incomplete, tea_late, lunch_late or early_noon');
  }
  const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const out = {
    type, date: '', leave_type: '', start_date: '', end_date: '',
    start_time: '', end_time: '', half_day: '', minutes: null,
    arrival_time: '', leave_time: '', reason: str(body.reason, 500),
  };
  const needDate = (v, label) => {
    const s = str(v, 10);
    if (!attValidDate(s)) throw new HttpError(400, 'invalid_request', `${label} must be YYYY-MM-DD`);
    return s;
  };
  const optTime = (v, label) => {
    if (v === undefined || v === null || v === '') return '';
    const t = attNormTime(v);
    if (!t) throw new HttpError(400, 'invalid_request', `${label} must be HH:MM`);
    return t;
  };
  const optMinutes = (v) => {
    if (v === undefined || v === null || v === '') return null;
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0 || n > 24 * 60) {
      throw new HttpError(400, 'invalid_request', 'minutes must be an integer 0-1440');
    }
    return n;
  };
  if (type === 'leave') {
    out.start_date = needDate(body.start_date || body.date, 'start_date');
    out.end_date = body.end_date ? needDate(body.end_date, 'end_date') : out.start_date;
    if (out.end_date < out.start_date) {
      throw new HttpError(400, 'invalid_request', 'end_date is before start_date');
    }
    // Cap a single leave record at one year so day loops stay bounded.
    if (out.end_date > attAddDays(out.start_date, 366)) {
      throw new HttpError(400, 'invalid_request', 'leave range is longer than a year');
    }
    out.date = out.start_date;
    out.leave_type = str(body.leave_type, 60);
    if (!out.leave_type) throw new HttpError(400, 'invalid_request', 'leave_type is required');
    if (config.leave_types.length && !config.leave_types.includes(out.leave_type)) {
      throw new HttpError(400, 'invalid_request', 'unknown leave_type');
    }
    out.start_time = optTime(body.start_time, 'start_time');
    out.end_time = optTime(body.end_time, 'end_time');
    out.half_day = str(body.half_day, 4);
    if (!['', 'am', 'pm'].includes(out.half_day)) {
      throw new HttpError(400, 'invalid_request', "half_day must be '', 'am' or 'pm'");
    }
    if (out.half_day && !config.half_day_enabled) {
      throw new HttpError(400, 'invalid_request', 'half-day leave is disabled in settings');
    }
    if (out.half_day && out.start_date !== out.end_date) {
      throw new HttpError(400, 'invalid_request', 'half-day leave must be a single day');
    }
    if (!out.reason) throw new HttpError(400, 'invalid_request', 'leave reason is required');
  } else {
    out.date = needDate(body.date, 'date');
    out.start_date = out.date;
    out.end_date = out.date;
    if (type === 'late') {
      out.arrival_time = optTime(body.arrival_time, 'arrival_time');
      out.minutes = optMinutes(body.minutes);
      if (!out.arrival_time && out.minutes === null) {
        throw new HttpError(400, 'invalid_request', 'late needs arrival_time or minutes');
      }
      if (out.arrival_time && out.minutes === null) {
        out.minutes = Math.max(0, Math.round(
          attTimeToMin(out.arrival_time) - attTimeToMin(config.work_start)));
      }
    } else if (type === 'early' || type === 'early_noon') {
      out.leave_time = optTime(body.leave_time, 'leave_time');
      out.minutes = optMinutes(body.minutes);
      if (!out.leave_time && out.minutes === null) {
        throw new HttpError(400, 'invalid_request', 'early needs leave_time or minutes');
      }
      if (out.leave_time && out.minutes === null) {
        const point = type === 'early_noon' && config.lunch_start
          ? config.lunch_start : config.work_end;
        out.minutes = Math.max(0, Math.round(
          attTimeToMin(point) - attTimeToMin(out.leave_time)));
      }
    } else if (type === 'tea_late' || type === 'lunch_late') {
      // Break-return late hints: arrival = back-at-work punch.
      out.arrival_time = optTime(body.arrival_time, 'arrival_time');
      out.minutes = optMinutes(body.minutes);
      if (!out.arrival_time && out.minutes === null) {
        throw new HttpError(400, 'invalid_request',
          'break-return late needs arrival_time or minutes');
      }
      if (out.arrival_time && out.minutes === null) {
        const point = type === 'tea_late' ? config.tea_end : config.lunch_end;
        out.minutes = point ? Math.max(0, Math.round(
          attTimeToMin(out.arrival_time) - attTimeToMin(point))) : null;
      }
    } else if (type === 'incomplete') {
      // 打卡不完整待确认： clerk confirms as-is (with a reason) or
      // corrects it to late/early/absent/leave.
      out.arrival_time = optTime(body.arrival_time, 'arrival_time');
      out.leave_time = optTime(body.leave_time, 'leave_time');
      out.minutes = optMinutes(body.minutes);
    }
  }
  return out;
}
// Does the clerk value differ from the machine value in a way that
// needs a written difference reason?
function attDiffers(machine, clerk) {
  if (!machine || !clerk) return false;
  if (machine.type !== clerk.type) return true;
  const num = (v) => (v === null || v === undefined ? null : Number(v));
  if (num(machine.minutes) !== num(clerk.minutes)) return true;
  if ((machine.arrival_time || '') !== (clerk.arrival_time || '')) return true;
  if ((machine.leave_time || '') !== (clerk.leave_time || '')) return true;
  return false;
}
function attFinalColumns(v) {
  return [v.date, v.type, v.leave_type || '', v.start_date || v.date,
    v.end_date || v.date, v.start_time || '', v.end_time || '',
    v.half_day || '', v.minutes ?? null, v.arrival_time || '',
    v.leave_time || '', v.reason || ''];
}
// Recompute machine exceptions for one date from stored punches.
// finalize=true (a full-day clock export) also yields early/absent/
// incomplete; a date once finalized stays finalized on later
// recomputes. Clerk-confirmed finals are never overwritten; a
// human-cancelled machine record is never resurrected by a
// re-import.
//
// Six clock points (settings): work_start, tea break, lunch break,
// work_end. Break punches never count as late/early by themselves.
// Morning arrival judges late; tea/lunch return punches past the
// break end + grace become tea_late/lunch_late HINTS only (never
// auto-deducted, not counted as late). Noon / evening departures
// before the point - grace become early_noon/early marked
// needs_confirmation for the clerk. Incomplete punching (single
// punch, missing morning, missing afternoon/out punch) becomes
// 'incomplete' 待文员确认 instead of early/absent. Absent is only
// for active-roster employees; when the import carried the clock
// file's employee list (roster scope), absent is further limited
// to employees actually in that file — zero-punch old employees
// who are not on the roster never become absent.
async function attRecomputeDate(db, date, actor,
    { finalize = false, absentScope = null, ctx = null } = {}) {
  const config = (ctx && ctx.config) || await readAttConfig(db);
  try {
    const imps = await db.prepare(
      'SELECT finalize, roster FROM attendance_imports WHERE dates LIKE ?',
    ).bind(`%"${date}"%`).all();
    const scope = new Set(absentScope || []);
    let scoped = !!absentScope;
    for (const imp of imps.results || []) {
      if (imp.finalize) finalize = true;
      try {
        const roster = JSON.parse(imp.roster || '[]');
        if (Array.isArray(roster) && roster.length) {
          scoped = true;
          for (const no of roster) scope.add(String(no));
        }
      } catch { /* legacy import without roster */ }
    }
    if (scoped) absentScope = scope;
  } catch { /* imports table may not exist yet */ }
  const employees = (ctx && ctx.employees) || await attEmployees(db);
  const punchRes = await db.prepare(
    'SELECT * FROM attendance_punches WHERE date = ? ORDER BY punch_time ASC',
  ).bind(date).all();
  const byEmp = new Map();
  for (const p of punchRes.results || []) {
    if (!byEmp.has(p.emp_no)) byEmp.set(p.emp_no, []);
    byEmp.get(p.emp_no).push(p.punch_time);
  }
  const leaveRes = await db.prepare(
    `SELECT * FROM attendance_records WHERE type = 'leave' AND status = 'active'
       AND start_date <= ? AND end_date >= ?`,
  ).bind(date, date).all();
  const leaveByEmp = new Map();
  for (const r of leaveRes.results || []) leaveByEmp.set(r.emp_no, r);
  const desired = new Map(); // emp_no|type -> machine value
  if (attIsWorkday(config, date) && date <= attToday()) {
    const startMin = attTimeToMin(config.work_start);
    const endMin = attTimeToMin(config.work_end);
    const lateGrace = config.late_grace_minutes;
    const earlyGrace = config.early_grace_minutes;
    const breaks = [];
    if (config.tea_start) breaks.push({
      key: 'tea', type: 'tea_late',
      start: attTimeToMin(config.tea_start),
      end: attTimeToMin(config.tea_end),
    });
    if (config.lunch_start) breaks.push({
      key: 'lunch', type: 'lunch_late',
      start: attTimeToMin(config.lunch_start),
      end: attTimeToMin(config.lunch_end),
    });
    const lunch = breaks.find((b) => b.key === 'lunch') || null;
    const firstBreakStart = breaks.length ? breaks[0].start : endMin;
    for (const emp of employees) {
      const times = (byEmp.get(emp.emp_no) || []).slice().sort();
      const leave = leaveByEmp.get(emp.emp_no);
      const fullLeave = !!leave && !leave.half_day;
      const amHalf = !!leave && leave.half_day === 'am';
      const pmHalf = !!leave && leave.half_day === 'pm';
      if (!times.length) {
        if (finalize && !leave &&
            (!absentScope || absentScope.has(emp.emp_no))) {
          desired.set(emp.emp_no + '|absent', {
            type: 'absent', date, minutes: null, arrival_time: '',
            leave_time: '', first_punch: '', last_punch: '', punch_count: 0,
          });
        }
        continue;
      }
      if (fullLeave) continue;
      const mins = times.map(attTimeToMin);
      const first = times[0];
      const last = times[times.length - 1];
      const base = { date, first_punch: first, last_punch: last,
        punch_count: times.length };
      const hasMorning = mins[0] < firstBreakStart;
      // Afternoon evidence: a punch after lunch, or lunch-out +
      // return punches (return may be before lunch_end), or — with
      // no lunch break configured — simply a second punch.
      const afterLunchStart = lunch
        ? mins.filter((m) => m >= lunch.start).length : 0;
      const hasAfternoon = lunch
        ? (mins[mins.length - 1] > lunch.end || afterLunchStart >= 2)
        : times.length >= 2;
      // Morning late: first punch is a morning arrival.
      if (hasMorning && !amHalf && mins[0] > startMin + lateGrace) {
        desired.set(emp.emp_no + '|late', {
          ...base, type: 'late',
          minutes: Math.round(mins[0] - startMin),
          arrival_time: first.slice(0, 5), leave_time: '',
        });
      }
      // Break-return late hints （只提示不自动扣）: a break-out punch
      // followed by a return punch past break end + grace; for
      // lunch, a lone early-afternoon punch also reads as return.
      for (const b of breaks) {
        if (b.key === 'tea' && amHalf) continue;
        if (b.key === 'lunch' && pmHalf) continue;
        if (!hasMorning) continue;
        let returnIdx = -1;
        const outIdx = mins.findIndex(
          (m) => m >= b.start - 15 && m <= b.start + 90);
        if (outIdx >= 0 && outIdx + 1 < mins.length) returnIdx = outIdx + 1;
        else if (b.key === 'lunch') {
          returnIdx = mins.findIndex(
            (m) => m > b.end + lateGrace && m <= b.end + 120);
        }
        if (returnIdx < 0) continue;
        const ret = mins[returnIdx];
        const window = b.key === 'tea' ? 90 : 120;
        if (ret > b.end + lateGrace && ret <= b.end + window) {
          desired.set(emp.emp_no + '|' + b.type, {
            ...base, type: b.type, hint_only: true,
            minutes: Math.round(ret - b.end),
            arrival_time: times[returnIdx].slice(0, 5), leave_time: '',
          });
        }
      }
      if (!finalize) continue;
      // Noon early （中午早退待确认）: last morning punch well before
      // lunch start, with afternoon punches proving they came back.
      // The morning arrival and a tea-return punch never count.
      if (lunch && hasMorning && hasAfternoon && !amHalf && !pmHalf) {
        const morningIdx = mins.map((m, i) => [m, i])
          .filter(([m]) => m < lunch.start);
        const [cand, candIdx] = morningIdx[morningIdx.length - 1] || [];
        const tea = breaks.find((b) => b.key === 'tea');
        const floor = tea ? tea.end + 60 : lunch.start - 120;
        if (cand !== undefined && candIdx > 0 && cand > floor &&
            cand < lunch.start - earlyGrace) {
          desired.set(emp.emp_no + '|early_noon', {
            ...base, type: 'early_noon', needs_confirmation: true,
            minutes: Math.round(lunch.start - cand),
            arrival_time: '', leave_time: times[candIdx].slice(0, 5),
          });
        }
      }
      // Evening early （早退待确认）: last punch is an afternoon
      // departure. A lone lunch-return punch is missing-out
      // incomplete instead, never early.
      const lastIsLunchReturn = !!lunch && times.length >= 2 &&
        mins[mins.length - 1] > lunch.end &&
        mins[mins.length - 1] <= lunch.end + 90 &&
        mins[mins.length - 2] >= lunch.start &&
        mins[mins.length - 2] <= lunch.end + 90;
      if (hasAfternoon && times.length >= 2 && !pmHalf &&
          !lastIsLunchReturn &&
          mins[mins.length - 1] > (lunch ? lunch.end : startMin) &&
          mins[mins.length - 1] < endMin - earlyGrace) {
        desired.set(emp.emp_no + '|early', {
          ...base, type: 'early', needs_confirmation: true,
          minutes: Math.round(endMin - mins[mins.length - 1]),
          arrival_time: '', leave_time: last.slice(0, 5),
        });
      }
      // Incomplete punching -> 待文员确认， not early/absent.
      let reasonCode = '';
      if (times.length === 1) reasonCode = 'single_punch';
      else if (!hasMorning && !amHalf) reasonCode = 'missing_morning';
      else if (!hasAfternoon && !pmHalf) {
        reasonCode = afterLunchStart === 1
          ? 'missing_lunch_return' : 'missing_afternoon';
      } else if (lastIsLunchReturn && !pmHalf) reasonCode = 'missing_out';
      if (reasonCode && !(amHalf && reasonCode === 'missing_morning') &&
          !(pmHalf && (reasonCode === 'missing_afternoon' ||
            reasonCode === 'missing_lunch_return' ||
            reasonCode === 'missing_out'))) {
        desired.set(emp.emp_no + '|incomplete', {
          ...base, type: 'incomplete', needs_confirmation: true,
          reason_code: reasonCode, minutes: null,
          arrival_time: first.slice(0, 5),
          leave_time: times.length > 1 ? last.slice(0, 5) : '',
        });
      }
    }
  }
  const existingRes = await db.prepare(
    "SELECT * FROM attendance_records WHERE date = ? AND client_id LIKE 'machine:%'",
  ).bind(date).all();
  const existing = new Map();
  for (const r of existingRes.results || []) {
    existing.set(r.emp_no + '|' + r.type, r);
  }
  const now = Date.now();
  const actorId = actor ? actor.id : null;
  const actorName = actor ? actor.username : 'machine';
  let created = 0, updated = 0, cancelled = 0;
  const stmts = []; // batch machine records + audit (whole-file imports)
  for (const [key, mv] of desired) {
    const [empNo, type] = key.split('|');
    const emp = employees.find((e) => e.emp_no === empNo);
    const row = existing.get(key);
    const final = {
      type, date, leave_type: '', start_date: date, end_date: date,
      start_time: '', end_time: '', half_day: '', minutes: mv.minutes,
      arrival_time: mv.arrival_time, leave_time: mv.leave_time, reason: '',
    };
    if (!row) {
      const id = crypto.randomUUID();
      stmts.push(db.prepare(
        `INSERT INTO attendance_records (id, client_id, emp_no, employee_name,
           team, date, type, leave_type, start_date, end_date, start_time,
           end_time, half_day, minutes, arrival_time, leave_time, reason,
           source, machine_value, clerk_value, diff_reason, status, version,
           created_by, created_by_name, updated_by, updated_by_name,
           created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, '', '', '', ?, ?, ?, '',
           'machine', ?, NULL, '', 'active', 1, ?, ?, ?, ?, ?, ?)`,
      ).bind(id, `machine:${empNo}:${date}:${type}`, empNo,
        emp ? emp.name : '', emp ? emp.team || '' : '', date, type, date, date,
        mv.minutes, mv.arrival_time, mv.leave_time, JSON.stringify(mv),
        actorId, actorName, actorId, actorName, now, now));
      created++;
      stmts.push(attAuditStmt(db, {
        recordId: id, empNo, action: 'machine_create', actor, after: mv,
      }));
    } else if (row.status === 'superseded' && !row.clerk_value) {
      // Machine-cancelled earlier (leave added / settings changed)
      // and applicable again: reactivate with the machine final.
      stmts.push(db.prepare(
        `UPDATE attendance_records SET status = 'active', date = ?, type = ?,
           minutes = ?, arrival_time = ?, leave_time = ?, machine_value = ?,
           version = version + 1, updated_by = ?, updated_by_name = ?,
           updated_at = ? WHERE id = ?`,
      ).bind(date, type, mv.minutes, mv.arrival_time, mv.leave_time,
        JSON.stringify(mv), actorId, actorName, now, row.id));
      created++;
      stmts.push(attAuditStmt(db, {
        recordId: row.id, empNo, action: 'machine_create', actor, after: mv,
      }));
    } else if (row.status === 'active') {
      const clerk = row.clerk_value ? JSON.parse(row.clerk_value) : null;
      const machineJson = JSON.stringify(mv);
      if (row.machine_value !== machineJson) {
        if (clerk) {
          // Clerk final stands; only the machine reference moves.
          stmts.push(db.prepare(
            `UPDATE attendance_records SET machine_value = ?, source = 'both',
               version = version + 1, updated_by = ?, updated_by_name = ?,
               updated_at = ? WHERE id = ?`,
          ).bind(machineJson, actorId, actorName, now, row.id));
        } else {
          stmts.push(db.prepare(
            `UPDATE attendance_records SET date = ?, type = ?, minutes = ?,
               arrival_time = ?, leave_time = ?, machine_value = ?,
               version = version + 1, updated_by = ?, updated_by_name = ?,
               updated_at = ? WHERE id = ?`,
          ).bind(date, type, mv.minutes, mv.arrival_time, mv.leave_time,
            machineJson, actorId, actorName, now, row.id));
        }
        updated++;
        stmts.push(attAuditStmt(db, {
          recordId: row.id, empNo, action: 'machine_update', actor,
          before: row.machine_value ? JSON.parse(row.machine_value) : null,
          after: mv,
        }));
      }
    }
    // Cancelled machine records stay cancelled (human decision).
  }
  for (const [key, row] of existing) {
    if (desired.has(key) || row.status !== 'active') continue;
    const clerk = row.clerk_value ? JSON.parse(row.clerk_value) : null;
    if (clerk) {
      if (row.machine_value !== null) {
        stmts.push(db.prepare(
          `UPDATE attendance_records SET machine_value = NULL,
             version = version + 1, updated_by = ?, updated_by_name = ?,
             updated_at = ? WHERE id = ?`,
        ).bind(actorId, actorName, now, row.id));
        stmts.push(attAuditStmt(db, {
          recordId: row.id, empNo: row.emp_no, action: 'machine_cleared',
          actor, before: row.machine_value ? JSON.parse(row.machine_value) : null,
        }));
      }
    } else {
      // 'superseded', not 'cancelled': a machine record that stops
      // applying (leave recorded, settings changed) can come back
      // if it applies again; only a human cancel is final.
      stmts.push(db.prepare(
        `UPDATE attendance_records SET status = 'superseded',
           version = version + 1, updated_by = ?, updated_by_name = ?,
           updated_at = ? WHERE id = ?`,
      ).bind(actorId, actorName, now, row.id));
      cancelled++;
      stmts.push(attAuditStmt(db, {
        recordId: row.id, empNo: row.emp_no, action: 'machine_cancel', actor,
        before: row.machine_value ? JSON.parse(row.machine_value) : null,
      }));
    }
  }
  if (stmts.length) await runBatches(db, stmts);
  return { created, updated, cancelled, finalize };
}
// Ingest normalized punches [{emp_no?, name?, date, time, external_id?,
// raw?}]. Idempotent: the same employee+datetime is stored once, so
// re-importing the same file changes nothing.
async function attIngestPunches(db, punches,
    { source, actor, deviceId = '', finalize = false,
      absentScope = null, coveredDates = [] }) {
  const employees = await attEmployees(db);
  const attConfig = await readAttConfig(db);
  const byNo = new Map(employees.map((e) => [e.emp_no, e]));
  const byName = new Map();
  for (const e of employees) {
    const k = e.name.trim().toLowerCase();
    byName.set(k, byName.has(k) ? null : e); // ambiguous name -> null
  }
  const today = attToday();
  const unmatched = [];
  const rows = [];
  for (const p of punches) {
    const empNo = typeof p.emp_no === 'string' ? p.emp_no.trim() : '';
    const name = typeof p.name === 'string' ? p.name.trim() : '';
    const date = typeof p.date === 'string' ? p.date.trim() : '';
    const timeRaw = typeof p.time === 'string' ? p.time.trim() : '';
    const time = attNormTime(timeRaw);
    let emp = empNo ? byNo.get(empNo) : null;
    if (!emp && name) emp = byName.get(name.toLowerCase()) || null;
    if (!emp || !attValidDate(date) || !time || date > today) {
      unmatched.push({
        emp_no: empNo, name, date, time: timeRaw,
        reason: !emp ? 'employee_not_found'
          : date > today ? 'future_date' : 'invalid_datetime',
      });
      continue;
    }
    const sec = /^\d{1,2}:\d{2}:(\d{2})$/.test(timeRaw)
      ? timeRaw.slice(-2) : '00';
    rows.push({
      emp, date, punchTime: `${time}:${sec}`,
      externalId: typeof p.external_id === 'string' ? p.external_id.slice(0, 128) : '',
      raw: p.raw && typeof p.raw === 'object' ? p.raw : {},
    });
  }
  const todayStr = attToday();
  const dates = [...new Set([
    ...rows.map((r) => r.date),
    // Matrix imports cover whole day columns: a covered workday
    // with no punches at all still finalizes (absent derivation).
    ...coveredDates.filter((d) => attValidDate(d) && d <= todayStr),
  ])].sort();
  const existingKeys = new Set();
  for (const d of dates) {
    const res = await db.prepare(
      'SELECT dedupe_key FROM attendance_punches WHERE date = ?',
    ).bind(d).all();
    for (const r of res.results || []) existingKeys.add(r.dedupe_key);
  }
  const now = Date.now();
  let inserted = 0, duplicates = 0;
  const stmts = [];
  for (const r of rows) {
    const key = `${r.emp.emp_no}|${r.date} ${r.punchTime}`;
    if (existingKeys.has(key)) { duplicates++; continue; }
    existingKeys.add(key);
    inserted++;
    stmts.push(db.prepare(
      `INSERT OR IGNORE INTO attendance_punches (id, emp_no, employee_name,
         team, date, punch_time, source, device_id, external_id, dedupe_key,
         raw, created_by, created_by_name, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(crypto.randomUUID(), r.emp.emp_no, r.emp.name, r.emp.team || '',
      r.date, r.punchTime, source, deviceId, r.externalId, key,
      JSON.stringify(r.raw).slice(0, 2000),
      actor ? actor.id : null, actor ? actor.username : 'api', now));
  }
  if (stmts.length) await runBatches(db, stmts);
  const recomputed = {};
  for (const d of dates) {
    recomputed[d] = await attRecomputeDate(db, d, actor,
      { finalize, absentScope, ctx: { config: attConfig, employees } });
  }
  return { inserted, duplicates, unmatched, dates, recomputed };
}
// Expand import rows: one row per punch {emp_no/name, date, time} or
// one row per day {emp_no/name, date, in_time, out_time}; a combined
// datetime field is also accepted.
function attExpandImportRows(rows) {
  const punches = [];
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    const base = { emp_no: row.emp_no, name: row.name, raw: row };
    const dt = typeof row.datetime === 'string' ? row.datetime.trim() : '';
    if (dt) {
      const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{1,2}:\d{2}(?::\d{2})?)/.exec(dt);
      if (m) punches.push({ ...base, date: m[1], time: m[2] });
      else punches.push({ ...base, date: '', time: dt });
      continue;
    }
    const date = typeof row.date === 'string' ? row.date.trim() : '';
    let any = false;
    for (const field of ['time', 'in_time', 'out_time']) {
      const v = row[field];
      if (typeof v === 'string' && v.trim()) {
        punches.push({ ...base, date, time: v.trim() });
        any = true;
      }
    }
    if (!any) punches.push({ ...base, date, time: '' });
  }
  return punches;
}

async function attTodaySummary(db, date) {
  const config = await readAttConfig(db);
  const employees = await attEmployees(db);
  const res = await db.prepare(
    `SELECT * FROM attendance_records WHERE status = 'active'
       AND start_date <= ? AND end_date >= ?`,
  ).bind(date, date).all();
  const lateEmps = new Set(), leaveEmps = new Set(),
    fullLeaveEmps = new Set(), absentEmps = new Set(),
    incompleteEmps = new Set(), breakLateEmps = new Set();
  let updatedAt = null;
  for (const r of res.results || []) {
    if (r.type === 'late' && r.date === date) lateEmps.add(r.emp_no);
    if (r.type === 'absent' && r.date === date) absentEmps.add(r.emp_no);
    if (r.type === 'incomplete' && r.date === date) incompleteEmps.add(r.emp_no);
    if ((r.type === 'tea_late' || r.type === 'lunch_late') &&
        r.date === date) breakLateEmps.add(r.emp_no);
    if (r.type === 'leave') {
      leaveEmps.add(r.emp_no);
      if (!r.half_day) fullLeaveEmps.add(r.emp_no);
    }
    if (!updatedAt || r.updated_at > updatedAt) updatedAt = r.updated_at;
  }
  // Real-data gate: the employee roster alone is NOT attendance
  // data. A day only has data when something was actually
  // registered for it — an active exception record covering the
  // day (clerk-entered / clerk-confirmed / machine-derived), a
  // clock import covering the day, or punches on the day. With
  // none of those, nobody has taken attendance yet, so present
  // must not default to the whole roster (has_data=false turns the
  // four counts into null + display '--' below).
  let importCount = 0, punchCount = 0;
  try {
    const imp = await db.prepare(
      `SELECT COUNT(*) AS n, MAX(created_at) AS m
       FROM attendance_imports WHERE dates LIKE ?`,
    ).bind(`%"${date}"%`).first();
    if (imp) {
      importCount = Number(imp.n) || 0;
      if (imp.m && (!updatedAt || imp.m > updatedAt)) updatedAt = imp.m;
    }
  } catch { /* imports optional */ }
  try {
    const pun = await db.prepare(
      `SELECT COUNT(*) AS n, MAX(created_at) AS m
       FROM attendance_punches WHERE date = ?`,
    ).bind(date).first();
    if (pun) {
      punchCount = Number(pun.n) || 0;
      if (pun.m && (!updatedAt || pun.m > updatedAt)) updatedAt = pun.m;
    }
  } catch { /* punches optional */ }
  const hasData = employees.length > 0 &&
    ((res.results || []).length > 0 || importCount > 0 || punchCount > 0);
  // Exception-only model: everyone not absent / on full-day leave is
  // present (late and half-day leave still count as present). With
  // no record / import / punch for the day the four counts are null
  // (display '--', has_data false) everywhere this summary is read —
  // today-summary (TV), bootstrap (hub attendance page), AI — never
  // the whole roster as present.
  const away = new Set([...absentEmps, ...fullLeaveEmps]);
  const out = {
    present: hasData ? Math.max(0, employees.length - away.size) : null,
    late: hasData ? lateEmps.size : null,
    leave: hasData ? leaveEmps.size : null,
    absent: hasData ? absentEmps.size : null,
    incomplete: incompleteEmps.size, break_late: breakLateEmps.size,
    total_employees: employees.length,
    has_data: hasData,
    date, updated_at: hasData ? updatedAt : null,
  };
  if (!hasData) out.display = '--';
  return out;
}

// GET /api/attendance/bootstrap?month=YYYY-MM
async function handleAttBootstrap(req, env, user) {
  requireAttViewOrEdit(user);
  const url = new URL(req.url);
  const today = attToday();
  const month = /^\d{4}-\d{2}$/.test(url.searchParams.get('month') || '')
    ? url.searchParams.get('month') : today.slice(0, 7);
  const config = await readAttConfig(env.DB);
  const employees = await attEmployees(env.DB);
  const from = month + '-01';
  const to = attAddDays(from, 40).slice(0, 7) === month
    ? month + '-31' : attAddDays(month + '-01', 31);
  const canView = attPerm(user, 'view');
  const res = canView ? await env.DB.prepare(
    `SELECT * FROM attendance_records WHERE status = 'active'
       AND start_date <= ? AND end_date >= ?
       ${attCanHistory(user) ? '' : 'AND end_date >= ?'}
     ORDER BY date DESC, emp_no ASC LIMIT 2000`,
  ).bind(...(attCanHistory(user) ? [to, from] : [to, from, today])).all()
    : { results: [] };
  const out = {
    today, month, config,
    employees: employees.map(fsaEmployeeOut),
    records: (res.results || []).map(attRecordOut),
    summary: canView ? await attTodaySummary(env.DB, today) : null,
    permissions: {
      ...user.permissions.attendance, manage: attIsManager(user),
    },
    clear_epoch_attendance: (await readClearEpochs(env.DB)).attendance || 0,
  };
  if (attIsManager(user)) out.api_key = await attApiKeyState(env.DB);
  return json(out, 200, req);
}
// GET /api/attendance/employees?q=
async function handleAttEmployees(req, env, user) {
  requireAttViewOrEdit(user);
  const q = (new URL(req.url).searchParams.get('q') || '').trim().toLowerCase();
  const employees = await attEmployees(env.DB);
  const list = employees.filter((e) => !q ||
    e.emp_no.toLowerCase().includes(q) || e.name.toLowerCase().includes(q));
  return json({ employees: list.slice(0, 200).map(fsaEmployeeOut) }, 200, req);
}
// GET /api/attendance/records?date=&month=&q=&type=&include_cancelled=1
// Past days are readable by every attendance viewer (read-only for
// clerks; writes are gated in the create/update/cancel handlers).
async function handleAttListRecords(req, env, user) {
  requireAtt(user, 'view');
  const url = new URL(req.url);
  const date = url.searchParams.get('date') || '';
  const month = url.searchParams.get('month') || '';
  const q = (url.searchParams.get('q') || '').trim();
  const type = url.searchParams.get('type') || '';
  const where = [], params = [];
  if (url.searchParams.get('include_cancelled') !== '1') {
    where.push("status = 'active'");
  }
  if (attValidDate(date)) {
    if (date < attToday() && !attCanHistory(user)) {
      throw new HttpError(403, 'history_forbidden',
        'past attendance viewing is off for this account 查看往日权限未开通');
    }
    where.push('start_date <= ? AND end_date >= ?');
    params.push(date, date);
  } else if (/^\d{4}-\d{2}$/.test(month)) {
    where.push('start_date <= ? AND end_date >= ?');
    params.push(month + '-31', month + '-01');
    if (!attCanHistory(user)) {
      where.push('end_date >= ?');
      params.push(attToday());
    }
  } else if (!attCanHistory(user)) {
    where.push('end_date >= ?');
    params.push(attToday());
  }
  if (ATT_TYPES.includes(type)) { where.push('type = ?'); params.push(type); }
  if (q) {
    where.push('(emp_no LIKE ? OR employee_name LIKE ?)');
    params.push(`%${q}%`, `%${q}%`);
  }
  const res = await env.DB.prepare(
    `SELECT * FROM attendance_records
     ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
     ORDER BY date DESC, emp_no ASC, created_at DESC LIMIT 2000`,
  ).bind(...params).all();
  return json({ records: (res.results || []).map(attRecordOut) }, 200, req);
}
// POST /api/attendance/records — enter an exception (offline-queue
// friendly: client_id makes re-uploads idempotent). Confirming an
// existing machine-only record for the same person/day/type applies
// the clerk value to it instead of creating a duplicate.
async function handleAttCreateRecord(req, env, user) {
  requireAtt(user, 'edit');
  const body = await readJson(req);
  const clientId = typeof body.client_id === 'string' ? body.client_id.trim() : '';
  if (!/^[A-Za-z0-9_-]{8,80}$/.test(clientId)) {
    throw new HttpError(400, 'invalid_request', 'client_id is required (8-80 chars)');
  }
  const existingClient = await env.DB.prepare(
    'SELECT * FROM attendance_records WHERE client_id = ?',
  ).bind(clientId).first();
  if (existingClient) {
    return json({ record: attRecordOut(existingClient), duplicate: true }, 200, req);
  }
  const empNo = typeof body.emp_no === 'string' ? body.emp_no.trim() : '';
  const emp = empNo ? await attEmployeeByNo(env.DB, empNo) : null;
  if (!emp) {
    throw new HttpError(400, 'employee_not_found',
      `employee ${empNo} not found — check the FSA employee list`);
  }
  const config = await readAttConfig(env.DB);
  const value = attNormalizeInput(body, config);
  const manager = attIsManager(user);
  if (!manager && value.start_date < attToday()) {
    throw new HttpError(403, 'past_read_only',
      'past attendance is read-only for clerks; ask Clerk A or the boss 往日考勤文员只能看，修改请找文员A或老板');
  }
  const diffReason = typeof body.diff_reason === 'string'
    ? body.diff_reason.trim().slice(0, 500) : '';
  // Same person/day/type already there?
  const same = await env.DB.prepare(
    `SELECT * FROM attendance_records WHERE emp_no = ? AND date = ?
       AND type = ? AND status = 'active' ORDER BY created_at ASC LIMIT 1`,
  ).bind(empNo, value.date, value.type).first();
  const now = Date.now();
  if (same) {
    const clerk = same.clerk_value ? JSON.parse(same.clerk_value) : null;
    if (clerk) {
      const e = new HttpError(409, 'record_exists',
        'this exception was already submitted; changes need Clerk A or the boss 这条异常已提交，修改请找文员A或老板');
      e.extra = { record_id: same.id };
      throw e;
    }
    // Confirm / correct the machine record (double confirmation).
    const machine = same.machine_value ? JSON.parse(same.machine_value) : null;
    if (attDiffers(machine, value) && !diffReason) {
      throw new HttpError(400, 'diff_reason_required',
        'clerk value differs from the machine — write the difference reason 与机器不一致，请写差异原因');
    }
    await env.DB.prepare(
      `UPDATE attendance_records SET date = ?, type = ?, leave_type = ?,
         start_date = ?, end_date = ?, start_time = ?, end_time = ?,
         half_day = ?, minutes = ?, arrival_time = ?, leave_time = ?,
         reason = ?, source = 'both', clerk_value = ?, diff_reason = ?,
         version = version + 1, updated_by = ?, updated_by_name = ?,
         updated_at = ? WHERE id = ?`,
    ).bind(...attFinalColumns(value), JSON.stringify(value), diffReason,
      user.id, user.username, now, same.id).run();
    await attAudit(env.DB, {
      recordId: same.id, empNo, action: 'clerk_confirm', actor: user,
      before: machine, after: value, diffReason,
    });
    await logAudit(env.DB, {
      userId: user.id, username: user.username, action: 'attendance_confirm',
      tableName: 'attendance_records', rowId: same.id,
      detail: `${empNo} ${value.date} ${value.type}`,
    });
    const fresh = await env.DB.prepare(
      'SELECT * FROM attendance_records WHERE id = ?',
    ).bind(same.id).first();
    return json({ record: attRecordOut(fresh), confirmed_existing: true }, 200, req);
  }
  const id = crypto.randomUUID();
  await env.DB.prepare(
    `INSERT INTO attendance_records (id, client_id, emp_no, employee_name,
       team, date, type, leave_type, start_date, end_date, start_time,
       end_time, half_day, minutes, arrival_time, leave_time, reason,
       source, machine_value, clerk_value, diff_reason, status, version,
       created_by, created_by_name, updated_by, updated_by_name,
       created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
       'clerk', NULL, ?, ?, 'active', 1, ?, ?, ?, ?, ?, ?)`,
  ).bind(id, clientId, empNo, emp.name, emp.team || '',
    ...attFinalColumns(value), JSON.stringify(value), diffReason,
    user.id, user.username, user.id, user.username, now, now).run();
  await attAudit(env.DB, {
    recordId: id, empNo, action: 'clerk_create', actor: user, after: value,
    diffReason,
  });
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'attendance_create',
    tableName: 'attendance_records', rowId: id,
    detail: `${empNo} ${value.date} ${value.type}`,
  });
  // A new leave can suppress a machine absent/late/early that day.
  if (value.type === 'leave') {
    for (let d = value.start_date; d <= value.end_date && d <= attToday();
         d = attAddDays(d, 1)) {
      await attRecomputeDate(env.DB, d, user, {});
    }
  }
  const fresh = await env.DB.prepare(
    'SELECT * FROM attendance_records WHERE id = ?',
  ).bind(id).first();
  return json({ record: attRecordOut(fresh) }, 201, req);
}
// POST /api/attendance/records/:id — confirm a machine record
// (clerk, today/future, first confirmation only) or edit any record
// (management). Submitted records are locked for clerks.
async function handleAttUpdateRecord(req, env, user, id) {
  requireAtt(user, 'edit');
  const body = await readJson(req);
  const row = await env.DB.prepare(
    'SELECT * FROM attendance_records WHERE id = ?',
  ).bind(id).first();
  if (!row || row.status !== 'active') throw new HttpError(404, 'not_found');
  const manager = attIsManager(user);
  const clerk = row.clerk_value ? JSON.parse(row.clerk_value) : null;
  if (!manager) {
    if (row.start_date < attToday()) {
      throw new HttpError(403, 'past_read_only',
        'past attendance is read-only for clerks; ask Clerk A or the boss 往日考勤文员只能看，修改请找文员A或老板');
    }
    if (clerk) {
      throw new HttpError(403, 'submitted_locked',
        'already submitted; changes need Clerk A or the boss 已提交，修改请找文员A或老板');
    }
  }
  if (body.version !== undefined && Number(body.version) !== row.version) {
    throw new HttpError(409, 'conflict',
      'this record was just changed by someone else — refresh first 这条刚被别人改过，请刷新后再改');
  }
  const empNo = typeof body.emp_no === 'string' && body.emp_no.trim()
    ? body.emp_no.trim() : row.emp_no;
  if (!manager && empNo !== row.emp_no) {
    throw new HttpError(403, 'forbidden', 'clerks cannot move a record to another employee');
  }
  const emp = await attEmployeeByNo(env.DB, empNo);
  if (!emp) throw new HttpError(400, 'employee_not_found', `employee ${empNo} not found`);
  const config = await readAttConfig(env.DB);
  const value = attNormalizeInput({ ...body, type: body.type || row.type }, config);
  if (!manager && (value.type !== row.type || value.start_date < attToday())) {
    throw new HttpError(403, 'past_read_only',
      'clerks can only confirm today\'s machine record as-is 文员只能确认今日机器记录');
  }
  const diffReason = typeof body.diff_reason === 'string'
    ? body.diff_reason.trim().slice(0, 500) : (row.diff_reason || '');
  const machine = row.machine_value ? JSON.parse(row.machine_value) : null;
  if (attDiffers(machine, value) && !diffReason) {
    throw new HttpError(400, 'diff_reason_required',
      'clerk value differs from the machine — write the difference reason 与机器不一致，请写差异原因');
  }
  const now = Date.now();
  await env.DB.prepare(
    `UPDATE attendance_records SET emp_no = ?, employee_name = ?, team = ?,
       date = ?, type = ?, leave_type = ?, start_date = ?, end_date = ?,
       start_time = ?, end_time = ?, half_day = ?, minutes = ?,
       arrival_time = ?, leave_time = ?, reason = ?,
       source = CASE WHEN machine_value IS NULL THEN 'clerk' ELSE 'both' END,
       clerk_value = ?, diff_reason = ?, version = version + 1,
       updated_by = ?, updated_by_name = ?, updated_at = ? WHERE id = ?`,
  ).bind(empNo, emp.name, emp.team || '', ...attFinalColumns(value),
    JSON.stringify(value), diffReason, user.id, user.username, now, id).run();
  await attAudit(env.DB, {
    recordId: id, empNo, action: manager ? 'manager_edit' : 'clerk_confirm',
    actor: user, before: clerk || machine, after: value, diffReason,
  });
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'attendance_update',
    tableName: 'attendance_records', rowId: id,
    detail: `${empNo} ${value.date} ${value.type}`,
  });
  if (value.type === 'leave' || row.type === 'leave') {
    const dates = new Set();
    for (let d = row.start_date; d <= row.end_date && d <= attToday();
         d = attAddDays(d, 1)) dates.add(d);
    for (let d = value.start_date; d <= value.end_date && d <= attToday();
         d = attAddDays(d, 1)) dates.add(d);
    for (const d of dates) await attRecomputeDate(env.DB, d, user, {});
  }
  const fresh = await env.DB.prepare(
    'SELECT * FROM attendance_records WHERE id = ?',
  ).bind(id).first();
  return json({ record: attRecordOut(fresh) }, 200, req);
}
// POST /api/attendance/records/:id/cancel {reason} — management only.
async function handleAttCancelRecord(req, env, user, id) {
  requireAttManage(user);
  const body = await readJson(req);
  const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 500) : '';
  if (!reason) throw new HttpError(400, 'invalid_request', 'cancel needs a reason');
  const row = await env.DB.prepare(
    'SELECT * FROM attendance_records WHERE id = ?',
  ).bind(id).first();
  if (!row) throw new HttpError(404, 'not_found');
  if (row.status === 'active') {
    const now = Date.now();
    await env.DB.prepare(
      `UPDATE attendance_records SET status = 'cancelled',
         version = version + 1, updated_by = ?, updated_by_name = ?,
         updated_at = ? WHERE id = ?`,
    ).bind(user.id, user.username, now, id).run();
    await attAudit(env.DB, {
      recordId: id, empNo: row.emp_no, action: 'manager_cancel', actor: user,
      before: attRecordOut(row), diffReason: reason,
    });
    await logAudit(env.DB, {
      userId: user.id, username: user.username, action: 'attendance_cancel',
      tableName: 'attendance_records', rowId: id,
      detail: `${row.emp_no} ${row.date} ${row.type}: ${reason}`,
    });
    if (row.type === 'leave') {
      for (let d = row.start_date; d <= row.end_date && d <= attToday();
           d = attAddDays(d, 1)) {
        await attRecomputeDate(env.DB, d, user, {});
      }
    }
  }
  const fresh = await env.DB.prepare(
    'SELECT * FROM attendance_records WHERE id = ?',
  ).bind(id).first();
  return json({ record: attRecordOut(fresh) }, 200, req);
}
// Roster check for a clock-file import: how many employees the
// file lists, how many punched, how many had zero punches, and how
// those split against the active in-service roster. Zero-punch
// people who are not on the roster (old employees still in the
// clock) are reported for management to check the roster — they
// are never counted absent.
async function attRosterCheck(db, rosterEmpNos, zeroPunchEmpNos) {
  if (!rosterEmpNos || !rosterEmpNos.length) return null;
  const employees = await attEmployees(db);
  const rosterSet = new Set(employees.map((e) => e.emp_no));
  const fileSet = new Set(rosterEmpNos);
  const zero = [...new Set(zeroPunchEmpNos || [])]
    .filter((no) => fileSet.has(no));
  return {
    file_employees: fileSet.size,
    file_with_punches: fileSet.size - zero.length,
    file_zero_punch: zero.length,
    zero_punch_on_roster: zero.filter((no) => rosterSet.has(no)).length,
    zero_punch_not_on_roster: zero.filter((no) => !rosterSet.has(no)).length,
    file_not_on_roster: [...fileSet].filter((no) => !rosterSet.has(no)).length,
    roster_employees: rosterSet.size,
    roster_not_in_file: [...rosterSet].filter((no) => !fileSet.has(no)).length,
  };
}
function attEmpNoList(value) {
  if (!Array.isArray(value) || value.length > 5000) return null;
  const out = [];
  for (const v of value) {
    const s = typeof v === 'string' ? v.trim().slice(0, 64)
      : (typeof v === 'number' ? String(v) : '');
    if (s && !out.includes(s)) out.push(s);
  }
  return out;
}
// POST /api/attendance/import {client_id, filename, finalize, rows,
//   roster_emp_nos?, zero_punch_emp_nos?, covered_dates?}
// Rows are parsed in the browser from the clock's Excel/CSV export
// (row format or the Deli matrix format: one row per punch either
// way). Re-uploading the same batch (client_id) or the same file
// (punch dedupe on emp_no+date+time) never double-counts. When
// roster_emp_nos is present (matrix file), absent derivation is
// limited to roster employees in the file and the response carries
// roster_check with the zero-punch counts to verify.
async function handleAttImport(req, env, user) {
  // Importing clock punches is management work: clerks register and
  // view only. Duty-gated like settings/export, so a ticked import
  // switch on a clerk account still gets 403. The v48 Data Import
  // switch is the one exception: IT imports the Deli matrix
  // directly without being attendance management.
  if (!hasDataImport(user)) {
    requireAttManage(user);
    requireAtt(user, 'import');
  }
  const body = await readJson(req);
  const out = await attImportCore(env, user, body);
  return json(out.data, out.status, req);
}
async function attImportCore(env, user, body) {
  const clientId = typeof body.client_id === 'string' ? body.client_id.trim() : '';
  if (!/^[A-Za-z0-9_-]{8,80}$/.test(clientId)) {
    throw new HttpError(400, 'invalid_request', 'client_id is required (8-80 chars)');
  }
  const prev = await env.DB.prepare(
    'SELECT * FROM attendance_imports WHERE client_id = ?',
  ).bind(clientId).first();
  const rosterEmpNos = attEmpNoList(body.roster_emp_nos);
  const zeroPunchEmpNos = attEmpNoList(body.zero_punch_emp_nos) || [];
  if (prev) {
    return { status: 200, data: {
      duplicate: true, inserted: prev.inserted, duplicates: prev.duplicates,
      unmatched: JSON.parse(prev.unmatched || '[]'),
      dates: JSON.parse(prev.dates || '[]'),
      roster_check: await attRosterCheck(env.DB,
        rosterEmpNos && rosterEmpNos.length ? rosterEmpNos
          : attEmpNoList(JSON.parse(prev.roster || '[]')),
        zeroPunchEmpNos),
    } };
  }
  const rows = Array.isArray(body.rows) ? body.rows : null;
  if (!rows || !rows.length || rows.length > 60000) {
    throw new HttpError(400, 'invalid_request', 'rows must be 1-60000');
  }
  const filename = typeof body.filename === 'string'
    ? body.filename.trim().slice(0, 200) : '';
  const finalize = body.finalize === true;
  const coveredDates = Array.isArray(body.covered_dates)
    ? body.covered_dates.filter((d) => typeof d === 'string').slice(0, 62)
    : [];
  const punches = attExpandImportRows(rows);
  const result = await attIngestPunches(env.DB, punches, {
    source: 'import', actor: user, finalize,
    absentScope: rosterEmpNos && rosterEmpNos.length
      ? new Set(rosterEmpNos) : null,
    coveredDates,
  });
  const rosterCheck = await attRosterCheck(
    env.DB, rosterEmpNos, zeroPunchEmpNos);
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO attendance_imports (id, client_id, filename, source, rows,
       inserted, duplicates, unmatched, finalize, dates, roster,
       created_by, created_by_name, created_at)
     VALUES (?, ?, ?, 'import', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(crypto.randomUUID(), clientId, filename, rows.length,
    result.inserted, result.duplicates,
    JSON.stringify(result.unmatched.slice(0, 200)), finalize ? 1 : 0,
    JSON.stringify(result.dates),
    JSON.stringify(rosterEmpNos || []),
    user.id, user.username, now).run();
  await attAudit(env.DB, {
    action: 'import', actor: user,
    after: {
      filename, rows: rows.length, inserted: result.inserted,
      duplicates: result.duplicates, unmatched: result.unmatched.length,
      finalize, dates: result.dates, roster_check: rosterCheck,
    },
  });
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'attendance_import',
    tableName: 'attendance_imports', rowId: clientId,
    detail: `${filename} rows=${rows.length} inserted=${result.inserted} duplicates=${result.duplicates} unmatched=${result.unmatched.length}`,
  });
  return { status: 201, data: {
    inserted: result.inserted, duplicates: result.duplicates,
    unmatched: result.unmatched.slice(0, 200),
    unmatched_count: result.unmatched.length,
    dates: result.dates, roster_check: rosterCheck,
    summary: await attTodaySummary(env.DB, attToday()),
  } };
}
// GET /api/attendance/settings — config for viewers; API-key state
// only for management.
async function handleAttGetSettings(req, env, user) {
  requireAttViewOrEdit(user);
  const out = { config: await readAttConfig(env.DB) };
  if (attIsManager(user)) out.api_key = await attApiKeyState(env.DB);
  return json(out, 200, req);
}
// POST /api/attendance/settings {config} — management only. Saving
// recomputes machine exceptions for every date that has punches.
async function handleAttPostSettings(req, env, user) {
  requireAttManage(user);
  const body = await readJson(req);
  const config = validAttConfig(body.config || body);
  if (!config) throw new HttpError(400, 'invalid_request', 'invalid attendance settings');
  const before = await readAttConfig(env.DB);
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value,
       updated_at = excluded.updated_at`,
  ).bind(ATT_CONFIG_KEY, JSON.stringify(config), now).run();
  const dateRes = await env.DB.prepare(
    `SELECT DISTINCT date FROM attendance_punches
     UNION SELECT DISTINCT date FROM attendance_records
       WHERE client_id LIKE 'machine:%'
     ORDER BY date DESC LIMIT 400`,
  ).all();
  for (const r of dateRes.results || []) {
    await attRecomputeDate(env.DB, r.date, user, {});
  }
  await attAudit(env.DB, {
    action: 'settings_update', actor: user, before, after: config,
  });
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: 'attendance_settings_update', tableName: 'settings',
    rowId: ATT_CONFIG_KEY, detail: JSON.stringify(config),
  });
  return json({ config }, 200, req);
}
// POST /api/attendance/settings/api-key {action:'generate'|'revoke'}
// Management only. The generated key is shown once; only its hash is
// stored. This reserves the push endpoint for a future clock/vendor
// integration — the Deli 1375CS has no documented push API yet, so
// Excel/CSV import remains the way punches get in.
async function handleAttApiKey(req, env, user) {
  requireAttManage(user);
  const body = await readJson(req);
  if (body.action === 'revoke') {
    await env.DB.prepare('DELETE FROM settings WHERE key = ?')
      .bind(ATT_API_KEY_KEY).run();
    await attAudit(env.DB, { action: 'api_key_revoke', actor: user });
    await logAudit(env.DB, {
      userId: user.id, username: user.username,
      action: 'attendance_api_key_revoke', tableName: 'settings',
      rowId: ATT_API_KEY_KEY, detail: null,
    });
    return json({ ok: true, api_key: { set: false } }, 200, req);
  }
  if (body.action !== 'generate') {
    throw new HttpError(400, 'invalid_request', "action must be 'generate' or 'revoke'");
  }
  const key = 'zptb_att_' + bytesToBase64Url(randomBytes(32));
  const state = {
    hash: await sha256Hex(key), hint: key.slice(-4),
    created_at: Date.now(), created_by: user.username,
  };
  await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value,
       updated_at = excluded.updated_at`,
  ).bind(ATT_API_KEY_KEY, JSON.stringify(state), Date.now()).run();
  await attAudit(env.DB, { action: 'api_key_generate', actor: user });
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: 'attendance_api_key_generate', tableName: 'settings',
    rowId: ATT_API_KEY_KEY, detail: 'hint …' + state.hint,
  });
  return json({
    ok: true, key, api_key: { set: true, hint: state.hint, created_at: state.created_at },
    endpoint: 'POST /api/attendance/punches/push',
  }, 200, req);
}
// POST /api/attendance/punches/push — reserved device/vendor push.
// Auth: X-Attendance-Key header (or Bearer) with the key generated
// in settings. Body: {device_id?, finalize?, punches:[{emp_no|name,
// datetime | date+time, external_id?}]}. Same dedupe + machine
// calculation as file import; clerk finals are never overwritten.
async function handleAttPunchPush(req, env) {
  await ensureAuxTables(env.DB);
  const failKey = `attendance-push-fail:${clientIp(req)}`;
  await checkRateLimit(env.DB, failKey, 20);
  const headerKey = req.headers.get('X-Attendance-Key') || '';
  const bearer = /^Bearer\s+(.+)$/.exec(req.headers.get('Authorization') || '');
  const presented = headerKey || (bearer ? bearer[1] : '');
  let stored = null;
  try {
    const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
      .bind(ATT_API_KEY_KEY).first();
    if (row) stored = JSON.parse(row.value);
  } catch { stored = null; }
  const ok = !!(stored && stored.hash && presented &&
    timingSafeEqual(await sha256Hex(presented), stored.hash));
  if (!ok) {
    await recordRateFailure(env.DB, failKey, 20);
    throw new HttpError(401, 'unauthorized', 'invalid attendance API key');
  }
  await clearRateLimit(env.DB, failKey);
  const body = await readJson(req);
  const list = Array.isArray(body.punches) ? body.punches : null;
  if (!list || !list.length || list.length > 5000) {
    throw new HttpError(400, 'invalid_request', 'punches must be 1-5000');
  }
  const deviceId = typeof body.device_id === 'string'
    ? body.device_id.trim().slice(0, 64) : '';
  // ISO timestamps with a zone are converted to factory-local time;
  // naive datetimes are taken as factory-local already.
  const rows = list.map((p) => {
    if (!p || typeof p !== 'object') return p;
    const dt = typeof p.datetime === 'string' ? p.datetime.trim() : '';
    if (dt && /(Z|[+-]\d{2}:?\d{2})$/.test(dt)) {
      const ms = Date.parse(dt);
      if (!Number.isNaN(ms)) {
        const local = new Date(ms + 2 * 60 * 60 * 1000).toISOString();
        return { ...p, date: local.slice(0, 10), time: local.slice(11, 19), datetime: '' };
      }
    }
    return p;
  });
  const punches = attExpandImportRows(rows).map((p, i) => ({
    ...p, external_id: list[i] && list[i].external_id,
  }));
  const result = await attIngestPunches(env.DB, punches, {
    source: 'api', actor: null, deviceId, finalize: body.finalize === true,
  });
  await attAudit(env.DB, {
    action: 'api_push', actor: null,
    after: {
      device_id: deviceId, inserted: result.inserted,
      duplicates: result.duplicates, unmatched: result.unmatched.length,
      dates: result.dates,
    },
  });
  return json({
    inserted: result.inserted, duplicates: result.duplicates,
    unmatched: result.unmatched, dates: result.dates,
  }, 201, req);
}
// GET /api/attendance/audit?limit=&offset= — management only.
async function handleAttAudit(req, env, user) {
  requireAttManage(user);
  const url = new URL(req.url);
  let limit = Number.parseInt(url.searchParams.get('limit') || '100', 10);
  if (!Number.isFinite(limit)) limit = 100;
  limit = Math.min(500, Math.max(1, limit));
  let offset = Number.parseInt(url.searchParams.get('offset') || '0', 10);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  const res = await env.DB.prepare(
    'SELECT * FROM attendance_audit ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?',
  ).bind(limit, offset).all();
  const total = await env.DB.prepare(
    'SELECT COUNT(*) AS n FROM attendance_audit',
  ).first();
  return json({
    entries: (res.results || []).map((r) => ({
      id: r.id, record_id: r.record_id, emp_no: r.emp_no, action: r.action,
      actor_name: r.actor_name,
      before: r.before_json ? JSON.parse(r.before_json) : null,
      after: r.after_json ? JSON.parse(r.after_json) : null,
      diff_reason: r.diff_reason || '', created_at: r.created_at,
    })),
    total: total ? total.n : 0,
  }, 200, req);
}
// GET /api/attendance/export?month=YYYY-MM — management only. Per
// employee: late count/minutes, leave days, absent days, early
// count/minutes (clerk-confirmed finals). The hub renders the XLSX.
async function handleAttExport(req, env, user) {
  requireAttManage(user);
  const url = new URL(req.url);
  const month = /^\d{4}-\d{2}$/.test(url.searchParams.get('month') || '')
    ? url.searchParams.get('month') : attToday().slice(0, 7);
  const from = month + '-01';
  const to = month + '-31';
  const config = await readAttConfig(env.DB);
  const employees = await attEmployees(env.DB);
  const res = await env.DB.prepare(
    `SELECT * FROM attendance_records WHERE status = 'active'
       AND start_date <= ? AND end_date >= ? ORDER BY emp_no ASC, date ASC`,
  ).bind(to, from).all();
  const byEmp = new Map(employees.map((e) => [e.emp_no, {
    emp_no: e.emp_no, name: e.name, team: e.team || '',
    late_count: 0, late_minutes: 0, leave_days: 0, leave_detail: [],
    absent_days: 0, early_count: 0, early_minutes: 0,
    early_noon_count: 0, incomplete_count: 0,
    tea_late_count: 0, lunch_late_count: 0,
  }]));
  for (const r of res.results || []) {
    const row = byEmp.get(r.emp_no);
    if (!row) continue;
    if (r.type === 'late' && r.date >= from && r.date <= to) {
      row.late_count++;
      row.late_minutes += Number(r.minutes) || 0;
    } else if (r.type === 'early' && r.date >= from && r.date <= to) {
      row.early_count++;
      row.early_minutes += Number(r.minutes) || 0;
    } else if (r.type === 'absent' && r.date >= from && r.date <= to) {
      row.absent_days++;
    } else if (r.type === 'early_noon' && r.date >= from && r.date <= to) {
      row.early_noon_count++;
    } else if (r.type === 'incomplete' && r.date >= from && r.date <= to) {
      row.incomplete_count++;
    } else if (r.type === 'tea_late' && r.date >= from && r.date <= to) {
      row.tea_late_count++;
    } else if (r.type === 'lunch_late' && r.date >= from && r.date <= to) {
      row.lunch_late_count++;
    } else if (r.type === 'leave') {
      const days = attLeaveDays(config, r, from, to);
      if (days > 0) {
        row.leave_days += days;
        row.leave_detail.push(
          `${r.leave_type} ${r.start_date}~${r.end_date}${r.half_day ? ' ' + r.half_day : ''} ${days}d`);
      }
    }
  }
  const rows = [...byEmp.values()].map((r) => ({
    ...r, leave_detail: r.leave_detail.join('; '),
  }));
  await attAudit(env.DB, {
    action: 'month_export', actor: user, after: { month, rows: rows.length },
  });
  return json({ month, rows }, 200, req);
}
// GET /api/attendance/today-summary?date=YYYY-MM-DD
// {present, late, leave, absent, has_data, date, updated_at} from
// the clerk-confirmed finals (for the factory overview TV). No
// record / import / punch that day -> the four counts are null
// with display '--' and has_data false (never roster-as-present).
async function handleAttTodaySummary(req, env, user) {
  requireAtt(user, 'view');
  const url = new URL(req.url);
  const date = attValidDate(url.searchParams.get('date') || '')
    ? url.searchParams.get('date') : attToday();
  if (date < attToday() && !attCanHistory(user)) {
    throw new HttpError(403, 'history_forbidden',
      'past attendance viewing is off for this account 查看往日权限未开通');
  }
  const attSummary = await attTodaySummary(env.DB, date);
  // v45: the TV quality module reads qc from this same summary.
  attSummary.qc = await qcTvSummary(env.DB, date).catch(() => null);
  return json(attSummary, 200, req);
}
// TV / bare-GET variant: the factory-overview TV has no user account,
// so GET without Authorization returns TODAY's four counts only
// ({present, late, leave, absent, has_data, date, updated_at}, plus
// display '--' and null counts when no attendance was taken today
// — never names or
// employee detail, and ?date= is ignored so past days cannot be
// probed). A TV that sends its device headers must present a valid
// device token; a bare GET is also accepted. Authenticated requests
// keep the permission/history checks above. The TV polls on its
// 30-second heartbeat, so management edits show within ~30 seconds.
async function handleAttTodaySummaryPublic(req, env) {
  await ensureAuxTables(env.DB);
  if (req.headers.get('X-TV-Device') || req.headers.get('X-TV-Token')) {
    await tvDeviceAuth(req, env);
  }
  const s = await attTodaySummary(env.DB, attToday());
  const res = json({
    present: s.present, late: s.late, leave: s.leave, absent: s.absent,
    has_data: s.has_data,
    ...(s.has_data ? {} : { display: '--' }),
    date: s.date, updated_at: s.updated_at,
    // v45 QC: today's real pass rates for the TV quality module
    // (aggregates only, null pass_rate until first registrations).
    qc: await qcTvSummary(env.DB, s.date).catch(() => null),
  }, 200, req);
  res.headers.set('Cache-Control', 'no-store');
  return res;
}

// ---------- QC 质检登记 (v45, 2026.12.28.15) ----------
// Bundle （扎） quality registration. The fly-ticket QR code is
//   zptb|<cutpart_id>|<goods_id>|<goods_no>|<bundling>|<part_code>
// e.g. zptb|139002|600|51010|1|F. The pieces-per-bundle quantity is
// NOT in the QR code: it comes from the imported cutpart table
// (qc_bundles.quantity, looked up by cutpart_id). Import rows carry
// the source fields id/goods_id/goods_no/bed_no/part/part_code/
// color/size/quantity/bundling/sort_id; customer names, unit prices
// and hwinfo are rejected at import and never stored.
//
// sort_id is kept verbatim from the import file ONLY. It is NOT the
// group （组别） — confirmed by the owner 2026-12-28 — it is never
// displayed as a group and never used for pass-rate grouping. The
// group is chosen by the clerk at registration time （一组…八组 by
// default, maintained by management in QC settings, optionally with
// the QC names belonging to each group so picking a QC can fill the
// group in) and stored on the record; pass rates aggregate by the
// record's group.
//
// Rights (server-enforced, never UI-only):
//   qc.view     — see the QC summary / search bundles
//   qc.register — 质检登记： register a bundle (defect qty only)
//   qc.records  — see the QC record list
//   qc.import   — import the cutpart/bundle table
//   qc.manage   — QC settings (groups/QCs), month export, and
//                 correcting/deleting records
// Clerks default view/register/records on, import/manage off;
// boss / Clerk A / admin default all on (QC_DUTY_PRESETS).
//
// First vs recheck is decided by the server: the first registration
// of a bundle is check_type 'first', every later one 'recheck'.
// Pass rate counts FIRST records only: qualified / checked, where
// checked = total_qty and qualified = total_qty - defect_qty.
// No first records in the period -> pass_rate null (never faked).
// Unregistered bundles = imported bundles - bundles with a first
// record (all imported, ever; bundles carry no group, so this is a
// factory-level number only — per-group unregistered is null).
// "Today" is the factory-local date (Africa/Lusaka, as attendance).

const QC_SETTINGS_KEY = 'qc_settings';
const QC_DEFAULT_GROUP_NAMES = ['一组', '二组', '三组', '四组',
  '五组', '六组', '七组', '八组'];
const QC_SORT_ID_NOTE = 'sort_id is kept from the import file only; ' +
  'it is not the group. The group is chosen when registering. ' +
  'sort_id 只是导入文件的原字段，不是组别；组别在登记时选择。';
// Import must never carry customer / price / hwinfo data into the QC
// tables (owner instruction). Matched against each row's keys.
const QC_FORBIDDEN_IMPORT_KEY =
  /customer|client_name|price|hwinfo|amount|客户|单价|金额|售价/i;

function qcPerm(user, key) {
  return hasPerm(user.permissions, 'qc', key);
}
function requireQc(user, key) {
  if (!qcPerm(user, key)) {
    throw new HttpError(403, 'forbidden', `missing permission qc.${key}`);
  }
}
function requireQcAny(user, keys) {
  if (!keys.some((k) => qcPerm(user, k))) {
    throw new HttpError(403, 'forbidden',
      `missing permission qc.${keys[0]}`);
  }
}
// Parse a fly-ticket QR string; returns null when it is not one.
function qcParseQr(value) {
  if (typeof value !== 'string') return null;
  const parts = value.trim().split('|');
  if (parts.length < 2 || parts[0].trim().toLowerCase() !== 'zptb') {
    return null;
  }
  const cutpartId = Number(parts[1]);
  if (!Number.isInteger(cutpartId) || cutpartId <= 0) return null;
  return {
    cutpart_id: cutpartId,
    goods_id: Number.isInteger(Number(parts[2])) && parts[2] !== ''
      ? Number(parts[2]) : null,
    goods_no: (parts[3] || '').trim(),
    bundling: Number.isInteger(Number(parts[4])) && parts[4] !== ''
      ? Number(parts[4]) : null,
    part_code: (parts[5] || '').trim(),
  };
}
// cutpart_id input may be a number, a numeric string, or a whole QR.
function qcCutpartIdInput(value) {
  const qr = qcParseQr(value);
  if (qr) return qr.cutpart_id;
  const n = typeof value === 'number' ? value
    : (typeof value === 'string' && /^\d+$/.test(value.trim())
      ? Number(value.trim()) : NaN);
  return Number.isInteger(n) && n > 0 ? n : null;
}
function qcDefaultSettings() {
  return {
    groups: QC_DEFAULT_GROUP_NAMES.map((name) => ({
      id: name, name, qcs: [],
    })),
  };
}
// Accept [{name, qcs:[...]}] / [{id, name, qc_names}] / ['一组', …].
// Returns the cleaned list, or null when invalid.
function sanitizeQcGroups(input) {
  if (!Array.isArray(input) || !input.length || input.length > 50) {
    return null;
  }
  const groups = [];
  const seenNames = new Set();
  const seenQcs = new Set();
  for (const entry of input) {
    const obj = typeof entry === 'string' ? { name: entry } : entry;
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    const name = typeof obj.name === 'string' ? obj.name.trim() : '';
    if (!name || name.length > 40 || seenNames.has(name)) return null;
    seenNames.add(name);
    const id = typeof obj.id === 'string' && obj.id.trim()
      ? obj.id.trim().slice(0, 40) : name;
    const rawQcs = obj.qcs ?? obj.qc_names ?? obj.members ?? [];
    if (!Array.isArray(rawQcs) || rawQcs.length > 100) return null;
    const qcs = [];
    for (const q of rawQcs) {
      const qcName = typeof q === 'string' ? q.trim() : '';
      if (!qcName || qcName.length > 40) return null;
      // One QC belongs to one group, so picking a QC can fill the
      // group in unambiguously.
      if (seenQcs.has(qcName)) return null;
      seenQcs.add(qcName);
      qcs.push(qcName);
    }
    groups.push({ id, name, qcs });
  }
  return groups;
}
async function readQcSettings(db) {
  try {
    const row = await db.prepare('SELECT value FROM settings WHERE key = ?')
      .bind(QC_SETTINGS_KEY).first();
    if (row) {
      const parsed = JSON.parse(row.value);
      const groups = sanitizeQcGroups(parsed && parsed.groups);
      if (groups) return { groups };
    }
  } catch { /* defaults below */ }
  // 一组…八组 preset until management saves their own list.
  return qcDefaultSettings();
}
function qcSettingsOut(settings) {
  const groupNames = {};
  for (const g of settings.groups) groupNames[g.id] = g.name;
  return {
    groups: settings.groups,
    group_names: groupNames,
    sort_id_note: QC_SORT_ID_NOTE,
  };
}
const QC_CN_NUMERALS = { '一': 1, '二': 2, '三': 3, '四': 4, '五': 5,
  '六': 6, '七': 7, '八': 8, '九': 9, '十': 10 };
// Resolve the registration group: an explicit group (id or name,
// with 1组 / Group 1 / 1 accepted as aliases of 一组） wins; when no
// group is sent, the QC's configured group fills it in. Group is
// required one way or the other, and must be a configured group.
function qcResolveGroup(settings, groupInput, qcNameInput) {
  const qcName = typeof qcNameInput === 'string'
    ? qcNameInput.trim().slice(0, 40) : '';
  const raw = typeof groupInput === 'string' ? groupInput.trim()
    : (typeof groupInput === 'number' ? String(groupInput) : '');
  let group = null;
  if (raw) {
    group = settings.groups.find((g) => g.id === raw || g.name === raw) ||
      settings.groups.find((g) =>
        g.id.toLowerCase() === raw.toLowerCase() ||
        g.name.toLowerCase() === raw.toLowerCase()) || null;
    if (!group) {
      const m = /^(?:group\s*)?(\d{1,2})\s*组?$/i.exec(raw) ||
        /^([一二三四五六七八九十])组$/.exec(raw);
      const n = m ? (QC_CN_NUMERALS[m[1]] || Number(m[1])) : null;
      if (n) {
        const cn = Object.keys(QC_CN_NUMERALS)
          .find((k) => QC_CN_NUMERALS[k] === n);
        const aliases = [`${n}组`, `Group ${n}`, cn ? `${cn}组` : ''];
        group = settings.groups.find((g) =>
          aliases.includes(g.name) || aliases.includes(g.id)) || null;
      }
    }
    if (!group) {
      throw new HttpError(400, 'invalid_group',
        `unknown group "${raw}"; pick one of: ` +
        settings.groups.map((g) => g.name).join(', ') +
        ` 组别不对，请选择：${settings.groups.map((g) => g.name).join('、')}`);
    }
  } else if (qcName) {
    group = settings.groups.find((g) => g.qcs.includes(qcName)) || null;
    if (!group) {
      throw new HttpError(400, 'group_required',
        'group is required (this QC has no configured group) ' +
        '请选择组别（这个 QC 还没有设置所属组）');
    }
  } else {
    throw new HttpError(400, 'group_required',
      'group is required 请选择组别');
  }
  return { group_id: group.id, group_name: group.name, qc_name: qcName };
}
function qcBundleOut(r) {
  const firstCount = Number(r.first_count) || 0;
  const recheckCount = Number(r.recheck_count) || 0;
  return {
    cutpart_id: r.cutpart_id,
    goods_id: r.goods_id ?? null,
    goods_no: r.goods_no || '',
    bundling: r.bundling ?? null,
    part_code: r.part_code || '',
    part_name: r.part_name || '',
    color: r.color || '',
    size: r.size || '',
    quantity: r.quantity,
    // Raw import field only — NOT the group (see header comment).
    sort_id: r.sort_id ?? null,
    bed_no: r.bed_no || '',
    imported_at: r.imported_at,
    updated_at: r.updated_at,
    first_count: firstCount,
    recheck_count: recheckCount,
    registered: firstCount > 0,
    status: firstCount === 0 ? 'unregistered'
      : (recheckCount > 0 ? 'rechecked' : 'registered'),
  };
}
function qcRecordOut(r) {
  return {
    id: r.id,
    client_id: r.client_id || null,
    cutpart_id: r.cutpart_id,
    goods_id: r.goods_id ?? null,
    goods_no: r.goods_no || '',
    bundling: r.bundling ?? null,
    part_code: r.part_code || '',
    group_id: r.group_id || r.group_name || '',
    group_name: r.group_name || '',
    group: r.group_name || '',
    qc_name: r.qc_name || '',
    total_qty: r.total_qty,
    defect_qty: r.defect_qty,
    qualified_qty: r.qualified_qty,
    check_type: r.check_type,
    record_date: r.record_date,
    created_by: r.created_by || null,
    created_by_name: r.created_by_name || '',
    created_at: r.created_at,
    updated_by: r.updated_by || null,
    updated_at: r.updated_at,
  };
}
function qcStat(agg, unregisteredBundles) {
  const checked = Number(agg && agg.checked_qty) || 0;
  const defect = Number(agg && agg.defect_qty) || 0;
  const qualified = Number(agg && agg.qualified_qty) || 0;
  return {
    // Fraction 0..1 (0.95 = 95%); null when nothing checked yet.
    pass_rate: checked > 0
      ? Math.round((qualified / checked) * 10000) / 10000 : null,
    checked_qty: checked,
    defect_qty: defect,
    qualified_qty: qualified,
    registered_bundles: Number(agg && agg.registered_bundles) || 0,
    unregistered_bundles: unregisteredBundles,
  };
}
const QC_FIRST_AGG =
  `COUNT(*) AS registered_bundles,
   COALESCE(SUM(total_qty), 0) AS checked_qty,
   COALESCE(SUM(defect_qty), 0) AS defect_qty,
   COALESCE(SUM(qualified_qty), 0) AS qualified_qty`;
async function qcSummary(db, date) {
  const month = date.slice(0, 7);
  const settings = await readQcSettings(db);
  const totals = await db.prepare(
    `SELECT (SELECT COUNT(*) FROM qc_bundles) AS imported,
       (SELECT COUNT(DISTINCT cutpart_id) FROM qc_records
         WHERE check_type = 'first') AS registered_ever,
       (SELECT COUNT(*) FROM (SELECT 1 FROM qc_bundles
          WHERE goods_id IS NOT NULL AND bundling IS NOT NULL
          GROUP BY goods_id, bundling)) AS total_bundles`,
  ).first();
  // Unregistered = all imported cutpart rows - rows ever registered
  // (first). Same figure for today and month; bundles have no
  // group, so per-group unregistered stays null. This is the QC
  // registration count only -- it is NOT the TV Completion rate
  // (see qcCompletion; Completion is TV-only and never appears in
  // this workbench summary).
  const importedRows = Number(totals.imported) || 0;
  const unregistered = Math.max(0,
    importedRows - (Number(totals.registered_ever) || 0));
  const factoryToday = await db.prepare(
    `SELECT ${QC_FIRST_AGG} FROM qc_records
      WHERE check_type = 'first' AND record_date = ?`,
  ).bind(date).first();
  const factoryMonth = await db.prepare(
    `SELECT ${QC_FIRST_AGG} FROM qc_records
      WHERE check_type = 'first' AND substr(record_date, 1, 7) = ?`,
  ).bind(month).first();
  const groupAgg = async (where, param) => {
    const res = await db.prepare(
      `SELECT group_name, ${QC_FIRST_AGG} FROM qc_records
        WHERE check_type = 'first' AND ${where}
        GROUP BY group_name`,
    ).bind(param).all();
    const byGroup = {};
    for (const r of res.results || []) byGroup[r.group_name || ''] = r;
    return byGroup;
  };
  const todayByGroup = await groupAgg('record_date = ?', date);
  const monthByGroup = await groupAgg('substr(record_date, 1, 7) = ?', month);
  // Configured groups always show (null pass rate until they
  // register); groups renamed since still show via their records.
  const names = [];
  for (const g of settings.groups) {
    if (!names.includes(g.name)) names.push(g.name);
  }
  for (const n of [...Object.keys(todayByGroup), ...Object.keys(monthByGroup)]) {
    if (n && !names.includes(n)) names.push(n);
  }
  const idByName = {};
  for (const g of settings.groups) idByName[g.name] = g.id;
  // total_bundles is the DISTINCT bundle count (goods_id +
  // bundling) in the cutpart table, never the cutpart row count
  // (one bundle has several part rows). imported_bundles keeps
  // the row count for the registration / unregistered figures.
  const totalBundles = Number(totals.total_bundles) || 0;
  const registeredEver = Math.min(importedRows,
    Number(totals.registered_ever) || 0);
  const factoryTodayStat = {
    ...qcStat(factoryToday, unregistered),
    total_bundles: totalBundles,
    imported_bundles: importedRows,
    registered_ever_bundles: registeredEver,
  };
  const factoryMonthStat = {
    ...qcStat(factoryMonth, unregistered),
    total_bundles: totalBundles,
    imported_bundles: importedRows,
    registered_ever_bundles: registeredEver,
  };
  return {
    date,
    month,
    total_bundles: totalBundles,
    imported_bundles: importedRows,
    registered_ever_bundles: registeredEver,
    unregistered_bundles: unregistered,
    factory: {
      today: factoryTodayStat,
      month: factoryMonthStat,
    },
    groups: names.map((name) => ({
      group_no: idByName[name] || name,
      group_id: idByName[name] || name,
      group_name: name,
      today: qcStat(todayByGroup[name], null),
      month: qcStat(monthByGroup[name], null),
    })),
  };
}
// TV Completion 完成率 (owner-confirmed 2026-12-29, TV ONLY -- the
// workbench QC pages never show it, so qcSummary above carries no
// completion fields). A bundle （扎） is goods_id + bundling.
//   total_bundles     = distinct bundles in the cutpart table
//                       (qc_bundles), NOT cutpart rows.
//   process_completed = bundles with at least one imported process
//                       record (goods_processes + goods_cooperate)
//                       and EVERY such record has a non-empty
//                       end_time. No process record = not done
//                       (never vacuously complete).
//   qc_registered     = distinct bundles with a QC registration
//                       (qc_records defect-qty entry, matched by
//                       goods_id + bundling).
//   completed_bundles = EITHER of the above (owner correction
//                       2026-12-29: all processes ended OR a QC
//                       registration exists; a bundle matching
//                       both is counted once, never twice).
//   completion_rate   = completed / total; null (TV shows --)
//                       only when there are no bundles at all.
//                       With no process rows imported yet the
//                       QC-registration side still counts (OR
//                       rule) and the note says processes are
//                       not imported yet.
// Sample imports (e.g. 500 rows per source file) are marked
// sample: the import call may pass sample:true/false explicitly
// (stored in settings qc_import_basis); without a flag, a source
// with exactly 500 rows is treated as the known sample. The rate
// is computed on exactly what was imported, never scaled up, and
// a truncated process sample can misjudge bundles whose other
// process rows are outside the sample -- the notes say so.
const QC_IMPORT_BASIS_KEY = 'qc_import_basis';
async function readQcImportBasis(db) {
  try {
    const row = await db.prepare('SELECT value FROM settings WHERE key = ?')
      .bind(QC_IMPORT_BASIS_KEY).first();
    if (row) {
      const parsed = JSON.parse(row.value);
      if (parsed && typeof parsed === 'object') return parsed;
    }
  } catch { /* no basis flag yet */ }
  return {};
}
async function qcCompletion(db) {
  const bundleKeys =
    `SELECT goods_id, bundling FROM qc_bundles
      WHERE goods_id IS NOT NULL AND bundling IS NOT NULL
      GROUP BY goods_id, bundling`;
  const row = await db.prepare(
    `SELECT
       (SELECT COUNT(*) FROM qc_bundles) AS cutpart_rows,
       (SELECT COUNT(*) FROM (${bundleKeys})) AS total_bundles,
       (SELECT COUNT(*) FROM production_processes
         WHERE source = 'processes') AS process_rows,
       (SELECT COUNT(*) FROM production_processes
         WHERE source = 'cooperate') AS cooperate_rows,
       (SELECT COUNT(*) FROM (${bundleKeys}) b
         WHERE EXISTS (SELECT 1 FROM production_processes p
           WHERE p.goods_id = b.goods_id AND p.bundling = b.bundling))
         AS bundles_with_processes,
       (SELECT COUNT(*) FROM (${bundleKeys}) b
         WHERE EXISTS (SELECT 1 FROM production_processes p
             WHERE p.goods_id = b.goods_id AND p.bundling = b.bundling)
           AND NOT EXISTS (SELECT 1 FROM production_processes p
             WHERE p.goods_id = b.goods_id AND p.bundling = b.bundling
               AND (p.end_time IS NULL OR trim(p.end_time) = '')))
         AS process_completed_bundles,
       (SELECT COUNT(*) FROM (${bundleKeys}) b
         WHERE EXISTS (SELECT 1 FROM qc_records r
           WHERE r.goods_id = b.goods_id AND r.bundling = b.bundling))
         AS qc_registered_bundles,
       (SELECT COUNT(*) FROM (${bundleKeys}) b
         WHERE (EXISTS (SELECT 1 FROM production_processes p
               WHERE p.goods_id = b.goods_id AND p.bundling = b.bundling)
             AND NOT EXISTS (SELECT 1 FROM production_processes p
               WHERE p.goods_id = b.goods_id AND p.bundling = b.bundling
                 AND (p.end_time IS NULL OR trim(p.end_time) = '')))
           OR EXISTS (SELECT 1 FROM qc_records r
             WHERE r.goods_id = b.goods_id AND r.bundling = b.bundling))
         AS completed_bundles,
       (SELECT MAX(updated_at) FROM production_processes)
         AS processes_updated_at`,
  ).first();
  const totalBundles = Number(row.total_bundles) || 0;
  const cutpartRows = Number(row.cutpart_rows) || 0;
  const processRows = Number(row.process_rows) || 0;
  const cooperateRows = Number(row.cooperate_rows) || 0;
  const completed = Number(row.completed_bundles) || 0;
  const remaining = Math.max(0, totalBundles - completed);
  const hasProcessData = processRows + cooperateRows > 0;
  const rate = totalBundles > 0
    ? Math.round((completed / totalBundles) * 10000) / 10000 : null;
  const basis = await readQcImportBasis(db);
  const sampleOf = (flag, rows) =>
    (typeof flag === 'boolean' ? flag : rows === 500);
  const sample = sampleOf(basis.cutparts_sample, cutpartRows) ||
    sampleOf(basis.processes_sample, processRows) ||
    sampleOf(basis.cooperate_sample, cooperateRows);
  const noteEn = totalBundles === 0
    ? 'No bundles imported yet'
    : (!hasProcessData
      ? `${sample ? 'Sample basis' : 'Imported basis'}: ` +
        `${completed} of ${totalBundles} bundles QC-registered; ` +
        `${remaining} remaining (process table not imported yet, ` +
        'only QC registrations counted)'
      : `${sample ? 'Sample basis' : 'Imported basis'}: ` +
        `${completed} of ${totalBundles} bundles finished all ` +
        `processes or QC-registered; ${remaining} remaining` +
        (sample
          ? ` (cutpart rows ${cutpartRows}, process rows ` +
            `${processRows}, cooperate rows ${cooperateRows}; ` +
            'sample rows are not the full factory data)'
          : ''));
  const noteZh = totalBundles === 0
    ? '还没有导入扎数'
    : (!hasProcessData
      ? `${sample ? '样本口径' : '导入口径'}：${totalBundles} 扎中 ` +
        `${completed} 扎已质检登记，未完成 ${remaining} 扎` +
        '（工序表还没导入，只算质检登记）'
      : `${sample ? '样本口径' : '导入口径'}：${totalBundles} 扎中 ` +
        `${completed} 扎工序全部结束或已质检登记，未完成 ` +
        `${remaining} 扎` +
        (sample
          ? `（裁片 ${cutpartRows} 行、工序 ${processRows} 行、` +
            `协作 ${cooperateRows} 行；样本不是全厂全量数据）`
          : ''));
  return {
    label_en: 'Completion', label_zh: '完成率',
    rate,
    display: rate === null ? '--'
      : `${Math.round(rate * 1000) / 10}%`,
    completed_bundles: completed,
    process_completed_bundles:
      Number(row.process_completed_bundles) || 0,
    qc_registered_bundles: Number(row.qc_registered_bundles) || 0,
    total_bundles: totalBundles,
    remaining_bundles: remaining,
    incomplete_bundles: remaining,
    bundles_with_processes: Number(row.bundles_with_processes) || 0,
    cutpart_rows: cutpartRows,
    process_rows: processRows,
    cooperate_rows: cooperateRows,
    has_process_data: hasProcessData,
    sample,
    sample_bundles: totalBundles,
    basis: sample ? 'sample' : 'imported',
    definition_en: 'Bundles where every process has an end time ' +
      'or a QC defect registration exists (either one counts, ' +
      'counted once), divided by total distinct bundles ' +
      '(goods_id + bundling) in the cutpart table',
    definition_zh: '所有工序都有结束时间、或已有质检登记不合格数' +
      '（任一即算完成、只算一次）的扎数 / 裁片表 distinct ' +
      '总扎数（goods_id + bundling）',
    note_en: noteEn,
    note_zh: noteZh,
    processes_updated_at: row.processes_updated_at || null,
  };
}
// Factory-overview TV shape: today's real pass rates, null when no
// first registration today (never sample figures), plus the
// TV-only Completion block above.
async function qcTvSummary(db, date = attToday()) {
  const summary = await qcSummary(db, date);
  const today = summary.factory.today;
  const maxUpdated = await db.prepare(
    'SELECT MAX(updated_at) AS m FROM qc_records',
  ).first().catch(() => null);
  const completion = await qcCompletion(db);
  const updatedCandidates = [
    (maxUpdated && maxUpdated.m) || null,
    completion.processes_updated_at,
  ].filter((v) => typeof v === 'number');
  return {
    date,
    has_data: summary.total_bundles > 0,
    // Completion 完成率 (TV only; label is just "Completion"):
    // completed bundles (processes all ended OR QC-registered,
    // deduped by bundle) / distinct total bundles.
    completion_label_en: 'Completion',
    completion_label_zh: '完成率',
    completion_rate: completion.rate,
    completion_display: completion.display,
    completion,
    completed_bundles: completion.completed_bundles,
    process_completed_bundles: completion.process_completed_bundles,
    qc_registered_bundles: completion.qc_registered_bundles,
    remaining_bundles: completion.remaining_bundles,
    total_bundles: completion.total_bundles,
    imported_bundles: summary.imported_bundles,
    sample: completion.sample,
    sample_bundles: completion.sample_bundles,
    sample_note_en: completion.note_en,
    sample_note_zh: completion.note_zh,
    unregistered_note_en: summary.imported_bundles === 0
      ? 'No bundles imported yet'
      : `${summary.unregistered_bundles} cutpart rows not ` +
        'QC-registered yet',
    unregistered_note_zh: summary.imported_bundles === 0
      ? '还没有导入扎数'
      : `未登记 ${summary.unregistered_bundles} 行裁片`,
    factory_pass_rate: today.pass_rate,
    factory_pass_rate_display: today.pass_rate === null ? '--'
      : `${Math.round(today.pass_rate * 1000) / 10}%`,
    factory_pass_rate_month: summary.factory.month.pass_rate,
    checked_qty: today.checked_qty,
    defect_qty: today.defect_qty,
    qualified_qty: today.qualified_qty,
    // registered_bundles = cutpart rows ever QC-registered (first
    // check); qc_registered_bundles above is the distinct-bundle
    // version used for Completion. Neither is the Completion
    // numerator on its own. Today's first registrations separate.
    registered_bundles: summary.registered_ever_bundles,
    registered_ever_bundles: summary.registered_ever_bundles,
    registered_today_bundles: today.registered_bundles,
    // Today completed = bundles/pieces actually registered today
    // (first checks). This is QC registration, NOT factory output:
    // the sample total must never pose as today's production;
    // process-table output waits for the full import.
    today_completed_bundles: today.registered_bundles,
    today_completed_qty: today.checked_qty,
    today_completed_pieces: today.checked_qty,
    today_defect_qty: today.defect_qty,
    today_qualified_qty: today.qualified_qty,
    production_output: {
      status: 'waiting_full_import',
      today_bundles: null, today_pieces: null, display: '--',
      note_en: 'Waiting for the full process-table import; ' +
        'the imported sample is not today\'s output',
      note_zh: '等工序表全量导入；导入样本不是今日产量',
    },
    unregistered_bundles: summary.unregistered_bundles,
    groups: summary.groups.map((g) => ({
      group_no: g.group_no,
      group_id: g.group_id,
      group_name: g.group_name,
      pass_rate: g.today.pass_rate,
      pass_rate_display: g.today.pass_rate === null ? '--'
        : `${Math.round(g.today.pass_rate * 1000) / 10}%`,
      pass_rate_month: g.month.pass_rate,
      registered: g.today.registered_bundles,
      // Bundles carry no group before registration.
      unregistered: null,
      checked_qty: g.today.checked_qty,
      defect_qty: g.today.defect_qty,
    })),
    updated_at: updatedCandidates.length
      ? Math.max(...updatedCandidates) : null,
  };
}
// GET /api/qc/bootstrap?date=YYYY-MM-DD
async function handleQcBootstrap(req, env, user) {
  requireQcAny(user, ['view', 'register', 'records']);
  const url = new URL(req.url);
  const date = attValidDate(url.searchParams.get('date') || '')
    ? url.searchParams.get('date') : attToday();
  const settings = await readQcSettings(env.DB);
  return json({
    summary: await qcSummary(env.DB, date),
    settings: qcSettingsOut(settings),
    permissions: { ...user.permissions.qc },
    today: attToday(),
    version: ZPTB_VERSION,
  }, 200, req);
}
const QC_BUNDLE_SELECT =
  `SELECT b.*,
     (SELECT COUNT(*) FROM qc_records r
       WHERE r.cutpart_id = b.cutpart_id AND r.check_type = 'first')
       AS first_count,
     (SELECT COUNT(*) FROM qc_records r
       WHERE r.cutpart_id = b.cutpart_id AND r.check_type = 'recheck')
       AS recheck_count
   FROM qc_bundles b`;
// GET /api/qc/search?q= — cutpart id / goods id / goods no /
// bundling / part code, or a whole fly-ticket QR string. Max 50.
async function handleQcSearch(req, env, user) {
  requireQcAny(user, ['view', 'register']);
  const q = (new URL(req.url).searchParams.get('q') || '').trim();
  if (!q) return json({ bundles: [] }, 200, req);
  const qr = qcParseQr(q);
  let rows;
  if (qr) {
    const res = await env.DB.prepare(
      `${QC_BUNDLE_SELECT} WHERE b.cutpart_id = ? LIMIT 50`,
    ).bind(qr.cutpart_id).all();
    rows = res.results || [];
  } else {
    const like = `%${q.replace(/[%_\\]/g, '\\$&')}%`;
    const res = await env.DB.prepare(
      `${QC_BUNDLE_SELECT}
        WHERE CAST(b.cutpart_id AS TEXT) = ?
           OR CAST(b.goods_id AS TEXT) = ?
           OR CAST(b.bundling AS TEXT) = ?
           OR b.part_code = ?
           OR b.goods_no LIKE ? ESCAPE '\\'
           OR b.part_code LIKE ? ESCAPE '\\'
        ORDER BY (CAST(b.cutpart_id AS TEXT) = ?) DESC,
                 (b.goods_no = ?) DESC, b.cutpart_id ASC
        LIMIT 50`,
    ).bind(q, q, q, q, like, like, q, q).all();
    rows = res.results || [];
  }
  return json({ bundles: rows.map(qcBundleOut) }, 200, req);
}
// GET /api/qc/bundle/:cutpartId — bundle + its records.
async function handleQcBundle(req, env, user, cutpartRaw) {
  requireQcAny(user, ['view', 'register', 'records']);
  const cutpartId = qcCutpartIdInput(cutpartRaw);
  if (!cutpartId) {
    throw new HttpError(400, 'invalid_request', 'invalid cutpart_id');
  }
  const bundle = await env.DB.prepare(
    `${QC_BUNDLE_SELECT} WHERE b.cutpart_id = ?`,
  ).bind(cutpartId).first();
  if (!bundle) {
    throw new HttpError(404, 'bundle_not_found',
      'bundle not found; import the cutpart table first ' +
      '找不到这一扎，请先导入裁片表');
  }
  const res = await env.DB.prepare(
    `SELECT * FROM qc_records WHERE cutpart_id = ?
      ORDER BY created_at ASC, rowid ASC`,
  ).bind(cutpartId).all();
  return json({
    bundle: qcBundleOut(bundle),
    records: (res.results || []).map(qcRecordOut),
  }, 200, req);
}
// POST /api/qc/records {client_id, cutpart_id, defect_qty, group,
// qc_name?, record_date?} — defect qty only, no reason field. The
// server decides first/recheck and qualified = quantity - defect.
async function handleQcCreateRecord(req, env, user) {
  requireQc(user, 'register');
  const body = await readJson(req);
  const clientId = typeof body.client_id === 'string'
    ? body.client_id.trim() : '';
  if (!/^[A-Za-z0-9_-]{4,128}$/.test(clientId)) {
    throw new HttpError(400, 'invalid_request',
      'client_id is required (4-128 chars)');
  }
  const existingClient = await env.DB.prepare(
    'SELECT * FROM qc_records WHERE client_id = ?',
  ).bind(clientId).first();
  if (existingClient) {
    return json({
      record: qcRecordOut(existingClient), duplicate: true,
    }, 200, req);
  }
  const cutpartId = qcCutpartIdInput(
    body.cutpart_id ?? body.qr ?? body.code);
  if (!cutpartId) {
    throw new HttpError(400, 'invalid_request',
      'cutpart_id is required 裁片ID不能为空');
  }
  const bundle = await env.DB.prepare(
    'SELECT * FROM qc_bundles WHERE cutpart_id = ?',
  ).bind(cutpartId).first();
  if (!bundle) {
    throw new HttpError(404, 'bundle_not_found',
      'bundle not found; import the cutpart table first ' +
      '找不到这一扎，请先导入裁片表');
  }
  const defectQty = body.defect_qty;
  if (!Number.isInteger(defectQty) || defectQty < 0 ||
      defectQty > bundle.quantity) {
    throw new HttpError(400, 'invalid_defect_qty',
      `defect_qty must be an integer 0-${bundle.quantity} ` +
      `不合格数必须是 0-${bundle.quantity} 的整数`);
  }
  const settings = await readQcSettings(env.DB);
  const { group_id, group_name, qc_name } = qcResolveGroup(
    settings, body.group ?? body.group_name ?? body.group_id,
    body.qc_name);
  const recordDate = body.record_date === undefined ||
      body.record_date === null || body.record_date === ''
    ? attToday()
    : (attValidDate(body.record_date) ? body.record_date : null);
  if (!recordDate) {
    throw new HttpError(400, 'invalid_request',
      'record_date must be YYYY-MM-DD');
  }
  const first = await env.DB.prepare(
    `SELECT id FROM qc_records
      WHERE cutpart_id = ? AND check_type = 'first' LIMIT 1`,
  ).bind(cutpartId).first();
  const checkType = first ? 'recheck' : 'first';
  const now = Date.now();
  const id = crypto.randomUUID();
  await env.DB.prepare(
    `INSERT INTO qc_records (id, client_id, cutpart_id, goods_id,
       goods_no, bundling, part_code, group_id, group_name, qc_name,
       total_qty, defect_qty, qualified_qty, check_type, record_date,
       created_by, created_by_name, created_at, updated_by, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(id, clientId, cutpartId, bundle.goods_id ?? null,
    bundle.goods_no || '', bundle.bundling ?? null,
    bundle.part_code || '', group_id, group_name, qc_name,
    bundle.quantity, defectQty, bundle.quantity - defectQty,
    checkType, recordDate, user.id, user.username, now,
    user.id, now).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'qc_register',
    tableName: 'qc_records', rowId: id,
    detail: `cutpart=${cutpartId} goods_no=${bundle.goods_no || ''} ` +
      `group=${group_name} type=${checkType} ` +
      `defect=${defectQty}/${bundle.quantity} date=${recordDate}`,
  });
  const row = await env.DB.prepare(
    'SELECT * FROM qc_records WHERE id = ?',
  ).bind(id).first();
  return json({ record: qcRecordOut(row), duplicate: false }, 201, req);
}
// GET /api/qc/records?date=&month=&group=&goods_no=&cutpart_id=&check_type=
async function handleQcListRecords(req, env, user) {
  requireQc(user, 'records');
  const url = new URL(req.url);
  const where = [];
  const params = [];
  const date = url.searchParams.get('date') || '';
  const month = url.searchParams.get('month') || '';
  const group = (url.searchParams.get('group') || '').trim();
  const goodsNo = (url.searchParams.get('goods_no') || '').trim();
  const checkType = url.searchParams.get('check_type') || '';
  const cutpartId = qcCutpartIdInput(url.searchParams.get('cutpart_id'));
  if (attValidDate(date)) {
    where.push('record_date = ?'); params.push(date);
  } else if (/^\d{4}-\d{2}$/.test(month)) {
    where.push('substr(record_date, 1, 7) = ?'); params.push(month);
  }
  if (group) {
    where.push('(group_name = ? OR group_id = ?)');
    params.push(group, group);
  }
  if (goodsNo) { where.push('goods_no = ?'); params.push(goodsNo); }
  if (cutpartId) { where.push('cutpart_id = ?'); params.push(cutpartId); }
  if (checkType === 'first' || checkType === 'recheck') {
    where.push('check_type = ?'); params.push(checkType);
  }
  const limitRaw = Number(url.searchParams.get('limit'));
  const limit = Number.isInteger(limitRaw) && limitRaw > 0
    ? Math.min(limitRaw, 2000) : 500;
  const res = await env.DB.prepare(
    `SELECT * FROM qc_records
      ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY record_date DESC, created_at DESC, rowid DESC
      LIMIT ?`,
  ).bind(...params, limit).all();
  const records = (res.results || []).map(qcRecordOut);
  return json({ records, count: records.length }, 200, req);
}
// PATCH /api/qc/records/:id {defect_qty, group?, qc_name?} — manage.
async function handleQcPatchRecord(req, env, user, id) {
  requireQc(user, 'manage');
  const body = await readJson(req);
  const row = await env.DB.prepare(
    'SELECT * FROM qc_records WHERE id = ?',
  ).bind(id).first();
  if (!row) throw new HttpError(404, 'not_found', 'record not found');
  const defectQty = body.defect_qty === undefined
    ? row.defect_qty : body.defect_qty;
  if (!Number.isInteger(defectQty) || defectQty < 0 ||
      defectQty > row.total_qty) {
    throw new HttpError(400, 'invalid_defect_qty',
      `defect_qty must be an integer 0-${row.total_qty} ` +
      `不合格数必须是 0-${row.total_qty} 的整数`);
  }
  let groupId = row.group_id || row.group_name;
  let groupName = row.group_name;
  let qcName = row.qc_name || '';
  if (body.group !== undefined || body.group_name !== undefined ||
      body.qc_name !== undefined) {
    const settings = await readQcSettings(env.DB);
    const resolved = qcResolveGroup(settings,
      body.group ?? body.group_name ?? groupName,
      body.qc_name ?? qcName);
    groupId = resolved.group_id;
    groupName = resolved.group_name;
    qcName = resolved.qc_name;
  }
  const now = Date.now();
  await env.DB.prepare(
    `UPDATE qc_records SET defect_qty = ?, qualified_qty = ?,
       group_id = ?, group_name = ?, qc_name = ?,
       updated_by = ?, updated_at = ?
      WHERE id = ?`,
  ).bind(defectQty, row.total_qty - defectQty, groupId, groupName,
    qcName, user.id, now, id).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'qc_record_update',
    tableName: 'qc_records', rowId: id,
    detail: `cutpart=${row.cutpart_id} defect ${row.defect_qty} -> ` +
      `${defectQty} group=${groupName}`,
  });
  const updated = await env.DB.prepare(
    'SELECT * FROM qc_records WHERE id = ?',
  ).bind(id).first();
  return json({ record: qcRecordOut(updated) }, 200, req);
}
// DELETE /api/qc/records/:id — manage. Deleting a first record
// promotes the earliest remaining recheck of that bundle to first,
// so the bundle stays registered and pass rates keep counting it.
async function handleQcDeleteRecord(req, env, user, id) {
  requireQc(user, 'manage');
  const row = await env.DB.prepare(
    'SELECT * FROM qc_records WHERE id = ?',
  ).bind(id).first();
  if (!row) throw new HttpError(404, 'not_found', 'record not found');
  await env.DB.prepare('DELETE FROM qc_records WHERE id = ?')
    .bind(id).run();
  let promoted = null;
  if (row.check_type === 'first') {
    const next = await env.DB.prepare(
      `SELECT * FROM qc_records
        WHERE cutpart_id = ? AND check_type = 'recheck'
        ORDER BY created_at ASC, rowid ASC LIMIT 1`,
    ).bind(row.cutpart_id).first();
    if (next) {
      await env.DB.prepare(
        `UPDATE qc_records SET check_type = 'first',
           updated_by = ?, updated_at = ? WHERE id = ?`,
      ).bind(user.id, Date.now(), next.id).run();
      promoted = next.id;
    }
  }
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'qc_record_delete',
    tableName: 'qc_records', rowId: id,
    detail: `cutpart=${row.cutpart_id} type=${row.check_type} ` +
      `group=${row.group_name} defect=${row.defect_qty}` +
      (promoted ? ` promoted=${promoted}` : ''),
  });
  return json({ ok: true, deleted: id, promoted }, 200, req);
}
// POST /api/qc/import — import/manage. Any combination of:
//   {bundles: [{cutpart_id, goods_id, goods_no, bundling,
//     part_code, part_name, color, size, quantity, sort_id,
//     bed_no}]}            cutpart rows, upsert by cutpart_id
//   {processes: [{id, goods_id, goods_no, bundling, processes,
//     processes_code, processes_sort, quantity, starttime,
//     endtime}]}           goods_processes rows
//   {cooperate: [{id, goods_id, goods_no, bundling, processes_id,
//     processes, processes_code, quantity, starttime, endtime}]}
//                          goods_cooperate rows
// Process rows upsert by (source, id) into production_processes
// and feed only the TV Completion rate; start_time/end_time are
// accepted as aliases of starttime/endtime, and an empty /
// 0000-00-00 end time is stored as null (not finished). Only the
// fields above are stored: worker card/name are ignored, and
// customer / price / hwinfo fields anywhere in a row reject the
// whole import (strip them before sending). Optional
// sample:true/false (or per-source cutparts_sample /
// processes_sample / cooperate_sample) records whether this
// source is a sample import, for the TV sample marking; a full
// import should send sample:false. Each array 1-10000 rows, at
// least one array required; re-importing a process row with its
// end time filled updates it in place.
async function handleQcImport(req, env, user) {
  if (!qcPerm(user, 'import') && !qcPerm(user, 'manage') &&
      !hasDataImport(user)) {
    throw new HttpError(403, 'forbidden',
      'missing permission qc.import');
  }
  const body = await readJson(req);
  const bundleRows = Array.isArray(body.bundles) ? body.bundles : null;
  const processRows = Array.isArray(body.processes)
    ? body.processes : null;
  const cooperateRows = Array.isArray(body.cooperate)
    ? body.cooperate : null;
  for (const [name, rows] of [['bundles', bundleRows],
    ['processes', processRows], ['cooperate', cooperateRows]]) {
    if (rows && (!rows.length || rows.length > 10000)) {
      throw new HttpError(400, 'invalid_request',
        `${name} must be 1-10000 rows`);
    }
  }
  if (!bundleRows && !processRows && !cooperateRows) {
    throw new HttpError(400, 'invalid_request',
      'send bundles and/or processes and/or cooperate rows ' +
      '请发送 bundles / processes / cooperate 至少一种');
  }
  const cleanInt = (v) => {
    if (v === null || v === undefined || v === '') return null;
    const n = typeof v === 'number' ? v
      : (/^-?\d+$/.test(String(v).trim()) ? Number(String(v).trim()) : NaN);
    return Number.isInteger(n) ? n : undefined;
  };
  const cleanStr = (v, max = 100) => (typeof v === 'string'
    ? v.trim().slice(0, max)
    : (typeof v === 'number' ? String(v) : ''));
  const rejectForbidden = (r, label) => {
    for (const key of Object.keys(r)) {
      if (QC_FORBIDDEN_IMPORT_KEY.test(key)) {
        throw new HttpError(400, 'forbidden_field',
          `${label}: field "${key}" must not be imported into QC ` +
          '(customer / price / hwinfo are not stored; strip it ' +
          'before sending) 客户、单价、hwinfo 不能导入质检系统，' +
          '发送前请先去掉');
      }
    }
  };
  // --- cutpart bundles ---
  const byId = new Map();
  let duplicates = 0;
  for (let i = 0; i < (bundleRows || []).length; i++) {
    const r = bundleRows[i];
    if (!r || typeof r !== 'object' || Array.isArray(r)) {
      throw new HttpError(400, 'invalid_request',
        `bundles[${i}] must be an object`);
    }
    rejectForbidden(r, `bundles[${i}]`);
    const cutpartId = qcCutpartIdInput(r.cutpart_id ?? r.id);
    const quantity = cleanInt(r.quantity);
    if (!cutpartId || !Number.isInteger(quantity) || quantity <= 0) {
      throw new HttpError(400, 'invalid_request',
        `bundles[${i}]: cutpart_id and a positive integer ` +
        'quantity are required 裁片ID和每扎件数必填');
    }
    const goodsId = cleanInt(r.goods_id);
    const bundling = cleanInt(r.bundling);
    const sortId = cleanInt(r.sort_id);
    if (goodsId === undefined || bundling === undefined ||
        sortId === undefined) {
      throw new HttpError(400, 'invalid_request',
        `bundles[${i}]: goods_id / bundling / sort_id must be integers`);
    }
    if (byId.has(cutpartId)) duplicates++;
    byId.set(cutpartId, {
      cutpart_id: cutpartId,
      goods_id: goodsId,
      goods_no: cleanStr(r.goods_no, 60),
      bundling,
      part_code: cleanStr(r.part_code, 20),
      part_name: cleanStr(r.part_name ?? r.part, 100),
      color: cleanStr(r.color, 60),
      size: cleanStr(r.size ?? r.size_display, 40),
      quantity,
      sort_id: sortId,
      bed_no: cleanStr(r.bed_no, 40),
    });
  }
  const bundles = [...byId.values()];
  // --- production processes (goods_processes + goods_cooperate) ---
  const cleanTime = (v) => {
    if (v === null || v === undefined) return null;
    const t = String(v).trim();
    if (!t || t === '0' || /^0000-00-00/.test(t)) return null;
    return t.slice(0, 40);
  };
  const parseProcesses = (rows, source) => {
    const byKey = new Map();
    let dup = 0;
    for (let i = 0; i < (rows || []).length; i++) {
      const r = rows[i];
      const label = `${source}[${i}]`;
      if (!r || typeof r !== 'object' || Array.isArray(r)) {
        throw new HttpError(400, 'invalid_request',
          `${label} must be an object`);
      }
      rejectForbidden(r, label);
      const sourceId = cleanInt(r.id ?? r.source_id);
      const goodsId = cleanInt(r.goods_id);
      const bundling = cleanInt(r.bundling);
      if (!Number.isInteger(sourceId) || sourceId <= 0 ||
          !Number.isInteger(goodsId) ||
          !Number.isInteger(bundling)) {
        throw new HttpError(400, 'invalid_request',
          `${label}: id, goods_id and bundling (integers) are ` +
          'required 工序ID、goods_id、扎号必填');
      }
      const processSort = cleanInt(r.processes_sort ?? r.process_sort);
      const processesId = cleanInt(r.processes_id);
      const quantity = cleanInt(r.quantity);
      if (processSort === undefined || processesId === undefined ||
          quantity === undefined) {
        throw new HttpError(400, 'invalid_request',
          `${label}: processes_sort / processes_id / quantity ` +
          'must be integers');
      }
      if (byKey.has(sourceId)) dup++;
      byKey.set(sourceId, {
        source,
        source_id: sourceId,
        goods_id: goodsId,
        goods_no: cleanStr(r.goods_no, 60),
        bundling,
        process_code: cleanStr(r.processes_code ?? r.process_code, 20),
        process_name: cleanStr(r.processes ?? r.process_name, 200),
        process_sort: processSort,
        processes_id: processesId,
        quantity,
        start_time: cleanTime(r.starttime ?? r.start_time),
        end_time: cleanTime(r.endtime ?? r.end_time),
      });
    }
    return { rows: [...byKey.values()], duplicates: dup };
  };
  const proc = parseProcesses(processRows, 'processes');
  const coop = parseProcesses(cooperateRows, 'cooperate');
  // --- write (all validation above, so a bad row imports nothing) ---
  const now = Date.now();
  const existingBundles = new Set();
  for (let i = 0; i < bundles.length; i += 200) {
    const chunk = bundles.slice(i, i + 200);
    const res = await env.DB.prepare(
      `SELECT cutpart_id FROM qc_bundles WHERE cutpart_id IN (${
        chunk.map(() => '?').join(',')})`,
    ).bind(...chunk.map((b) => b.cutpart_id)).all();
    for (const r of res.results || []) existingBundles.add(r.cutpart_id);
  }
  const existingProcesses = new Set();
  for (const part of [proc, coop]) {
    for (let i = 0; i < part.rows.length; i += 200) {
      const chunk = part.rows.slice(i, i + 200);
      const res = await env.DB.prepare(
        `SELECT source_id FROM production_processes
          WHERE source = ? AND source_id IN (${
            chunk.map(() => '?').join(',')})`,
      ).bind(part.rows[0].source,
        ...chunk.map((x) => x.source_id)).all();
      for (const r of res.results || []) {
        existingProcesses.add(`${part.rows[0].source}:${r.source_id}`);
      }
    }
  }
  const stmts = bundles.map((b) => env.DB.prepare(
    `INSERT INTO qc_bundles (cutpart_id, goods_id, goods_no, bundling,
       part_code, part_name, color, size, quantity, sort_id, bed_no,
       imported_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(cutpart_id) DO UPDATE SET
       goods_id = excluded.goods_id, goods_no = excluded.goods_no,
       bundling = excluded.bundling, part_code = excluded.part_code,
       part_name = excluded.part_name, color = excluded.color,
       size = excluded.size, quantity = excluded.quantity,
       sort_id = excluded.sort_id, bed_no = excluded.bed_no,
       updated_at = excluded.updated_at`,
  ).bind(b.cutpart_id, b.goods_id, b.goods_no, b.bundling,
    b.part_code, b.part_name, b.color, b.size, b.quantity,
    b.sort_id, b.bed_no, now, now));
  for (const x of [...proc.rows, ...coop.rows]) {
    stmts.push(env.DB.prepare(
      `INSERT INTO production_processes (source, source_id,
         goods_id, goods_no, bundling, process_code, process_name,
         process_sort, processes_id, quantity, start_time, end_time,
         imported_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(source, source_id) DO UPDATE SET
         goods_id = excluded.goods_id, goods_no = excluded.goods_no,
         bundling = excluded.bundling,
         process_code = excluded.process_code,
         process_name = excluded.process_name,
         process_sort = excluded.process_sort,
         processes_id = excluded.processes_id,
         quantity = excluded.quantity,
         start_time = excluded.start_time,
         end_time = excluded.end_time,
         updated_at = excluded.updated_at`,
    ).bind(x.source, x.source_id, x.goods_id, x.goods_no, x.bundling,
      x.process_code, x.process_name, x.process_sort, x.processes_id,
      x.quantity, x.start_time, x.end_time, now, now));
  }
  if (stmts.length) await runBatches(env.DB, stmts);
  // Sample-basis flags (only sources actually sent, only when the
  // caller states it; see qcCompletion for the 500-row fallback).
  const basisUpdates = {};
  const flagOf = (specific) => (typeof body[specific] === 'boolean'
    ? body[specific]
    : (typeof body.sample === 'boolean' ? body.sample : undefined));
  if (bundleRows && flagOf('cutparts_sample') !== undefined) {
    basisUpdates.cutparts_sample = flagOf('cutparts_sample');
  }
  if (processRows && flagOf('processes_sample') !== undefined) {
    basisUpdates.processes_sample = flagOf('processes_sample');
  }
  if (cooperateRows && flagOf('cooperate_sample') !== undefined) {
    basisUpdates.cooperate_sample = flagOf('cooperate_sample');
  }
  if (Object.keys(basisUpdates).length) {
    const basis = { ...await readQcImportBasis(env.DB),
      ...basisUpdates, updated_at: now };
    await env.DB.prepare(
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value,
         updated_at = excluded.updated_at`,
    ).bind(QC_IMPORT_BASIS_KEY, JSON.stringify(basis), now).run();
  }
  const countPart = (part) => {
    const updated = part.rows.filter((x) =>
      existingProcesses.has(`${x.source}:${x.source_id}`)).length;
    return {
      imported: part.rows.length - updated,
      updated,
      duplicates: part.duplicates,
      total: part.rows.length,
    };
  };
  const bundleUpdated = bundles.filter((b) =>
    existingBundles.has(b.cutpart_id)).length;
  const result = {
    ok: true,
    // Top-level imported/updated/duplicates/total keep their old
    // cutpart-bundle meaning for existing callers.
    imported: bundles.length - bundleUpdated,
    updated: bundleUpdated,
    duplicates,
    total: bundles.length,
    bundles: {
      imported: bundles.length - bundleUpdated,
      updated: bundleUpdated,
      duplicates,
      total: bundles.length,
    },
    processes: countPart(proc),
    cooperate: countPart(coop),
    sample: typeof body.sample === 'boolean' ? body.sample : null,
  };
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'qc_import',
    tableName: 'qc_bundles', rowId: null,
    detail: `bundles=${bundles.length} ` +
      `imported=${result.imported} updated=${result.updated} ` +
      `duplicates=${duplicates} ` +
      `processes=${proc.rows.length} ` +
      `(imported=${result.processes.imported} ` +
      `updated=${result.processes.updated}) ` +
      `cooperate=${coop.rows.length} ` +
      `(imported=${result.cooperate.imported} ` +
      `updated=${result.cooperate.updated})` +
      (result.sample === null ? '' : ` sample=${result.sample}`),
  });
  return json(result, 200, req);
}
// GET /api/qc/export?month=YYYY-MM — manage. JSON detail + per-group
// summary for the front end to build Excel/CSV.
async function handleQcExport(req, env, user) {
  requireQc(user, 'manage');
  const url = new URL(req.url);
  const month = /^\d{4}-(0[1-9]|1[0-2])$/.test(url.searchParams.get('month') || '')
    ? url.searchParams.get('month') : attToday().slice(0, 7);
  const res = await env.DB.prepare(
    `SELECT * FROM qc_records WHERE substr(record_date, 1, 7) = ?
      ORDER BY record_date ASC, group_name ASC, created_at ASC, rowid ASC
      LIMIT 20000`,
  ).bind(month).all();
  const records = (res.results || []).map(qcRecordOut);
  const byGroup = new Map();
  const factory = { checked_qty: 0, defect_qty: 0, qualified_qty: 0,
    registered_bundles: 0, recheck_count: 0, record_count: 0 };
  for (const r of records) {
    if (!byGroup.has(r.group_name)) {
      byGroup.set(r.group_name, { checked_qty: 0, defect_qty: 0,
        qualified_qty: 0, registered_bundles: 0, recheck_count: 0,
        record_count: 0 });
    }
    const g = byGroup.get(r.group_name);
    g.record_count++; factory.record_count++;
    if (r.check_type === 'first') {
      g.checked_qty += r.total_qty;
      g.defect_qty += r.defect_qty;
      g.qualified_qty += r.qualified_qty;
      g.registered_bundles++;
      factory.checked_qty += r.total_qty;
      factory.defect_qty += r.defect_qty;
      factory.qualified_qty += r.qualified_qty;
      factory.registered_bundles++;
    } else {
      g.recheck_count++; factory.recheck_count++;
    }
  }
  const withRate = (s) => ({
    ...s,
    pass_rate: s.checked_qty > 0
      ? Math.round((s.qualified_qty / s.checked_qty) * 10000) / 10000
      : null,
  });
  const settings = await readQcSettings(env.DB);
  const idByName = {};
  for (const g of settings.groups) idByName[g.name] = g.id;
  const groupNames = [...settings.groups.map((g) => g.name),
    ...[...byGroup.keys()].filter((n) =>
      !settings.groups.some((g) => g.name === n))];
  return json({
    month,
    generated_at: Date.now(),
    factory: withRate(factory),
    groups: groupNames.map((name) => ({
      group_no: idByName[name] || name,
      group_id: idByName[name] || name,
      group_name: name,
      ...withRate(byGroup.get(name) || { checked_qty: 0, defect_qty: 0,
        qualified_qty: 0, registered_bundles: 0, recheck_count: 0,
        record_count: 0 }),
    })),
    records,
  }, 200, req);
}
// GET /api/qc/settings — groups/QC list for any QC viewer.
async function handleQcGetSettings(req, env, user) {
  requireQcAny(user, ['view', 'register', 'records']);
  const settings = await readQcSettings(env.DB);
  return json({ settings: qcSettingsOut(settings) }, 200, req);
}
// POST /api/qc/settings {groups: [{name, qcs: [...]}]} — manage.
// Also accepts the older {group_names: {id: name} | [name, …]} shape.
async function handleQcPostSettings(req, env, user) {
  requireQc(user, 'manage');
  const body = await readJson(req);
  let input = body.groups ??
    (body.settings && typeof body.settings === 'object'
      ? body.settings.groups : undefined);
  if (input === undefined && body.group_names !== undefined) {
    input = Array.isArray(body.group_names)
      ? body.group_names
      : (body.group_names && typeof body.group_names === 'object'
        ? Object.entries(body.group_names)
          .map(([id, name]) => ({ id, name: String(name) }))
        : null);
  }
  const groups = sanitizeQcGroups(input);
  if (!groups) {
    throw new HttpError(400, 'invalid_request',
      'groups must be 1-50 groups with unique names; each QC may ' +
      'belong to one group only 组别名单不对（组名不能重复，一个QC只能属于一个组）');
  }
  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value,
       updated_at = excluded.updated_at`,
  ).bind(QC_SETTINGS_KEY, JSON.stringify({ groups }), now).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: 'qc_settings_update', tableName: 'settings',
    rowId: QC_SETTINGS_KEY,
    detail: `groups=${groups.map((g) => g.name).join(',')}`,
  });
  return json({
    ok: true, settings: qcSettingsOut({ groups }),
  }, 200, req);
}
// GET /api/qc/tv-summary — factory-overview TV (bare GET or TV
// device token, today only, aggregates only) or a logged-in QC
// viewer. See handleAttTodaySummaryPublic for the TV pattern.
async function handleQcTvSummaryPublic(req, env) {
  await ensureAuxTables(env.DB);
  if (req.headers.get('X-TV-Device') || req.headers.get('X-TV-Token')) {
    await tvDeviceAuth(req, env);
  }
  const res = json({ qc: await qcTvSummary(env.DB) }, 200, req);
  res.headers.set('Cache-Control', 'no-store');
  return res;
}
async function handleQcTvSummary(req, env, user) {
  requireQcAny(user, ['view', 'register', 'records']);
  return json({ qc: await qcTvSummary(env.DB) }, 200, req);
}

// ---------- data import 数据导入 (v48, 2026.12.28.18) ----------
// Settings -> Data Import: IT exports a WHOLE table from the old
// production system (or the Deli clock) and imports the Excel file
// as-is. The hub reads the sheet and sends raw rows; the server
// recognises the table type from the header names, keeps only the
// useful fields (whitelist below — customer names, unit prices,
// hwinfo and worker cards/names are ignored and never stored, not
// rejected: IT must not have to trim columns first), and merges
// incrementally by primary key: a row that is already there
// unchanged counts as skipped, a changed row updates in place, a
// new row inserts. Re-importing the same file therefore changes
// nothing. Result: table type + rows / inserted / updated /
// skipped. One data_imports log row per batch feeds the recent
// list and the noon / evening reminder (import before lunch and
// before finishing; the hub prompts once before each).
//
//   goods            -> production_goods
//   goods_cutparts   -> qc_bundles (same store as QC import)
//   goods_processes  -> production_processes source='processes'
//   goods_cooperate  -> production_processes source='cooperate'
//   goods_size       -> production_goods_sizes
//   goods_check_log  -> production_check_log
//   Deli matrix      -> attendance punches (attImportCore; the hub
//                       parses the matrix into punch rows first)
//
// Rights: the per-person data_import.import switch only
// (requireDataImport, server-enforced). Clerks default off, the
// programmer (IT) / Zhoucaisen default on — see dataImportDefault.

const DATA_IMPORT_TYPES = {
  goods: { label_en: 'Goods (goods)', label_zh: '款式表 goods' },
  goods_cutparts: {
    label_en: 'Cutparts (goods_cutparts)',
    label_zh: '裁片表 goods_cutparts',
  },
  goods_processes: {
    label_en: 'Processes (goods_processes)',
    label_zh: '领取工序表 goods_processes',
  },
  goods_cooperate: {
    label_en: 'Cooperate (goods_cooperate)',
    label_zh: '工序合作表 goods_cooperate',
  },
  goods_size: {
    label_en: 'Sizes (goods_size)', label_zh: '尺码数量表 goods_size',
  },
  goods_check_log: {
    label_en: 'Check Log (goods_check_log)',
    label_zh: '查货表 goods_check_log',
  },
  attendance_matrix: {
    label_en: 'Attendance Matrix (Deli clock)',
    label_zh: '得力考勤矩阵',
  },
};
// Recognise the table from its header names (lowercased). Order
// matters: the more specific signatures first. Returns null when
// nothing matches — the caller then asks IT to check the file
// instead of guessing.
function dataImportDetect(headers) {
  const h = new Set((headers || []).map((x) =>
    String(x || '').trim().toLowerCase()));
  const has = (...keys) => keys.every((k) => h.has(k));
  const any = (...keys) => keys.some((k) => h.has(k));
  if (has('check_quantity') || has('check_qualified') ||
      has('feipiao') || has('check_code')) return 'goods_check_log';
  if (has('processes_id') && has('processes_code')) {
    return 'goods_cooperate';
  }
  if (has('processes_code') && has('processes_sort')) {
    return 'goods_processes';
  }
  if (any('bh0', 'bh1') || (has('xxs') && any('xl2', 'xl3')) ||
      (has('sortid') && has('total') && has('bed_no'))) {
    return 'goods_size';
  }
  if (has('part_code') && has('bundling') &&
      any('part_sort', 'size_display', 'scheduled', 'part')) {
    return 'goods_cutparts';
  }
  if (has('no') && has('name') &&
      any('bundlings', 'normalprocesses', 'instock', 'customer')) {
    return 'goods';
  }
  if (any('emp_no', 'employee_no') && has('date') &&
      any('time', 'in_time', 'out_time')) return 'attendance_matrix';
  return null;
}
function diInt(v) {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'number') {
    return Number.isInteger(v) ? v : Math.round(v);
  }
  const t = String(v).trim();
  if (/^-?\d+$/.test(t)) return Number(t);
  if (/^-?\d+\.0+$/.test(t)) return Math.round(Number(t));
  return null;
}
function diStr(v, max = 200) {
  if (v === null || v === undefined) return '';
  return String(v).trim().slice(0, max);
}
function diTime(v) {
  const t = diStr(v, 40);
  if (!t || t === '0' || /^0000-00-00/.test(t)) return null;
  return t;
}
// Whitelist mappers: raw row -> {key, fields} or null (skipped).
// Anything not listed here (customer, price, hwinfo, worker_card,
// worker_name, creator, remark, ...) is dropped on the floor.
const DI_SIZE_KEYS = ['XXS', 'XS', 'S', 'M', 'L', 'XL', 'XL2', 'XL3',
  'XL4', 'XL5', 'XL6', 'XL7', 'XL8'];
const DATA_IMPORT_MAPPERS = {
  goods: {
    table: 'production_goods', pk: ['goods_id'],
    map(r) {
      const id = diInt(r.id ?? r.goods_id);
      if (!id || id <= 0) return null;
      return { key: String(id), fields: {
        goods_id: id,
        goods_no: diStr(r.no ?? r.goods_no, 60),
        name: diStr(r.name, 200),
        date: diStr(r.date, 40),
        delivery_time: diStr(r.delivery_time, 40),
        status: diStr(r.status, 60),
        category: diStr(r.category, 100),
        color: diStr(r.color, 200),
        size: diStr(r.size, 200),
        processes_count: diInt(r.processes),
        normal_processes: diInt(r.normalProcesses ?? r.normal_processes),
        parts: diInt(r.parts),
        bundlings: diInt(r.bundlings),
        quantity: diInt(r.quantity),
        instock: diStr(r.instock, 40),
      } };
    },
  },
  goods_cutparts: {
    table: 'qc_bundles', pk: ['cutpart_id'],
    map(r) {
      const id = diInt(r.id ?? r.cutpart_id);
      const quantity = diInt(r.quantity);
      if (!id || id <= 0 || !quantity || quantity <= 0) return null;
      return { key: String(id), fields: {
        cutpart_id: id,
        goods_id: diInt(r.goods_id),
        goods_no: diStr(r.goods_no, 60),
        bundling: diInt(r.bundling),
        part_code: diStr(r.part_code, 20),
        part_name: diStr(r.part ?? r.part_name, 200),
        color: diStr(r.color, 60),
        size: diStr(r.size_display ?? r.size, 40),
        quantity,
        sort_id: diInt(r.sort_id),
        bed_no: diStr(r.bed_no, 40),
      } };
    },
  },
  goods_processes: {
    table: 'production_processes', pk: ['source', 'source_id'],
    map(r) { return diProcessRow(r, 'processes'); },
  },
  goods_cooperate: {
    table: 'production_processes', pk: ['source', 'source_id'],
    map(r) { return diProcessRow(r, 'cooperate'); },
  },
  goods_size: {
    table: 'production_goods_sizes', pk: ['size_id'],
    map(r) {
      const id = diInt(r.id ?? r.size_id);
      if (!id || id <= 0) return null;
      const sizes = {};
      for (const k of DI_SIZE_KEYS) {
        const v = diInt(r[k] ?? r[k.toLowerCase()]);
        if (v !== null) sizes[k] = v;
      }
      return { key: String(id), fields: {
        size_id: id,
        goods_id: diInt(r.goods_id),
        date: diStr(r.date, 40),
        color: diStr(r.color, 60),
        bed_no: diStr(r.bed_no, 40),
        sizes: JSON.stringify(sizes),
        total: diInt(r.total),
        sort_id: diInt(r.sortid ?? r.sort_id),
      } };
    },
  },
  goods_check_log: {
    table: 'production_check_log', pk: ['check_id'],
    map(r) {
      const id = diInt(r.id ?? r.check_id);
      if (!id || id <= 0) return null;
      return { key: String(id), fields: {
        check_id: id,
        goods_id: diInt(r.goods_id),
        goods_no: diStr(r.goods_no, 60),
        status: diStr(r.status, 60),
        status_id: diInt(r.status_id),
        cutpart_id: diInt(r.cutpart_id),
        feipiao: diStr(r.feipiao, 60),
        bundling: diInt(r.bundling),
        quantity: diInt(r.quantity),
        check_quantity: diInt(r.check_quantity),
        check_qualified: diInt(r.check_qualified),
        check_code: diStr(r.check_code, 20),
        check_time: diTime(r.check_time),
        qualified: diStr(r.qualified, 20),
      } };
    },
  },
};
function diProcessRow(r, source) {
  const id = diInt(r.id ?? r.source_id);
  const goodsId = diInt(r.goods_id);
  const bundling = diInt(r.bundling);
  if (!id || id <= 0 || goodsId === null || bundling === null) {
    return null;
  }
  return { key: `${source}:${id}`, fields: {
    source,
    source_id: id,
    goods_id: goodsId,
    goods_no: diStr(r.goods_no, 60),
    bundling,
    process_code: diStr(r.processes_code ?? r.process_code, 20),
    process_name: diStr(r.processes ?? r.process_name, 200),
    process_sort: diInt(r.processes_sort ?? r.process_sort),
    processes_id: diInt(r.processes_id),
    quantity: diInt(r.quantity),
    start_time: diTime(r.starttime ?? r.start_time),
    end_time: diTime(r.endtime ?? r.end_time),
  } };
}
function diSameValue(a, b) {
  const norm = (v) => (v === undefined || v === '' ? null : v);
  const x = norm(a);
  const y = norm(b);
  if (x === null || y === null) return x === y;
  return String(x) === String(y);
}
// Incremental merge for one mapped table type. Returns counts.
async function dataImportMerge(db, type, rawRows) {
  const cfg = DATA_IMPORT_MAPPERS[type];
  const byKey = new Map();
  let skipped = 0;
  for (const r of rawRows) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) {
      skipped++;
      continue;
    }
    // Header names arrive as sent; normalise case for the mappers
    // (Excel exports are lowercase already, CSV may vary).
    const lower = {};
    for (const k of Object.keys(r)) lower[k.trim().toLowerCase()] = r[k];
    // goods_size size columns keep their case in DI_SIZE_KEYS.
    for (const k of DI_SIZE_KEYS) {
      if (lower[k.toLowerCase()] !== undefined) lower[k] = lower[k.toLowerCase()];
    }
    if (lower.normalprocesses !== undefined &&
        lower.normalProcesses === undefined) {
      lower.normalProcesses = lower.normalprocesses;
    }
    const mapped = cfg.map(lower);
    if (!mapped) { skipped++; continue; }
    if (byKey.has(mapped.key)) skipped++; // duplicate inside file
    byKey.set(mapped.key, mapped.fields);
  }
  const rows = [...byKey.values()];
  const cols = rows.length ? Object.keys(rows[0]) : [];
  const existing = new Map();
  for (let i = 0; i < rows.length; i += 200) {
    const chunk = rows.slice(i, i + 200);
    let res;
    if (cfg.pk.length === 1) {
      res = await db.prepare(
        `SELECT ${cols.join(', ')} FROM ${cfg.table}
          WHERE ${cfg.pk[0]} IN (${chunk.map(() => '?').join(',')})`,
      ).bind(...chunk.map((f) => f[cfg.pk[0]])).all();
    } else {
      res = await db.prepare(
        `SELECT ${cols.join(', ')} FROM ${cfg.table}
          WHERE source = ? AND source_id IN (${
            chunk.map(() => '?').join(',')})`,
      ).bind(chunk[0].source,
        ...chunk.map((f) => f.source_id)).all();
    }
    for (const r of res.results || []) {
      existing.set(cfg.pk.map((k) => r[k]).join(':'), r);
    }
  }
  const now = Date.now();
  const stmts = [];
  let inserted = 0;
  let updated = 0;
  for (const f of rows) {
    const key = cfg.pk.map((k) => f[k]).join(':');
    const prev = existing.get(key);
    if (prev && cols.every((c) => diSameValue(prev[c], f[c]))) {
      skipped++; // already there, unchanged — incremental dedupe
      continue;
    }
    if (prev) updated++; else inserted++;
    const allCols = [...cols, 'imported_at', 'updated_at'];
    const updates = cols.filter((c) => !cfg.pk.includes(c))
      .map((c) => `${c} = excluded.${c}`).join(', ');
    stmts.push(db.prepare(
      `INSERT INTO ${cfg.table} (${allCols.join(', ')})
       VALUES (${allCols.map(() => '?').join(', ')})
       ON CONFLICT(${cfg.pk.join(', ')}) DO UPDATE SET ${updates},
         updated_at = excluded.updated_at`,
    ).bind(...cols.map((c) => f[c]), now, now));
  }
  if (stmts.length) await runBatches(db, stmts);
  return { inserted, updated, skipped };
}
async function dataImportLog(db, user, type, filename, counts) {
  await db.prepare(
    `INSERT INTO data_imports (id, table_type, filename, rows,
       inserted, updated, skipped, created_by, created_by_name,
       created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(crypto.randomUUID(), type, filename, counts.rows,
    counts.inserted, counts.updated, counts.skipped,
    user.id, user.username, Date.now()).run();
  await logAudit(db, {
    userId: user.id, username: user.username, action: 'data_import',
    tableName: 'data_imports', rowId: null,
    detail: `${type} ${filename} rows=${counts.rows} ` +
      `inserted=${counts.inserted} updated=${counts.updated} ` +
      `skipped=${counts.skipped}`,
  });
}
// POST /api/data-import {filename?, table_type?, headers?, rows,
//   sample?} for the six production tables, or {filename?,
//   table_type:'attendance_matrix', attendance:{client_id,
//   finalize, rows, roster_emp_nos, zero_punch_emp_nos,
//   covered_dates}} for the Deli matrix (hub-parsed punch rows).
// table_type may be omitted: headers (or the first row's keys)
// decide. Batches of up to 10000 rows; the hub chunks big files
// and adds the per-batch results up.
async function handleDataImport(req, env, user) {
  requireDataImport(user);
  const body = await readJson(req);
  await ensureAuxTables(env.DB);
  const filename = diStr(body.filename, 200);
  let type = diStr(body.table_type, 40);
  if (type && !DATA_IMPORT_TYPES[type]) {
    throw new HttpError(400, 'unknown_table_type',
      `unknown table_type "${type}" 表类型不对`);
  }
  if (!type) {
    const headers = Array.isArray(body.headers) && body.headers.length
      ? body.headers
      : (Array.isArray(body.rows) && body.rows[0] &&
          typeof body.rows[0] === 'object'
        ? Object.keys(body.rows[0]) : []);
    type = dataImportDetect(headers);
    if (!type) {
      throw new HttpError(400, 'unknown_table',
        'Could not recognise this table. Import the whole Excel ' +
        'export of goods / goods_cutparts / goods_processes / ' +
        'goods_cooperate / goods_size / goods_check_log, or the ' +
        'Deli attendance matrix. 认不出这张表，请导入整表导出的 ' +
        'Excel（goods、goods_cutparts、goods_processes、' +
        'goods_cooperate、goods_size、goods_check_log）' +
        '或得力考勤矩阵表。');
    }
  }
  let counts;
  let extra = {};
  if (type === 'attendance_matrix') {
    const att = body.attendance && typeof body.attendance === 'object'
      ? body.attendance : body;
    const out = await attImportCore(env, user, {
      client_id: att.client_id,
      filename: filename || att.filename || '',
      finalize: att.finalize === true,
      rows: att.rows,
      roster_emp_nos: att.roster_emp_nos,
      zero_punch_emp_nos: att.zero_punch_emp_nos,
      covered_dates: att.covered_dates,
    });
    const d = out.data;
    counts = {
      rows: Array.isArray(att.rows) ? att.rows.length : 0,
      inserted: Number(d.inserted) || 0,
      updated: 0,
      skipped: (Number(d.duplicates) || 0) +
        (Number(d.unmatched_count) || 0),
    };
    extra = {
      duplicate: d.duplicate === true,
      duplicates: Number(d.duplicates) || 0,
      unmatched_count: Number(d.unmatched_count) || 0,
      dates: d.dates || [],
      roster_check: d.roster_check || null,
    };
  } else {
    const rows = Array.isArray(body.rows) ? body.rows : null;
    if (!rows || !rows.length || rows.length > 10000) {
      throw new HttpError(400, 'invalid_request',
        'rows must be 1-10000 per batch 每批 1-10000 行');
    }
    const merged = await dataImportMerge(env.DB, type, rows);
    counts = { rows: rows.length, ...merged };
    // Sample-basis marking for the TV Completion note, same as the
    // QC import: only when the caller states it.
    if (typeof body.sample === 'boolean') {
      const basisKey = {
        goods_cutparts: 'cutparts_sample',
        goods_processes: 'processes_sample',
        goods_cooperate: 'cooperate_sample',
      }[type];
      if (basisKey) {
        const basis = { ...await readQcImportBasis(env.DB),
          [basisKey]: body.sample, updated_at: Date.now() };
        await env.DB.prepare(
          `INSERT INTO settings (key, value, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value,
             updated_at = excluded.updated_at`,
        ).bind(QC_IMPORT_BASIS_KEY, JSON.stringify(basis),
          Date.now()).run();
      }
    }
  }
  await dataImportLog(env.DB, user, type, filename, counts);
  return json({
    ok: true,
    table_type: type,
    label_en: DATA_IMPORT_TYPES[type].label_en,
    label_zh: DATA_IMPORT_TYPES[type].label_zh,
    filename,
    ...counts,
    ...extra,
  }, 200, req);
}
// GET /api/data-import/status — recent batches + whether today's
// noon / evening import already happened (Africa/Lusaka), so the
// hub reminder prompts once before lunch and once before finishing
// and stays quiet once IT has imported.
async function handleDataImportStatus(req, env, user) {
  requireDataImport(user);
  await ensureAuxTables(env.DB);
  const res = await env.DB.prepare(
    `SELECT table_type, filename, rows, inserted, updated, skipped,
       created_by_name, created_at FROM data_imports
      ORDER BY created_at DESC LIMIT 20`,
  ).all();
  const recent = (res.results || []).map((r) => ({
    table_type: r.table_type,
    label_en: (DATA_IMPORT_TYPES[r.table_type] || {}).label_en ||
      r.table_type,
    label_zh: (DATA_IMPORT_TYPES[r.table_type] || {}).label_zh ||
      r.table_type,
    filename: r.filename || '',
    rows: r.rows, inserted: r.inserted, updated: r.updated,
    skipped: r.skipped, created_by_name: r.created_by_name || '',
    created_at: r.created_at,
  }));
  const lusaka = (ts) => new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Africa/Lusaka', year: 'numeric', month: '2-digit',
    day: '2-digit', hour: '2-digit', minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(new Date(ts)).reduce((o, part) => {
    o[part.type] = part.value;
    return o;
  }, {});
  const nowParts = lusaka(Date.now());
  const today = `${nowParts.year}-${nowParts.month}-${nowParts.day}`;
  let noonImported = false;
  let eveningImported = false;
  let lastImportAt = null;
  for (const r of recent) {
    if (!lastImportAt) lastImportAt = r.created_at;
    const parts = lusaka(r.created_at);
    const day = `${parts.year}-${parts.month}-${parts.day}`;
    if (day !== today) continue;
    const minutes = Number(parts.hour) * 60 + Number(parts.minute);
    if (minutes >= 11 * 60) noonImported = true;
    if (minutes >= 16 * 60) eveningImported = true;
  }
  return json({
    can_import: true,
    timezone: 'Africa/Lusaka',
    today,
    now: `${nowParts.hour}:${nowParts.minute}`,
    reminder: { noon: '11:30', evening: '16:30' },
    noon_imported: noonImported,
    evening_imported: eveningImported,
    last_import_at: lastImportAt,
    recent,
    version: ZPTB_VERSION,
  }, 200, req);
}

// ---------- AI assistant (v20) ----------
// Floating chat on the six work sites. Two jobs only: (1) explain how
// to use the sites, (2) answer read-only data questions from facts
// retrieved server-side (permission-checked) and injected into the
// prompt. The model never writes data and is told never to invent
// numbers. Provider: Cloudflare Workers AI free tier via the [ai]
// binding in wrangler.toml; swapping provider later only touches
// handleAiChat's model call.
const AI_MODEL = '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
const AI_DAILY_LIMIT = 60;
const AI_SITES = ['hub', 'bulk', 'suit', 'warehouse', 'procurement', 'fsa'];

// Reply language follows the latest question. A Chinese question may
// contain English terms (FSA, AI) and an English question may quote a
// Chinese button name, so compare counts instead of mere presence.
function aiReplyLanguage(question) {
  const cjk = (String(question).match(/[\u3400-\u9fff]/g) || []).length;
  const latin = (String(question).match(/[A-Za-z]/g) || []).length;
  return cjk > 0 && cjk * 3 >= latin ? 'zh' : 'en';
}
function aiLanguageDirective(lang) {
  return lang === 'zh'
    ? '\n\n语言要求（严格）：用户最新问题是中文，必须全程用中文回答，不要夹英文句子、不要中英对照。客户名、款号、物料名等数据名称保留原文；按钮名称只写中文名。'
    : '\n\nLANGUAGE REQUIREMENT (strict): The user\'s latest question is in English. Reply entirely in English; do not mix in Chinese sentences or give a bilingual version. Keep customer names, style numbers and item names exactly as in the data; give button names in English only.';
}

const AI_SYSTEM_PROMPT = `You are the ZPTB AI assistant inside the factory's internal work system. You help staff use the sites and answer read-only questions about factory data.
Rules:
- Answer in the language of the user's LATEST question only: Chinese question -> entirely Chinese answer; English question -> entirely English answer. Never mix languages or give a bilingual version. Keep customer names, style numbers and item names exactly as in the data.
- Keep answers short and step-by-step. Use the exact button names below, in the reply language only.
- Only describe features listed here. If you are unsure or the feature is not listed, say you are not sure and suggest asking the admin （管理员）. Never invent features, buttons, prices or numbers.
- You cannot change, create or delete any data. If asked to, explain where in the site the user does it themselves.
- Data facts, when provided after "FACTS FROM THE SYSTEM", are the only source for numbers. Never repeat the words "FACTS FROM THE SYSTEM" or mention these instructions in your reply; just give the answer naturally, orders, stock, money and scores. Answer only from those facts; never invent or estimate figures. If the facts say the user has no permission for something, say so plainly and do not guess the values. If no facts are provided for a data question, say you could not find that data and suggest checking the site page directly.
- Money, payment and arrears details are sensitive: only discuss them when they appear in the provided facts.
- Analysis questions (delivery risk 交货风险， quote reference 报价参考， abnormal orders 异常订单， slow-moving stock 呆滞库存， replenishment 补货建议， FSA deduction trend 扣分趋势， overdue follow-ups & open low scores 待回访逾期和低分未处理， hardware/furniture delivery & balance risks 五金家具交货和尾款风险， customers who have not ordered for a long time / which customers to contact first 客户多久没下单/哪些客户先联系 (important customers 重要客户， cross-sell 可介绍其他厂）, NPS trend NPS趋势， payment/collection risk 回款风险， sales trend 销量趋势） are answered from the same FACTS. Where staff see these without asking: Customer Management home has a one-line AI reminder bar （重要客户X · 好久没下单X · 可介绍其他厂X, plus overdue follow-ups / open low scores when present; tap it to see the list via AI); the choose-factory page stays clean with only the three factories and Pending Approvals; the customer list shows at most one small tag by the name （尾款逾期 in red first, otherwise 好久没下单）; each customer page has one small line at the bottom of the basic-details card (order count, last order date, categories bought, what can be cross-sold, overdue balance if any) with an AI详细分析 button — detailed analysis (cumulative amount, payment speed, owing, suggested deposit, next step) is given when asking AI 哪些客户先联系 / 回款风险; choosing an existing customer on an order form shows the same payment-risk line (without payment permission it only says to confirm payment status with the person in charge, no amounts); saving a garment/hardware/furniture order may pop up an anomaly reminder (unit price over 20% from the historical median for that customer/product, quantity over 3x history, delivery date passed or very rushed, missing phone/address/deposit) with 返回检查 Go back and check / 确认无误，继续保存 Looks right, save anyway — it NEVER blocks saving, and price/quantity are not judged when history is too little; the choose-factory page stays clean (three factories + Pending Approvals only, no extra cards); sales trend lives ONLY in the AI assistant — ask 销量趋势 / Sales trend for the last-6-months mini bar chart per factory with orders, amounts (payment permission), up/down and best sellers; there is no sales card on any page. For sales trend answers, copy the simple text bars from the facts. When the facts say data/sample is small, say plainly it is for reference only and do not invent forecasts or conclusions. Never suggest auto-contacting customers; staff decide who to visit or send promotions to. Suggested deposit percentages are suggestions only. Estimates and suggestions in the facts (restock quantities, quote ranges, fabric estimates) are only references: say they are estimates/suggestions and the human decides. Human-entered data always wins over any AI estimate; never suggest overwriting human data with an estimate.

How the sites work:
WORKBENCH 工作台 (hub): single login entry. Home shows 订单进度 Order Progress in FOUR separate boxes （制衣厂 Garment / 五金厂 Hardware / 家具厂 Furniture / 西装定制 Suit undelivered orders, never mixed; red = overdue or due within 3 days, yellow = due within 7 days; tap an order to open that factory's lookup; only factories the user may view are shown; only uploaded orders appear), 稽核分数排行榜 FSA leaderboard, then eight site cards: 订单下单 Place Order, 客户管理 Customers, 提货 Pickup (opens the pickup scanning screen directly), 仓储系统 Warehouse, 采购 Procurement, FSA稽核 FSA Audit, 考勤 Attendance, 设置 Settings. The office TV order big screen （订单全屏播放 Full Screen on the hub) rotates the same four categories separately — Garment, then Hardware, then Furniture, then Suit — each page titled by factory, 15 seconds a page, auto-refreshing; the FSA TV screen is separate. Tap your name at top right for 修改密码 Change Password / 退出登录 Log out. 设置 Settings groups: 账号与权限 (accounts, per-person permission switches incl. factory view/create/edit, CRM, 查看收款/收款， approvals and AI助手）, 审批 Approvals, 基础资料 Master Data (garment sizes/styles/colours; 下单选项 Order Options grouped Garment/Hardware/Furniture — admins add or remove dropdown options for hardware category/material/colour/surface treatment/unit and furniture category/board/colour/fabric/unit here; staff tap 刷新拉取 Refresh on the Orders page to get new options, then they work offline; 低库存设置 low-stock, FSA 稽核设置）, 学习 Learning (assign courses per person with deadlines), 通知 Notifications, 数据 Data (Data Import 数据导入 for IT — whole-table Excel imports of goods/goods_cutparts/goods_processes/goods_cooperate/goods_size/goods_check_log and the Deli attendance matrix, auto-recognised, useful fields only, customer/price/hwinfo/worker card ignored, incremental with new/updated/skipped result, twice a day before lunch and before finishing with a reminder before each; per-person Data Import switch, clerks default off, programmer IT defaults on, 操作记录 audit log, 登录记录 login records, backup, 一键清空 Clear Data), 版本 Version last. Clear Data choices: all business data, or separately warehouse, procurement, suit, garment bulk orders, hardware orders, furniture orders, customers, surveys/NPS only, FSA deductions, approvals, notifications. Each asks twice and states what is kept: accounts and permissions, garment style library, hardware/furniture product libraries, FSA employee list, master-data options/settings and learning records/certificates are NEVER cleared. After a clear, phones drop the cleared on-device copies and old pending uploads on the next Refresh. Only uploaded data is visible to others. TV CONTROL 电视大屏控制 lives in Workbench 设置 Settings: only 老板 boss / 文员A Clerk A / 管理员 admin can use it （文员B and others cannot). Pair a factory-overview TV by entering the 6-digit pairing code shown on the TV (valid 10 minutes, one-time) and giving it a name; then send 刷新 refresh / 重启 restart / 清缓存 clear cache / 检查更新 check update / 隐藏画面 hide screen / 显示数据 show data commands (they queue while the TV is offline and run on reconnect), choose which modules show (orders, quality, team, attendance, OKR, trend, FSA, NPS, stock, due payments), set the announcement text, red thresholds and the on/off schedule, or unpair the TV. TV data connects directly to ZPTB only (not the old factory server): attendance Present/Late/Leave/Absent, quality Completion 完成率 on the TV only (bundles where every process has an end time OR a QC defect registration exists, either one counts, divided by distinct total bundles goods_id+bundling in the cutpart table; sample imports are marked sample; the workbench QC pages do not show Completion), factory and per-group pass rates, today completed bundles/pieces and defect pieces from QC registration, overdue / due-within-3-days orders, warehouse low stock, FSA and NPS; no data shows --. Production output from the process table waits for the full import — the QC sample is never today's output.
PLACE ORDER 订单下单： tap 订单下单 then choose a factory — 制衣厂 Garment, 五金厂 Hardware or 家具厂 Furniture. 待审批 Pending Approvals sits on this choose-factory page (order edits/deletes, payment deletes and survey score changes waiting for approvers). Suit customisation lives INSIDE the Garment factory section, not on the hub. GARMENT BULK ORDERS 制衣大货下单： New order: choose new or returning customer （老客户 can be searched by name/phone to auto-fill), fill name/company/phone, delivery date, currency （克瓦查 Kwacha/USD/CNY/EUR), deposit. One order can have many style lines; each line: 款号 Style No. (hand-written, copy from old system), 类别 Category (e.g. 校服 School Uniform, 军队制服 Military Uniform), 款式 Style and 颜色 Colour from dropdowns or 自定义 Custom free text, fabric/accessories picked from warehouse stock (shows remaining/reserved/available) or customer-supplied, per-size quantities, process notes, attachments, unit price; totals and balance calculate automatically. 款式库 Style Library: search by style number/name/customer; typing a style number on the order auto-fills style/category/fabric/accessories/default price; 按此款下单 Order This Style starts an order pre-filled from the library. Only 文员A/admin can add or edit library styles. Save, then tap 一键上传服务器 One-Click Upload so others can see it (data is saved on the phone first; yellow upload button means pending). 查订单 Order Lookup: search, open order detail, upload 纸样 patterns, print/export 排产单 production sheet. Payments: open order detail, 收款记录 Payments card shows total/paid/owed; tap 付款 Payment, enter amount and currency (if different from order currency a live exchange rate shows beside the amount and can be edited), date, method, upload a receipt photo, save, then one-click upload. The deposit entered at order time already counts as the first payment — do not record it again. Deleting a payment needs 文员A/boss/admin approval. Editing or deleting an order, and changing order status （待生产 Pending/生产中 Producing/已交货 Delivered) as an ordinary clerk, also need approval from 文员A/boss/admin. Fabric usage is filled in later in Order Lookup; ordering does not deduct stock, outbound does.
HARDWARE & FURNITURE ORDERS 五金/家具下单： inside each factory: 新客户下单 New Customer Order, 老客户下单 Existing Customer Order, 产品库 Product Library, 查订单 Search Orders. New-customer orders save the customer into Customer Management automatically; existing-customer orders search and load the customer's details and history. Product Library: pick a product to auto-fill name/spec/price (still editable); staff with product permission can 新增产品 add products there, or type a line by hand on the order and tick 保存到产品库 Save to Product Library. Each line: hardware 类别 category / 材质 material / 颜色 colour / 表面处理 surface treatment / 单位 unit, furniture 类别 category / 板材木材 board/wood / 颜色 colour / 面料皮料 fabric/leather / 单位 unit — all dropdowns with a 自定义 Custom choice to type your own; furniture also 长宽高 dimensions and 定制要求 custom requirements, plus 是否送货安装 delivery/installation choice. 现货 in-stock and 定制 custom lines can mix on one order. Quantity x unit price, line amounts, total and balance calculate automatically. Delivery date/address/method, currency, 订金 deposit and later 付款 payments work like garment orders (deposit counts as first payment, do not record twice; deleting a payment or editing/deleting an order needs approval). Attachments: 添加附件图片/文件 Add Photos / Files button on the order and per item — drawings and sample photos by camera or album, several at once, max 10MB each, saved on device first. Partial delivery: record delivered and remaining quantities, status 部分交货 Partially Delivered; mark 已交货 Delivered only when everything is delivered, and photograph the customer's signed delivery note onto the order. 报价/订单确认单 quotation/order confirmation can be printed for the customer to confirm before production. Hardware and furniture do NOT show stock quantities — the Warehouse system is for the garment factory. Everything saves on the device first and is sent only on 一键上传服务器 Upload; 刷新拉取 Refresh pulls and merges the latest server data; it works offline, and staff must not clear browser data before uploading or un-uploaded entries are lost.
CUSTOMERS 客户管理： hub card 客户管理 Customers (not inside Place Order). List with search by name/phone/company and filters by business category （制衣/五金/家具/外贸 garment/hardware/furniture/foreign trade), area, type and status. Customer page: basic details on top, orders by category below （全部/制衣/五金/家具/外贸）, unfinished orders first, with progress and satisfaction/NPS. 添加客户 Add Customer records offline prospects before they order: company/shop, contact, phone, WhatsApp, city/area, address, customer type, 感兴趣分类 interested categories (multi-select across the four), visit date and clerk, notes, shop/name-card photos; required: name, phone, area, interested categories. Duplicate warning (same phone/company): use the existing customer first, force-create only if it is truly a different customer. Status: 潜在 potential / 已拜访 visited / 有兴趣 interested / 已报价 quoted / 已下单 ordered, plus 下次跟进 next follow-up date. 宣传导出 Marketing Export: filter by category/area/type/status and export only customers who agreed to receive marketing (do-not-contact excluded); the system does NOT send anything automatically — staff review the list and decide. Foreign trade is a customer category only; there is no foreign-trade ordering module. Customer data also saves on device first, Upload to share, Refresh to pull, works offline.
FOLLOW-UP CALLS & NPS 电话回访与满意度： when an order is fully delivered it enters 待回访 Pending Follow-ups; reminder defaults to 2 days after delivery and the responsible clerk calls. Open the survey from the customer page or the order's 满意度 satisfaction entry. NPS question: how likely is the customer to recommend us to a friend or another business, 0 to 10. 9-10 = promoters 推荐者， 7-8 = passives 中立， 0-6 = detractors 不满意. NPS = promoter percentage minus detractor percentage, range -100 to 100. Example: 10 follow-ups, 6 promoters, 2 passives, 2 detractors => 60% - 20% = NPS 40. 个人 NPS personal NPS is for one customer; 整体 NPS overall NPS is per factory （制衣/五金/家具） across all its follow-ups; always look at the number of follow-ups too, few follow-ups means the score swings a lot. Call script points (give the English sentence when asked how to say it): open "Hello, this is [name] from ZPTB. I'm calling about your order delivered on [date]. Is now a good time?"; confirm receipt "Did you receive everything, and was the quantity correct?"; ask NPS "On a scale of 0 to 10, how likely are you to recommend us to a friend or another business?" — never lead the score or ask for 10; ask the reason "Thank you. May I ask the main reason for that score?" and record the customer's own words; rate 质量 quality / 交期 delivery / 服务 service / 价格 price from 1 to 5 one by one; if there was a problem ask after-sales "I'm sorry about that. How was our after-sales handling, and is the problem solved now?"; low score: apologise, never argue, "I'm very sorry we let you down. May I ask our manager to follow up with you?"; close "Is there anything else we can help with, or would you like a new quotation? Thank you for your time and your business. Goodbye." Busy customer: ask only the NPS score and reason, save, arrange a callback. Unreachable: record each attempt; after three failed attempts it does not count in NPS. Submitted surveys lock; changing a score needs approval. Low scores (6 or below) notify boss/admin and need a handling result recorded before they can be closed. Surveys save on device first, Upload to share.
SUIT 西装定制 (inside Place Order → Garment Factory): 开始定制衣服 start: 4 steps — customer info (incl. 交货日期 Delivery Date), measurements (fill what you have, cm), materials picked by warehouse code, order sheet. 查看历史订单 history: view/edit orders, change status （待生产/生产中/已交货）, export/import the Word order sheet for printing. History auto-syncs when online.
WAREHOUSE 仓储系统 (rebuilt 2026.12.28.1, current 2026.12.28.13): normal home has four entries — 货品资料 Goods Catalog (create/edit fabric/accessory items, photo, low-stock threshold, booklet codes; fabric specs include composition, GSM, width, weave/fabric type, yarn count, density, warp/weft, shrinkage, lot requirement, supplier and remark, accessory specs include size/spec, material, unit, packaging, supplier and remark; the Chinese/English name fields auto-translate each other after a short pause, human-typed text is never overwritten), 仓库货物查询 Goods Lookup (one summary row per fabric/accessory, tap to see every in-stock roll with unique code/metres/lot; issued rolls are not shown), 出入库记录 Stock Movements, and 设置 Settings has five menu entries only — 个人码打印 Personal Cards, 临时领料授权 Temporary Issue Grants, 低库存提醒 Low Stock, 异常/审批 Exceptions & Approvals, 历史记录 History (booklet codes print from Goods Catalog, single or Print All with photo box; label reprint is only inside the PDA app under Printer Settings). Stock-in/issue/count/lookup-scanning/today-records/printer tasks are only inside the PDA app; Pickup is NOT on the warehouse home — it starts from the Workbench Pickup card (or the PDA), camera/manual scan, sign/photo. PDA 巴枪 home first row is Stock In 入库 / Issue 领料 / Return 退料 three side by side (Return is its own entry), then Pickup 提货 / Count / Check 盘点查货, then Goods Lookup 仓库货物查询 and Today's Records 今日记录 side by side, Printer Settings as a flat bar, and the version strip. Inside a function only that function shows — no other task buttons. Every PDA function is step-by-step, one step at a time: scan the personal card first, then choose/scan the next code, and quantity/confirm forms appear only after the right scan. One PDA only: scan the personal card once for one batch/task and keep scanning items without rescanning; leaving the function page, switching function, or finishing one batch and returning home clears the person and following clerk, so scan the card again next time. A new function first shows only Scan Personal Card, never the previous person permission error. Stock In / Issue / Return build one batch list: scan/fill each item and tap Add to Batch; the bottom fixed bar always shows Continue Scanning plus Confirm Stock In / Confirm Issue / Confirm Return. Tap the total confirm for the whole-batch summary (back to add more, remove an item), then Confirm Complete writes stock/pending upload. Fabric inbound: scan the catalog booklet code, enter this roll metres and lot number (or no lot), add to batch; after total Confirm Complete, labels print one by one, stick each and tap Done — reprinting never stocks twice. Every roll has a unique code. Issue: scan the cutting/factory head personal card, fill in the following clerk (required), scan the order code on the production sheet, the screen shows planned fabric/accessories, scan each whole roll (no metres to type), add each roll/accessory to the batch, then bottom Confirm Issue and Confirm Complete; the clerk follows and checks. Lot-mix, substitution and over-planned accessory issues warn and need acknowledgement/reason; customer-supplied material is not scanned. Return: scan the original roll code, enter remaining metres, add to batch, then bottom Confirm Return and Confirm Complete; no remnant is also a batch item. Return-too-much messages show issued / returned / maximum returnable / entered numbers; no-order return does not use the order limit. Finished bags: responsible clerk stocks each bag with per-size quantities, label shows order/customer/bag no/total only; pickup sheet has a pickup code, scan it then scan every bag on that sheet, customer signs on the sheet (signer name / photo / paper-signed); all bags picked marks the order delivered and starts the follow-up survey. Count locks the counted items (and finished bags once a finished-bag count starts) until the count is done; differences need approval. Temporary issue grants (person, optional order, expiry) are given by Clerk A/boss/admin in Warehouse Settings, not on the PDA home. Personal cards are printed in Warehouse Settings > Personal Cards; each person has a Permissions button there (Stock In, Issue, Return Fabric/Accessory, Pickup, Count, Domestic Check, Goods Lookup, Label Reprint, Approvals, Temporary Grants), only card managers can change them, saving applies immediately after the PDA refreshes with no new card; only the code hash is stored, a lost card is rotated to a new code. Old warehouse pages must not be used to change quantities any more.
PROCUREMENT 采购： create purchase orders (items, quantities, photos, sea/air freight, shipping date, ETA, container no.), choose who can see each PO when syncing, one-click upload. Synced POs appear automatically in the warehouse check page. Export to Excel offline if needed.
FSA 稽核： home has 扣分 Deduct, 扣分记录 Records, 扣分排名 Ranking. Deduct in 3 steps: (1) employee number (name and remaining points appear automatically), seat number, date/time; (2) choose the violated clause (points show automatically); (3) evidence photos (camera or album, several at once) plus remark, then submit and check the confirmation screen. Full score is 100 per month, reset monthly; deductions affect bonus. Records: filter by month, search number/name/seat, 通报播放 plays the notice full-screen on the TV (English, photo on the right). Appeals: one appeal to management; manage permission can uphold or cancel (cancel refunds points). FSA settings (employee list, seat numbers, clause points, bonus tiers) live in Workbench 设置 Settings -> 基础资料 -> FSA 稽核设置， not inside the FSA site. Seat self-check is a paper form collected by the auditor morning and afternoon; workers sign with employee number.
ATTENDANCE 考勤 (inside the Workbench, not a separate site): exception-only — only 迟到 late, 请假 leave, 旷工 absent and 早退 early departure are registered; normal attendance is never confirmed person by person and overtime is not recorded. Top shows today's 在岗 present / 迟到 late / 请假 on leave / 旷工 absent from clerk-confirmed results. Big buttons: 考勤登记 Register (search name or employee number, pick type; leave needs type, start/end dates and reason, half-day am/pm when enabled, leave may be entered in advance; late needs arrival time or minutes; early needs leaving time or minutes; save on phone first, then 一键上传 Upload), 考勤记录 Records (view by date or month; past days are read-only for clerks). Clerks see only Register and Records. Management （老板 boss / 文员A Clerk A / 管理员 admin) also sees 导入考勤机 Import Clock (Excel .xlsx or CSV exported from the time clock, including the Deli matrix sheet 考勤记录表 with employee rows and day columns; the system calculates late/early/absent/incomplete punches from attendance settings — default hours 8:00 AM start, tea break 10:00-10:10 AM, lunch 12:00-2:00 PM, 5:00 PM finish, Sunday rest, Zambia 2027 holidays preset; break punches never count as late/early, tea/lunch return late is a hint only and never auto-deducted, incomplete punches wait for clerk confirmation instead of counting as early/absent, and zero-punch old employees not on the in-service roster are never counted absent — the import result reports zero-punch counts for management to check the roster; tick full-day for early/absent/incomplete; re-importing the same file never double-counts; the Deli 1375CS has no published push API yet, so import is the way in for now), 月统计导出 Monthly Export (per-employee late count/minutes, leave days, absent days, early count/minutes as Excel) and 考勤设置 Settings (work start/end, tea break and lunch start/end, late/early grace minutes, rest days multi-select, holidays with names add/edit/delete plus Zambia 2027 preset restore, half-day on/off, leave types, reserved clock API key, and the attendance audit trail; times use AM/PM and the attendance pages are English-first with Chinese underneath). Double confirmation: the clock value is a reference and the clerk-confirmed value is final; both are kept, and a difference needs a written reason. Clerks register/confirm today only; once submitted, changes and deletes go through Clerk A or the boss. Past-day edits, import, settings, audit and month export are management-only. Attendance permissions are five per-person switches in 设置 Settings -> 账号管理： 查看考勤 view, 考勤登记 register, 查看往日 view past days, 导入考勤机 import, 管理考勤 manage (clerks default first three on, last two off; boss/Clerk A/admin all on). Employees are the FSA employee list.
QC 质检登记 (inside the Workbench, not a separate site): scan the fly-ticket QR code (zptb|cutpart ID|style ID|style no.|bundle no.|part code) or search by cutpart ID / style ID / style no. / bundle no. / part code, choose the group （一组-八组 by default; picking a QC can fill its group in), and enter only the defect quantity — the bundle quantity comes from the imported cutpart table, qualified = quantity - defect, and the server marks first check vs recheck automatically (no defect reason is recorded). The QC home shows today and this-month factory and per-group pass rates (first checks only) and unregistered bundles; Records lists registrations. Importing the cutpart table, QC settings (group names, QC group membership), monthly export and correcting/deleting records are management （老板 boss / 文员A Clerk A / 管理员 admin) work. Clerks default to view/register/records on, import/manage off. sort_id in the import file is not the group. The factory overview TV quality module shows today's real pass rate.
General: every site is bilingual Chinese+English. Data is saved on the phone first; tap 一键上传服务器 One-Click Upload so others can see it — this includes customers, hardware/furniture orders and surveys, which work fully offline because Zambia network is slow; there is no real-time upload. 刷新拉取 Refresh only downloads and merges. There is no customer QR-code order tracking. Learning site courses include Hardware Orders, Furniture Orders, Customers and Follow-up Calls & NPS; admins assign them per person in hub Settings → Learning. If a page looks old after an update, delete the home-screen icon, refresh in Safari, and re-add it.`;

function aiOrderTotal(o) {
return (Array.isArray(o.items)? o.items: []).reduce((sum, it) => {
if (!it || typeof it!== 'object') return sum;
let qty = 0;
const sizes = it.sizes && typeof it.sizes === 'object'? it.sizes: {};
for (const k of Object.keys(sizes)) qty += Number(sizes[k]) || 0;
return sum + qty * (Number(it.unit_price) || 0);
}, 0);
}
function aiPaidTotal(o) {
if (Array.isArray(o.payments)) {
return o.payments.reduce((s, p) => s + (p && typeof p === 'object'? Number(p.converted) || 0: 0), 0);
}
return Number(o.deposit) || 0; // legacy: deposit is the first payment
}
async function aiLoadBulkOrders(db) {
const res = await db.prepare('SELECT id, data FROM bulk_orders WHERE deleted = 0').all();
const orders = [];
for (const r of res.results || []) {
const o = parseDataObject(r.data);
if (o) orders.push({ id: r.id, o, summary: bulkOrderSummary(r.data, r.id)});
}
return orders;
}
function aiOrderLine({ summary}) {
const cust = [summary.customer_name, summary.company].filter(Boolean).join(' / ') || '-';
return `${summary.order_no} | customer ${cust} | delivery ${summary.delivery_date || '-'} | status ${summary.status || 'pending'}`;
}

// Deterministic, permission-checked fact retrieval. Returns a compact
// text block, or '' when the question matches no data intent.
// v21 analysis intents (delivery risk / quote reference / abnormal
// orders / stale stock / replenishment / FSA trend) are computed
// here from real rows only; the model just phrases them. Read-only:
// nothing in this section writes business data, and estimates are
// labelled as estimates in the facts so the model repeats that.
function aiItemQty(it) {
  const sizes = it && it.sizes && typeof it.sizes === 'object' ? it.sizes : {};
  let qty = 0;
  for (const k of Object.keys(sizes)) qty += Number(sizes[k]) || 0;
  return qty;
}
function aiOrderQty(o) {
  return (Array.isArray(o.items) ? o.items : []).reduce((s, it) => s + aiItemQty(it), 0);
}
function aiDaysFrom(today, dateStr) {
  const a = Date.parse(today + 'T00:00:00Z');
  const b = Date.parse(String(dateStr || '') + 'T00:00:00Z');
  if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
  return Math.round((b - a) / 86400000);
}
function aiCanSeePay(user) {
  // 查看收款 only (plus admins): bulk.approve alone must not unlock
  // money figures here when pull strips payments for the same user
  // because payment_view is explicitly off.
  return user.role === 'admin' ||
    hasPerm(user.permissions, 'bulk', 'payment_view');
}
// Last movement + recent outbound per warehouse code, from the same
// session replay collectLatestStock uses. A count sheet is not a
// movement; stockin/stockout sessions are.
async function aiWarehouseMovement(db) {
  const res = await db
    .prepare('SELECT data, updated_at FROM warehouse_sessions WHERE deleted = 0')
    .all();
  const rows = [];
  for (const r of res.results || []) {
    const data = parseDataObject(r.data);
    if (data && Array.isArray(data.items)) {
      rows.push({ data, at: sessionEventTime(data, r.updated_at), updated_at: r.updated_at });
    }
  }
  rows.sort((a, b) => a.at - b.at || a.updated_at - b.updated_at);
  const now = Date.now();
  const byCode = new Map();
  for (const { data, at } of rows) {
    const src = data.source || '';
    for (const item of data.items) {
      if (!item || typeof item !== 'object') continue;
      const code = normalizeWarehouseCode(item.code);
      if (!code) continue;
      const qty = item.value === '' || item.value == null ? NaN : Number(item.value);
      let m = byCode.get(code);
      if (!m) {
        m = { code, name: '', unit: '', lastSeenAt: 0, lastMoveAt: 0, out30: 0, out90: 0, gsm: '', width: '' };
        byCode.set(code, m);
      }
      if (typeof item.name === 'string' && item.name) m.name = item.name;
      if (typeof item.unit === 'string' && item.unit) m.unit = item.unit;
      if (item.gsm) m.gsm = item.gsm;
      if (item.width) m.width = item.width;
      if (at > m.lastSeenAt) m.lastSeenAt = at;
      if ((src === 'stockin' || src === 'stockout') && at > m.lastMoveAt) m.lastMoveAt = at;
      if (src === 'stockout' && Number.isFinite(qty)) {
        if (now - at <= 30 * 86400000) m.out30 += qty;
        if (now - at <= 90 * 86400000) m.out90 += qty;
      }
    }
  }
  return byCode;
}

async function aiDataContext(db, user, question) {
  const q = String(question || '').toLowerCase();
  const has = (...words) => words.some((w) => q.includes(w));
  const isHowTo = has('怎么', '如何', '怎样', 'how do', 'how to', 'how can');
  const wantArrears = has('欠款', '还欠', '欠多少', '未付清', 'arrears', 'owe', 'owed', 'unpaid', 'outstanding balance');
  const wantRisk = has('交货风险', 'delivery risk');
  const wantDue = (wantRisk || has('逾期', '快到期', '到期', 'overdue', 'due soon', 'due this', 'due in')) && !has('待回访逾期', '回访逾期', '跟进逾期', 'overdue follow', 'follow-up overdue', 'followup overdue');
  const wantOrders = has('未交货', '没交货', 'undelivered', '哪些订单', '订单列表', 'which orders', 'open orders', 'pending orders');
  const wantQuote = has('报价参考', '报价', 'quote reference', 'price reference', '单价参考', '历史单价');
  const wantAnomaly = has('异常订单', '异常', 'abnormal order', 'unusual order');
  const wantStale = has('呆滞', '放了很久', '没动过', 'slow-moving', 'slow moving', 'dead stock', 'stale stock');
  const wantReplenish = has('补货', '快用完', 'replenish', 'restock', 'running out');
  const wantStock = wantStale || wantReplenish ||
    has('库存', '还剩多少', '低库存', 'stock', 'inventory', 'low stock');
  const wantFsaTrend = has('扣分趋势', '哪类问题', '哪个组', 'deduction trend', 'fsa trend');
  const wantFsa = wantFsaTrend ||
    has('扣分排名', '扣分最多', '排名', 'ranking', 'deduction', 'lowest score', 'highest score');
  const wantAttendance = has('考勤', '在岗', '迟到', '请假', '旷工', '早退',
    'attendance', 'present today', 'who is late', 'on leave', 'absent today');
  const wantQc = has('质检', '合格率', '不合格', '初检', '复检', '未登记扎',
    'qc pass', 'pass rate', 'defect', 'quality check');
  const wantHardware = has('五金', 'hardware');
  const wantFurniture = has('家具', 'furniture');
  const wantFollowupRisk = has('待回访逾期', '回访逾期', '还没回访', '没打回访', '低分未处理', '低分还没', '低分待处理', 'overdue follow', 'follow-up overdue', 'followup overdue', 'open low score', 'unhandled low');
  const wantFactoryRisk = (wantHardware || wantFurniture) && has('风险', '尾款', 'risk', 'balance');
  const wantDormant = has('多久没下单', '没下单', '好久没', '长期没', '沉睡', '跟进日期已过', '跟进逾期', '哪些客户先联系', '先联系哪些', '客户价值', '重要客户', '可介绍', '交叉介绍', 'dormant', 'not ordered', 'no order for', 'which customers first', 'contact first', 'cross-sell', 'cross sell', 'important customers');
  const wantNpsTrend = has('nps趋势', 'nps trend');
  const wantPaymentRisk = has('回款风险', '回款慢', '欠款风险', 'payment risk', 'collection risk', 'slow payment');
  const wantSales = has('销量趋势', '销售趋势', '卖得最好', '最好卖', 'sales trend', 'best selling', 'best-selling', 'top products');
  const wantAnalysis = wantFollowupRisk || wantFactoryRisk || wantDormant ||
    wantNpsTrend || wantPaymentRisk || wantSales;
  const wantCustomers = has('客户名单', '多少客户', '几个客户', '潜在客户', 'customer list', 'how many customers', 'prospects');
  const wantNpsData = has('nps是多少', 'nps多少', '现在的nps', '目前nps', '整体nps', 'current nps', 'nps now', '待回访有', '多少待回访', 'pending follow');
  const wantFactoryData = (wantHardware || wantFurniture) && !wantFactoryRisk &&
    has('订单', '未交货', '欠款', '到期', '逾期', '多少', '几个', '列表', 'order', 'undelivered', 'overdue', 'due', 'how many', 'list');
  const anyIntent = wantArrears || wantDue || wantOrders || wantQuote ||
    wantAnomaly || wantStock || wantFsa || wantAttendance || wantQc || wantFactoryData || wantCustomers || wantNpsData || wantAnalysis;
  if (!anyIntent) return '';
  if (isHowTo && !wantRisk && !wantQuote && !wantAnomaly && !wantStale &&
      !wantReplenish && !wantFsaTrend && !wantArrears && !wantDue && !wantAnalysis &&
      !wantOrders && !wantStock && !wantFsa && !wantAttendance && !wantQc && !wantCustomers && !wantNpsData &&
      !(wantFactoryData && has('多少', '几个', '列表', 'how many', 'list', 'undelivered', '未交货'))) return '';
  const parts = [];
  const today = new Date().toISOString().slice(0, 10);

  if (wantArrears || wantDue || wantOrders || wantQuote || wantAnomaly) {
    if (!hasPerm(user.permissions, 'bulk', 'view') && user.role !== 'admin') {
      parts.push('The user has NO permission to view bulk orders. Do not give any order or money figures.');
    } else {
      const orders = await aiLoadBulkOrders(db);
      const undelivered = orders.filter(({ o }) => o.status !== 'delivered');
      if (wantOrders || wantDue) {
        const sorted = undelivered.slice().sort((a, b) =>
          String(a.summary.delivery_date || '9999').localeCompare(String(b.summary.delivery_date || '9999')));
        let list = sorted;
        let label = `Undelivered bulk orders: ${undelivered.length} in total (today ${today}).`;
        if (wantRisk) {
          const overdue = sorted.filter(({ summary }) => {
            const d = aiDaysFrom(today, summary.delivery_date);
            return d !== null && d < 0;
          });
          const in3 = sorted.filter(({ summary }) => {
            const d = aiDaysFrom(today, summary.delivery_date);
            return d !== null && d >= 0 && d <= 3;
          });
          const in7 = sorted.filter(({ summary }) => {
            const d = aiDaysFrom(today, summary.delivery_date);
            return d !== null && d > 3 && d <= 7;
          });
          const noDate = sorted.filter(({ summary }) => !summary.delivery_date);
          const fmt = (arr) => arr.slice(0, 20).map(({ summary }) => {
            const d = aiDaysFrom(today, summary.delivery_date);
            return aiOrderLine({ summary }) + (d === null ? '' :
              d < 0 ? ` | OVERDUE by ${-d} day(s)` : ` | due in ${d} day(s)`);
          }).join('\n');
          parts.push(
            `Delivery risk analysis (today ${today}, undelivered ${undelivered.length}): ` +
            `overdue ${overdue.length}, due within 3 days ${in3.length}, due in 4-7 days ${in7.length}, ` +
            `no delivery date ${noDate.length}.` +
            (overdue.length ? '\nOVERDUE (most urgent first):\n' + fmt(overdue) : '') +
            (in3.length ? '\nDUE WITHIN 3 DAYS:\n' + fmt(in3) : '') +
            (in7.length ? '\nDUE IN 4-7 DAYS:\n' + fmt(in7) : '') +
            (!overdue.length && !in3.length && !in7.length
              ? '\nNothing overdue or due within 7 days.' : ''));
        } else if (wantDue) {
          const limit = new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
          list = sorted.filter(({ summary }) => summary.delivery_date && summary.delivery_date <= limit);
          label = `Undelivered bulk orders overdue or due within 7 days (today ${today}): ${list.length}.`;
          parts.push(label + (list.length
            ? '\n' + list.slice(0, 30).map(aiOrderLine).join('\n') +
              (list.length > 30 ? `\n...and ${list.length - 30} more not listed.` : '')
            : ' None.'));
        } else {
          parts.push(label + (list.length
            ? '\n' + list.slice(0, 30).map(aiOrderLine).join('\n') +
              (list.length > 30 ? `\n...and ${list.length - 30} more not listed.` : '')
            : ' None.'));
        }
      }
      if (wantQuote) {
        if (!aiCanSeePay(user)) {
          parts.push('The user has NO permission to view prices/payments （查看收款）. Do not give any price figures; tell them to ask someone with payment permission.');
        } else {
          // Historical unit prices grouped by category and by style no,
          // per currency. If the question names a category/style/style-no
          // present in the data, narrow to it; otherwise summarise all.
          const groups = new Map();
          for (const { o } of orders) {
            const cur = o.currency || 'K';
            for (const it of Array.isArray(o.items) ? o.items : []) {
              const price = Number(it && it.unit_price) || 0;
              if (!(price > 0)) continue;
              const keys = [];
              if (it.category) keys.push('category:' + String(it.category).trim());
              if (it.style_no) keys.push('style_no:' + String(it.style_no).trim());
              if (it.style) keys.push('style:' + String(it.style).trim());
              for (const k of keys) {
                const gk = k + '|' + cur;
                let g = groups.get(gk);
                if (!g) { g = { key: k, cur, prices: [], qty: 0 }; groups.set(gk, g); }
                g.prices.push(price);
                g.qty += aiItemQty(it);
              }
            }
          }
          const all = [...groups.values()].filter((g) => g.prices.length);
          const named = all.filter((g) => {
            const name = g.key.split(':').slice(1).join(':').toLowerCase();
            return name.length >= 2 && q.includes(name);
          });
          const picked = (named.length ? named : all)
            .sort((a, b) => b.prices.length - a.prices.length).slice(0, 20);
          const line = (g) => {
            const ps = g.prices.slice().sort((a, b) => a - b);
            const avg = ps.reduce((s, x) => s + x, 0) / ps.length;
            return `${g.key} | ${g.prices.length} order line(s), ${g.qty} pcs | unit price min ${ps[0]} / avg ${Math.round(avg * 100) / 100} / max ${ps[ps.length - 1]} ${g.cur}`;
          };
          parts.push('Quote reference from historical bulk order unit prices (reference only, ' +
            'the human decides the final quote):' +
            (picked.length ? '\n' + picked.map(line).join('\n')
              : '\nNo historical unit prices found.'));
        }
      }
      if (wantAnomaly) {
        const canPay = aiCanSeePay(user);
        const qtys = orders.map(({ o }) => aiOrderQty(o)).filter((n) => n > 0)
          .sort((a, b) => a - b);
        const median = qtys.length ? qtys[Math.floor(qtys.length / 2)] : 0;
        const bigThreshold = Math.max(2000, median * 5);
        const flagged = [];
        for (const entry of orders) {
          const { o, summary } = entry;
          const reasons = [];
          const d = aiDaysFrom(today, summary.delivery_date);
          if (o.status !== 'delivered' && d !== null && d < 0) {
            reasons.push(`overdue by ${-d} day(s), not delivered`);
          }
          if (o.status !== 'delivered' && !summary.delivery_date) {
            reasons.push('no delivery date filled');
          }
          const qty = aiOrderQty(o);
          if (qty >= bigThreshold && qty > 0) {
            reasons.push(`very large quantity ${qty} pcs (typical order ~${median} pcs)`);
          }
          if (canPay) {
            const total = aiOrderTotal(o);
            const paid = aiPaidTotal(o);
            if (total > 0 && o.status !== 'delivered' && paid / total < 0.1) {
              reasons.push(`low deposit/paid ratio ${Math.round((paid / total) * 100)}% ` +
                `(paid ${Math.round(paid * 100) / 100} of ${Math.round(total * 100) / 100} ${summary.currency || 'K'})`);
            }
          }
          if (reasons.length) flagged.push({ summary, reasons });
        }
        parts.push(`Abnormal-order check (today ${today}): ${flagged.length} order(s) flagged ` +
          `by fixed rules (overdue undelivered / no delivery date / qty >= ${bigThreshold} pcs` +
          (canPay ? ' / paid under 10% of total' : '; money rules skipped, no payment permission') + ').' +
          (flagged.length
            ? '\n' + flagged.slice(0, 20).map(({ summary, reasons }) =>
                aiOrderLine({ summary }) + ' | ' + reasons.join('; ')).join('\n') +
              (flagged.length > 20 ? `\n...and ${flagged.length - 20} more not listed.` : '')
            : ' None flagged.'));
      }
      if (wantArrears) {
        if (!aiCanSeePay(user)) {
          parts.push('The user has NO permission to view payments/arrears （查看收款）. Do not give any money figures; tell them to ask someone with payment permission.');
        } else {
          const owing = [];
          for (const { o, summary } of orders) {
            const owed = Math.round((aiOrderTotal(o) - aiPaidTotal(o)) * 100) / 100;
            if (owed > 0.005) owing.push({ summary, owed });
          }
          owing.sort((a, b) => b.owed - a.owed);
          parts.push(`Orders with money still owed: ${owing.length}.` + (owing.length
            ? '\n' + owing.slice(0, 30).map(({ summary, owed }) =>
                `${aiOrderLine({ summary })} | still owed ${owed} ${summary.currency || 'K'}`).join('\n') +
              (owing.length > 30 ? `\n...and ${owing.length - 30} more not listed.` : '')
            : ' None.'));
        }
      }
    }
  }

  if (wantStock) {
    try {
      parts.push(await aiWarehouseV2Facts(db, user, q, wantStale, wantReplenish));
    } catch {
      parts.push('Warehouse stock could not be loaded; suggest checking the Warehouse page directly. Do not invent figures.');
    }
  }

  if (wantAttendance) {
    if (!hasPerm(user.permissions, 'attendance', 'view') && user.role !== 'admin') {
      parts.push('The user has NO permission to view attendance. Do not give any attendance figures or names.');
    } else {
      try {
        const sum = await attTodaySummary(db, attToday());
        if (!sum.has_data) {
          parts.push(`Attendance today (${sum.date}): no attendance has been ` +
            'registered or imported yet today, so there are no present / ' +
            'late / leave / absent figures. Do not invent them or assume ' +
            'everyone is present.');
        } else {
          parts.push(`Attendance today (${sum.date}, clerk-confirmed): present ${sum.present}, ` +
            `late ${sum.late}, on leave ${sum.leave}, absent ${sum.absent}. ` +
            'Exception-only system: normal attendance is not confirmed person by person.');
        }
      } catch {
        parts.push('Attendance figures could not be loaded; suggest checking the Attendance page directly. Do not invent figures.');
      }
    }
  }

  if (wantQc) {
    if (!hasPerm(user.permissions, 'qc', 'view') && user.role !== 'admin') {
      parts.push('The user has NO permission to view QC data. Do not give any QC figures.');
    } else {
      try {
        const qc = await qcTvSummary(db, attToday());
        const pct = (v) => (v === null || v === undefined
          ? 'no first registrations yet' : `${Math.round(v * 1000) / 10}%`);
        parts.push(`QC today (${qc.date}, first checks only): factory pass rate ${pct(qc.factory_pass_rate)}, ` +
          `checked ${qc.checked_qty}, defect ${qc.defect_qty}, registered bundles ${qc.registered_bundles}, ` +
          `unregistered bundles ${qc.unregistered_bundles}. Per group: ` +
          qc.groups.map((g) => `${g.group_name} ${pct(g.pass_rate)} (${g.registered} bundles)`).join(', ') + '.');
      } catch {
        parts.push('QC figures could not be loaded; suggest checking the QC page directly. Do not invent figures.');
      }
    }
  }

  if (wantFsa) {
    if (!hasPerm(user.permissions, 'fsa', 'view') && user.role !== 'admin') {
      parts.push('The user has NO permission to view FSA data. Do not give any scores or names.');
    } else {
      const month = today.slice(0, 7);
      const emps = await db.prepare('SELECT * FROM fsa_employees WHERE active = 1').all();
      const sums = await db.prepare(
        `SELECT emp_no, COALESCE(SUM(points),0) AS deducted, COUNT(*) AS n
         FROM fsa_deductions WHERE substr(date,1,7) = ? AND status = 'active' GROUP BY emp_no`,
      ).bind(month).all();
      const byNo = {};
      for (const r of sums.results || []) byNo[r.emp_no] = { deducted: Number(r.deducted) || 0, count: Number(r.n) || 0 };
      const rows = (emps.results || []).map((e) => {
        const s = byNo[e.emp_no] || { deducted: 0, count: 0 };
        return { emp_no: e.emp_no, name: e.name, team: e.team || '', ...s, score: FSA_FULL_SCORE - s.deducted };
      }).sort((a, b) => b.score - a.score || String(a.emp_no).localeCompare(String(b.emp_no)));
      const line = (r) => `${r.emp_no} ${r.name}${r.team ? ' (' + r.team + ')' : ''} | score ${r.score}/100 | deducted ${r.deducted} pts in ${r.count} deduction(s)`;
      const deductedRows = rows.filter((r) => r.count > 0);
      if (!wantFsaTrend) {
        parts.push(`FSA ranking for ${month}: ${rows.length} active employees, ${deductedRows.length} with deductions this month.` +
          (rows.length ? '\nTop scores:\n' + rows.slice(0, 5).map(line).join('\n') : '') +
          (deductedRows.length
            ? '\nLowest scores (most deducted):\n' + rows.slice(-10).reverse().filter((r) => r.count > 0).map(line).join('\n')
            : '\nNobody has been deducted this month; everyone is on 100.'));
      } else {
        const prevDate = new Date(Date.UTC(
          Number(month.slice(0, 4)), Number(month.slice(5, 7)) - 2, 1));
        const prevMonth = prevDate.toISOString().slice(0, 7);
        const byRule = await db.prepare(
          `SELECT rule_zh, rule_en, COUNT(*) AS n, COALESCE(SUM(points),0) AS pts
           FROM fsa_deductions WHERE substr(date,1,7) = ? AND status = 'active'
           GROUP BY rule_zh, rule_en ORDER BY pts DESC`,
        ).bind(month).all();
        const byTeam = await db.prepare(
          `SELECT team, COUNT(*) AS n, COALESCE(SUM(points),0) AS pts
           FROM fsa_deductions WHERE substr(date,1,7) = ? AND status = 'active'
           GROUP BY team ORDER BY pts DESC`,
        ).bind(month).all();
        const totals = await db.prepare(
          `SELECT substr(date,1,7) AS m, COUNT(*) AS n, COALESCE(SUM(points),0) AS pts
           FROM fsa_deductions WHERE substr(date,1,7) IN (?, ?) AND status = 'active'
           GROUP BY m`,
        ).bind(month, prevMonth).all();
        const totByMonth = {};
        for (const r of totals.results || []) totByMonth[r.m] = r;
        // Repeatedly low: deducted in both this and last month.
        const prevSums = await db.prepare(
          `SELECT emp_no, COALESCE(SUM(points),0) AS deducted
           FROM fsa_deductions WHERE substr(date,1,7) = ? AND status = 'active' GROUP BY emp_no`,
        ).bind(prevMonth).all();
        const prevByNo = {};
        for (const r of prevSums.results || []) prevByNo[r.emp_no] = Number(r.deducted) || 0;
        const repeatLow = rows
          .filter((r) => r.deducted >= 10 && (prevByNo[r.emp_no] || 0) >= 10)
          .sort((a, b) => (b.deducted + (prevByNo[b.emp_no] || 0)) -
            (a.deducted + (prevByNo[a.emp_no] || 0)));
        const cur = totByMonth[month] || { n: 0, pts: 0 };
        const prev = totByMonth[prevMonth] || { n: 0, pts: 0 };
        parts.push(
          `FSA deduction trend: this month ${month} ${cur.n} deduction(s), ${cur.pts} pts; ` +
          `last month ${prevMonth} ${prev.n} deduction(s), ${prev.pts} pts.` +
          ((byRule.results || []).length
            ? '\nBy clause this month (most points first):\n' + byRule.results.slice(0, 10)
                .map((r) => `${r.rule_zh || r.rule_en} | ${r.n} time(s) | ${r.pts} pts`).join('\n')
            : '\nNo deductions this month.') +
          ((byTeam.results || []).length
            ? '\nBy team this month:\n' + byTeam.results.slice(0, 10)
                .map((r) => `${r.team || '(no team)'} | ${r.n} deduction(s) | ${r.pts} pts`).join('\n')
            : '') +
          (repeatLow.length
            ? '\nDeducted 10+ pts in BOTH months (watch list):\n' + repeatLow.slice(0, 10)
                .map((r) => `${r.emp_no} ${r.name}${r.team ? ' (' + r.team + ')' : ''} | this month -${r.deducted}, last month -${prevByNo[r.emp_no]}`).join('\n')
            : '\nNobody was deducted 10+ pts in both months.'));
      }
    }
  }

  // Hardware / furniture orders, customers and NPS facts (read-only,
  // permission-checked; tables are lazy-created so tolerate absence).
  if (wantFactoryData || wantCustomers || wantNpsData) {
    const admin = user.role === 'admin';
    const facPerm = (f) => admin || hasPerm(user.permissions, 'factory', f + '_view');
    const canPay = admin || hasPerm(user.permissions, 'factory', 'payment_view') || aiCanSeePay(user);
    try {
      if (wantFactoryData) {
        const facs = [];
        if (wantHardware) facs.push('hardware');
        if (wantFurniture) facs.push('furniture');
        for (const f of facs) {
          if (!facPerm(f)) {
            parts.push(`The user has NO permission to view ${f} factory orders. Do not give any ${f} order or money figures.`);
            continue;
          }
          const res = await db.prepare(
            'SELECT data FROM factory_orders WHERE deleted = 0 AND factory = ?').bind(f).all();
          const rows = (res.results || []).map((r) => parseDataObject(r.data)).filter(Boolean);
          const open = rows.filter((o) => o.status !== 'delivered' && o.status !== 'cancelled')
            .sort((a, b) => String(a.delivery_date || '9999').localeCompare(String(b.delivery_date || '9999')));
          const lines = open.slice(0, 15).map((o) => {
            const total = (Array.isArray(o.items) ? o.items : [])
              .reduce((sum, it) => sum + (Number(it.qty) || 0) * (Number(it.unit_price) || 0), 0);
            const paid = (Array.isArray(o.payments) ? o.payments : [])
              .reduce((sum, x) => sum + (Number(x.converted != null ? x.converted : x.amount) || 0), 0);
            return `${o.order_no || o.id} | customer ${o.customer_name || o.company || '-'} | delivery ${o.delivery_date || '-'} | status ${o.status || 'pending'}` +
              (canPay ? ` | total ${o.currency || 'ZMW'} ${Math.round(total)} | balance ${Math.round(total - paid)}` : '');
          });
          parts.push(`${f} factory undelivered orders: ${open.length} of ${rows.length} total (today ${today}).` +
            (lines.length ? '\n' + lines.join('\n') : '\nNone open.') +
            (canPay ? '' : '\nMoney figures are hidden: the user has no payment-view permission.'));
        }
      }
      if (wantCustomers || wantNpsData) {
        if (!admin && !hasPerm(user.permissions, 'crm', 'view')) {
          parts.push('The user has NO permission to view customers/NPS. Do not give customer or NPS figures.');
        } else {
          if (wantCustomers) {
            const res = await db.prepare('SELECT data FROM crm_customers WHERE deleted = 0').all();
            const custs = (res.results || []).map((r) => parseDataObject(r.data)).filter(Boolean);
            const byStatus = {};
            for (const c of custs) byStatus[c.status || 'potential'] = (byStatus[c.status || 'potential'] || 0) + 1;
            parts.push(`Customers in Customer Management: ${custs.length} total. By status: ` +
              Object.keys(byStatus).map((k) => `${k} ${byStatus[k]}`).join(', ') + '.');
          }
          if (wantNpsData) {
            const res = await db.prepare('SELECT data FROM crm_surveys WHERE deleted = 0').all();
            const svs = (res.results || []).map((r) => parseDataObject(r.data)).filter(Boolean);
            const scored = svs.filter((v) => v && v.nps != null && v.contact_result !== 'unreachable');
            const byFac = {};
            for (const v of scored) {
              const f = v.factory || 'garment';
              byFac[f] = byFac[f] || { n: 0, prom: 0, detr: 0 };
              byFac[f].n++;
              if (Number(v.nps) >= 9) byFac[f].prom++;
              else if (Number(v.nps) <= 6) byFac[f].detr++;
            }
            const facLines = Object.keys(byFac).map((f) => {
              const x = byFac[f];
              const nps = x.n ? Math.round((x.prom - x.detr) / x.n * 100) : null;
              return `${f}: NPS ${nps} from ${x.n} follow-up(s) (${x.prom} promoters, ${x.detr} detractors)`;
            });
            const pending = svs.filter((v) => v && v.nps == null && v.contact_result !== 'unreachable').length;
            const lowOpen = scored.filter((v) => Number(v.nps) <= 6 && v.low_status === 'open').length;
            parts.push('Overall NPS by factory (promoter % - detractor %):\n' +
              (facLines.length ? facLines.join('\n') : 'No scored follow-ups yet.') +
              `\nPending follow-up surveys recorded: ${pending}. Low scores (<=6) still open: ${lowOpen}.`);
          }
        }
      }
    } catch (e) {
      parts.push('Customer/factory data could not be loaded; suggest checking the Customers or Orders page directly. Do not invent figures.');
    }
  }
  // ---- AI analysis pack: overdue follow-ups / low scores, hardware &
  // furniture delivery+balance risk, dormant & priority customers,
  // NPS trend, payment risk, factory-order anomalies, sales trend.
  // Server-computed from uploaded rows only; read-only; amounts only
  // with payment permission; small samples are labelled, never padded.
  if (wantAnalysis || wantAnomaly) {
    const adminA = user.role === 'admin';
    const crmView = adminA || hasPerm(user.permissions, 'crm', 'view');
    const crmSurvey = adminA || hasPerm(user.permissions, 'crm', 'survey');
    const facView = (f) => adminA || hasPerm(user.permissions, 'factory', f + '_view');
    const bulkView = adminA || hasPerm(user.permissions, 'bulk', 'view');
    const suitView = adminA || hasPerm(user.permissions, 'suit', 'view');
    const canPayA = adminA || hasPerm(user.permissions, 'factory', 'payment_view') ||
      hasPerm(user.permissions, 'crm', 'amount_view') || aiCanSeePay(user);
    const loadRows = async (table, where = '') => {
      try {
        const res = await db.prepare(`SELECT id, data FROM ${table} WHERE deleted = 0 ${where}`).all();
        return (res.results || []).map((r) => {
          const o = parseDataObject(r.data);
          if (o && !o.id) o.id = r.id;
          return o;
        }).filter(Boolean);
      } catch { return []; }
    };
    const dayMs = 86400000;
    const todayMs = Date.parse(today + 'T00:00:00Z');
    const dateOnly = (v) => {
      const ms = parseDateMs(v);
      return ms == null ? '' : new Date(ms).toISOString().slice(0, 10);
    };
    const daysBetween = (from, toMs) => {
      const ms = parseDateMs(from);
      return ms == null ? null : Math.floor((toMs - Date.parse(dateOnly(from) + 'T00:00:00Z')) / dayMs);
    };
    const median = (arr) => {
      const a = arr.filter((n) => Number.isFinite(n)).sort((x, y) => x - y);
      if (!a.length) return null;
      const m = Math.floor(a.length / 2);
      return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
    };
    const itemQtyOf = (it) => {
      if (it && it.sizes && typeof it.sizes === 'object') {
        return Object.keys(it.sizes).reduce((sum, k) => sum + (Number(it.sizes[k]) || 0), 0);
      }
      return Number(it && (it.qty != null ? it.qty : it.quantity)) || 0;
    };
    const orderTotalOf = (o) => {
      const items = Array.isArray(o.items) ? o.items : [];
      const t = items.reduce((sum, it) => sum + itemQtyOf(it) * (Number(it.unit_price) || 0), 0);
      return t || Number(o.total) || Number(o.amount) || Number(o.price) || 0;
    };
    const orderPaidOf = (o) => {
      const pays = Array.isArray(o.payments) ? o.payments : [];
      if (pays.length) return pays.reduce((sum, x) => sum + (Number(x.converted != null ? x.converted : x.amount) || 0), 0);
      return Number(o.deposit) || 0;
    };
    const custNameOf = (o, custById) => {
      const c = o.customer_id ? custById.get(o.customer_id) : null;
      return o.customer_name || o.company || (c && (c.name || c.company)) || '-';
    };
    const clerkOf = (o) => o.responsible_clerk || o.owner_name || o.owner ||
      o.created_by_name || o.created_by || o.assigned_to || '-';
    const noneNote = 'None found. Say plainly there is none right now; do not invent any.';
    try {
      const [customers, surveys, factoryOrders, bulkOrders, suitOrders] = await Promise.all([
        loadRows('crm_customers'), loadRows('crm_surveys'),
        loadRows('factory_orders'), loadRows('bulk_orders'), loadRows('suit_orders'),
      ]);
      const custById = new Map(customers.map((c) => [c.id, c]));
      const contacted = new Set(surveys
        .filter((v) => v.contact_result === 'contacted')
        .map((v) => `${v.order_source}:${v.order_id}`));
      const allOrders = [
        ...bulkOrders.map((o) => ({ o, factory: 'garment', source: 'bulk' })),
        ...factoryOrders.map((o) => ({ o, factory: o.factory || 'hardware', source: 'factory' })),
      ];
      const visibleOrder = (factory) => factory === 'garment' ? bulkView : facView(factory);

      if (wantFollowupRisk) {
        if (!crmView && !crmSurvey) {
          parts.push('The user has NO permission to view customers/follow-ups. Do not give follow-up or low-score names or figures.');
        } else {
          const overdue = [];
          for (const { o, factory, source } of allOrders) {
            if (o.status !== 'delivered' || o.status === 'cancelled') continue;
            if (contacted.has(`${source}:${o.id}`) || contacted.has(`${factory}:${o.id}`)) continue;
            const dueRaw = o.survey_due_date ||
              (parseDateMs(o.delivered_at || o.delivery_date) != null
                ? new Date(parseDateMs(o.delivered_at || o.delivery_date) + 2 * dayMs).toISOString().slice(0, 10)
                : '');
            if (!dueRaw) continue;
            const od = daysBetween(dueRaw, todayMs);
            if (od != null && od >= 1) {
              overdue.push({ o, factory, due: dateOnly(dueRaw), od });
            }
          }
          overdue.sort((a, b) => b.od - a.od);
          const lowOpen = surveys
            .filter((v) => v.contact_result === 'contacted' && Number(v.nps) <= 6 &&
              v.low_status !== 'closed' && !String(v.low_handling || '').trim())
            .sort((a, b) => Number(a.nps) - Number(b.nps));
          parts.push(
            `Overdue follow-ups (delivered, due date = delivery + 2 days, still not called; today ${today}): ${overdue.length}.` +
            (overdue.length ? '\n' + overdue.slice(0, 20).map(({ o, factory, due, od }) =>
              `${factory} | ${o.order_no || o.id} | customer ${custNameOf(o, custById)} | due ${due} | OVERDUE ${od} day(s) | responsible clerk ${clerkOf(o)}`).join('\n') +
              (overdue.length > 20 ? `\n...and ${overdue.length - 20} more not listed.` : '')
              : ' ' + noneNote) +
            `\nOpen low scores (NPS <= 6, no handling result recorded, not closed): ${lowOpen.length}.` +
            (lowOpen.length ? '\n' + lowOpen.slice(0, 20).map((v) => {
              const c = v.customer_id ? custById.get(v.customer_id) : null;
              return `${v.factory || '-'} | customer ${(c && (c.name || c.company)) || v.customer_name || '-'} | order ${v.order_no || v.order_id || '-'} | NPS ${v.nps} | ${dateOnly(v.created_at || v.updated_at) || '-'} | clerk ${clerkOf(v)}${v.reason ? ' | reason: ' + v.reason : ''}`;
            }).join('\n') : ' ' + noneNote));
        }
      }

      if (wantFactoryRisk) {
        for (const f of ['hardware', 'furniture']) {
          if ((f === 'hardware' && !wantHardware && wantFurniture) ||
              (f === 'furniture' && !wantFurniture && wantHardware)) continue;
          if (!facView(f)) {
            parts.push(`The user has NO permission to view ${f} factory orders. Do not give any ${f} risk or money figures.`);
            continue;
          }
          const rows = factoryOrders.filter((o) => (o.factory || 'hardware') === f && o.status !== 'cancelled');
          const undelivered = rows.filter((o) => o.status !== 'delivered');
          const risk = undelivered.map((o) => ({ o, d: aiDaysFrom(today, dateOnly(o.delivery_date)) }))
            .filter((x) => x.d !== null && x.d <= 3)
            .sort((a, b) => a.d - b.d);
          const balOverdue = rows.filter((o) => o.status === 'delivered')
            .map((o) => {
              const balance = Math.round((orderTotalOf(o) - orderPaidOf(o)) * 100) / 100;
              const base = o.delivered_at || o.delivery_date;
              const od = daysBetween(base, todayMs);
              return { o, balance, od };
            })
            .filter((x) => x.balance > 0.005 && x.od != null && x.od >= 1)
            .sort((a, b) => b.od - a.od);
          const line = (o, extra) => `${o.order_no || o.id} | customer ${custNameOf(o, custById)} | delivery ${dateOnly(o.delivery_date) || '-'} | status ${o.status || 'pending'} | clerk ${clerkOf(o)}${extra || ''}`;
          parts.push(
            `${f} delivery & balance risk (today ${today}): undelivered overdue or due within 3 days: ${risk.length}; delivered with balance still owing past delivery: ${balOverdue.length}.` +
            (risk.length ? '\nDELIVERY RISK:\n' + risk.slice(0, 15).map(({ o, d }) =>
              line(o, d < 0 ? ` | OVERDUE by ${-d} day(s)` : ` | due in ${d} day(s)`)).join('\n') : '\nNo delivery risk orders. ' + noneNote) +
            (balOverdue.length ? '\nBALANCE OVERDUE:\n' + balOverdue.slice(0, 15).map(({ o, balance, od }) =>
              line(o, ` | balance overdue ${od} day(s)` + (canPayA ? ` | still owing ${o.currency || 'ZMW'} ${balance}` : ''))).join('\n')
              : '\nNo delivered orders with overdue balance. ' + noneNote) +
            (canPayA ? '' : '\nMoney amounts are hidden: the user has no payment-view permission. Do not give amounts.'));
        }
      }

      // Per-customer order history (permission-filtered) shared by the
      // dormant/priority and payment-risk sections.
      const custHistory = () => {
        const map = new Map();
        for (const c of customers) {
          map.set(c.id, { c, orders: [], total: 0, lastMs: 0, factories: new Set(),
            owing: 0, overdueBal: [], payDays: [] });
        }
        for (const { o, factory } of allOrders) {
          if (o.status === 'cancelled' || !visibleOrder(factory)) continue;
          let h = o.customer_id ? map.get(o.customer_id) : null;
          if (!h && o.crm_customer_id) h = map.get(o.crm_customer_id);
          if (!h) continue;
          const total = orderTotalOf(o);
          const balance = Math.round((total - orderPaidOf(o)) * 100) / 100;
          const createdMs = parseDateMs(o.created_at || o.order_date || o.date) || 0;
          h.orders.push(o); h.total += total; h.factories.add(factory);
          if (createdMs > h.lastMs) h.lastMs = createdMs;
          if (balance > 0.005) {
            h.owing += balance;
            if (o.status === 'delivered') {
              const od = daysBetween(o.delivered_at || o.delivery_date, todayMs);
              if (od != null && od >= 1) h.overdueBal.push({ o, factory, balance, od });
            }
          } else if (total > 0 && Array.isArray(o.payments) && o.payments.length && createdMs) {
            const lastPayMs = Math.max(...o.payments.map((x) =>
              parseDateMs(x.date || x.created_at) || 0));
            if (lastPayMs >= createdMs) h.payDays.push(Math.round((lastPayMs - createdMs) / dayMs));
          }
        }
        return [...map.values()];
      };

      if (wantDormant) {
        if (!crmView) {
          parts.push('The user has NO permission to view customers. Do not give customer names or figures.');
        } else {
          const hist = custHistory();
          const buyers = hist.filter((h) => h.orders.length);
          const totals = buyers.map((h) => h.total).sort((a, b) => b - a);
          const topCut = totals.length ? totals[Math.max(0, Math.ceil(totals.length * 0.25) - 1)] : Infinity;
          const rows = hist.map((h) => {
            const dormantDays = h.lastMs ? Math.floor((todayMs - Date.parse(dateOnly(h.lastMs) + 'T00:00:00Z')) / dayMs) : null;
            const important = h.orders.length >= 3 ||
              (canPayA && h.orders.length >= 2 && h.total >= topCut && h.total > 0);
            const bought = ['garment', 'hardware', 'furniture'].filter((f) => h.factories.has(f));
            const cross = h.orders.length && bought.length < 3
              ? ['garment', 'hardware', 'furniture'].filter((f) => !h.factories.has(f)) : [];
            const nextFu = h.c.next_followup_date || h.c.next_follow_up || '';
            const fuOd = nextFu ? daysBetween(nextFu, todayMs) : null;
            const prospectOverdue = !h.orders.length && fuOd != null && fuOd >= 1 &&
              (h.c.status || 'potential') !== 'ordered';
            return { h, dormantDays, important, bought, cross, nextFu, fuOd, prospectOverdue,
              dormant: dormantDays != null && dormantDays >= 90 };
          });
          const important = rows.filter((r) => r.important);
          const dormant = rows.filter((r) => r.dormant).sort((a, b) => b.dormantDays - a.dormantDays);
          const crossRows = rows.filter((r) => r.cross.length);
          const prospect = rows.filter((r) => r.prospectOverdue).sort((a, b) => b.fuOd - a.fuOd);
          const priority = rows
            .filter((r) => r.dormant || r.prospectOverdue || (r.important && r.cross.length))
            .map((r) => ({ r, score: (r.important ? 4 : 0) + (r.dormant ? 3 : 0) +
              (r.prospectOverdue ? 3 : 0) + (r.cross.length ? 1 : 0) }))
            .sort((a, b) => b.score - a.score || (b.r.dormantDays || 0) - (a.r.dormantDays || 0))
            .slice(0, 15);
          const fmtRow = (r) => {
            const c = r.h.c;
            const reasons = [];
            if (r.important) reasons.push('important customer');
            if (r.dormant) reasons.push(`no order for ${r.dormantDays} day(s), last order ${dateOnly(r.h.lastMs)}`);
            if (r.cross.length) reasons.push(`bought ${r.bought.join('/') || 'none'}, can introduce ${r.cross.join('/')}`);
            if (r.prospectOverdue) reasons.push(`prospect follow-up date ${dateOnly(r.nextFu)} passed ${r.fuOd} day(s) ago`);
            return `${c.name || c.company || '-'}${c.company && c.name ? ' / ' + c.company : ''} | orders ${r.h.orders.length}` +
              (canPayA && r.h.total ? ` | cumulative ${Math.round(r.h.total)}` : '') +
              ` | ${reasons.join('; ')} | clerk ${c.assigned_to || c.owner_name || c.owner || '-'}`;
          };
          parts.push(
            `Customer value / dormant / cross-sell (today ${today}; dormant = ordered before but no new order for 90+ days): ` +
            `important ${important.length}, dormant ${dormant.length}, can-introduce-other-factory ${crossRows.length}, prospect follow-up date passed ${prospect.length}. ` +
            'Staff decide who to visit or send promotions to; never auto-contact customers.' +
            (priority.length ? '\nCONTACT FIRST (priority order, with reasons):\n' +
              priority.map(({ r }) => fmtRow(r)).join('\n') : '\n' + noneNote) +
            (canPayA ? '' : '\nCumulative amounts are hidden: no payment-view permission. Do not give amounts.'));
        }
      }

      if (wantPaymentRisk) {
        if (!crmView) {
          parts.push('The user has NO permission to view customers. Do not give customer or money figures.');
        } else if (!canPayA) {
          parts.push('The user has NO payment-view permission. Do not give any amounts, owing figures or customer money details; only tell them to confirm payment status with the person in charge （请与负责人确认收款）.');
        } else {
          const hist = custHistory().filter((h) => h.owing > 0.005 || h.overdueBal.length);
          const rows = hist.map((h) => {
            const maxOd = h.overdueBal.length ? Math.max(...h.overdueBal.map((x) => x.od)) : 0;
            const avgPay = h.payDays.length
              ? Math.round(h.payDays.reduce((a, b) => a + b, 0) / h.payDays.length) : null;
            const risk = (h.overdueBal.length && maxOd >= 30) ? 'high'
              : (h.overdueBal.length || (avgPay != null && avgPay > 30)) ? 'medium' : 'low';
            const deposit = risk === 'high' ? 50 : risk === 'medium' ? 30 : 20;
            return { h, maxOd, avgPay, risk, deposit };
          }).sort((a, b) => b.maxOd - a.maxOd || b.h.owing - a.h.owing);
          parts.push(
            `Payment/collection risk (today ${today}): ${rows.length} customer(s) with money still owing. ` +
            'Suggested deposit percentages are suggestions only; the human decides.' +
            (rows.length ? '\n' + rows.slice(0, 15).map(({ h, maxOd, avgPay, risk, deposit }) =>
              `${h.c.name || h.c.company || '-'} | owing ${Math.round(h.owing * 100) / 100} | overdue balance orders ${h.overdueBal.length}` +
              (maxOd ? `, longest ${maxOd} day(s)` : '') +
              ` | average payment days ${avgPay == null ? 'no fully-paid history' : avgPay} | risk ${risk} | suggested deposit ${deposit}% (suggestion only)`).join('\n')
              : '\n' + noneNote));
        }
      }

      if (wantNpsTrend) {
        if (!crmView && !crmSurvey) {
          parts.push('The user has NO permission to view customers/NPS. Do not give NPS figures.');
        } else {
          const scored = surveys.filter((v) => v.contact_result === 'contacted' &&
            typeof v.nps === 'number' && Number.isFinite(v.nps));
          const curFrom = todayMs - 30 * dayMs;
          const prevFrom = todayMs - 60 * dayMs;
          const bucket = (list) => {
            const cur = list.filter((v) => (parseDateMs(v.created_at || v.updated_at) || 0) >= curFrom);
            const prev = list.filter((v) => {
              const ms = parseDateMs(v.created_at || v.updated_at) || 0;
              return ms >= prevFrom && ms < curFrom;
            });
            const npsOf = (a) => a.length
              ? Math.round((a.filter((v) => v.nps >= 9).length -
                  a.filter((v) => v.nps <= 6).length) / a.length * 100) : null;
            return { curN: cur.length, prevN: prev.length, cur: npsOf(cur), prev: npsOf(prev) };
          };
          const fmt = (label, b) => {
            const small = b.curN < 5 || b.prevN < 5;
            const delta = (b.cur != null && b.prev != null)
              ? ` | change ${b.cur - b.prev >= 0 ? '+' : ''}${b.cur - b.prev}` : ' | no previous-period comparison';
            return `${label}: last 30 days NPS ${b.cur == null ? 'no data' : b.cur} from ${b.curN} follow-up(s); ` +
              `previous 30 days NPS ${b.prev == null ? 'no data' : b.prev} from ${b.prevN}${delta}` +
              (small ? ' | SMALL SAMPLE: say the count is small and this is for reference only, do not draw firm conclusions' : '');
          };
          const lines = [];
          for (const f of ['garment', 'hardware', 'furniture', 'foreign_trade']) {
            lines.push(fmt(f, bucket(scored.filter((v) => (v.factory || 'garment') === f))));
          }
          const owners = [...new Set(scored.map((v) => v.owner_name || v.owner || '').filter(Boolean))];
          for (const name of owners.slice(0, 10)) {
            lines.push(fmt('clerk ' + name, bucket(scored.filter((v) => (v.owner_name || v.owner) === name))));
          }
          parts.push('NPS trend (last 30 days vs previous 30 days; personal = by responsible clerk, plus each category):\n' +
            (scored.length ? lines.join('\n') : 'No scored follow-ups yet. ' + noneNote));
        }
      }

      if (wantAnomaly) {
        const flagged = [];
        for (const f of ['hardware', 'furniture']) {
          if (!facView(f)) continue;
          const rows = factoryOrders.filter((o) => (o.factory || 'hardware') === f && o.status !== 'cancelled');
          const priceHist = new Map(); const qtyHist = new Map();
          const keyOf = (o, it) => it.product_id || String(it.name || '').trim().toLowerCase();
          for (const o of rows) {
            for (const it of (Array.isArray(o.items) ? o.items : [])) {
              const k = keyOf(o, it); if (!k) continue;
              if (Number(it.unit_price) > 0) {
                if (!priceHist.has(k)) priceHist.set(k, []);
                priceHist.get(k).push({ id: o.id, price: Number(it.unit_price) });
              }
              if (itemQtyOf(it) > 0) {
                if (!qtyHist.has(k)) qtyHist.set(k, []);
                qtyHist.get(k).push({ id: o.id, qty: itemQtyOf(it) });
              }
            }
          }
          for (const o of rows) {
            const reasons = [];
            const d = aiDaysFrom(today, dateOnly(o.delivery_date));
            if (o.status !== 'delivered' && d !== null && d < 0) reasons.push(`delivery date passed ${-d} day(s), not delivered`);
            if (!o.phone && !o.customer_phone && !o.whatsapp) reasons.push('no phone filled');
            if (!o.delivery_address) reasons.push('no delivery address filled');
            if (orderTotalOf(o) > 0 && orderPaidOf(o) <= 0) reasons.push('no deposit/payment recorded');
            for (const it of (Array.isArray(o.items) ? o.items : [])) {
              const k = keyOf(o, it); if (!k) continue;
              const prices = (priceHist.get(k) || []).filter((x) => x.id !== o.id).map((x) => x.price);
              const medP = prices.length >= 3 ? median(prices) : null;
              if (medP && Number(it.unit_price) > 0 &&
                  Math.abs(Number(it.unit_price) - medP) / medP > 0.2) {
                reasons.push(`"${it.name || k}" unit price ${it.unit_price} vs historical median ${Math.round(medP * 100) / 100} (over 20% ${Number(it.unit_price) > medP ? 'higher' : 'lower'})`);
              }
              const qtys = (qtyHist.get(k) || []).filter((x) => x.id !== o.id).map((x) => x.qty);
              const medQ = qtys.length >= 3 ? median(qtys) : null;
              if (medQ && itemQtyOf(it) > medQ * 3) {
                reasons.push(`"${it.name || k}" quantity ${itemQtyOf(it)} is over 3x historical median ${medQ}`);
              }
            }
            if (reasons.length) flagged.push({ o, f, reasons });
          }
        }
        parts.push(`Hardware/furniture abnormal-order check (price over 20% from historical median / qty over 3x median, only when at least 3 historical samples; delivery passed; missing phone/address/deposit): ${flagged.length} flagged.` +
          (flagged.length ? '\n' + flagged.slice(0, 15).map(({ o, f, reasons }) =>
            `${f} | ${o.order_no || o.id} | customer ${custNameOf(o, custById)} | ${reasons.join('; ')}`).join('\n')
            : ' ' + noneNote));
      }

      if (wantSales) {
        const months = [];
        const base = new Date(todayMs);
        for (let i = 5; i >= 0; i--) {
          const d = new Date(Date.UTC(base.getUTCFullYear(), base.getUTCMonth() - i, 1));
          months.push(d.toISOString().slice(0, 7));
        }
        const cats = [
          { key: 'garment', label: 'Garment 制衣', ok: bulkView, rows: bulkOrders },
          { key: 'hardware', label: 'Hardware 五金', ok: facView('hardware'),
            rows: factoryOrders.filter((o) => (o.factory || 'hardware') === 'hardware') },
          { key: 'furniture', label: 'Furniture 家具', ok: facView('furniture'),
            rows: factoryOrders.filter((o) => o.factory === 'furniture') },
          { key: 'suit', label: 'Suit 西装', ok: suitView, rows: suitOrders },
        ];
        const sections = [];
        for (const cat of cats) {
          if (!cat.ok) {
            sections.push(`${cat.label}: NO permission to view. Do not give figures.`);
            continue;
          }
          const rows = cat.rows.filter((o) => o.status !== 'cancelled');
          const per = months.map((m) => ({ m, orders: 0, qty: 0, amount: 0 }));
          const best = new Map();
          for (const o of rows) {
            const mk = dateOnly(o.created_at || o.order_date || o.date).slice(0, 7);
            const idx = months.indexOf(mk);
            const items = Array.isArray(o.items) ? o.items : [];
            const qty = items.length ? items.reduce((sum, it) => sum + itemQtyOf(it), 0)
              : (Number(o.quantity || o.qty || o.pieces) || 1);
            if (idx >= 0) {
              per[idx].orders++; per[idx].qty += qty; per[idx].amount += orderTotalOf(o);
              for (const it of items) {
                const name = String(it.category || it.style || it.name || it.style_no || '').trim();
                if (!name) continue;
                const b = best.get(name) || { name, qty: 0, orders: 0 };
                b.qty += itemQtyOf(it); b.orders++;
                best.set(name, b);
              }
              if (!items.length && cat.key === 'suit') {
                const name = String(o.garments || o.items_text || 'Suit').trim();
                const b = best.get(name) || { name, qty: 0, orders: 0 };
                b.qty += qty; b.orders++;
                best.set(name, b);
              }
            }
          }
          const monthsWithData = per.filter((x) => x.orders > 0).length;
          const maxOrders = Math.max(1, ...per.map((x) => x.orders));
          const bar = (n) => '█'.repeat(Math.max(0, Math.round(n / maxOrders * 10))) || '·';
          const last = per[per.length - 1], prev = per[per.length - 2];
          const last3 = per.slice(3).reduce((s2, x) => s2 + x.orders, 0);
          const prev3 = per.slice(0, 3).reduce((s2, x) => s2 + x.orders, 0);
          const top = [...best.values()].sort((a, b) => b.qty - a.qty || b.orders - a.orders).slice(0, 3);
          sections.push(
            `${cat.label} sales, last 6 months (orders / qty${canPayA ? ' / amount' : ''}):\n` +
            per.map((x) => `${x.m} ${bar(x.orders)} ${x.orders} order(s), qty ${x.qty}` +
              (canPayA ? `, amount ${Math.round(x.amount)}` : '')).join('\n') +
            `\nThis month vs last month orders: ${last.orders} vs ${prev.orders} (${last.orders - prev.orders >= 0 ? '+' : ''}${last.orders - prev.orders}); last 3 months vs previous 3: ${last3} vs ${prev3} (${last3 - prev3 >= 0 ? '+' : ''}${last3 - prev3}).` +
            (top.length ? `\nBest sellers (last 6 months, by quantity): ` +
              top.map((b, i) => `${i + 1}. ${b.name} qty ${b.qty} in ${b.orders} order line(s)`).join('; ') + '.'
              : '\nNo best-seller data in the last 6 months.') +
            (monthsWithData < 3
              ? `\nSMALL DATA: only ${monthsWithData} month(s) with orders. Say data is still little and the trend is for reference only; do not invent forecasts.`
              : ''));
        }
        parts.push('Sales trend by factory (uploaded orders only; copy the text bars into the answer):\n' +
          sections.join('\n\n') +
          (canPayA ? '' : '\nAmounts are hidden: no payment-view permission. Only give order counts and quantities.'));
      }
    } catch (e) {
      parts.push('Analysis data could not be loaded; suggest checking the Customers or Orders page directly. Do not invent figures.');
    }
  }
  return parts.join('\n\n');
}

// POST /api/ai/chat {messages:[{role,content}], site} -> {reply}
async function handleAiChat(req, env, user) {
if (user.role!== 'admin' &&!hasPerm(user.permissions, 'ai', 'chat')) {
throw new HttpError(403, 'forbidden', 'missing permission ai.chat (AI助手 AI Assistant)');
}
const body = await readJson(req);
const site = AI_SITES.includes(body.site)? body.site: 'hub';
const raw = Array.isArray(body.messages)? body.messages: null;
if (!raw ||!raw.length || raw.length > 20) {
throw new HttpError(400, 'invalid_request', 'messages must be 1-20 items');
}
const messages = [];
for (const m of raw) {
if (!m || typeof m!== 'object' || !['user', 'assistant'].includes(m.role) ||
typeof m.content!== 'string' ||!m.content.trim() || m.content.length > 2000) {
throw new HttpError(400, 'invalid_request', 'each message needs role user/assistant and content up to 2000 chars');
}
messages.push({ role: m.role, content: m.content});
}
if (messages[messages.length - 1].role!== 'user') {
throw new HttpError(400, 'invalid_request', 'last message must be from the user');
}
if (!env.AI || typeof env.AI.run!== 'function') {
throw new HttpError(503, 'ai_unavailable',
'AI助手暂时不可用，请联系管理员。AI assistant is not available right now, please contact the admin.');
}
// Per-user daily rate limit (protects the free Workers AI quota).
const day = new Date().toISOString().slice(0, 10);
const usage = await env.DB.prepare('SELECT count FROM ai_usage WHERE user_id =? AND day =?')
.bind(user.id, day).first();
if (usage && Number(usage.count) >= AI_DAILY_LIMIT) {
throw new HttpError(429, 'ai_rate_limited',
`今天的 AI 提问次数已用完（每天 ${AI_DAILY_LIMIT} 次），明天再来。Daily AI limit reached (${AI_DAILY_LIMIT}/day), please try tomorrow.`);
}
await env.DB.prepare(
`INSERT INTO ai_usage (user_id, day, count, updated_at) VALUES (?,?, 1,?)
ON CONFLICT(user_id, day) DO UPDATE SET count = count + 1, updated_at = excluded.updated_at`,
).bind(user.id, day, Date.now()).run();

const question = messages[messages.length - 1].content;
let facts = '';
try { facts = await aiDataContext(env.DB, user, question);} catch { facts = '';}
const replyLang = aiReplyLanguage(question);
const system = AI_SYSTEM_PROMPT +
`\nThe user is currently on the "${site}" site. Today is ${day}.` +
(facts? `\n\nFACTS FROM THE SYSTEM (answer data questions only from these):\n${facts}`: '') +
aiLanguageDirective(replyLang);
let reply = '';
try {
const out = await env.AI.run(AI_MODEL, {
messages: [{ role: 'system', content: system},...messages],
max_tokens: 800,
});
reply = typeof out === 'string'? out: (out && typeof out.response === 'string'? out.response: '');
} catch {
throw new HttpError(503, 'ai_unavailable',
'AI助手暂时不可用，请稍后再试。AI assistant is temporarily unavailable, please try again later.');
}
if (!reply.trim()) {
throw new HttpError(503, 'ai_unavailable',
'AI助手暂时不可用，请稍后再试。AI assistant is temporarily unavailable, please try again later.');
}
await logAudit(env.DB, {
userId: user.id, username: user.username, action: 'ai_chat',
tableName: null, rowId: null,
detail: `site=${site} qlen=${question.length} facts=${facts? 'yes': 'no'} lang=${replyLang}`,
});
return json({ reply: reply.trim()}, 200, req);
}


// ---------- v42 goods-name auto-translate (2026.12.28.5) ----------
// POST /api/warehouse-v2/translate-name {text, from:'zh'|'en'}
// -> {translation, source:'dict'|'ai'}. Only for the Goods Catalog
// add/edit form. A local garment dictionary answers common names
// instantly (full coverage only); anything else goes to Workers AI.
// The client never overwrites human-typed text; this endpoint only
// returns a suggestion and writes nothing to business data.
const GOODS_DICT = [
  ['测试', 'Test'], ['钮扣', 'Buttons'], ['纽扣', 'Buttons'], ['扣子', 'Buttons'],
  ['拉链', 'Zipper'], ['布料', 'Fabric'], ['面料', 'Fabric'], ['里布', 'Lining'],
  ['衬布', 'Interlining'], ['衬里', 'Lining'], ['线', 'Thread'], ['缝线', 'Thread'],
  ['松紧带', 'Elastic'], ['橡筋', 'Elastic'], ['魔术贴', 'Velcro'],
  ['粘扣带', 'Velcro'], ['织带', 'Webbing'], ['包边带', 'Binding Tape'],
  ['花边', 'Lace'], ['蕾丝', 'Lace'], ['丝带', 'Ribbon'], ['绳子', 'Cord'],
  ['抽绳', 'Drawstring'], ['扣环', 'Buckle'], ['日字扣', 'Buckle'],
  ['插扣', 'Side Release Buckle'], ['四合扣', 'Snap Buttons'],
  ['暗扣', 'Snap Buttons'], ['子母扣', 'Snap Buttons'], ['铆钉', 'Rivets'],
  ['气眼', 'Eyelets'], ['鸡眼', 'Eyelets'], ['拉链头', 'Zipper Pull'],
  ['拉头', 'Zipper Pull'], ['商标', 'Label'], ['洗水标', 'Care Label'],
  ['尺码标', 'Size Label'], ['吊牌', 'Hang Tag'], ['包装袋', 'Packing Bag'],
  ['塑料袋', 'Plastic Bag'], ['纸箱', 'Carton'], ['海绵', 'Foam'],
  ['垫肩', 'Shoulder Pads'], ['胸衬', 'Chest Canvas'], ['腰衬', 'Waistband Interlining'],
  ['裤钩', 'Trouser Hook'], ['裙钩', 'Skirt Hook'], ['别针', 'Safety Pins'],
  ['大头针', 'Pins'], ['针', 'Needles'], ['机针', 'Machine Needles'],
  ['校服', 'School Uniform'], ['制服', 'Uniform'], ['西装', 'Suit'],
  ['裤子', 'Trousers'], ['裙子', 'Skirt'], ['外套', 'Jacket'],
  ['衬衫', 'Shirt'], ['T恤', 'T-Shirt'], [' polo衫', 'Polo Shirt'],
  ['棉布', 'Cotton Fabric'], ['涤纶', 'Polyester'], ['尼龙', 'Nylon'],
  ['牛仔布', 'Denim'], ['帆布', 'Canvas'], ['网布', 'Mesh Fabric'],
  ['针织布', 'Knitted Fabric'], ['梭织布', 'Woven Fabric'],
  ['藏青', 'Navy'], ['黑色', 'Black'], ['白色', 'White'], ['红色', 'Red'],
  ['蓝色', 'Blue'], ['绿色', 'Green'], ['黄色', 'Yellow'], ['灰色', 'Grey'],
  ['棕色', 'Brown'], ['粉色', 'Pink'], ['紫色', 'Purple'], ['橙色', 'Orange'],
  ['辅料', 'Accessories'], ['成品', 'Finished Goods'], ['半成品', 'Semi-finished Goods'],
];
function goodsDictTranslate(text, from) {
  const src = String(text || '').trim();
  if (!src) return '';
  if (from === 'zh') {
    let rest = src.replace(/\s+/g, '');
    const parts = [];
    const sorted = [...GOODS_DICT].sort((a, b) => b[0].length - a[0].length);
    while (rest) {
      const hit = sorted.find(([zh]) => rest.startsWith(zh.trim()));
      if (hit) { parts.push(hit[1]); rest = rest.slice(hit[0].trim().length); continue; }
      const m = /^[0-9A-Za-z#.\-/]+/.exec(rest);
      if (m) { parts.push(m[0]); rest = rest.slice(m[0].length); continue; }
      return '';
    }
    return parts.join(' ');
  }
  let rest = ' ' + src.toLowerCase().replace(/\s+/g, ' ') + ' ';
  const parts = [];
  const sorted = [...GOODS_DICT].sort((a, b) => b[1].length - a[1].length);
  while (rest.trim()) {
    rest = rest.replace(/^\s+/, ' ');
    const hit = sorted.find(([, en]) => rest.startsWith(' ' + en.toLowerCase() + ' ') ||
      rest.startsWith(' ' + en.toLowerCase() + 's '));
    if (hit) {
      parts.push(hit[0].trim());
      const used = rest.startsWith(' ' + hit[1].toLowerCase() + 's ')
        ? hit[1].length + 3 : hit[1].length + 2;
      rest = ' ' + rest.slice(used);
      continue;
    }
    const m = /^ ([0-9#.\-/]+) /.exec(rest);
    if (m) { parts.push(m[1]); rest = ' ' + rest.slice(m[0].length); continue; }
    return '';
  }
  return parts.join('');
}
const TRANSLATE_DAILY_LIMIT = 300;
async function handleTranslateGoodsName(req, env, user) {
  if (user.role !== 'admin' && !wh2Perm(user, 'catalogEdit') && !wh2Perm(user, 'catalogManage') &&
      !hasPerm(user.permissions, 'procurement', 'create') &&
      !hasPerm(user.permissions, 'procurement', 'edit') &&
      !wh2Perm(user, 'pdaDevice')) {
    throw new HttpError(403, 'forbidden',
      'missing permission warehouse2.catalogEdit （货品资料）');
  }
  const body = await readJson(req);
  const text = typeof body.text === 'string' ? body.text.trim() : '';
  const from = body.from === 'en' ? 'en' : body.from === 'zh' ? 'zh' : '';
  if (!text || text.length > 80 || !from) {
    throw new HttpError(400, 'invalid_request', 'text (1-80 chars) and from zh/en are required');
  }
  const dict = goodsDictTranslate(text, from);
  if (dict) return json({ translation: dict, source: 'dict' }, 200, req);
  if (!env.AI || typeof env.AI.run !== 'function') {
    throw new HttpError(503, 'translate_unavailable',
      '自动翻译暂时不可用，请手动填写。Auto-translate is unavailable, please type it manually.');
  }
  await ensureAuxTables(env.DB);
  const day = new Date().toISOString().slice(0, 10);
  const usage = await env.DB.prepare(
    'SELECT count FROM translate_usage WHERE user_id = ? AND day = ?')
    .bind(user.id, day).first();
  if (usage && Number(usage.count) >= TRANSLATE_DAILY_LIMIT) {
    throw new HttpError(429, 'translate_rate_limited',
      '今天的自动翻译次数已用完，请手动填写。Daily auto-translate limit reached, please type it manually.');
  }
  await env.DB.prepare(
    `INSERT INTO translate_usage (user_id, day, count, updated_at) VALUES (?, ?, 1, ?)
     ON CONFLICT(user_id, day) DO UPDATE SET count = count + 1, updated_at = excluded.updated_at`)
    .bind(user.id, day, Date.now()).run();
  const target = from === 'zh' ? 'English' : 'Simplified Chinese';
  let reply = '';
  try {
    const out = await env.AI.run(AI_MODEL, {
      messages: [
        { role: 'system', content: 'You translate short garment factory goods names (fabric and accessories) between Chinese and English. Reply with ONLY the translated name, no explanation, no quotes. Keep numbers, sizes and codes unchanged. Use common garment terms: 钮扣/纽扣=Buttons, 拉链=Zipper, 松紧带=Elastic, 衬布=Interlining, 魔术贴=Velcro.' },
        { role: 'user', content: `Translate this goods name into ${target}: ${text}` },
      ],
      max_tokens: 60,
    });
    reply = typeof out === 'string' ? out
      : (out && typeof out.response === 'string' ? out.response : '');
  } catch {
    throw new HttpError(503, 'translate_unavailable',
      '自动翻译暂时不可用，请手动填写。Auto-translate is unavailable, please type it manually.');
  }
  reply = reply.split('\n').map((x) => x.trim()).filter(Boolean)[0] || '';
  reply = reply.replace(/^["'“”]+|["'“”]+$/g, '').trim().slice(0, 120);
  const okShape = from === 'zh'
    ? /[A-Za-z]/.test(reply) && !/[一-鿿]/.test(reply)
    : /[一-鿿]/.test(reply);
  if (!reply || !okShape) {
    throw new HttpError(503, 'translate_unavailable',
      '自动翻译暂时不可用，请手动填写。Auto-translate is unavailable, please type it manually.');
  }
  return json({ translation: reply, source: 'ai' }, 200, req);
}

// ---------- v41 warehouse v2 (2026.12.28.1) ----------
//
// Roll-by-roll fabric, quantity accessories, finished-goods bags,
// personal-card issuing/returning, domestic PO checks in batches,
// pickup signing, count locks and approvals. One PDA on site, but
// the server is still idempotent (client_id ledger) and
// conflict-safe (optimistic version guards inside the write batch;
// a conflict records an exception and never overwrites).
// Old warehouse quantity writes (sync push to warehouse_sessions /
// warehouse_checks, PO stock-in flag, edit/delete approvals) are
// rejected with 409 warehouse_v2_required; pulls/history stay.

const WH2_COLLECTIONS = {
  items: 'wh2_items',
  rolls: 'wh2_rolls',
  bags: 'wh2_bags',
  movements: 'wh2_movements',
  people: 'wh2_people',
  grants: 'wh2_grants',
  purchaseChecks: 'wh2_purchase_checks',
  pickups: 'wh2_pickups',
  counts: 'wh2_counts',
  approvals: 'wh2_approvals',
  exceptions: 'wh2_exceptions',
};
const WH2_CARD_ROLES = ['inbound', 'issue', 'returnFabric', 'returnAccessory',
  'pickup', 'count', 'domesticCheck', 'query', 'labelReprint', 'approve',
  'tempGrant'];
const WH2_OP_TYPES = new Set([
  'item_upsert', 'item_disable', 'item_merge',
  'roll_inbound_prepare', 'roll_inbound_confirm', 'roll_inbound_cancel',
  'accessory_inbound', 'accessory_issue', 'accessory_return',
  'bag_inbound_prepare', 'bag_inbound_confirm', 'bag_inbound_cancel',
  'bag_void_request', 'issue_roll', 'return_roll', 'close_roll_no_remnant',
  'non_order_issue', 'pickup_create', 'pickup_scan', 'pickup_sign',
  'pickup_void', 'count_start', 'count_scan', 'count_review',
  'count_submit', 'domestic_check', 'approval_request', 'approval_decide',
  'temp_grant_create', 'temp_grant_revoke', 'label_reprint',
  'exception_resolve',
]);

class Wh2OpError extends Error {
  constructor(code, message, conflict = false) {
    super(message || code);
    this.code = code;
    this.conflict = conflict === true;
    // persist=true: state changes made before the throw are kept
    // (e.g. pickup signaturePending) together with the exception.
    this.persist = false;
  }
}
function wh2Conflict(code, message) { return new Wh2OpError(code, message, true); }
function wh2Forbidden(message) { return new Wh2OpError('forbidden', message, false); }
function warehouseV2RequiredError() {
  const err = new HttpError(409, 'warehouse_v2_required',
    '旧仓储数量写入已停用，请在新仓储系统里操作（刷新拉取后使用入库/领料/退料/提货）。' +
    'Old warehouse quantity writes are disabled; use the new warehouse system ' +
    '(Refresh / Pull, then Inbound / Issue / Return / Pickup).');
  err.extra = { version: ZPTB_VERSION };
  return err;
}
function wh2Perm(user, key) {
  return hasPerm(user.permissions, 'warehouse2', key);
}
function wh2Clone(o) { return o == null ? o : JSON.parse(JSON.stringify(o)); }
function wh2Str(v, max = 200) {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}
function wh2Text(v, max = 300) {
  return typeof v === 'string' || typeof v === 'number'
    ? String(v).trim().slice(0, max) : '';
}
function wh2Num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : NaN;
}
function wh2Round(n) { return Math.round(n * 1000) / 1000; }
function wh2ValidId(v) {
  return typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(v);
}
// Scanned codes carry a prefix (ZPTB-ROLL:<code> etc.); stored entity
// codes are bare. Accept either spelling everywhere.
function wh2BareCode(v, prefix) {
  let s = wh2Str(v, 160);
  const p = prefix + ':';
  if (s.toUpperCase().startsWith(p)) s = s.slice(p.length);
  return s.trim();
}
function wh2UnitKind(unit) {
  const u = String(unit || '').trim().toLowerCase();
  if (['m', 'metre', 'metres', 'meter', 'meters', '米'].includes(u)) return 'metre';
  if (['roll', 'rolls', '卷'].includes(u)) return 'roll';
  return u;
}

async function loadWh2State(db) {
  await ensureAuxTables(db);
  const state = {
    versions: new Map(), // collection:id -> row updated_at
    orderVersions: new Map(),
    operations: new Map(),
    _dirty: new Map(),
    _dirtyOrders: new Map(),
  };
  for (const [collection, table] of Object.entries(WH2_COLLECTIONS)) {
    const res = await db.prepare(
      `SELECT id, data, updated_at FROM ${table} WHERE deleted = 0`,
    ).all();
    const map = new Map();
    for (const r of res.results || []) {
      const data = parseDataObject(r.data);
      if (!data) continue;
      data.id = r.id;
      map.set(r.id, data);
      state.versions.set(collection + ':' + r.id, r.updated_at);
    }
    state[collection] = map;
  }
  const usersRes = await db.prepare(
    'SELECT id, username, role, duty, permissions, disabled FROM users ORDER BY username ASC',
  ).all();
  state.users = usersRes.results || [];
  const ordersRes = await db.prepare(
    'SELECT id, data, updated_at FROM bulk_orders WHERE deleted = 0',
  ).all();
  state.orders = [];
  state.orderByKey = new Map();
  for (const r of ordersRes.results || []) {
    const data = parseDataObject(r.data);
    if (!data) continue;
    const order = {
      id: r.id, data,
      orderNo: orderDisplayNo(data, r.id),
      customer: wh2OrderCustomer(data),
      status: typeof data.status === 'string' && data.status ? data.status : 'pending',
    };
    state.orders.push(order);
    state.orderVersions.set(r.id, r.updated_at);
    state.orderByKey.set(r.id.toLowerCase(), order);
    state.orderByKey.set(String(order.orderNo).toLowerCase(), order);
  }
  const poRes = await db.prepare(
    'SELECT id, data, updated_at FROM purchase_orders WHERE deleted = 0',
  ).all();
  state.purchaseOrders = [];
  state.poById = new Map();
  for (const r of poRes.results || []) {
    const data = parseDataObject(r.data);
    if (!data) continue;
    const po = { id: r.id, data };
    state.purchaseOrders.push(po);
    state.poById.set(r.id, po);
  }
  return state;
}
function wh2OrderCustomer(data) {
  const c = data.customer && typeof data.customer === 'object' ? data.customer : {};
  return wh2Str(c.name || data.customer_name || data.customerName || data.name || '', 200) ||
    wh2Str(c.company || data.company || '', 200);
}
function wh2FindOrder(state, ref) {
  const key = wh2BareCode(ref, 'ZPTB-ORDER').toLowerCase();
  return key ? state.orderByKey.get(key) || null : null;
}

// ----- personal cards (people) -----
function wh2DefaultCardPerms(userRow) {
  const perms = {};
  for (const r of WH2_CARD_ROLES) perms[r] = false;
  const duty = userRow.duty || '';
  if (userRow.role === 'admin' || duty === '文员A') {
    perms.inbound = true; perms.pickup = true;
    perms.count = true; perms.domesticCheck = true;
    perms.query = true; perms.labelReprint = true;
    perms.approve = true; perms.tempGrant = true;
  } else if (duty === '文员B' || duty === '文员') {
    perms.pickup = true; perms.count = true; perms.domesticCheck = true;
    perms.query = true;
  } else if (duty === '老板') {
    perms.query = true; perms.approve = true; perms.tempGrant = true;
  }
  // 老板 / 程序员 / 采购 / unknown: no card quantity role is inferred.
  // Issue/return is never inferred for any account; the cutting /
  // factory head card (created in card management) carries it.
  return perms;
}
// People = existing accounts synthesized as cards, merged with
// wh2_people overrides (card hash/version, role edits, and extra
// people such as cutting/factory heads who have no account).
// The baqiang device account is not a person.
function wh2People(state) {
  const byId = new Map();
  const byUserId = new Map();
  for (const u of state.users) {
    if (String(u.username || '').trim().toLowerCase() === 'baqiang') continue;
    const person = {
      id: u.id,
      name: u.username,
      username: u.username,
      userId: u.id,
      user_id: u.id,
      duty: u.duty || '',
      role: u.role,
      permissions: wh2DefaultCardPerms(u),
      cardVersion: 0,
      cardCodeHash: null,
      cardHash: null,
      active: u.disabled !== 1,
      source: 'account',
    };
    person.roles = person.permissions;
    byId.set(person.id, person);
    byUserId.set(u.id, person);
  }
  for (const override of state.people.values()) {
    const linked = (override.userId && byUserId.get(override.userId)) ||
      (override.user_id && byUserId.get(override.user_id)) ||
      byId.get(override.id);
    const base = linked || {
      id: override.id, name: '', username: '', userId: null, user_id: null,
      duty: '', role: '', permissions: {}, cardVersion: 0,
      cardCodeHash: null, active: true, source: 'card',
    };
    const perms = {};
    for (const r of WH2_CARD_ROLES) {
      const src = override.permissions || override.roles || {};
      perms[r] = typeof src[r] === 'boolean' ? src[r] : base.permissions[r] === true;
    }
    const person = {
      ...base,
      id: override.id || base.id,
      name: wh2Str(override.name, 100) || base.name,
      username: base.username || wh2Str(override.username, 100),
      userId: override.userId || override.user_id || base.userId || null,
      duty: wh2Str(override.duty, 64) || base.duty || '',
      permissions: perms,
      cardVersion: Number(override.cardVersion) || 0,
      cardCodeHash: typeof override.cardCodeHash === 'string' ? override.cardCodeHash : null,
      cardHash: typeof override.cardCodeHash === 'string' ? override.cardCodeHash : null,
      active: override.active !== false && base.active !== false,
      source: linked ? 'account' : 'card',
      createdAt: override.createdAt || null,
      updatedAt: override.updatedAt || null,
    };
    person.user_id = person.userId;
    person.roles = person.permissions;
    if (linked && linked.id !== person.id) byId.delete(linked.id);
    byId.set(person.id, person);
    if (person.userId) byUserId.set(person.userId, person);
  }
  return [...byId.values()].sort((a, b) =>
    String(a.name).localeCompare(String(b.name)));
}
function wh2PersonById(state, id) {
  return wh2People(state).find((p) => p.id === id) || null;
}
// Validate a scanned personal card. The raw code arrives in the sync
// payload, is hashed here, and is never stored or logged.
async function wh2ValidateCard(state, payload) {
  const code = wh2Str(payload.cardCode || payload.personCode || payload.card_code, 300);
  if (!code) {
    throw new Wh2OpError('card_required',
      '请先扫个人卡。Please scan a personal card first.');
  }
  const m = /^ZPTB-PERSON2:([^:]+):(\d+):(.+)$/.exec(code);
  if (!m) {
    throw new Wh2OpError('card_invalid',
      '个人卡码不对，请重新扫卡。Invalid personal card code; please scan again.');
  }
  const [, personId, versionStr] = m;
  const person = wh2PersonById(state, personId);
  if (!person || !person.cardCodeHash) {
    throw new Wh2OpError('card_invalid',
      '这张个人卡还没有开通，请找文员A/老板/管理员在卡片管理里打印。' +
      'This personal card is not set up yet; ask Clerk A / boss / admin to print it in card management.');
  }
  if (person.active === false) {
    throw new Wh2OpError('card_disabled',
      '这张个人卡已停用。This personal card is disabled.');
  }
  if (Number(versionStr) !== Number(person.cardVersion) ||
      (await sha256Hex(code)) !== person.cardCodeHash) {
    throw new Wh2OpError('card_invalid',
      '个人卡已换新码，请扫新卡。This card code was replaced; please scan the new card.');
  }
  const claimed = wh2Str(payload.actorPersonId || payload.personId, 128);
  if (claimed && claimed !== person.id) {
    throw new Wh2OpError('card_mismatch',
      '扫的卡和选择的人不一致。The scanned card does not match the selected person.');
  }
  return person;
}
function wh2FollowClerk(ctx, required) {
  const raw = ctx.payload.followClerk ?? ctx.payload.follow_clerk;
  let name = '';
  if (typeof raw === 'string') name = raw.trim();
  else if (raw && typeof raw === 'object') name = wh2Str(raw.name || raw.username || raw.id, 100);
  if (!name && !wh2Perm(ctx.user, 'pdaDevice')) name = ctx.user.username;
  if (required && wh2Perm(ctx.user, 'pdaDevice') && !name) {
    throw new Wh2OpError('follow_clerk_required',
      '领/退料要有跟随核对的文员。A following clerk is required for issue/return.');
  }
  return name || null;
}
// Quantity action gate: a scanned card with the role is always
// required. On a normal account the matching warehouse2 account
// switch must also be on (an admin account cannot bypass the card);
// on the PDA device account the card alone decides.
async function wh2CardGate(ctx, accountKey, cardRoles, opts = {}) {
  const isDevice = wh2Perm(ctx.user, 'pdaDevice');
  if (!isDevice && accountKey && !wh2Perm(ctx.user, accountKey)) {
    throw wh2Forbidden(
      `missing permission warehouse2.${accountKey} （仓储权限不足）`);
  }
  const person = await wh2ValidateCard(ctx.state, ctx.payload);
  const roles = Array.isArray(cardRoles) ? cardRoles : [cardRoles];
  let granted = roles.some((r) => person.permissions[r] === true);
  let grant = null;
  if (!granted && roles.includes('issue')) {
    grant = wh2ActiveGrant(ctx.state, person.id, ctx.payload.orderNo);
    granted = !!grant;
  }
  if (!granted) {
    throw wh2Forbidden(
      `${person.name} 的个人卡没有${roles.join('/')}权限。` +
      `${person.name}'s card has no ${roles.join('/')} permission.`);
  }
  ctx.actorPerson = person;
  ctx.tempGrant = grant;
  ctx.followClerk = wh2FollowClerk(ctx, false);
  if (opts.followRequired === true && isDevice) {
    const followCode = ctx.payload.followCardCode || ctx.payload.follow_card_code;
    if (!followCode) {
      throw new Wh2OpError('follow_card_required',
        '领料要扫跟随文员个人卡，两个人一起才能领。Scan the following clerk card — issue needs two people.');
    }
    const followPerson = await wh2ValidateCard(ctx.state,
      { cardCode: followCode });
    if (String(followPerson.id) === String(person.id)) {
      throw wh2Forbidden('跟随文员不能和负责人是同一个人。Following clerk cannot be the same person.');
    }
    const fp = followPerson.permissions || {};
    if (!(fp.pickup || fp.count || fp.domesticCheck)) {
      throw wh2Forbidden(`${followPerson.name} 没有文员权限，不能做跟随文员。No clerk permission.`);
    }
    ctx.followClerk = followPerson.name;
    ctx.followPerson = followPerson;
  }
  return person;
}
// Clerk actions (catalog/domestic/count/pickup): the account switch
// decides on a normal account; on the PDA the scanned card decides.
async function wh2ClerkGate(ctx, accountKey, cardRole) {
  if (wh2Perm(ctx.user, 'pdaDevice') && !wh2Perm(ctx.user, accountKey)) {
    return wh2CardGate(ctx, null, cardRole);
  }
  if (!wh2Perm(ctx.user, accountKey)) {
    throw wh2Forbidden(
      `missing permission warehouse2.${accountKey} （仓储权限不足）`);
  }
  ctx.followClerk = wh2FollowClerk(ctx, false);
  if (ctx.payload.cardCode || ctx.payload.personCode || ctx.payload.card_code) {
    const person = await wh2ValidateCard(ctx.state, ctx.payload);
    if (cardRole && person.permissions[cardRole] !== true) {
      throw wh2Forbidden(
        `${person.name} 的个人卡没有${cardRole}权限。` +
        `${person.name}'s card has no ${cardRole} permission.`);
    }
    ctx.actorPerson = person;
    return person;
  }
  ctx.actorPerson = null;
  return null;
}
function wh2ActiveGrant(state, personId, orderNo) {
  const now = Date.now();
  for (const g of state.grants.values()) {
    if (g.personId !== personId || g.action !== 'issue') continue;
    if (g.revoked === true || g.status === 'revoked') continue;
    if (Number(g.expiresAt) && Number(g.expiresAt) <= now) continue;
    if (g.orderNo && orderNo &&
        String(g.orderNo).toLowerCase() !== String(orderNo).toLowerCase()) continue;
    if (g.orderNo && !orderNo) continue;
    return g;
  }
  return null;
}

// ----- orders / purchase orders (lite, no phone/money) -----
function wh2PlannedRef(raw) {
  if (!raw) return null;
  if (typeof raw === 'string') {
    return raw.trim() ? { name: raw.trim() } : null;
  }
  if (typeof raw !== 'object') return null;
  const ref = {
    itemId: wh2Str(raw.itemId || raw.item_id || raw.id, 128) || null,
    code: wh2Str(raw.code || raw.itemCode || raw.item_code ||
      raw.warehouse_code || raw.fabric_code || raw.fabricCode, 64) || null,
    name: wh2Str(raw.name || raw.nameZh || raw.nameEn || raw.fabric ||
      raw.accessory, 200) || null,
    unit: wh2Str(raw.unit, 20) || null,
    customerSupplied: raw.customerSupplied === true || raw.customer_supplied === true ||
      raw.own === true || raw.ownership === 'customer',
  };
  const total = wh2Num(raw.plannedQty ?? raw.planned_qty ?? raw.usage_total ??
    raw.total_usage ?? raw.usage ?? raw.fabric_usage ?? raw.fabricUsage ??
    raw.qty ?? raw.quantity);
  if (Number.isFinite(total)) ref.plannedQty = wh2Round(total);
  const perPiece = wh2Num(raw.usage_per_piece ?? raw.per_piece ?? raw.fabric_per_piece);
  if (Number.isFinite(perPiece)) ref.usagePerPiece = perPiece;
  return (ref.itemId || ref.code || ref.name) ? ref : null;
}
function wh2OrderItemsLite(data) {
  const items = Array.isArray(data.items) ? data.items : [];
  return items.filter((it) => it && typeof it === 'object').map((it) => {
    const sizes = it.sizes && typeof it.sizes === 'object' && !Array.isArray(it.sizes)
      ? it.sizes : {};
    let qty = 0;
    for (const v of Object.values(sizes)) qty += Number(v) || 0;
    if (!qty) qty = Number(it.qty ?? it.quantity) || 0;
    const fabricRaw = it.fabric && typeof it.fabric === 'object'
      ? it.fabric
      : {
          name: typeof it.fabric === 'string' ? it.fabric : '',
          code: it.fabric_code || it.fabricCode || it.warehouse_code || '',
          itemId: it.fabric_item_id || it.fabricItemId || '',
          usage: it.fabric_usage ?? it.usage ?? it.fabricUsage,
          usage_per_piece: it.usage_per_piece ?? it.fabric_per_piece,
          customerSupplied: it.fabric_customer_supplied === true ||
            it.customer_supplied_fabric === true,
        };
    const fabric = wh2PlannedRef(fabricRaw);
    if (fabric && fabric.plannedQty === undefined &&
        fabric.usagePerPiece !== undefined && qty > 0) {
      fabric.plannedQty = wh2Round(fabric.usagePerPiece * qty);
    }
    let accessories = [];
    const accRaw = it.accessories;
    if (Array.isArray(accRaw)) accessories = accRaw.map(wh2PlannedRef).filter(Boolean);
    else if (typeof accRaw === 'string' && accRaw.trim()) {
      accessories = accRaw.split(/[,，、;；]/).map((x) => wh2PlannedRef(x)).filter(Boolean);
    }
    for (const acc of accessories) {
      if (acc.plannedQty === undefined && acc.usagePerPiece !== undefined && qty > 0) {
        acc.plannedQty = wh2Round(acc.usagePerPiece * qty);
      }
    }
    return {
      styleNo: wh2Str(it.style_no || it.styleNo, 64) || null,
      style: wh2Str(it.style, 200) || null,
      category: wh2Str(it.category, 200) || null,
      color: wh2Str(it.color, 100) || null,
      sizes,
      qty,
      fabric,
      accessories,
      usage: fabric ? (fabric.plannedQty ?? null) : null,
    };
  });
}
function wh2OrdersLite(state) {
  return state.orders.map((o) => ({
    id: o.id,
    order_no: o.orderNo,
    orderNo: o.orderNo,
    customer: o.customer,
    status: o.status,
    deliveryDate: wh2Str(o.data.delivery_date || o.data.deliveryDate, 32) || null,
    responsibleClerk: wh2Str(o.data.responsible_clerk || o.data.responsibleClerk ||
      o.data.taken_by || o.data.takenBy, 100) || null,
    items: wh2OrderItemsLite(o.data),
  }));
}
function wh2PoRowsLite(po) {
  const rows = Array.isArray(po.data.rows) ? po.data.rows
    : Array.isArray(po.data.items) ? po.data.items : [];
  return rows.filter((r) => r && typeof r === 'object').map((r, i) => {
    const code = wh2Str(r.code || r.itemCode || r.item_code || r.newCode, 64) || null;
    const lineKey = wh2Str(r.lineKey || r.line_key || r.id || r.line_id, 128) ||
      `${i + 1}:${code || wh2Str(r.name, 64) || 'row'}`;
    return {
      lineKey,
      itemId: wh2Str(r.itemId || r.item_id, 128) || null,
      itemCode: code,
      code,
      nameZh: wh2Str(r.nameZh || r.name_zh || r.name, 200) || null,
      nameEn: wh2Str(r.nameEn || r.name_en, 200) || null,
      name: wh2Str(r.name || r.nameZh || r.nameEn, 200) || null,
      kind: r.kind === 'fabric' || r.kind === 'accessory' ? r.kind : null,
      orderedQty: Number.isFinite(wh2Num(r.qty ?? r.quantity ?? r.orderedQty))
        ? wh2Round(wh2Num(r.qty ?? r.quantity ?? r.orderedQty)) : 0,
      unit: wh2Str(r.unit, 20) || null,
      color: wh2Str(r.color, 100) || null,
      spec: wh2Str(r.spec || r.specification, 200) || null,
      lowThreshold: Number.isFinite(wh2Num(r.low_stock_threshold ?? r.lowThreshold))
        ? wh2Num(r.low_stock_threshold ?? r.lowThreshold) : null,
    };
  });
}
function wh2PurchaseOrdersLite(state, user) {
  const canProcurement = hasPerm(user.permissions, 'procurement', 'view');
  const canDomestic = wh2Perm(user, 'domesticCheck');
  const isDevice = wh2Perm(user, 'pdaDevice');
  if (!canProcurement && !canDomestic && !isDevice) return [];
  const out = [];
  for (const po of state.purchaseOrders) {
    // Account viewers (procurement view or domestic-check) keep the
    // per-PO audience list; only the PDA device sees every PO line
    // (no prices) so it can check goods whoever the PO was
    // addressed to.
    if (!isDevice && !canSeePurchaseOrder(user, po.data)) continue;
    const d = po.data;
    out.push({
      id: po.id,
      poNo: wh2Str(d.po_no || d.poNo || d.no || d.number, 64) || po.id,
      supplier: wh2Str(d.supplier || d.supplier_name, 200) || null,
      shipDate: wh2Str(d.shipDate || d.shippingDate || d.date, 32) || null,
      eta: wh2Str(d.eta || d.ETA, 32) || null,
      transport: d.transport === 'air' || d.shipMethod === 'air' ? 'air' : 'sea',
      container: wh2Str(d.container || d.containerNo, 64) || null,
      status: wh2Str(d.status, 32) || null,
      rows: wh2PoRowsLite(po),
    });
  }
  return out;
}

// ----- items / stock summary -----
function wh2ResolveItemId(state, itemId) {
  let id = itemId;
  const seen = new Set();
  while (id && !seen.has(id)) {
    seen.add(id);
    const item = state.items.get(id);
    if (!item || !item.mergedInto) break;
    id = item.mergedInto;
  }
  return id;
}
function wh2FindItem(state, ref) {
  if (!ref) return null;
  const idRef = typeof ref === 'object' ? (ref.itemId || ref.id) : null;
  if (idRef && state.items.has(idRef)) {
    return state.items.get(wh2ResolveItemId(state, idRef)) || null;
  }
  const codeRef = wh2BareCode(
    typeof ref === 'object' ? (ref.code || ref.itemCode) : ref, 'ZPTB-ITEM');
  if (codeRef) {
    for (const item of state.items.values()) {
      if (String(item.code).toLowerCase() === codeRef.toLowerCase()) {
        return state.items.get(wh2ResolveItemId(state, item.id)) || item;
      }
    }
  }
  const nameRef = typeof ref === 'object' ? wh2Str(ref.name, 200) : '';
  if (nameRef) {
    for (const item of state.items.values()) {
      if (item.active === false) continue;
      if ([item.nameZh, item.nameEn].some((n) =>
        n && String(n).toLowerCase() === nameRef.toLowerCase())) return item;
    }
  }
  return null;
}
function wh2AccessoryStock(state) {
  const stock = new Map();
  const add = (itemId, delta) => {
    if (!itemId || !Number.isFinite(delta)) return;
    const id = wh2ResolveItemId(state, itemId);
    stock.set(id, wh2Round((stock.get(id) || 0) + delta));
  };
  for (const m of state.movements.values()) {
    const qty = Number(m.qty) || 0;
    if (m.type === 'accessory_inbound' || m.type === 'accessory_return') add(m.itemId, qty);
    else if (m.type === 'accessory_issue') add(m.itemId, -qty);
    else if (m.type === 'non_order_issue' && m.meta && m.meta.kind === 'accessory') add(m.itemId, -qty);
    else if ((m.type === 'count_adjust' || m.type === 'stock_adjust') &&
             m.meta && m.meta.kind === 'accessory') add(m.itemId, qty);
  }
  return stock;
}
function wh2NetIssued(state, orderNo, itemId) {
  let net = 0;
  const target = wh2ResolveItemId(state, itemId);
  for (const m of state.movements.values()) {
    if (!m.orderNo || String(m.orderNo).toLowerCase() !== String(orderNo).toLowerCase()) continue;
    if (wh2ResolveItemId(state, m.itemId) !== target) continue;
    const qty = Number(m.qty) || 0;
    if (m.type === 'issue_roll' || m.type === 'accessory_issue') net += qty;
    else if (m.type === 'return_roll' || m.type === 'accessory_return') net -= qty;
  }
  return wh2Round(net);
}
function wh2IssuedReturnStats(state, orderNo, itemId) {
  let issued = 0;
  let returned = 0;
  const target = wh2ResolveItemId(state, itemId);
  for (const m of state.movements.values()) {
    if (!m.orderNo || String(m.orderNo).toLowerCase() !== String(orderNo).toLowerCase()) continue;
    if (wh2ResolveItemId(state, m.itemId) !== target) continue;
    const qty = Number(m.qty) || 0;
    if (m.type === 'issue_roll' || m.type === 'accessory_issue') issued += qty;
    else if (m.type === 'return_roll' || m.type === 'accessory_return') returned += qty;
  }
  issued = wh2Round(issued);
  returned = wh2Round(returned);
  return { issued, returned, remaining: wh2Round(Math.max(0, issued - returned)) };
}
function wh2PlannedForOrder(state, order, item) {
  let planned = 0;
  let matched = false;
  let hasPlannedInfo = false;
  let customerSupplied = false;
  for (const line of wh2OrderItemsLite(order.data)) {
    const refs = [];
    if (line.fabric) refs.push(line.fabric);
    refs.push(...line.accessories);
    for (const ref of refs) {
      hasPlannedInfo = true;
      const refItem = wh2FindItem(state, ref);
      if (refItem && refItem.id === item.id) {
        matched = true;
        if (ref.customerSupplied) customerSupplied = true;
        else if (Number.isFinite(ref.plannedQty)) planned += ref.plannedQty;
      }
    }
  }
  return { planned: wh2Round(planned), matched, hasPlannedInfo, customerSupplied };
}
function wh2CatalogSummary(state) {
  const accStock = wh2AccessoryStock(state);
  const reserved = new Map();
  for (const order of state.orders) {
    if (['delivered', 'cancelled', 'canceled'].includes(order.status)) continue;
    const perItem = new Map();
    for (const line of wh2OrderItemsLite(order.data)) {
      const refs = [];
      if (line.fabric) refs.push(line.fabric);
      refs.push(...line.accessories);
      for (const ref of refs) {
        if (ref.customerSupplied || !Number.isFinite(ref.plannedQty)) continue;
        const item = wh2FindItem(state, ref);
        if (!item) continue;
        perItem.set(item.id, (perItem.get(item.id) || 0) + ref.plannedQty);
      }
    }
    for (const [itemId, planned] of perItem) {
      const unissued = Math.max(0, planned - wh2NetIssued(state, order.orderNo, itemId));
      reserved.set(itemId, wh2Round((reserved.get(itemId) || 0) + unissued));
    }
  }
  const out = [];
  for (const item of state.items.values()) {
    let rolls = 0, metres = 0, pendingRolls = 0, issuedRolls = 0;
    for (const roll of state.rolls.values()) {
      if (wh2ResolveItemId(state, roll.itemId) !== item.id) continue;
      if (roll.status === 'in_stock') { rolls++; metres += Number(roll.metres) || 0; }
      else if (roll.status === 'pending_label') pendingRolls++;
      else if (roll.status === 'issued') issuedRolls++;
    }
    const accessoryQty = item.kind === 'accessory'
      ? wh2Round(accStock.get(item.id) || 0) : 0;
    const stockQty = item.kind === 'fabric' ? wh2Round(metres) : accessoryQty;
    const reservedQty = wh2Round(reserved.get(item.id) || 0);
    out.push({
      ...wh2Clone(item),
      rolls,
      metres: wh2Round(metres),
      pendingRolls,
      issuedRolls,
      accessoryQty,
      qty: stockQty,
      quantity: stockQty,
      stockQty,
      stockMetres: wh2Round(metres),
      rollCount: rolls,
      reserved: reservedQty,
      reservedQty,
      reservedUnissuedPlanned: reservedQty,
      available: wh2Round(stockQty - reservedQty),
      availableQty: wh2Round(stockQty - reservedQty),
    });
  }
  out.sort((a, b) => String(a.code).localeCompare(String(b.code)));
  return out;
}
function wh2LockedItemIds(state, excludeCountId = null) {
  const locked = new Set();
  for (const count of state.counts.values()) {
    if (count.id === excludeCountId) continue;
    if (!['open', 'review', 'pending_approval'].includes(count.status)) continue;
    for (const id of count.itemIds || []) locked.add(wh2ResolveItemId(state, id));
  }
  return locked;
}
function wh2AssertNotLocked(state, itemId) {
  if (!itemId) return;
  if (wh2LockedItemIds(state).has(wh2ResolveItemId(state, itemId))) {
    throw wh2Conflict('count_locked',
      '这个货正在盘点，盘点完成前不能入库/领料/退料/提货。' +
      'This item is being counted; inbound/issue/return/pickup is locked until the count finishes.');
  }
}
function wh2AssertFinishedNotLocked(state) {
  for (const count of state.counts.values()) {
    if (!['open', 'review', 'pending_approval'].includes(count.status)) continue;
    if (count.finishedScope === true) {
      throw wh2Conflict('count_locked',
        '成品袋正在盘点，盘点完成前不能入库/提货。' +
        'Finished bags are being counted; inbound/pickup is locked until the count finishes.');
    }
  }
}

// ----- dirty tracking / persistence with version guards -----
function wh2MarkDirty(state, collection, entity) {
  const key = collection + ':' + entity.id;
  if (!state._dirty.has(key)) {
    const existed = state.versions.has(key);
    state._dirty.set(key, {
      collection, id: entity.id, existed,
      before: existed ? wh2Clone(state[collection].get(entity.id)) : null,
      beforeVersion: state.versions.get(key) || 0,
    });
  }
  state[collection].set(entity.id, entity);
  return entity;
}
function wh2MarkOrderDirty(state, order) {
  if (!state._dirtyOrders.has(order.id)) {
    state._dirtyOrders.set(order.id, {
      before: wh2Clone(order.data),
      beforeStatus: order.status,
      beforeVersion: state.orderVersions.get(order.id) || 0,
    });
  }
}
function wh2RollbackDirty(state) {
  for (const snap of state._dirty.values()) {
    if (snap.existed) state[snap.collection].set(snap.id, snap.before);
    else state[snap.collection].delete(snap.id);
  }
  state._dirty.clear();
  for (const [orderId, snap] of state._dirtyOrders) {
    const order = state.orders.find((o) => o.id === orderId);
    if (order) { order.data = snap.before; order.status = snap.beforeStatus; }
  }
  state._dirtyOrders.clear();
}
async function wh2Persist(db, user, state, opRecord) {
  const stmts = [];
  const now = Date.now();
  const newVersions = [];
  for (const snap of state._dirty.values()) {
    const table = WH2_COLLECTIONS[snap.collection];
    const entity = state[snap.collection].get(snap.id);
    const version = Math.max(now, (snap.beforeVersion || 0) + 1);
    entity.updatedAt = version;
    // Guard first, inside the same batch/transaction: if another
    // sync already changed this row, the CHECK fails and the whole
    // batch rolls back instead of overwriting.
    if (snap.existed) {
      stmts.push(db.prepare(
        `INSERT INTO wh2_guard SELECT CASE WHEN EXISTS
           (SELECT 1 FROM ${table} WHERE id = ? AND updated_at = ?)
           THEN 1 ELSE 0 END`,
      ).bind(snap.id, snap.beforeVersion));
    } else {
      stmts.push(db.prepare(
        `INSERT INTO wh2_guard SELECT CASE WHEN NOT EXISTS
           (SELECT 1 FROM ${table} WHERE id = ?) THEN 1 ELSE 0 END`,
      ).bind(snap.id));
    }
    stmts.push(db.prepare('DELETE FROM wh2_guard'));
    stmts.push(db.prepare(
      `INSERT INTO ${table} (id, data, updated_at, deleted, updated_by)
       VALUES (?, ?, ?, 0, ?)
       ON CONFLICT(id) DO UPDATE SET data = excluded.data,
         updated_at = excluded.updated_at, deleted = 0,
         updated_by = excluded.updated_by`,
    ).bind(snap.id, JSON.stringify(entity), version, user.id));
    newVersions.push([snap.collection + ':' + snap.id, version]);
  }
  for (const [orderId, snap] of state._dirtyOrders) {
    const order = state.orders.find((o) => o.id === orderId);
    const version = Math.max(now, (snap.beforeVersion || 0) + 1);
    stmts.push(db.prepare(
      `INSERT INTO wh2_guard SELECT CASE WHEN EXISTS
         (SELECT 1 FROM bulk_orders WHERE id = ? AND updated_at = ? AND deleted = 0)
         THEN 1 ELSE 0 END`,
    ).bind(orderId, snap.beforeVersion));
    stmts.push(db.prepare('DELETE FROM wh2_guard'));
    stmts.push(db.prepare(
      'UPDATE bulk_orders SET data = ?, updated_at = ?, updated_by = ? WHERE id = ?',
    ).bind(JSON.stringify(order.data), version, user.id, orderId));
    newVersions.push(['order:' + orderId, version]);
  }
  if (opRecord) {
    stmts.push(db.prepare(
      `INSERT INTO wh2_operations (client_id, type, payload_hash, result, user_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).bind(opRecord.client_id, opRecord.type, opRecord.payload_hash,
      JSON.stringify(opRecord.result), user.id, now));
  }
  if (stmts.length) await runBatches(db, stmts);
  for (const [key, version] of newVersions) {
    if (key.startsWith('order:')) state.orderVersions.set(key.slice(6), version);
    else state.versions.set(key, version);
  }
  state._dirty.clear();
  state._dirtyOrders.clear();
}
function wh2Movement(ctx, fields) {
  const state = ctx.state;
  const baseId = 'mov-' + ctx.op.client_id;
  let id = baseId;
  let n = 2;
  while (state.movements.has(id)) id = `${baseId}-${n++}`;
  const movement = {
    id,
    client_id: ctx.op.client_id,
    type: fields.type,
    at: ctx.at,
    actorPersonId: ctx.actorPerson ? ctx.actorPerson.id : null,
    actorName: ctx.actorPerson ? ctx.actorPerson.name : ctx.user.username,
    accountUserId: ctx.user.id,
    accountUsername: ctx.user.username,
    followClerk: ctx.followClerk || null,
    itemId: fields.itemId || null,
    rollId: fields.rollId || null,
    bagId: fields.bagId || null,
    orderNo: fields.orderNo || null,
    qty: fields.qty !== undefined ? wh2Round(Number(fields.qty) || 0) : null,
    unit: fields.unit || null,
    reason: fields.reason || null,
    meta: fields.meta || {},
    createdAt: Date.now(),
  };
  return wh2MarkDirty(state, 'movements', movement);
}
function wh2NotifyApprovers(ctx, title, body) {
  const userIds = [];
  for (const u of ctx.state.users) {
    if (u.disabled === 1 || u.id === ctx.user.id) continue;
    const perms = parsePermissions(u.permissions, u.role, u.duty || '', u.username || '');
    if (u.role === 'admin' || hasPerm(perms, 'warehouse2', 'approve')) {
      userIds.push(u.id);
    }
  }
  if (userIds.length) {
    ctx.notifications.push({
      userIds, type: 'warehouse2_approval', title, body,
      link: 'warehouse', tableName: 'wh2_approvals',
    });
  }
}

// ----- operation helpers -----
function wh2PayloadItem(ctx, kind) {
  const p = ctx.payload;
  const item = wh2FindItem(ctx.state, {
    itemId: p.itemId || p.item_id, code: p.itemCode || p.code, name: p.itemName,
  });
  if (!item) {
    throw wh2Conflict('item_not_found',
      '找不到这个货品，请先在货品资料里建好。Item not found; create it in the catalog first.');
  }
  if (kind && item.kind !== kind) {
    throw wh2Conflict('item_kind_mismatch',
      `这个货品不是${kind === 'fabric' ? '布料' : '辅料'}。This item is not ${kind}.`);
  }
  if (item.active === false) {
    throw wh2Conflict('item_inactive',
      '这个货品已停用。This item is disabled.');
  }
  return item;
}
function wh2FindRoll(ctx) {
  const p = ctx.payload;
  const id = wh2Str(p.rollId || p.roll_id, 128);
  if (id && ctx.state.rolls.has(id)) return ctx.state.rolls.get(id);
  const code = wh2BareCode(p.rollCode || p.code, 'ZPTB-ROLL');
  if (code) {
    for (const roll of ctx.state.rolls.values()) {
      if (String(roll.code).toLowerCase() === code.toLowerCase()) return roll;
    }
  }
  const shown = code || id || '';
  throw wh2Conflict('roll_not_found',
    `找不到这一卷布${shown ? '：扫到 ' + shown : ''}。请核对卷码，或先上传入库再领料/退料。` +
    `Roll not found${shown ? ': scanned ' + shown : ''}. Check the roll code, or upload the stock-in first.`);
}
function wh2FindBag(ctx) {
  const p = ctx.payload;
  const id = wh2Str(p.bagId || p.bag_id, 128);
  if (id && ctx.state.bags.has(id)) return ctx.state.bags.get(id);
  const code = wh2BareCode(p.bagCode || p.code, 'ZPTB-FBAG');
  if (code) {
    for (const bag of ctx.state.bags.values()) {
      if (String(bag.code).toLowerCase() === code.toLowerCase()) return bag;
    }
  }
  throw wh2Conflict('bag_not_found', '找不到这一袋成品。Finished-goods bag not found.');
}
function wh2OrderForIssue(ctx, orderRef) {
  const order = wh2FindOrder(ctx.state, orderRef);
  if (!order) {
    throw wh2Conflict('order_not_found',
      '找不到这个订单号。Order number not found.');
  }
  if (['delivered', 'cancelled', 'canceled'].includes(order.status)) {
    throw wh2Conflict('order_closed',
      `订单 ${order.orderNo} 已${order.status === 'delivered' ? '交货' : '取消'}，不能再领料。` +
      `Order ${order.orderNo} is ${order.status}; no more issuing.`);
  }
  return order;
}
function wh2ApprovedApproval(ctx, kinds, orderNo, itemId) {
  const id = wh2Str(ctx.payload.approvalId || ctx.payload.approval_id, 128);
  if (!id) return null;
  const approval = ctx.state.approvals.get(id);
  if (!approval || approval.status !== 'approved') return null;
  if (kinds && !kinds.includes(approval.kind)) return null;
  const ap = approval.payload || {};
  if (ap.orderNo && orderNo &&
      String(ap.orderNo).toLowerCase() !== String(orderNo).toLowerCase()) return null;
  if (ap.itemId && itemId &&
      wh2ResolveItemId(ctx.state, ap.itemId) !== wh2ResolveItemId(ctx.state, itemId)) return null;
  return approval;
}
// Item-vs-order match, substitution and over-planned checks shared
// by fabric and accessory issuing. Returns warning flags for the
// movement meta; throws a conflict when a reason/approval is needed.
function wh2CheckIssueMatch(ctx, order, item, qty) {
  const info = wh2PlannedForOrder(ctx.state, order, item);
  const flags = {};
  const substitutionReason = wh2Str(
    ctx.payload.substitutionReason || ctx.payload.substituteReason ||
    (ctx.payload.substitution === true ? ctx.payload.reason : ''), 500);
  const approval = wh2ApprovedApproval(
    ctx, ['substitution', 'over_issue', 'issue_exception'], order.orderNo, item.id);
  if (info.customerSupplied && !info.planned) {
    if (!substitutionReason && !approval) {
      throw wh2Conflict('customer_supplied',
        '这个订单的这个物料是客户自带的，不用从仓库领；如要改用仓库的，请写替代原因。' +
        'This material is customer-supplied for this order; add a substitution reason to issue from stock.');
    }
    flags.substitution = true;
  } else if (info.hasPlannedInfo && !info.matched) {
    if (!substitutionReason && !approval) {
      throw wh2Conflict('substitution_required',
        '这个货不在订单的布料/辅料里，如要替代请写原因或先申请审批。' +
        'This item is not on the order; add a substitution reason or get approval first.');
    }
    flags.substitution = true;
  } else if (!info.hasPlannedInfo) {
    flags.itemMatchUnknown = true;
  }
  if (info.planned > 0) {
    const net = wh2NetIssued(ctx.state, order.orderNo, item.id);
    if (net + qty > info.planned + 0.0005) {
      flags.overPlanned = true;
      flags.plannedQty = info.planned;
      flags.netIssuedBefore = net;
      const overReason = wh2Str(
        ctx.payload.overReason || ctx.payload.reason, 500);
      if (item.kind === 'accessory' && !overReason && !approval &&
          ctx.payload.overPlannedAcknowledged !== true) {
        throw wh2Conflict('over_planned',
          `辅料已超过订单用量（计划 ${info.planned}，已领 ${net}），请写超领原因。` +
          `Accessory issue exceeds the planned quantity (planned ${info.planned}, already issued ${net}); add a reason.`);
      }
    }
  }
  if (approval) flags.approvalId = approval.id;
  if (substitutionReason) flags.substitutionReason = substitutionReason;
  return flags;
}
function wh2CheckLotMix(ctx, order, item, roll) {
  if (!roll.lotNo || roll.noLot) return {};
  for (const other of ctx.state.rolls.values()) {
    if (other.id === roll.id || other.status !== 'issued') continue;
    if (wh2ResolveItemId(ctx.state, other.itemId) !== item.id) continue;
    if (!other.orderNo ||
        String(other.orderNo).toLowerCase() !== String(order.orderNo).toLowerCase()) continue;
    if (other.lotNo && !other.noLot &&
        String(other.lotNo).toLowerCase() !== String(roll.lotNo).toLowerCase()) {
      if (ctx.payload.lotMixAcknowledged !== true &&
          ctx.payload.lot_mix_acknowledged !== true) {
        throw wh2Conflict('lot_mix_warning',
          `注意混缸：这个订单已领缸号 ${other.lotNo}，这一卷是 ${roll.lotNo}。确认混缸后重新提交。` +
          `Lot mix warning: this order already has lot ${other.lotNo}, this roll is ${roll.lotNo}. Acknowledge and resubmit.`);
      }
      return { lotMix: true, otherLotNo: other.lotNo };
    }
  }
  return {};
}
// Domestic PO check bookkeeping. stockedQty only moves here, driven
// by inbound operations that reference the PO line, and can never
// pass receivedQty. Pending-label rolls reserve their quantity so
// two prepares cannot both pass against the same received amount.
function wh2PurchaseCheckEntity(state, poId, lineKey) {
  for (const check of state.purchaseChecks.values()) {
    if (check.poId === poId && check.lineKey === lineKey) return check;
  }
  return null;
}
function wh2SynthesizedCheck(state, po, row) {
  const stored = wh2PurchaseCheckEntity(state, po.id, row.lineKey);
  if (stored) return wh2Clone(stored);
  const item = wh2FindItem(state, { itemId: row.itemId, code: row.itemCode, name: row.name });
  return {
    id: `chk-${po.id}-${row.lineKey}`.slice(0, 160),
    poId: po.id,
    lineKey: row.lineKey,
    itemId: item ? item.id : (row.itemId || null),
    itemCode: row.itemCode || null,
    nameZh: row.nameZh, nameEn: row.nameEn,
    orderedQty: row.orderedQty,
    unit: row.unit,
    receivedQty: 0,
    stockedQty: 0,
    shortage: 0,
    damaged: 0,
    status: 'pending',
  };
}
function wh2DomesticRef(ctx) {
  const p = ctx.payload;
  const poId = wh2Str(p.poId || p.po_id, 128);
  const lineKey = wh2Str(p.lineKey || p.line_key, 128);
  if (!poId && !lineKey) return null;
  if (!poId || !lineKey) {
    throw new Wh2OpError('invalid_request',
      '国内货入库要同时带采购单和行号。Domestic inbound needs both poId and lineKey.');
  }
  const po = ctx.state.poById.get(poId);
  if (!po) {
    throw wh2Conflict('po_not_found', '找不到这张采购单。Purchase order not found.');
  }
  const row = wh2PoRowsLite(po).find((r) => r.lineKey === lineKey);
  if (!row) {
    throw wh2Conflict('po_line_not_found', '采购单里没有这一行。Purchase order line not found.');
  }
  return { po, row };
}
function wh2DomesticQtyFor(ref, item, qty, unitHint) {
  // Quantity counted against the PO line, in the PO line's unit.
  const unitKind = wh2UnitKind(ref.row.unit || unitHint || item.unit);
  if (item.kind === 'fabric') {
    if (unitKind === 'roll') return 1;
    if (unitKind === 'metre' || unitKind === '') return qty;
    throw wh2Conflict('unit_mismatch',
      `采购单单位 ${ref.row.unit} 和布料米数对不上。PO unit ${ref.row.unit} does not match fabric metres.`);
  }
  return qty;
}
function wh2DomesticPendingQty(state, poId, lineKey, excludeRollId = null) {
  let pending = 0;
  for (const roll of state.rolls.values()) {
    if (roll.status !== 'pending_label' || roll.id === excludeRollId) continue;
    const src = roll.source || {};
    if (src.poId !== poId || src.lineKey !== lineKey) continue;
    pending += Number(src.domesticQty) || 0;
  }
  return wh2Round(pending);
}
function wh2DomesticCheckForInbound(ctx, ref, item, domesticQty, phase, rollId = null) {
  const check = wh2SynthesizedCheck(ctx.state, ref.po, ref.row);
  if (check.itemCode && item.code &&
      String(check.itemCode).toLowerCase() !== String(item.code).toLowerCase() &&
      (!check.itemId || wh2ResolveItemId(ctx.state, check.itemId) !== item.id)) {
    throw wh2Conflict('domestic_item_mismatch',
      '入库的货和采购单这一行对不上。Inbound item does not match this PO line.');
  }
  const pending = wh2DomesticPendingQty(ctx.state, ref.po.id, ref.row.lineKey, rollId);
  const committed = wh2Round((Number(check.stockedQty) || 0) + pending);
  if (committed + domesticQty > (Number(check.receivedQty) || 0) + 0.0005) {
    const received = Number(check.receivedQty) || 0;
    const remaining = wh2Round(Math.max(0, received - committed));
    throw wh2Conflict('domestic_exceeds_received',
      `入库超过已查收数量：货号 ${item.code || check.itemCode || ''}，采购单 ${ref.po.id || ''}，已查收 ${received} ${check.unit || ''}，已入库 ${check.stockedQty}，待贴标 ${pending}，还剩可入 ${remaining}，这次想入 ${domesticQty}。先查货更新实收并单独上传，再入库。` +
      `Stock-in exceeds checked quantity: item ${item.code || check.itemCode || ''}, PO ${ref.po.id || ''}, received ${received}, stocked ${check.stockedQty}, pending label ${pending}, remaining ${remaining}, this stock-in ${domesticQty}. Update the check and upload it first.`);
  }
  return check;
}
function wh2DomesticApplyStocked(ctx, ref, item, domesticQty) {
  let check = wh2PurchaseCheckEntity(ctx.state, ref.po.id, ref.row.lineKey);
  if (!check) {
    check = wh2SynthesizedCheck(ctx.state, ref.po, ref.row);
    check.createdAt = Date.now();
  }
  check.itemId = item.id;
  check.stockedQty = wh2Round((Number(check.stockedQty) || 0) + domesticQty);
  check.status = check.receivedQty > 0 && check.stockedQty >= check.receivedQty - 0.0005
    ? 'complete' : 'partial';
  return wh2MarkDirty(ctx.state, 'purchaseChecks', check);
}
function wh2CreateApproval(ctx, kind, payload, reason) {
  const approval = {
    id: wh2Str(payload.approvalId, 128) && !ctx.state.approvals.has(payload.approvalId)
      ? payload.approvalId : `apr-${ctx.op.client_id}`,
    kind,
    payload: wh2Clone(payload),
    reason: reason || null,
    requestedBy: ctx.user.id,
    requestedByName: ctx.user.username,
    requestedByPersonId: ctx.actorPerson ? ctx.actorPerson.id : null,
    status: 'pending',
    decidedBy: null,
    decidedAt: null,
    createdAt: Date.now(),
  };
  delete approval.payload.cardCode;
  delete approval.payload.personCode;
  delete approval.payload.card_code;
  wh2MarkDirty(ctx.state, 'approvals', approval);
  wh2NotifyApprovers(ctx,
    '仓储审批 Warehouse approval',
    `${ctx.user.username} 提交了仓储审批（${kind}）${reason ? '：' + reason : ''}，请处理。` +
    ` Warehouse approval requested (${kind}).`);
  return approval;
}

function wh2ItemPhoto(input, existing) {
  const raw = input.photo ?? input.photoDataUrl ?? input.photo_data_url ??
    input.image ?? (existing && existing.photo);
  if (typeof raw !== 'string' || !raw) return null;
  if (raw.startsWith('data:image/')) {
    if (raw.length > 1500000) {
      throw new Wh2OpError('photo_too_large',
        '货品照片太大了，请压缩后再传。Item photo is too large; please compress it.');
    }
    return raw;
  }
  return raw.trim().slice(0, 512) || null;
}
// ----- catalog operations -----
async function wh2OpItemUpsert(ctx) {
  const canCatalog = wh2Perm(ctx.user, 'catalogEdit') || wh2Perm(ctx.user, 'catalogManage');
  const canProcureCreate = !wh2Perm(ctx.user, 'pdaDevice') &&
    (hasPerm(ctx.user.permissions, 'procurement', 'create') ||
    hasPerm(ctx.user.permissions, 'procurement', 'edit'));
  if (!canCatalog && !canProcureCreate && !wh2Perm(ctx.user, 'pdaDevice')) {
    throw wh2Forbidden('missing permission warehouse2.catalogEdit （货品资料）');
  }
  const p = ctx.payload;
  const input = p.item && typeof p.item === 'object' ? p.item : p;
  const code = wh2BareCode(input.code, 'ZPTB-ITEM').toUpperCase();
  if (!code || code.length > 64) {
    throw new Wh2OpError('invalid_request', '货号不能为空。Item code is required.');
  }
  const kind = input.kind;
  if (kind !== 'fabric' && kind !== 'accessory') {
    throw new Wh2OpError('invalid_request',
      '货品类别要是布料或辅料。Item kind must be fabric or accessory.');
  }
  const id = wh2Str(input.id, 128) || `item-${code.toLowerCase()}`;
  if (!wh2ValidId(id)) throw new Wh2OpError('invalid_request', 'invalid item id');
  for (const other of ctx.state.items.values()) {
    if (other.id !== id &&
        String(other.code).toLowerCase() === code.toLowerCase()) {
      throw wh2Conflict('duplicate_code',
        `货号 ${code} 已被别的货品用着。Item code ${code} is already used.`);
    }
  }
  const existing = ctx.state.items.get(id);
  if (!canCatalog && existing) {
    throw wh2Forbidden('只能新增货品，不能改已有货品。Create-only: cannot edit existing goods.');
  }
  if (!canCatalog && !canProcureCreate) {
    await wh2CardGate(ctx, null, ['domesticCheck', 'inbound']);
  }
  if (existing && existing.kind !== kind) {
    const hasStock = [...ctx.state.rolls.values()].some((r) => r.itemId === id) ||
      [...ctx.state.movements.values()].some((m) => m.itemId === id);
    if (hasStock) {
      throw wh2Conflict('kind_locked',
        '这个货品已有库存记录，不能改布料/辅料类别。Item kind cannot change after stock movements.');
    }
  }
  const item = {
    ...(existing ? wh2Clone(existing) : {}),
    id,
    code,
    kind,
    nameZh: wh2Str(input.nameZh ?? input.name_zh ?? (existing && existing.nameZh), 200),
    nameEn: wh2Str(input.nameEn ?? input.name_en ?? (existing && existing.nameEn), 200),
    color: wh2Str(input.color ?? (existing && existing.color), 100),
    spec: wh2Text(input.spec ?? input.size ?? (existing && (existing.spec ?? existing.size)), 300),
    composition: wh2Text(input.composition ?? (existing && existing.composition), 300),
    gsm: wh2Text(input.gsm ?? (existing && existing.gsm), 50),
    width: wh2Text(input.width ?? (existing && existing.width), 50),
    fabricType: wh2Text(input.fabricType ?? input.fabric_type ?? input.weaveType ?? input.weave_type ??
      (existing && (existing.fabricType ?? existing.weaveType ?? existing.subZh ?? existing.sub)), 200),
    weaveType: wh2Text(input.weaveType ?? input.weave_type ?? input.fabricType ?? input.fabric_type ??
      (existing && (existing.weaveType ?? existing.fabricType ?? existing.subZh ?? existing.sub)), 200),
    yarnCount: wh2Text(input.yarnCount ?? input.yarn_count ?? input.count ??
      (existing && (existing.yarnCount ?? existing.count)), 100),
    count: wh2Text(input.count ?? input.yarnCount ?? input.yarn_count ??
      (existing && (existing.count ?? existing.yarnCount)), 100),
    density: wh2Text(input.density ?? (existing && existing.density), 100),
    warp: wh2Text(input.warp ?? (existing && existing.warp), 100),
    weft: wh2Text(input.weft ?? (existing && existing.weft), 100),
    shrinkage: wh2Text(input.shrinkage ?? (existing && existing.shrinkage), 50),
    lotRequirement: wh2Text(input.lotRequirement ?? input.lot_requirement ??
      (existing && existing.lotRequirement), 300),
    material: wh2Text(input.material ?? (existing && existing.material), 200),
    packaging: wh2Text(input.packaging ?? input.package ??
      (existing && (existing.packaging ?? existing.package)), 200),
    supplier: wh2Text(input.supplier ?? (existing && existing.supplier), 200),
    remark: wh2Text(input.remark ?? (existing && existing.remark), 500),
    unit: wh2Str(input.unit ?? (existing && existing.unit), 20) ||
      (kind === 'fabric' ? 'metre' : 'pcs'),
    photo: wh2ItemPhoto(input, existing),
    lowThreshold: Number.isFinite(wh2Num(input.lowThreshold ?? input.low_threshold))
      ? wh2Num(input.lowThreshold ?? input.low_threshold)
      : (existing ? existing.lowThreshold ?? null : null),
    lowUnit: wh2Str(input.lowUnit ?? (existing && existing.lowUnit), 20) || null,
    active: input.active !== undefined ? input.active !== false
      : (existing ? existing.active !== false : true),
    mergedInto: existing ? existing.mergedInto || null : null,
    createdAt: existing ? existing.createdAt : Date.now(),
  };
  if (!item.nameZh && !item.nameEn) {
    throw new Wh2OpError('invalid_request',
      '货品名称（中文或英文）至少填一个。Item name (Chinese or English) is required.');
  }
  wh2MarkDirty(ctx.state, 'items', item);
  wh2Movement(ctx, {
    type: existing ? 'item_update' : 'item_create',
    itemId: item.id, qty: null, unit: item.unit,
    meta: { code: item.code, kind: item.kind },
  });
  return item;
}
async function wh2OpItemDisable(ctx) {
  if (!wh2Perm(ctx.user, 'catalogManage')) {
    throw wh2Forbidden('missing permission warehouse2.catalogManage （货品管理）');
  }
  const item = wh2PayloadItem(ctx, null);
  wh2AssertNotLocked(ctx.state, item.id);
  item.active = false;
  wh2MarkDirty(ctx.state, 'items', item);
  wh2Movement(ctx, {
    type: 'item_disable', itemId: item.id,
    reason: wh2Str(ctx.payload.reason, 500) || null,
    meta: { code: item.code },
  });
  return item;
}
async function wh2OpItemMerge(ctx) {
  if (!wh2Perm(ctx.user, 'catalogManage')) {
    throw wh2Forbidden('missing permission warehouse2.catalogManage （货品管理）');
  }
  const p = ctx.payload;
  const source = wh2FindItem(ctx.state, {
    itemId: p.sourceItemId || p.fromItemId || p.itemId,
    code: p.sourceCode || p.fromCode,
  });
  const target = wh2FindItem(ctx.state, {
    itemId: p.targetItemId || p.toItemId || p.intoItemId || p.mergedInto,
    code: p.targetCode || p.toCode || p.intoCode,
  });
  if (!source || !target || source.id === target.id) {
    throw wh2Conflict('merge_invalid',
      '合并的两个货品不对。Merge source/target items are invalid.');
  }
  if (source.kind !== target.kind) {
    throw wh2Conflict('merge_kind_mismatch',
      '布料和辅料不能合并。Fabric and accessory items cannot merge.');
  }
  wh2AssertNotLocked(ctx.state, source.id);
  wh2AssertNotLocked(ctx.state, target.id);
  for (const roll of ctx.state.rolls.values()) {
    if (roll.itemId === source.id) {
      roll.itemId = target.id;
      wh2MarkDirty(ctx.state, 'rolls', roll);
    }
  }
  source.active = false;
  source.mergedInto = target.id;
  wh2MarkDirty(ctx.state, 'items', source);
  wh2Movement(ctx, {
    type: 'item_merge', itemId: target.id,
    reason: wh2Str(p.reason, 500) || null,
    meta: { fromItemId: source.id, fromCode: source.code, intoCode: target.code },
  });
  ctx.stockChanged = true;
  return target;
}

// ----- fabric roll inbound (prepare -> label -> confirm) -----
async function wh2OpRollInboundPrepare(ctx) {
  const item = wh2PayloadItem(ctx, 'fabric');
  await wh2CardGate(ctx, 'inbound', (ctx.payload.poId || ctx.payload.po_id) ? ['inbound', 'domesticCheck'] : 'inbound');
  wh2AssertNotLocked(ctx.state, item.id);
  const p = ctx.payload;
  const metres = wh2Num(p.metres ?? p.qty ?? p.quantity);
  if (!Number.isFinite(metres) || metres <= 0) {
    throw new Wh2OpError('invalid_request',
      '这一卷多少米要填大于0的数。Roll metres must be greater than 0.');
  }
  const code = wh2BareCode(p.rollCode || p.code, 'ZPTB-ROLL') ||
    `ROLL-${ctx.op.client_id}`.slice(0, 64);
  for (const other of ctx.state.rolls.values()) {
    if (String(other.code).toLowerCase() === code.toLowerCase()) {
      throw wh2Conflict('duplicate_roll_code',
        `卷号 ${code} 已存在，每卷只能有一个唯一码。Roll code ${code} already exists.`);
    }
  }
  const id = wh2Str(p.rollId || p.id, 128) || `roll-${ctx.op.client_id}`;
  if (!wh2ValidId(id) || ctx.state.rolls.has(id)) {
    throw wh2Conflict('duplicate_roll', '这一卷已存在。This roll already exists.');
  }
  const ref = wh2DomesticRef(ctx);
  let domesticQty = null;
  if (ref) {
    domesticQty = wh2DomesticQtyFor(ref, item, metres, 'metre');
    wh2DomesticCheckForInbound(ctx, ref, item, domesticQty, 'prepare');
  }
  const roll = {
    id,
    code,
    itemId: item.id,
    lotNo: p.noLot === true ? null : (wh2Str(p.lotNo || p.lot_no, 64) || null),
    noLot: p.noLot === true || !wh2Str(p.lotNo || p.lot_no, 64),
    metres: wh2Round(metres),
    status: 'pending_label',
    orderNo: null,
    issuedTo: null,
    issuedAt: null,
    issuedMetres: null,
    returnedMetres: null,
    source: {
      type: ref ? 'domestic' : wh2Str(p.sourceType, 32) || 'inbound',
      poId: ref ? ref.po.id : null,
      lineKey: ref ? ref.row.lineKey : null,
      domesticQty,
      note: wh2Str(p.note, 300) || null,
    },
    createdAt: Date.now(),
  };
  wh2MarkDirty(ctx.state, 'rolls', roll);
  wh2Movement(ctx, {
    type: 'roll_inbound_prepare', itemId: item.id, rollId: roll.id,
    qty: roll.metres, unit: 'metre',
    meta: { code: roll.code, lotNo: roll.lotNo, draft: true,
      poId: roll.source.poId, lineKey: roll.source.lineKey },
  });
  return roll;
}
async function wh2OpRollInboundConfirm(ctx) {
  const roll = wh2FindRoll(ctx);
  const item = ctx.state.items.get(wh2ResolveItemId(ctx.state, roll.itemId));
  await wh2CardGate(ctx, 'inbound', (ctx.payload.poId || ctx.payload.po_id) ? ['inbound', 'domesticCheck'] : 'inbound');
  wh2AssertNotLocked(ctx.state, roll.itemId);
  if (roll.status !== 'pending_label') {
    throw wh2Conflict('roll_not_pending',
      `这一卷状态是 ${roll.status}，不能确认入库。Roll is ${roll.status}; cannot confirm inbound.`);
  }
  const src = roll.source || {};
  let ref = null;
  if (src.poId && src.lineKey) {
    ref = wh2DomesticRef({ ...ctx, payload: { poId: src.poId, lineKey: src.lineKey } });
    wh2DomesticCheckForInbound(
      ctx, ref, item, Number(src.domesticQty) || 0, 'confirm', roll.id);
  }
  roll.status = 'in_stock';
  roll.confirmedAt = Date.now();
  wh2MarkDirty(ctx.state, 'rolls', roll);
  if (ref) wh2DomesticApplyStocked(ctx, ref, item, Number(src.domesticQty) || 0);
  wh2Movement(ctx, {
    type: 'roll_inbound', itemId: item.id, rollId: roll.id,
    qty: roll.metres, unit: 'metre',
    meta: { code: roll.code, lotNo: roll.lotNo,
      poId: src.poId || null, lineKey: src.lineKey || null },
  });
  ctx.stockChanged = true;
  return roll;
}
async function wh2OpRollInboundCancel(ctx) {
  const roll = wh2FindRoll(ctx);
  await wh2CardGate(ctx, 'inbound', (ctx.payload.poId || ctx.payload.po_id) ? ['inbound', 'domesticCheck'] : 'inbound');
  if (roll.status !== 'pending_label') {
    throw wh2Conflict('roll_not_pending',
      '只有待贴标的卷可以取消入库。Only a pending-label roll can cancel inbound.');
  }
  roll.status = 'void';
  roll.voidReason = wh2Str(ctx.payload.reason, 500) || 'inbound cancelled';
  wh2MarkDirty(ctx.state, 'rolls', roll);
  wh2Movement(ctx, {
    type: 'roll_inbound_cancel', itemId: roll.itemId, rollId: roll.id,
    qty: roll.metres, unit: 'metre',
    reason: roll.voidReason, meta: { code: roll.code },
  });
  return roll;
}

// ----- accessories -----
async function wh2OpAccessoryInbound(ctx) {
  const item = wh2PayloadItem(ctx, 'accessory');
  await wh2CardGate(ctx, 'inbound', (ctx.payload.poId || ctx.payload.po_id) ? ['inbound', 'domesticCheck'] : 'inbound');
  wh2AssertNotLocked(ctx.state, item.id);
  const qty = wh2Num(ctx.payload.qty ?? ctx.payload.quantity);
  if (!Number.isFinite(qty) || qty <= 0) {
    throw new Wh2OpError('invalid_request', '入库数量要大于0。Inbound quantity must be greater than 0.');
  }
  const ref = wh2DomesticRef(ctx);
  let domesticQty = null;
  if (ref) {
    domesticQty = wh2DomesticQtyFor(ref, item, qty, item.unit);
    wh2DomesticCheckForInbound(ctx, ref, item, domesticQty, 'confirm');
  }
  if (ref) wh2DomesticApplyStocked(ctx, ref, item, domesticQty);
  wh2Movement(ctx, {
    type: 'accessory_inbound', itemId: item.id,
    qty, unit: item.unit || 'pcs',
    meta: { code: item.code, bagCode: `ZPTB-ACCBAG:${item.code}`,
      poId: ref ? ref.po.id : null, lineKey: ref ? ref.row.lineKey : null },
  });
  ctx.stockChanged = true;
  const summary = wh2CatalogSummary(ctx.state).find((x) => x.id === item.id);
  return summary || item;
}
async function wh2OpAccessoryIssue(ctx) {
  const item = wh2PayloadItem(ctx, 'accessory');
  await wh2CardGate(ctx, 'issue', 'issue', { followRequired: true });
  wh2AssertNotLocked(ctx.state, item.id);
  const qty = wh2Num(ctx.payload.qty ?? ctx.payload.quantity);
  if (!Number.isFinite(qty) || qty <= 0) {
    throw new Wh2OpError('invalid_request', '领料数量要大于0。Issue quantity must be greater than 0.');
  }
  const order = wh2OrderForIssue(ctx, ctx.payload.orderNo || ctx.payload.order_no);
  const flags = wh2CheckIssueMatch(ctx, order, item, qty);
  const stock = wh2AccessoryStock(ctx.state).get(item.id) || 0;
  if (qty > stock + 0.0005) {
    throw wh2Conflict('insufficient_stock',
      `辅料库存不够：现有 ${stock} ${item.unit}，要领 ${qty}。` +
      `Not enough accessory stock: ${stock} ${item.unit} available, ${qty} requested.`);
  }
  wh2Movement(ctx, {
    type: 'accessory_issue', itemId: item.id, orderNo: order.orderNo,
    qty, unit: item.unit || 'pcs',
    reason: wh2Str(ctx.payload.reason, 500) || null,
    meta: { code: item.code, ...flags,
      tempGrantId: ctx.tempGrant ? ctx.tempGrant.id : null },
  });
  ctx.stockChanged = true;
  return wh2CatalogSummary(ctx.state).find((x) => x.id === item.id) || item;
}
async function wh2OpAccessoryReturn(ctx) {
  const item = wh2PayloadItem(ctx, 'accessory');
  await wh2CardGate(ctx, 'returnFabric', 'returnAccessory');
  wh2AssertNotLocked(ctx.state, item.id);
  const qty = wh2Num(ctx.payload.qty ?? ctx.payload.quantity);
  if (!Number.isFinite(qty) || qty <= 0) {
    throw new Wh2OpError('invalid_request', '退料数量要大于0。Return quantity must be greater than 0.');
  }
  const orderRef = ctx.payload.orderNo || ctx.payload.order_no;
  let orderNo = null;
  if (orderRef) {
    const order = wh2FindOrder(ctx.state, orderRef);
    if (!order) throw wh2Conflict('order_not_found', '找不到这个订单号。Order number not found.');
    orderNo = order.orderNo;
    const stats = wh2IssuedReturnStats(ctx.state, orderNo, item.id);
    if (qty > stats.remaining + 0.0005) {
      const unit = item.unit || 'pcs';
      const err = wh2Conflict('return_exceeds_issued',
        `这个订单的${item.code}已领 ${stats.issued} ${unit}，已退 ${stats.returned} ${unit}，` +
        `最多还能退 ${stats.remaining} ${unit}，你这次填了 ${qty} ${unit}，所以超过了。` +
        `先领料并上传，或改小退回数量；没有订单就选无订单退料。` +
        `This order issued ${stats.issued} ${unit}, returned ${stats.returned} ${unit}, ` +
        `so at most ${stats.remaining} ${unit} can still be returned. You entered ${qty} ${unit}.`);
      err.context = { orderNo, itemId: item.id, itemCode: item.code, unit,
        issued: stats.issued, returned: stats.returned,
        remaining: stats.remaining, entered: qty };
      throw err;
    }
  }
  wh2Movement(ctx, {
    type: 'accessory_return', itemId: item.id, orderNo,
    qty, unit: item.unit || 'pcs',
    reason: wh2Str(ctx.payload.reason, 500) || null,
    meta: { code: item.code },
  });
  ctx.stockChanged = true;
  return wh2CatalogSummary(ctx.state).find((x) => x.id === item.id) || item;
}

// ----- fabric issue / return -----
async function wh2OpIssueRoll(ctx) {
  const roll = wh2FindRoll(ctx);
  const item = ctx.state.items.get(wh2ResolveItemId(ctx.state, roll.itemId));
  if (!item) throw wh2Conflict('item_not_found', '这一卷的货品资料不存在。Roll item not found.');
  await wh2CardGate(ctx, 'issue', 'issue', { followRequired: true });
  wh2AssertNotLocked(ctx.state, item.id);
  if (roll.status !== 'in_stock') {
    throw wh2Conflict('roll_not_in_stock',
      `这一卷状态是 ${roll.status}，不能领。Roll is ${roll.status}; it cannot be issued.`);
  }
  const order = wh2OrderForIssue(ctx, ctx.payload.orderNo || ctx.payload.order_no);
  const flags = {
    ...wh2CheckIssueMatch(ctx, order, item, Number(roll.metres) || 0),
    ...wh2CheckLotMix(ctx, order, item, roll),
  };
  roll.status = 'issued';
  roll.orderNo = order.orderNo;
  roll.issuedTo = ctx.actorPerson ? ctx.actorPerson.name : null;
  roll.issuedToPersonId = ctx.actorPerson ? ctx.actorPerson.id : null;
  roll.issuedAt = ctx.at;
  roll.issuedMetres = roll.metres;
  roll.returnedMetres = null;
  wh2MarkDirty(ctx.state, 'rolls', roll);
  wh2Movement(ctx, {
    type: 'issue_roll', itemId: item.id, rollId: roll.id,
    orderNo: order.orderNo, qty: roll.metres, unit: 'metre',
    reason: wh2Str(ctx.payload.reason, 500) || null,
    meta: { code: roll.code, lotNo: roll.lotNo, ...flags,
      tempGrantId: ctx.tempGrant ? ctx.tempGrant.id : null },
  });
  ctx.stockChanged = true;
  return roll;
}
async function wh2OpReturnRoll(ctx) {
  const roll = wh2FindRoll(ctx);
  await wh2CardGate(ctx, 'returnFabric', 'returnFabric');
  wh2AssertNotLocked(ctx.state, roll.itemId);
  const metres = wh2Num(ctx.payload.metres ?? ctx.payload.qty ??
    ctx.payload.returnedMetres);
  if (!Number.isFinite(metres) || metres < 0) {
    throw new Wh2OpError('invalid_request',
      '退回米数要填0或大于0的数（没有余布用「无余布关闭」）。' +
      'Returned metres must be 0 or more (use close-no-remnant when nothing is left).');
  }
  if (roll.status === 'closed') {
    // A closed roll coming back needs approval; stock does not move
    // until an approver confirms the remnant really exists.
    const approval = wh2CreateApproval(ctx, 'closed_roll_return', {
      rollId: roll.id, rollCode: roll.code, itemId: roll.itemId,
      orderNo: roll.orderNo, metres: wh2Round(metres),
    }, wh2Str(ctx.payload.reason, 500) || '已关闭的卷退回余布');
    wh2Movement(ctx, {
      type: 'return_roll_pending_approval', itemId: roll.itemId,
      rollId: roll.id, orderNo: roll.orderNo, qty: metres, unit: 'metre',
      meta: { code: roll.code, approvalId: approval.id },
    });
    return approval;
  }
  if (roll.status !== 'issued') {
    throw wh2Conflict('roll_not_issued',
      `这一卷状态是 ${roll.status}，不能退。Roll is ${roll.status}; it cannot be returned.`);
  }
  const issuedMetres = Number(roll.issuedMetres ?? roll.metres) || 0;
  if (metres > issuedMetres + 0.0005) {
    const err = wh2Conflict('return_exceeds_issued',
      `这一卷整卷领走了 ${issuedMetres} m，最多还能退 ${issuedMetres} m，` +
      `你这次填了 ${metres} m，所以超过了。` +
      `This roll was issued ${issuedMetres} m, so at most ${issuedMetres} m ` +
      `can be returned. You entered ${metres} m.`);
    err.context = { orderNo: roll.orderNo, rollCode: roll.code, unit: 'm',
      issued: issuedMetres, returned: 0, remaining: issuedMetres, entered: metres };
    throw err;
  }
  const orderNo = roll.orderNo;
  if (metres === 0) {
    roll.status = 'closed';
    roll.returnedMetres = 0;
    roll.metres = 0;
  } else {
    roll.status = 'in_stock';
    roll.returnedMetres = wh2Round(metres);
    roll.metres = wh2Round(metres);
  }
  roll.orderNo = null;
  roll.issuedTo = null;
  roll.issuedToPersonId = null;
  roll.issuedAt = null;
  roll.issuedMetres = null;
  wh2MarkDirty(ctx.state, 'rolls', roll);
  wh2Movement(ctx, {
    type: 'return_roll', itemId: roll.itemId, rollId: roll.id,
    orderNo, qty: metres, unit: 'metre',
    reason: wh2Str(ctx.payload.reason, 500) || null,
    meta: { code: roll.code, lotNo: roll.lotNo, issuedMetres },
  });
  ctx.stockChanged = true;
  return roll;
}
async function wh2OpCloseRollNoRemnant(ctx) {
  const roll = wh2FindRoll(ctx);
  await wh2CardGate(ctx, 'returnFabric', 'returnFabric');
  wh2AssertNotLocked(ctx.state, roll.itemId);
  if (roll.status !== 'issued') {
    throw wh2Conflict('roll_not_issued',
      '只有已领出的卷可以无余布关闭。Only an issued roll can be closed with no remnant.');
  }
  const orderNo = roll.orderNo;
  const issuedMetres = Number(roll.issuedMetres ?? roll.metres) || 0;
  roll.status = 'closed';
  roll.returnedMetres = 0;
  roll.metres = 0;
  roll.orderNo = null;
  roll.issuedTo = null;
  roll.issuedToPersonId = null;
  roll.issuedAt = null;
  roll.issuedMetres = null;
  wh2MarkDirty(ctx.state, 'rolls', roll);
  wh2Movement(ctx, {
    type: 'close_roll_no_remnant', itemId: roll.itemId, rollId: roll.id,
    orderNo, qty: 0, unit: 'metre',
    reason: wh2Str(ctx.payload.reason, 500) || null,
    meta: { code: roll.code, issuedMetres },
  });
  ctx.stockChanged = true;
  return roll;
}
async function wh2OpNonOrderIssue(ctx) {
  const reason = wh2Str(ctx.payload.reason, 500);
  if (!reason) {
    throw new Wh2OpError('reason_required',
      '非订单领料必须写原因。Non-order issue requires a reason.');
  }
  await wh2CardGate(ctx, 'issue', 'issue', { followRequired: true });
  if (ctx.payload.rollId || ctx.payload.rollCode) {
    const roll = wh2FindRoll(ctx);
    wh2AssertNotLocked(ctx.state, roll.itemId);
    if (roll.status !== 'in_stock') {
      throw wh2Conflict('roll_not_in_stock',
        `这一卷状态是 ${roll.status}，不能领。Roll is ${roll.status}; it cannot be issued.`);
    }
    roll.status = 'issued';
    roll.orderNo = null;
    roll.issuedTo = ctx.actorPerson ? ctx.actorPerson.name : null;
    roll.issuedToPersonId = ctx.actorPerson ? ctx.actorPerson.id : null;
    roll.issuedAt = ctx.at;
    roll.issuedMetres = roll.metres;
    wh2MarkDirty(ctx.state, 'rolls', roll);
    wh2Movement(ctx, {
      type: 'non_order_issue', itemId: roll.itemId, rollId: roll.id,
      qty: roll.metres, unit: 'metre', reason,
      meta: { kind: 'fabric', code: roll.code, lotNo: roll.lotNo },
    });
    ctx.stockChanged = true;
    return roll;
  }
  const item = wh2PayloadItem(ctx, 'accessory');
  wh2AssertNotLocked(ctx.state, item.id);
  const qty = wh2Num(ctx.payload.qty ?? ctx.payload.quantity);
  if (!Number.isFinite(qty) || qty <= 0) {
    throw new Wh2OpError('invalid_request', '领料数量要大于0。Issue quantity must be greater than 0.');
  }
  const stock = wh2AccessoryStock(ctx.state).get(item.id) || 0;
  if (qty > stock + 0.0005) {
    throw wh2Conflict('insufficient_stock',
      `辅料库存不够：现有 ${stock} ${item.unit}。Not enough accessory stock: ${stock} ${item.unit}.`);
  }
  wh2Movement(ctx, {
    type: 'non_order_issue', itemId: item.id, qty,
    unit: wh2Str(ctx.payload.unit, 20) || item.unit, reason,
    meta: { kind: 'accessory', code: item.code },
  });
  ctx.stockChanged = true;
  return wh2CatalogSummary(ctx.state).find((x) => x.id === item.id) || item;
}

// ----- finished-goods bags + pickup -----
async function wh2OpBagInboundPrepare(ctx) {
  await wh2CardGate(ctx, 'pickup', ['inbound', 'pickup']);
  const p = ctx.payload;
  const order = wh2FindOrder(ctx.state, p.orderNo || p.order_no);
  if (!order) {
    throw wh2Conflict('order_not_found', '找不到这个订单号。Order number not found.');
  }
  const sizes = p.sizes && typeof p.sizes === 'object' && !Array.isArray(p.sizes)
    ? p.sizes : {};
  let sizeTotal = 0;
  for (const v of Object.values(sizes)) sizeTotal += Number(v) || 0;
  const total = Number.isFinite(wh2Num(p.total)) ? wh2Num(p.total) : sizeTotal;
  if (!(total > 0)) {
    throw new Wh2OpError('invalid_request',
      '这一袋多少件要填（或填各码件数）。Bag total (or per-size quantities) is required.');
  }
  if (sizeTotal > 0 && Math.abs(sizeTotal - total) > 0.0005) {
    throw new Wh2OpError('invalid_request',
      '各码件数加起来和总件数对不上。Per-size quantities do not add up to the bag total.');
  }
  const code = wh2BareCode(p.bagCode || p.code, 'ZPTB-FBAG') ||
    `BAG-${ctx.op.client_id}`.slice(0, 64);
  for (const other of ctx.state.bags.values()) {
    if (String(other.code).toLowerCase() === code.toLowerCase()) {
      throw wh2Conflict('duplicate_bag_code',
        `袋号 ${code} 已存在，每袋只能有一个唯一码。Bag code ${code} already exists.`);
    }
  }
  const id = wh2Str(p.bagId || p.id, 128) || `bag-${ctx.op.client_id}`;
  if (!wh2ValidId(id) || ctx.state.bags.has(id)) {
    throw wh2Conflict('duplicate_bag', '这一袋已存在。This bag already exists.');
  }
  const itemId = wh2Str(p.itemId, 128) || null;
  if (itemId) wh2AssertNotLocked(ctx.state, itemId);
  wh2AssertFinishedNotLocked(ctx.state);
  const bagNoRaw = p.bagNo ?? p.bag_no;
  const bagNo = (typeof bagNoRaw === 'number' && Number.isFinite(bagNoRaw)
    ? String(bagNoRaw) : wh2Str(bagNoRaw, 64)) || code;
  for (const other of ctx.state.bags.values()) {
    if (other.status !== 'void' &&
        String(other.orderNo).toLowerCase() === String(order.orderNo).toLowerCase() &&
        String(other.bagNo).toLowerCase() === String(bagNo).toLowerCase()) {
      throw wh2Conflict('duplicate_bag_no',
        `订单 ${order.orderNo} 已有袋号 ${bagNo}，请换一个袋号。` +
        `Order ${order.orderNo} already has bag no. ${bagNo}; use another bag number.`);
    }
  }
  const bag = {
    id,
    code,
    orderNo: order.orderNo,
    customer: wh2Str(p.customer || p.customerName || p.customer_name, 200) || order.customer,
    styleNo: wh2Str(p.styleNo || p.style_no, 64) || null,
    bagNo,
    sizes,
    total,
    itemId,
    status: 'pending_label',
    pickupId: null,
    createdAt: Date.now(),
  };
  wh2MarkDirty(ctx.state, 'bags', bag);
  wh2Movement(ctx, {
    type: 'bag_inbound_prepare', bagId: bag.id, itemId,
    orderNo: order.orderNo, qty: total, unit: 'pcs',
    meta: { code: bag.code, styleNo: bag.styleNo, draft: true },
  });
  return bag;
}
async function wh2OpBagInboundConfirm(ctx) {
  const bag = wh2FindBag(ctx);
  await wh2CardGate(ctx, 'pickup', ['inbound', 'pickup']);
  if (bag.itemId) wh2AssertNotLocked(ctx.state, bag.itemId);
  wh2AssertFinishedNotLocked(ctx.state);
  if (bag.status !== 'pending_label') {
    throw wh2Conflict('bag_not_pending',
      `这一袋状态是 ${bag.status}，不能确认入库。Bag is ${bag.status}; cannot confirm inbound.`);
  }
  bag.status = 'in_stock';
  bag.confirmedAt = Date.now();
  wh2MarkDirty(ctx.state, 'bags', bag);
  wh2Movement(ctx, {
    type: 'bag_inbound', bagId: bag.id, itemId: bag.itemId,
    orderNo: bag.orderNo, qty: bag.total, unit: 'pcs',
    meta: { code: bag.code, styleNo: bag.styleNo },
  });
  ctx.stockChanged = true;
  return bag;
}
async function wh2OpBagInboundCancel(ctx) {
  const bag = wh2FindBag(ctx);
  await wh2CardGate(ctx, 'pickup', ['inbound', 'pickup']);
  if (bag.status !== 'pending_label') {
    throw wh2Conflict('bag_not_pending',
      '只有待贴标的袋可以取消入库。Only a pending-label bag can cancel inbound.');
  }
  bag.status = 'void';
  bag.voidReason = wh2Str(ctx.payload.reason, 500) || 'inbound cancelled';
  wh2MarkDirty(ctx.state, 'bags', bag);
  wh2Movement(ctx, {
    type: 'bag_inbound_cancel', bagId: bag.id, itemId: bag.itemId,
    orderNo: bag.orderNo, qty: bag.total, unit: 'pcs',
    reason: bag.voidReason, meta: { code: bag.code },
  });
  return bag;
}
async function wh2OpBagVoidRequest(ctx) {
  const bag = wh2FindBag(ctx);
  await wh2ClerkGate(ctx, 'pickup', 'pickup');
  if (bag.status === 'picked' || bag.status === 'void') {
    throw wh2Conflict('bag_not_voidable',
      `这一袋状态是 ${bag.status}，不能申请作废。Bag is ${bag.status}; it cannot be voided.`);
  }
  const approval = wh2CreateApproval(ctx, 'bag_void', {
    bagId: bag.id, bagCode: bag.code, orderNo: bag.orderNo,
  }, wh2Str(ctx.payload.reason, 500) || '成品袋作废');
  wh2Movement(ctx, {
    type: 'bag_void_request', bagId: bag.id, itemId: bag.itemId,
    orderNo: bag.orderNo, qty: bag.total, unit: 'pcs',
    reason: approval.reason, meta: { code: bag.code, approvalId: approval.id },
  });
  return approval;
}
function wh2FindPickup(ctx) {
  const p = ctx.payload;
  const id = wh2Str(p.pickupId || p.pickup_id, 128);
  if (id && ctx.state.pickups.has(id)) return ctx.state.pickups.get(id);
  const code = wh2BareCode(p.pickupCode || p.code, 'ZPTB-PICKUP');
  if (code) {
    for (const pickup of ctx.state.pickups.values()) {
      if (String(pickup.code).toLowerCase() === code.toLowerCase()) return pickup;
    }
  }
  throw wh2Conflict('pickup_not_found', '找不到这张提货单。Pickup sheet not found.');
}
function wh2ReserveBagForPickup(ctx, pickup, bag) {
  if (String(bag.orderNo).toLowerCase() !== String(pickup.orderNo).toLowerCase()) {
    throw wh2Conflict('bag_wrong_order',
      `这一袋是订单 ${bag.orderNo} 的，不是 ${pickup.orderNo} 的。` +
      `This bag belongs to order ${bag.orderNo}, not ${pickup.orderNo}.`);
  }
  if (bag.itemId) wh2AssertNotLocked(ctx.state, bag.itemId);
  wh2AssertFinishedNotLocked(ctx.state);
  if (bag.status === 'picked' || bag.status === 'void' ||
      bag.status === 'pending_label') {
    throw wh2Conflict('bag_not_pickable',
      `这一袋状态是 ${bag.status}，不能提货。Bag is ${bag.status}; it cannot be picked up.`);
  }
  if (bag.pickupId && bag.pickupId !== pickup.id) {
    const other = ctx.state.pickups.get(bag.pickupId);
    if (other && ['open', 'scanned'].includes(other.status)) {
      throw wh2Conflict('bag_in_other_pickup',
        '这一袋已在另一张未完成的提货单里。This bag is already on another open pickup sheet.');
    }
  }
}
async function wh2OpPickupCreate(ctx) {
  await wh2ClerkGate(ctx, 'pickup', 'pickup');
  const p = ctx.payload;
  const order = wh2FindOrder(ctx.state, p.orderNo || p.order_no);
  if (!order) {
    throw wh2Conflict('order_not_found', '找不到这个订单号。Order number not found.');
  }
  const code = wh2BareCode(p.pickupCode || p.code, 'ZPTB-PICKUP') ||
    `PU-${ctx.op.client_id}`.slice(0, 64);
  for (const other of ctx.state.pickups.values()) {
    if (String(other.code).toLowerCase() === code.toLowerCase()) {
      throw wh2Conflict('duplicate_pickup_code',
        `提货码 ${code} 已存在。Pickup code ${code} already exists.`);
    }
  }
  const id = wh2Str(p.pickupId || p.id, 128) || `pickup-${ctx.op.client_id}`;
  if (!wh2ValidId(id) || ctx.state.pickups.has(id)) {
    throw wh2Conflict('duplicate_pickup', '这张提货单已存在。This pickup sheet already exists.');
  }
  const bagIds = Array.isArray(p.bagIds) ? p.bagIds.map((x) => wh2Str(x, 128)).filter(Boolean) : [];
  const pickup = {
    id,
    code,
    orderNo: order.orderNo,
    customer: wh2Str(p.customer || p.customerName || p.customer_name, 200) || order.customer,
    bagIds: [],
    scannedBagIds: [],
    status: 'open',
    signaturePhoto: null,
    signerName: null,
    paperSigned: false,
    signaturePending: false,
    createdBy: ctx.user.id,
    createdByName: ctx.user.username,
    createdByPersonId: ctx.actorPerson ? ctx.actorPerson.id : null,
    createdAt: Date.now(),
  };
  const bags = [];
  for (const bagId of bagIds) {
    const bag = ctx.state.bags.get(bagId);
    if (!bag) throw wh2Conflict('bag_not_found', `找不到袋 ${bagId}。Bag ${bagId} not found.`);
    wh2ReserveBagForPickup(ctx, pickup, bag);
    bags.push(bag);
  }
  for (const bag of bags) {
    bag.status = 'reserved';
    bag.pickupId = pickup.id;
    wh2MarkDirty(ctx.state, 'bags', bag);
    pickup.bagIds.push(bag.id);
  }
  wh2MarkDirty(ctx.state, 'pickups', pickup);
  wh2Movement(ctx, {
    type: 'pickup_create', orderNo: order.orderNo,
    qty: bags.reduce((sum, b) => sum + (Number(b.total) || 0), 0), unit: 'pcs',
    meta: { pickupId: pickup.id, code: pickup.code, bagIds: pickup.bagIds },
  });
  return pickup;
}
async function wh2OpPickupScan(ctx) {
  await wh2ClerkGate(ctx, 'pickup', 'pickup');
  const pickup = wh2FindPickup(ctx);
  if (!['open', 'scanned'].includes(pickup.status)) {
    throw wh2Conflict('pickup_not_open',
      `提货单状态是 ${pickup.status}，不能再扫袋。Pickup is ${pickup.status}; no more scanning.`);
  }
  const bag = wh2FindBag(ctx);
  if ((pickup.scannedBagIds || []).includes(bag.id)) {
    throw wh2Conflict('bag_already_scanned',
      '这一袋已经扫过了，不要重复扫。This bag was already scanned.');
  }
  if (!pickup.bagIds.includes(bag.id)) {
    if (String(bag.orderNo).toLowerCase() !== String(pickup.orderNo).toLowerCase()) {
      throw wh2Conflict('bag_wrong_order',
        `这一袋是订单 ${bag.orderNo} 的，不是 ${pickup.orderNo} 的。` +
        `This bag belongs to order ${bag.orderNo}, not ${pickup.orderNo}.`);
    }
    throw wh2Conflict('bag_not_on_pickup',
      `这一袋不在这张提货单上（订单 ${bag.orderNo} 袋号 ${bag.bagNo}），不要扫。` +
      `This bag is not on this pickup sheet (order ${bag.orderNo}, bag ${bag.bagNo}).`);
  }
  wh2ReserveBagForPickup(ctx, pickup, bag);
  pickup.scannedBagIds = [...(pickup.scannedBagIds || []), bag.id];
  pickup.status = 'scanned';
  bag.status = 'reserved';
  bag.pickupId = pickup.id;
  wh2MarkDirty(ctx.state, 'bags', bag);
  wh2MarkDirty(ctx.state, 'pickups', pickup);
  wh2Movement(ctx, {
    type: 'pickup_scan', bagId: bag.id, itemId: bag.itemId,
    orderNo: pickup.orderNo, qty: bag.total, unit: 'pcs',
    meta: { pickupId: pickup.id, code: bag.code,
      scanned: pickup.scannedBagIds.length, totalBags: pickup.bagIds.length },
  });
  return pickup;
}
async function wh2OpPickupSign(ctx) {
  await wh2ClerkGate(ctx, 'pickup', 'pickup');
  const pickup = wh2FindPickup(ctx);
  if (!['open', 'scanned'].includes(pickup.status)) {
    throw wh2Conflict('pickup_not_open',
      `提货单状态是 ${pickup.status}，不能签字。Pickup is ${pickup.status}; it cannot be signed.`);
  }
  const scanned = new Set(pickup.scannedBagIds || []);
  const missing = (pickup.bagIds || []).filter((id) => !scanned.has(id));
  if (!pickup.bagIds.length || missing.length) {
    throw wh2Conflict('pickup_not_fully_scanned',
      `还有 ${missing.length || pickup.bagIds.length} 袋没扫，扫齐才能签字。` +
      `${missing.length} bag(s) not scanned yet; scan all bags before signing.`);
  }
  const signerName = wh2Str(ctx.payload.signerName || ctx.payload.signer_name, 100);
  const signaturePhoto = wh2Str(
    ctx.payload.signaturePhoto || ctx.payload.signature_photo, 512) || null;
  const paperSigned = ctx.payload.paperSigned === true ||
    ctx.payload.paper_signed === true;
  if (!signerName && !signaturePhoto && !paperSigned) {
    // Record that the signature is still owed (photo upload failed /
    // customer has not signed), but the pickup is NOT signed and
    // the bags stay reserved.
    pickup.signaturePending = true;
    wh2MarkDirty(ctx.state, 'pickups', pickup);
    const err = wh2Conflict('signature_required',
      '客户还没签字（填签字人姓名、上传签字照片，或勾选纸质单已签）。' +
      'Customer signature is still required (signer name, signature photo, or paper-signed).');
    err.persist = true;
    throw err;
  }
  pickup.status = 'signed';
  pickup.signerName = signerName || null;
  pickup.signaturePhoto = signaturePhoto;
  pickup.paperSigned = paperSigned;
  pickup.signaturePending = ctx.payload.signaturePending === true && !signaturePhoto;
  pickup.signedAt = ctx.at;
  wh2MarkDirty(ctx.state, 'pickups', pickup);
  let totalPcs = 0;
  for (const bagId of pickup.bagIds) {
    const bag = ctx.state.bags.get(bagId);
    if (!bag) continue;
    bag.status = 'picked';
    bag.pickedAt = ctx.at;
    wh2MarkDirty(ctx.state, 'bags', bag);
    totalPcs += Number(bag.total) || 0;
  }
  wh2Movement(ctx, {
    type: 'pickup_sign', orderNo: pickup.orderNo, qty: totalPcs, unit: 'pcs',
    meta: { pickupId: pickup.id, code: pickup.code, bagIds: pickup.bagIds,
      signerName: pickup.signerName, paperSigned,
      signaturePending: pickup.signaturePending },
  });
  ctx.stockChanged = true;
  // All bags for the order picked -> order delivered + follow-up
  // survey trigger (delivered_at / survey_due_date + bell), reusing
  // the factory-order convention of survey due 2 days after delivery.
  const order = wh2FindOrder(ctx.state, pickup.orderNo);
  if (order && order.status !== 'delivered') {
    const remaining = [...ctx.state.bags.values()].filter((b) =>
      String(b.orderNo).toLowerCase() === String(order.orderNo).toLowerCase() &&
      ['pending_label', 'in_stock', 'reserved'].includes(b.status));
    const anyPicked = [...ctx.state.bags.values()].some((b) =>
      String(b.orderNo).toLowerCase() === String(order.orderNo).toLowerCase() &&
      b.status === 'picked');
    if (anyPicked && remaining.length === 0) {
      wh2MarkOrderDirty(ctx.state, order);
      order.data.status = 'delivered';
      order.status = 'delivered';
      const deliveredDate = new Date(ctx.at).toISOString().slice(0, 10);
      order.data.delivered_at = deliveredDate;
      order.data.survey_due_date = addDaysValue(deliveredDate, 2);
      pickup.orderDelivered = true;
      wh2MarkDirty(ctx.state, 'pickups', pickup);
      const responsible = wh2Str(order.data.responsible_clerk ||
        order.data.responsibleClerk || order.data.taken_by || order.data.takenBy, 100);
      const target = ctx.state.users.find((u) =>
        u.disabled !== 1 && (u.id === responsible ||
          u.username === responsible ||
          u.id === order.data.owner_id || u.id === order.data.created_by));
      if (target && target.id !== ctx.user.id) {
        ctx.notifications.push({
          userIds: [target.id], type: 'crm_followup',
          title: '订单已交货，待回访 Follow-up due',
          body: `订单 ${order.orderNo} 已交货，请回访客户做满意度调查。回访日期：${order.data.survey_due_date}`,
          link: 'bulk', tableName: 'bulk_orders',
        });
      }
    }
  }
  return pickup;
}
async function wh2OpPickupVoid(ctx) {
  await wh2ClerkGate(ctx, 'pickup', 'pickup');
  const pickup = wh2FindPickup(ctx);
  if (!['open', 'scanned'].includes(pickup.status)) {
    throw wh2Conflict('pickup_not_voidable',
      `提货单状态是 ${pickup.status}，不能作废。Pickup is ${pickup.status}; it cannot be voided.`);
  }
  for (const bagId of pickup.bagIds || []) {
    const bag = ctx.state.bags.get(bagId);
    if (bag && bag.pickupId === pickup.id && bag.status === 'reserved') {
      bag.status = 'in_stock';
      bag.pickupId = null;
      wh2MarkDirty(ctx.state, 'bags', bag);
    }
  }
  pickup.status = 'void';
  pickup.voidReason = wh2Str(ctx.payload.reason, 500) || null;
  wh2MarkDirty(ctx.state, 'pickups', pickup);
  wh2Movement(ctx, {
    type: 'pickup_void', orderNo: pickup.orderNo,
    reason: pickup.voidReason,
    meta: { pickupId: pickup.id, code: pickup.code },
  });
  return pickup;
}

// ----- stock count (locks items until done/cancelled) -----
function wh2FindCount(ctx) {
  const id = wh2Str(ctx.payload.countId || ctx.payload.count_id || ctx.payload.id, 128);
  const count = id ? ctx.state.counts.get(id) : null;
  if (!count) throw wh2Conflict('count_not_found', '找不到这张盘点单。Count sheet not found.');
  return count;
}
function wh2CountUpsertLine(count, line) {
  count.lines = (count.lines || []).filter((l) => {
    if (line.rollId) return l.rollId !== line.rollId;
    if (line.bagId) return l.bagId !== line.bagId;
    return !(l.itemId === line.itemId && !l.rollId && !l.bagId);
  });
  count.lines.push(line);
}
function wh2CountRollLine(ctx, count, roll, countedQty) {
  const itemId = wh2ResolveItemId(ctx.state, roll.itemId);
  if (!count.itemIds.includes(itemId)) {
    throw wh2Conflict('count_item_out_of_scope',
      '这一卷不在本次盘点范围内。This roll is outside the count scope.');
  }
  const counted = Number.isFinite(wh2Num(countedQty))
    ? wh2Num(countedQty) : Number(roll.metres) || 0;
  const line = {
    itemId, rollId: roll.id, rollCode: roll.code,
    found: true, countedQty: wh2Round(counted), unit: 'metre', at: ctx.at,
  };
  wh2CountUpsertLine(count, line);
  return line;
}
function wh2CountBagLine(ctx, count, bag) {
  count.finishedScope = true;
  const line = {
    itemId: bag.itemId || null, bagId: bag.id, bagCode: bag.code,
    orderNo: bag.orderNo, bagNo: bag.bagNo,
    found: true, countedQty: 1, unit: 'bag', at: ctx.at,
  };
  wh2CountUpsertLine(count, line);
  return line;
}
function wh2CountAccessoryLine(ctx, count, item, countedQty) {
  if (!count.itemIds.includes(item.id)) {
    throw wh2Conflict('count_item_out_of_scope',
      '这个货品不在本次盘点范围内。This item is outside the count scope.');
  }
  const counted = wh2Num(countedQty);
  if (!Number.isFinite(counted) || counted < 0) {
    throw new Wh2OpError('invalid_request',
      '盘点数量要填0或大于0的数。Counted quantity must be 0 or more.');
  }
  const line = {
    itemId: item.id, rollId: null, bagId: null,
    found: true, countedQty: wh2Round(counted),
    unit: item.unit, at: ctx.at,
  };
  wh2CountUpsertLine(count, line);
  return line;
}
// The PDA sends grouped frontend lines (scannedRollCodes /
// countedQty / scannedBagCodes) as a snapshot on scan/review/submit.
// Ingest that snapshot into server lines so accessory counted
// quantities and finished-bag scans are not lost on upload.
function wh2IngestCountLines(ctx, count) {
  const lines = ctx.payload.lines;
  if (!Array.isArray(lines)) return;
  count.frontendLines = wh2Clone(lines);
  for (const ln of lines) {
    if (!ln || typeof ln !== 'object') continue;
    if (Array.isArray(ln.scannedRollCodes)) {
      for (const code of ln.scannedRollCodes) {
        const roll = [...ctx.state.rolls.values()].find((r) =>
          String(r.code).toLowerCase() === String(code).toLowerCase());
        if (roll) wh2CountRollLine(ctx, count, roll);
      }
    }
    if (Array.isArray(ln.scannedBagCodes)) {
      count.finishedScope = true;
      for (const code of ln.scannedBagCodes) {
        const bag = [...ctx.state.bags.values()].find((b) =>
          String(b.code).toLowerCase() === String(code).toLowerCase());
        if (bag) wh2CountBagLine(ctx, count, bag);
      }
    }
    if (ln.kind === 'accessory' && ln.itemId &&
        ln.countedQty !== '' && ln.countedQty !== null &&
        ln.countedQty !== undefined) {
      const item = ctx.state.items.get(wh2ResolveItemId(ctx.state, ln.itemId));
      if (item) wh2CountAccessoryLine(ctx, count, item, ln.countedQty);
    }
    if (ln.rollId && ctx.state.rolls.has(ln.rollId) && ln.found !== false) {
      wh2CountRollLine(ctx, count, ctx.state.rolls.get(ln.rollId), ln.countedQty);
    }
    if (ln.bagId && ctx.state.bags.has(ln.bagId) && ln.found !== false) {
      wh2CountBagLine(ctx, count, ctx.state.bags.get(ln.bagId));
    }
  }
}
async function wh2OpCountStart(ctx) {
  await wh2ClerkGate(ctx, 'count', 'count');
  const p = ctx.payload;
  let itemIds = Array.isArray(p.itemIds) ? p.itemIds.map((x) => wh2Str(x, 128)).filter(Boolean) : [];
  const scope = p.scope && typeof p.scope === 'object' ? p.scope : {};
  if (!itemIds.length && Array.isArray(scope.itemIds)) {
    itemIds = scope.itemIds.map((x) => wh2Str(x, 128)).filter(Boolean);
  }
  if (!itemIds.length && Array.isArray(p.lines)) {
    itemIds = p.lines.map((l) => l && wh2Str(l.itemId, 128)).filter(Boolean);
  }
  const kind = p.kind || scope.kind;
  if (!itemIds.length && (kind === 'fabric' || kind === 'accessory')) {
    itemIds = [...ctx.state.items.values()]
      .filter((i) => i.kind === kind && i.active !== false).map((i) => i.id);
  }
  if (!itemIds.length) {
    throw new Wh2OpError('invalid_request',
      '盘点要选货品范围。Count scope (itemIds or kind) is required.');
  }
  const resolved = [...new Set(itemIds.map((id) => {
    const item = wh2FindItem(ctx.state, { itemId: id, code: id });
    if (!item) throw wh2Conflict('item_not_found', `找不到货品 ${id}。Item ${id} not found.`);
    return item.id;
  }))];
  const locked = wh2LockedItemIds(ctx.state);
  const overlap = resolved.filter((id) => locked.has(id));
  if (overlap.length) {
    throw wh2Conflict('count_overlap',
      '有货品正在另一张盘点单里盘点。Some items are already in another open count.');
  }
  const id = wh2Str(p.countId || p.id, 128) || `count-${ctx.op.client_id}`;
  if (!wh2ValidId(id) || ctx.state.counts.has(id)) {
    throw wh2Conflict('duplicate_count', '这张盘点单已存在。This count sheet already exists.');
  }
  const count = {
    id,
    scope: { itemIds: resolved, kind: kind || null },
    itemIds: resolved,
    lines: [],
    frontendLines: Array.isArray(p.lines) ? wh2Clone(p.lines) : [],
    finishedScope: false,
    createdBy: ctx.user.id,
    createdByName: ctx.user.username,
    createdByPersonId: ctx.actorPerson ? ctx.actorPerson.id : null,
    reviewer: null,
    status: 'open',
    createdAt: Date.now(),
  };
  wh2IngestCountLines(ctx, count);
  wh2MarkDirty(ctx.state, 'counts', count);
  wh2Movement(ctx, {
    type: 'count_start', meta: { countId: id, itemIds: resolved },
  });
  return count;
}
async function wh2OpCountScan(ctx) {
  await wh2ClerkGate(ctx, 'count', 'count');
  const count = wh2FindCount(ctx);
  if (!['open', 'review'].includes(count.status)) {
    throw wh2Conflict('count_not_open',
      `盘点单状态是 ${count.status}，不能再扫。Count is ${count.status}; no more scanning.`);
  }
  wh2IngestCountLines(ctx, count);
  const p = ctx.payload;
  let line = null;
  const bareCode = wh2Str(p.code, 128);
  const rollByCode = bareCode ? [...ctx.state.rolls.values()].find((r) =>
    String(r.code).toLowerCase() ===
      wh2BareCode(bareCode, 'ZPTB-ROLL').toLowerCase()) : null;
  const bagByCode = bareCode ? [...ctx.state.bags.values()].find((b) =>
    String(b.code).toLowerCase() ===
      wh2BareCode(bareCode, 'ZPTB-FBAG').toLowerCase()) : null;
  if (p.rollId || p.rollCode || rollByCode) {
    const roll = rollByCode && !p.rollId && !p.rollCode ? rollByCode : wh2FindRoll(ctx);
    line = wh2CountRollLine(ctx, count, roll, p.metres ?? p.qty);
    if (p.found === false) line.found = false;
  } else if (p.bagId || p.bagCode || bagByCode) {
    const bag = bagByCode && !p.bagId && !p.bagCode ? bagByCode : wh2FindBag(ctx);
    line = wh2CountBagLine(ctx, count, bag);
  } else if (p.itemId || p.itemCode || p.countedQty !== undefined) {
    const item = wh2PayloadItem(ctx, null);
    line = wh2CountAccessoryLine(ctx, count, item,
      p.countedQty ?? p.qty ?? p.quantity);
  } else if (Array.isArray(p.lines)) {
    // Snapshot-only save (accessory counted qty typed on the PDA).
    line = (count.lines || [])[(count.lines || []).length - 1] || null;
  } else {
    throw new Wh2OpError('invalid_request',
      '盘点扫码要带布卷/成品袋/货品。Count scan needs a roll, bag or item.');
  }
  wh2MarkDirty(ctx.state, 'counts', count);
  wh2Movement(ctx, {
    type: 'count_scan', itemId: line ? line.itemId : null,
    rollId: line ? line.rollId || null : null,
    bagId: line ? line.bagId || null : null,
    qty: line ? line.countedQty : null, unit: line ? line.unit : null,
    meta: { countId: count.id, found: line ? line.found : null },
  });
  return count;
}
function wh2CountReviewLines(ctx, count) {
  const accStock = wh2AccessoryStock(ctx.state);
  const lines = [];
  const scannedRollIds = new Set();
  const scannedBagIds = new Set();
  for (const line of count.lines || []) {
    if (line.rollId) {
      scannedRollIds.add(line.rollId);
      const roll = ctx.state.rolls.get(line.rollId);
      const systemQty = roll && roll.status === 'in_stock'
        ? Number(roll.metres) || 0 : 0;
      const countedQty = line.found === false ? 0 : Number(line.countedQty) || 0;
      lines.push({
        ...line, systemQty: wh2Round(systemQty),
        countedQty: wh2Round(countedQty),
        diff: wh2Round(countedQty - systemQty),
      });
    } else if (line.bagId) {
      scannedBagIds.add(line.bagId);
      const bag = ctx.state.bags.get(line.bagId);
      const systemQty = bag && ['in_stock', 'reserved'].includes(bag.status) ? 1 : 0;
      const countedQty = line.found === false ? 0 : 1;
      lines.push({
        ...line, systemQty, countedQty,
        diff: countedQty - systemQty, unit: 'bag',
      });
    } else {
      const item = ctx.state.items.get(line.itemId);
      const systemQty = item && item.kind === 'accessory'
        ? accStock.get(item.id) || 0
        : [...ctx.state.rolls.values()]
            .filter((r) => wh2ResolveItemId(ctx.state, r.itemId) === line.itemId &&
              r.status === 'in_stock')
            .reduce((sum, r) => sum + (Number(r.metres) || 0), 0);
      lines.push({
        ...line, systemQty: wh2Round(systemQty),
        diff: wh2Round((Number(line.countedQty) || 0) - systemQty),
      });
    }
  }
  // In-stock rolls in scope that nobody scanned are missing lines.
  for (const roll of ctx.state.rolls.values()) {
    if (roll.status !== 'in_stock') continue;
    const itemId = wh2ResolveItemId(ctx.state, roll.itemId);
    if (!count.itemIds.includes(itemId)) continue;
    if (scannedRollIds.has(roll.id)) continue;
    const scannedForItem = (count.lines || []).some((l) =>
      l.rollId && l.itemId === itemId);
    const frontendLine = (count.frontendLines || []).find((l) =>
      l && l.kind === 'fabric' &&
      wh2ResolveItemId(ctx.state, l.itemId) === itemId);
    if (!scannedForItem && !frontendLine) continue;
    lines.push({
      itemId, rollId: roll.id, rollCode: roll.code, found: false,
      countedQty: 0, systemQty: wh2Round(Number(roll.metres) || 0),
      diff: wh2Round(-(Number(roll.metres) || 0)), unit: 'metre',
      missing: true,
    });
  }
  // Finished bags: once a finished-bag count starts, in-stock bags
  // nobody scanned are missing.
  if (count.finishedScope === true) {
    for (const bag of ctx.state.bags.values()) {
      if (bag.status !== 'in_stock') continue;
      if (scannedBagIds.has(bag.id)) continue;
      lines.push({
        itemId: bag.itemId || null, bagId: bag.id, bagCode: bag.code,
        orderNo: bag.orderNo, bagNo: bag.bagNo, found: false,
        countedQty: 0, systemQty: 1, diff: -1, unit: 'bag',
        missing: true,
      });
    }
  }
  return lines;
}
async function wh2OpCountReview(ctx) {
  await wh2ClerkGate(ctx, 'count', 'count');
  const count = wh2FindCount(ctx);
  if (ctx.payload.status === 'cancelled' || ctx.payload.cancel === true) {
    if (!['open', 'review'].includes(count.status)) {
      throw wh2Conflict('count_not_open', '这张盘点单不能取消。This count cannot be cancelled.');
    }
    wh2IngestCountLines(ctx, count);
    count.status = 'cancelled';
    wh2MarkDirty(ctx.state, 'counts', count);
    wh2Movement(ctx, { type: 'count_cancel', meta: { countId: count.id } });
    return count;
  }
  if (!['open', 'review'].includes(count.status)) {
    throw wh2Conflict('count_not_open',
      `盘点单状态是 ${count.status}，不能复核。Count is ${count.status}; it cannot be reviewed.`);
  }
  wh2IngestCountLines(ctx, count);
  count.reviewLines = wh2CountReviewLines(ctx, count);
  count.lines = count.reviewLines;
  count.reviewer = ctx.user.username;
  count.status = 'review';
  wh2MarkDirty(ctx.state, 'counts', count);
  wh2Movement(ctx, {
    type: 'count_review',
    meta: { countId: count.id,
      differences: count.reviewLines.filter((l) => l.diff !== 0).length },
  });
  return count;
}
async function wh2OpCountSubmit(ctx) {
  await wh2ClerkGate(ctx, 'count', 'count');
  const count = wh2FindCount(ctx);
  if (ctx.payload.cancel === true) {
    if (!['open', 'review'].includes(count.status)) {
      throw wh2Conflict('count_not_open', '这张盘点单不能取消。This count cannot be cancelled.');
    }
    count.status = 'cancelled';
    wh2MarkDirty(ctx.state, 'counts', count);
    wh2Movement(ctx, { type: 'count_cancel', meta: { countId: count.id } });
    return count;
  }
  if (!['open', 'review'].includes(count.status)) {
    throw wh2Conflict('count_not_open',
      `盘点单状态是 ${count.status}，不能提交。Count is ${count.status}; it cannot be submitted.`);
  }
  wh2IngestCountLines(ctx, count);
  count.reviewLines = wh2CountReviewLines(ctx, count);
  count.lines = count.reviewLines;
  const differences = count.reviewLines.filter((l) => l.diff !== 0);
  if (!differences.length) {
    count.status = 'done';
    count.finishedAt = Date.now();
    wh2MarkDirty(ctx.state, 'counts', count);
    wh2Movement(ctx, {
      type: 'count_done', meta: { countId: count.id, differences: 0 },
    });
    return count;
  }
  count.status = 'pending_approval';
  wh2MarkDirty(ctx.state, 'counts', count);
  const approval = wh2CreateApproval(ctx, 'count_adjust', {
    countId: count.id, lines: differences,
  }, wh2Str(ctx.payload.reason, 500) ||
    `盘点差异 ${differences.length} 项待审批`);
  count.approvalId = approval.id;
  wh2MarkDirty(ctx.state, 'counts', count);
  wh2Movement(ctx, {
    type: 'count_submit',
    meta: { countId: count.id, differences: differences.length,
      approvalId: approval.id },
  });
  return count;
}

// ----- domestic check -----
async function wh2OpDomesticCheck(ctx) {
  await wh2ClerkGate(ctx, 'domesticCheck', 'domesticCheck');
  const ref = wh2DomesticRef(ctx);
  if (!ref) {
    throw new Wh2OpError('invalid_request',
      '国内查货要带采购单和行号。Domestic check needs poId and lineKey.');
  }
  const p = ctx.payload;
  let check = wh2PurchaseCheckEntity(ctx.state, ref.po.id, ref.row.lineKey);
  if (!check) check = wh2SynthesizedCheck(ctx.state, ref.po, ref.row);
  const item = wh2FindItem(ctx.state, {
    itemId: p.itemId || check.itemId, code: p.itemCode || check.itemCode,
  });
  if (item) check.itemId = item.id;
  if (p.receivedDelta !== undefined || p.addReceivedQty !== undefined) {
    const delta = wh2Num(p.receivedDelta ?? p.addReceivedQty);
    if (!Number.isFinite(delta) || delta < 0) {
      throw new Wh2OpError('invalid_request', '到货数量不对。Invalid received quantity.');
    }
    check.receivedQty = wh2Round((Number(check.receivedQty) || 0) + delta);
  } else if (p.receivedQty !== undefined) {
    const received = wh2Num(p.receivedQty);
    if (!Number.isFinite(received) || received < 0) {
      throw new Wh2OpError('invalid_request', '到货数量不对。Invalid received quantity.');
    }
    check.receivedQty = wh2Round(received);
  }
  for (const field of ['shortage', 'damaged']) {
    if (p[field] !== undefined) {
      const v = wh2Num(p[field]);
      if (!Number.isFinite(v) || v < 0) {
        throw new Wh2OpError('invalid_request', `${field} 数量不对。Invalid ${field}.`);
      }
      check[field] = wh2Round(v);
    }
  }
  if (check.receivedQty < (Number(check.stockedQty) || 0) - 0.0005) {
    throw wh2Conflict('received_below_stocked',
      '查收数量不能小于已入库数量。Received quantity cannot be below stocked quantity.');
  }
  check.orderedQty = ref.row.orderedQty;
  check.unit = ref.row.unit || check.unit;
  const rawStatus = wh2Str(p.status, 32);
  check.status = (check.stockedQty > 0 &&
      check.stockedQty >= check.receivedQty - 0.0005 && check.receivedQty > 0)
    ? 'complete'
    : check.receivedQty > 0
      ? (check.stockedQty > 0 ? 'partial' : 'checked')
      : (rawStatus === 'pending' ? 'pending' : 'pending');
  if (Number.isFinite(wh2Num(p.shortage))) {
    check.shortage = Math.max(0, wh2Round(check.shortage || 0));
  }
  check.checkedBy = ctx.actorPerson ? ctx.actorPerson.name : ctx.user.username;
  check.checkedAt = ctx.at;
  wh2MarkDirty(ctx.state, 'purchaseChecks', check);
  wh2Movement(ctx, {
    type: 'domestic_check', itemId: check.itemId,
    qty: check.receivedQty, unit: check.unit,
    reason: wh2Str(p.reason, 500) || null,
    meta: { poId: ref.po.id, lineKey: ref.row.lineKey,
      shortage: check.shortage, damaged: check.damaged,
      stockedQty: check.stockedQty },
  });
  return check;
}

// ----- approvals / grants / reprint / exceptions -----
async function wh2OpApprovalRequest(ctx) {
  if (!wh2Perm(ctx.user, 'query') && !wh2Perm(ctx.user, 'records') &&
      !wh2Perm(ctx.user, 'pdaDevice')) {
    throw wh2Forbidden('missing permission warehouse2.query （仓储查询）');
  }
  if (ctx.payload.cardCode || ctx.payload.personCode || ctx.payload.card_code) {
    ctx.actorPerson = await wh2ValidateCard(ctx.state, ctx.payload);
  }
  const kind = wh2Str(ctx.payload.kind, 64);
  if (!kind) throw new Wh2OpError('invalid_request', '审批类型不能为空。Approval kind is required.');
  if (kind === 'count_diff') {
    const countId = wh2Str(ctx.payload.countId ||
      (ctx.payload.payload && ctx.payload.payload.countId), 128);
    const existing = [...ctx.state.approvals.values()].find((a) =>
      a.status === 'pending' && a.kind === 'count_adjust' &&
      a.payload && a.payload.countId === countId);
    if (existing) return existing;
  }
  const approval = wh2CreateApproval(ctx, kind,
    ctx.payload.payload && typeof ctx.payload.payload === 'object'
      ? ctx.payload.payload : ctx.payload,
    wh2Str(ctx.payload.reason, 500) || null);
  wh2Movement(ctx, {
    type: 'approval_request',
    reason: approval.reason,
    meta: { approvalId: approval.id, kind },
  });
  return approval;
}
function wh2ApplyApproval(ctx, approval) {
  const ap = approval.payload || {};
  if (approval.kind === 'bag_void') {
    const bag = ctx.state.bags.get(ap.bagId);
    if (!bag) throw wh2Conflict('bag_not_found', '找不到这一袋成品。Bag not found.');
    if (bag.status === 'picked') {
      throw wh2Conflict('bag_already_picked', '这一袋已提走，不能作废。Bag already picked up.');
    }
    if (bag.pickupId) {
      const pickup = ctx.state.pickups.get(bag.pickupId);
      if (pickup && ['open', 'scanned'].includes(pickup.status)) {
        pickup.bagIds = pickup.bagIds.filter((id) => id !== bag.id);
        pickup.scannedBagIds = (pickup.scannedBagIds || []).filter((id) => id !== bag.id);
        wh2MarkDirty(ctx.state, 'pickups', pickup);
      }
    }
    bag.status = 'void';
    bag.pickupId = null;
    bag.voidReason = approval.reason || 'approved void';
    wh2MarkDirty(ctx.state, 'bags', bag);
    wh2Movement(ctx, {
      type: 'bag_void', bagId: bag.id, itemId: bag.itemId,
      orderNo: bag.orderNo, qty: bag.total, unit: 'pcs',
      reason: approval.reason, meta: { code: bag.code, approvalId: approval.id },
    });
    ctx.stockChanged = true;
    return bag;
  }
  if (approval.kind === 'count_adjust' || approval.kind === 'count_diff') {
    const count = ctx.state.counts.get(ap.countId);
    if (!count) throw wh2Conflict('count_not_found', '找不到这张盘点单。Count sheet not found.');
    for (const line of count.reviewLines || count.lines || []) {
      if (!line.diff) continue;
      if (line.rollId) {
        const roll = ctx.state.rolls.get(line.rollId);
        if (!roll) continue;
        if (line.found === false || line.countedQty === 0) {
          if (roll.status === 'in_stock') {
            roll.status = 'void';
            roll.voidReason = 'count missing';
          }
        } else {
          roll.status = 'in_stock';
          roll.metres = wh2Round(line.countedQty);
          roll.orderNo = null;
        }
        wh2MarkDirty(ctx.state, 'rolls', roll);
        wh2Movement(ctx, {
          type: 'count_adjust', itemId: line.itemId, rollId: roll.id,
          qty: line.diff, unit: 'metre',
          meta: { kind: 'fabric', countId: count.id, approvalId: approval.id,
            systemQty: line.systemQty, countedQty: line.countedQty },
        });
      } else if (line.bagId) {
        const bag = ctx.state.bags.get(line.bagId);
        if (bag) {
          if (line.found === false || line.countedQty === 0) {
            if (bag.status === 'in_stock') {
              bag.status = 'void';
              bag.voidReason = 'count missing';
            }
          } else if (['void', 'picked'].includes(bag.status)) {
            bag.status = 'in_stock';
            bag.pickupId = null;
          }
          wh2MarkDirty(ctx.state, 'bags', bag);
          wh2Movement(ctx, {
            type: 'count_adjust', itemId: line.itemId, bagId: bag.id,
            orderNo: bag.orderNo, qty: line.diff, unit: 'bag',
            meta: { kind: 'finished', countId: count.id, approvalId: approval.id,
              systemQty: line.systemQty, countedQty: line.countedQty },
          });
        }
      } else {
        const item = ctx.state.items.get(line.itemId);
        wh2Movement(ctx, {
          type: 'count_adjust', itemId: line.itemId,
          qty: line.diff, unit: line.unit || (item && item.unit),
          meta: { kind: item ? item.kind : 'accessory', countId: count.id,
            approvalId: approval.id, systemQty: line.systemQty,
            countedQty: line.countedQty },
        });
        if (item && item.kind === 'fabric') {
          // Quantity-only fabric count: adjust via a correction roll
          // is not invented; the movement records the difference and
          // rolls must be recounted roll-by-roll to change metres.
          ctx.countFabricQtyOnly = true;
        }
      }
    }
    count.status = 'done';
    count.finishedAt = Date.now();
    wh2MarkDirty(ctx.state, 'counts', count);
    ctx.stockChanged = true;
    return count;
  }
  if (approval.kind === 'closed_roll_return') {
    const roll = ctx.state.rolls.get(ap.rollId);
    if (!roll) throw wh2Conflict('roll_not_found', '找不到这一卷布。Roll not found.');
    wh2AssertNotLocked(ctx.state, roll.itemId);
    if (roll.status !== 'closed') {
      throw wh2Conflict('roll_not_closed', '这一卷已不是关闭状态。Roll is no longer closed.');
    }
    const metres = wh2Round(Number(ap.metres ?? ap.returnedMetres) || 0);
    roll.status = metres > 0 ? 'in_stock' : 'closed';
    roll.metres = metres;
    roll.returnedMetres = metres;
    roll.orderNo = null;
    wh2MarkDirty(ctx.state, 'rolls', roll);
    wh2Movement(ctx, {
      type: 'return_roll', itemId: roll.itemId, rollId: roll.id,
      orderNo: ap.orderNo || null, qty: metres, unit: 'metre',
      reason: approval.reason,
      meta: { code: roll.code, approvalId: approval.id, closedRollReturn: true },
    });
    ctx.stockChanged = true;
    return roll;
  }
  if (approval.kind === 'stock_adjust' || approval.kind === 'accessory_adjust') {
    const item = wh2FindItem(ctx.state, { itemId: ap.itemId, code: ap.itemCode });
    if (!item) throw wh2Conflict('item_not_found', '找不到这个货品。Item not found.');
    wh2Movement(ctx, {
      type: 'stock_adjust', itemId: item.id,
      qty: wh2Round(Number(ap.qty ?? ap.diff) || 0), unit: ap.unit || item.unit,
      reason: approval.reason,
      meta: { kind: item.kind, approvalId: approval.id },
    });
    ctx.stockChanged = true;
    return item;
  }
  // substitution / over_issue / generic kinds: approval itself is
  // the artefact later operations reference by approvalId.
  return approval;
}
async function wh2OpApprovalDecide(ctx) {
  if (wh2Perm(ctx.user, 'pdaDevice') && !wh2Perm(ctx.user, 'approve')) {
    await wh2CardGate(ctx, null, 'approve');
  } else if (!wh2Perm(ctx.user, 'approve')) {
    throw wh2Forbidden('missing permission warehouse2.approve （仓储审批）');
  }
  const id = wh2Str(ctx.payload.approvalId || ctx.payload.id, 128);
  const approval = id ? ctx.state.approvals.get(id) : null;
  if (!approval) throw wh2Conflict('approval_not_found', '找不到这条审批。Approval not found.');
  if (approval.status !== 'pending') {
    throw wh2Conflict('approval_not_pending',
      `这条审批已${approval.status === 'approved' ? '通过' : '驳回'}。Approval already ${approval.status}.`);
  }
  let deciderPerson = null;
  if (ctx.payload.cardCode || ctx.payload.personCode || ctx.payload.card_code) {
    deciderPerson = await wh2ValidateCard(ctx.state, ctx.payload);
    ctx.actorPerson = deciderPerson;
  }
  const requesterPerson = approval.requestedByPersonId
    ? wh2PersonById(ctx.state, approval.requestedByPersonId) : null;
  if (approval.requestedBy === ctx.user.id ||
      (deciderPerson && approval.requestedByPersonId === deciderPerson.id) ||
      (requesterPerson && requesterPerson.userId === ctx.user.id)) {
    throw wh2Forbidden(
      '不能审批自己提交的申请。You cannot approve your own request.');
  }
  const approve = ctx.payload.approve === true ||
    ctx.payload.decision === 'approve' || ctx.payload.decision === 'approved' ||
    ctx.payload.status === 'approved';
  const reject = ctx.payload.approve === false ||
    ctx.payload.decision === 'reject' || ctx.payload.decision === 'rejected' ||
    ctx.payload.status === 'rejected';
  if (!approve && !reject) {
    throw new Wh2OpError('invalid_request',
      '审批要选通过或驳回。Approval decision (approve/reject) is required.');
  }
  let entity = approval;
  if (approve) entity = wh2ApplyApproval(ctx, approval);
  else if (approval.kind === 'count_adjust' || approval.kind === 'count_diff') {
    const count = ctx.state.counts.get((approval.payload || {}).countId);
    if (count && count.status === 'pending_approval') {
      count.status = 'cancelled';
      count.cancelReason = wh2Str(ctx.payload.reason, 500) || 'approval rejected';
      wh2MarkDirty(ctx.state, 'counts', count);
      entity = count;
    }
  }
  approval.status = approve ? 'approved' : 'rejected';
  approval.decidedBy = ctx.user.id;
  approval.decidedByName = ctx.user.username;
  approval.decidedAt = Date.now();
  approval.decisionReason = wh2Str(ctx.payload.reason, 500) || null;
  wh2MarkDirty(ctx.state, 'approvals', approval);
  wh2Movement(ctx, {
    type: approve ? 'approval_approve' : 'approval_reject',
    reason: approval.decisionReason,
    meta: { approvalId: approval.id, kind: approval.kind },
  });
  if (approval.requestedBy && approval.requestedBy !== ctx.user.id) {
    ctx.notifications.push({
      userIds: [approval.requestedBy], type: 'warehouse2_approval_decision',
      title: approve ? '仓储审批已通过 Warehouse approval approved'
        : '仓储审批被驳回 Warehouse approval rejected',
      body: `仓储审批（${approval.kind}）已${approve ? '通过' : '驳回'}。`,
      link: 'warehouse', tableName: 'wh2_approvals',
    });
  }
  return approval;
}
async function wh2OpTempGrantCreate(ctx) {
  if (wh2Perm(ctx.user, 'pdaDevice') && !wh2Perm(ctx.user, 'tempGrant')) {
    await wh2CardGate(ctx, null, 'tempGrant');
  } else if (!wh2Perm(ctx.user, 'tempGrant')) {
    throw wh2Forbidden('missing permission warehouse2.tempGrant （临时授权）');
  }
  const p = ctx.payload;
  const personId = wh2Str(p.personId || p.person_id, 128);
  const person = personId ? wh2PersonById(ctx.state, personId) : null;
  if (!person) throw wh2Conflict('person_not_found', '找不到这个人。Person not found.');
  const expiresAt = Number(p.expiresAt ?? p.expires_at);
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    throw new Wh2OpError('invalid_request',
      '临时授权要有将来的到期时间。Temporary grant needs a future expiry time.');
  }
  const grant = {
    id: wh2Str(p.grantId || p.id, 128) || `grant-${ctx.op.client_id}`,
    personId: person.id,
    personName: person.name,
    orderNo: wh2Str(p.orderNo || p.order_no, 64) || null,
    action: 'issue',
    expiresAt,
    grantedBy: ctx.user.id,
    grantedByName: ctx.user.username,
    revoked: false,
    status: 'active',
    reason: wh2Str(p.reason, 500) || null,
    createdAt: Date.now(),
  };
  if (!wh2ValidId(grant.id) || ctx.state.grants.has(grant.id)) {
    throw wh2Conflict('duplicate_grant', '这条临时授权已存在。This grant already exists.');
  }
  wh2MarkDirty(ctx.state, 'grants', grant);
  wh2Movement(ctx, {
    type: 'temp_grant_create', orderNo: grant.orderNo,
    reason: grant.reason,
    meta: { grantId: grant.id, personId: person.id, expiresAt },
  });
  return grant;
}
async function wh2OpTempGrantRevoke(ctx) {
  if (wh2Perm(ctx.user, 'pdaDevice') && !wh2Perm(ctx.user, 'tempGrant')) {
    await wh2CardGate(ctx, null, 'tempGrant');
  } else if (!wh2Perm(ctx.user, 'tempGrant')) {
    throw wh2Forbidden('missing permission warehouse2.tempGrant （临时授权）');
  }
  const id = wh2Str(ctx.payload.grantId || ctx.payload.id, 128);
  const grant = id ? ctx.state.grants.get(id) : null;
  if (!grant) throw wh2Conflict('grant_not_found', '找不到这条临时授权。Grant not found.');
  grant.revoked = true;
  grant.status = 'revoked';
  grant.revokedBy = ctx.user.id;
  grant.revokedAt = Date.now();
  wh2MarkDirty(ctx.state, 'grants', grant);
  wh2Movement(ctx, {
    type: 'temp_grant_revoke', orderNo: grant.orderNo,
    meta: { grantId: grant.id, personId: grant.personId },
  });
  return grant;
}
async function wh2OpLabelReprint(ctx) {
  if (wh2Perm(ctx.user, 'pdaDevice')) {
    await wh2CardGate(ctx, null, 'labelReprint');
  } else if (!wh2Perm(ctx.user, 'query') && !wh2Perm(ctx.user, 'records') &&
      !wh2Perm(ctx.user, 'catalogEdit')) {
    throw wh2Forbidden('missing permission warehouse2.query （仓储查询）');
  }
  const p = ctx.payload;
  const kind = wh2Str(p.kind || p.entityKind, 32);
  let entity = null;
  let code = null;
  if (kind === 'roll' || p.rollId || p.rollCode) {
    entity = wh2FindRoll(ctx);
    code = `ZPTB-ROLL:${entity.code}`;
  } else if (kind === 'bag' || p.bagId || p.bagCode) {
    entity = wh2FindBag(ctx);
    code = `ZPTB-FBAG:${entity.code}`;
  } else if (kind === 'pickup' || p.pickupId || p.pickupCode) {
    entity = wh2FindPickup(ctx);
    code = `ZPTB-PICKUP:${entity.code}`;
  } else if (kind === 'person') {
    throw new Wh2OpError('card_rotate_required',
      '个人卡不能补打原码（服务器只存哈希），请在卡片管理里换新码打印。' +
      'Personal cards cannot reprint the old code; rotate the card in card management.');
  } else {
    const item = wh2PayloadItem(ctx, null);
    entity = item;
    code = item.kind === 'accessory'
      ? `ZPTB-ACCBAG:${item.code}` : `ZPTB-ITEM:${item.code}`;
  }
  const copies = Math.min(100, Math.max(1, Number(p.copies) || 1));
  wh2Movement(ctx, {
    type: 'label_reprint',
    itemId: entity.itemId || (entity.kind ? entity.id : null),
    rollId: kind === 'roll' || p.rollId || p.rollCode ? entity.id : null,
    bagId: kind === 'bag' || p.bagId || p.bagCode ? entity.id : null,
    orderNo: entity.orderNo || null,
    qty: copies, unit: 'label',
    reason: wh2Str(p.reason, 500) || null,
    meta: { code, copies },
  });
  return { ...wh2Clone(entity), labelCode: code, copies };
}
async function wh2OpExceptionResolve(ctx) {
  if (wh2Perm(ctx.user, 'pdaDevice') && !wh2Perm(ctx.user, 'approve')) {
    await wh2CardGate(ctx, null, 'approve');
  } else if (!wh2Perm(ctx.user, 'approve')) {
    throw wh2Forbidden('missing permission warehouse2.approve （仓储审批）');
  }
  const id = wh2Str(ctx.payload.exceptionId || ctx.payload.id, 160);
  const exception = id ? ctx.state.exceptions.get(id) : null;
  if (!exception) throw wh2Conflict('exception_not_found', '找不到这条异常。Exception not found.');
  exception.status = 'resolved';
  exception.resolvedBy = ctx.user.id;
  exception.resolvedByName = ctx.user.username;
  exception.resolvedAt = Date.now();
  exception.resolution = wh2Str(ctx.payload.resolution || ctx.payload.reason, 500) || null;
  wh2MarkDirty(ctx.state, 'exceptions', exception);
  wh2Movement(ctx, {
    type: 'exception_resolve', reason: exception.resolution,
    meta: { exceptionId: exception.id, exceptionType: exception.type },
  });
  return exception;
}

async function applyWh2Op(ctx) {
  switch (ctx.op.type) {
    case 'item_upsert': return wh2OpItemUpsert(ctx);
    case 'item_disable': return wh2OpItemDisable(ctx);
    case 'item_merge': return wh2OpItemMerge(ctx);
    case 'roll_inbound_prepare': return wh2OpRollInboundPrepare(ctx);
    case 'roll_inbound_confirm': return wh2OpRollInboundConfirm(ctx);
    case 'roll_inbound_cancel': return wh2OpRollInboundCancel(ctx);
    case 'accessory_inbound': return wh2OpAccessoryInbound(ctx);
    case 'accessory_issue': return wh2OpAccessoryIssue(ctx);
    case 'accessory_return': return wh2OpAccessoryReturn(ctx);
    case 'bag_inbound_prepare': return wh2OpBagInboundPrepare(ctx);
    case 'bag_inbound_confirm': return wh2OpBagInboundConfirm(ctx);
    case 'bag_inbound_cancel': return wh2OpBagInboundCancel(ctx);
    case 'bag_void_request': return wh2OpBagVoidRequest(ctx);
    case 'issue_roll': return wh2OpIssueRoll(ctx);
    case 'return_roll': return wh2OpReturnRoll(ctx);
    case 'close_roll_no_remnant': return wh2OpCloseRollNoRemnant(ctx);
    case 'non_order_issue': return wh2OpNonOrderIssue(ctx);
    case 'pickup_create': return wh2OpPickupCreate(ctx);
    case 'pickup_scan': return wh2OpPickupScan(ctx);
    case 'pickup_sign': return wh2OpPickupSign(ctx);
    case 'pickup_void': return wh2OpPickupVoid(ctx);
    case 'count_start': return wh2OpCountStart(ctx);
    case 'count_scan': return wh2OpCountScan(ctx);
    case 'count_review': return wh2OpCountReview(ctx);
    case 'count_submit': return wh2OpCountSubmit(ctx);
    case 'domestic_check': return wh2OpDomesticCheck(ctx);
    case 'approval_request': return wh2OpApprovalRequest(ctx);
    case 'approval_decide': return wh2OpApprovalDecide(ctx);
    case 'temp_grant_create': return wh2OpTempGrantCreate(ctx);
    case 'temp_grant_revoke': return wh2OpTempGrantRevoke(ctx);
    case 'label_reprint': return wh2OpLabelReprint(ctx);
    case 'exception_resolve': return wh2OpExceptionResolve(ctx);
    default:
      throw new Wh2OpError('unknown_operation',
        `未知仓储操作 ${ctx.op.type}。Unknown warehouse operation ${ctx.op.type}.`);
  }
}

// ----- warehouse v2 HTTP handlers -----
async function handleWarehouseV2Bootstrap(req, env, user) {
  if (!wh2Perm(user, 'query') && !wh2Perm(user, 'pdaDevice')) {
    throw new HttpError(403, 'forbidden',
      'missing permission warehouse2.query （仓储查询）');
  }
  const state = await loadWh2State(env.DB);
  const epochs = await readClearEpochs(env.DB);
  const purchaseOrdersLite = wh2PurchaseOrdersLite(state, user);
  const purchaseChecks = [];
  const seenChecks = new Set();
  for (const poLite of purchaseOrdersLite) {
    const po = state.poById.get(poLite.id);
    for (const row of poLite.rows) {
      const check = wh2SynthesizedCheck(state, po, row);
      purchaseChecks.push(check);
      seenChecks.add(check.poId + ':' + check.lineKey);
    }
  }
  for (const check of state.purchaseChecks.values()) {
    if (!seenChecks.has(check.poId + ':' + check.lineKey) &&
        purchaseOrdersLite.some((po) => po.id === check.poId)) {
      purchaseChecks.push(wh2Clone(check));
    }
  }
  const canRecords = wh2Perm(user, 'records') || wh2Perm(user, 'query') ||
    wh2Perm(user, 'pdaDevice');
  const movements = canRecords
    ? [...state.movements.values()].sort((a, b) => (a.at || 0) - (b.at || 0))
    : [];
  const approvals = [...state.approvals.values()].filter((a) =>
    wh2Perm(user, 'approve') || a.requestedBy === user.id);
  const exceptions = [...state.exceptions.values()].filter((e) =>
    wh2Perm(user, 'approve') || canRecords || e.userId === user.id);
  const accStock = wh2AccessoryStock(state);
  return json({
    ok: true,
    version: ZPTB_VERSION,
    serverTime: Date.now(),
    clearEpoch: epochs.warehouse || 0,
    items: [...state.items.values()].sort((a, b) =>
      String(a.code).localeCompare(String(b.code))),
    rolls: [...state.rolls.values()],
    bags: [...state.bags.values()],
    accessoryStock: [...accStock.entries()].map(([itemId, qty]) => {
      const item = state.items.get(itemId);
      return { itemId, code: item ? item.code : null, qty,
        unit: item ? item.unit : null };
    }),
    movements,
    people: wh2People(state),
    grants: [...state.grants.values()],
    purchaseChecks,
    pickups: [...state.pickups.values()],
    counts: [...state.counts.values()],
    approvals,
    exceptions,
    ordersLite: wh2OrdersLite(state),
    purchaseOrdersLite,
  }, 200, req);
}
async function handleWarehouseV2Catalog(req, env, user) {
  const allowed = wh2Perm(user, 'query') || wh2Perm(user, 'pdaDevice') ||
    hasPerm(user.permissions, 'bulk', 'view') ||
    hasPerm(user.permissions, 'procurement', 'view') ||
    hasPerm(user.permissions, 'suit', 'view');
  if (!allowed) {
    throw new HttpError(403, 'forbidden',
      'missing permission warehouse2.query （仓储查询）');
  }
  const state = await loadWh2State(env.DB);
  const epochs = await readClearEpochs(env.DB);
  return json({
    ok: true,
    version: ZPTB_VERSION,
    serverTime: Date.now(),
    clearEpoch: epochs.warehouse || 0,
    items: wh2CatalogSummary(state),
  }, 200, req);
}
function wh2PayloadHashInput(op) {
  const payload = wh2Clone(op.payload || {});
  delete payload.cardCode;
  delete payload.personCode;
  delete payload.card_code;
  return canonicalJson({ type: op.type, payload });
}
async function handleWarehouseV2Sync(req, env, user) {
  const anyPerm = WAREHOUSE2_KEYS.some((k) => wh2Perm(user, k));
  if (!anyPerm) {
    throw new HttpError(403, 'forbidden',
      'missing permission warehouse2.query （仓储查询）');
  }
  const body = await readJson(req);
  const operations = body.operations;
  if (!Array.isArray(operations) || operations.length > 500) {
    throw new HttpError(400, 'invalid_request',
      'operations must be an array of at most 500');
  }
  let state = await loadWh2State(env.DB);
  const epochs = await readClearEpochs(env.DB);
  const clearEpoch = epochs.warehouse || 0;
  // Idempotency ledger for the submitted client_ids.
  const clientIds = operations
    .map((op) => op && typeof op.client_id === 'string' ? op.client_id : null)
    .filter(Boolean);
  for (let i = 0; i < clientIds.length; i += 90) {
    const chunk = [...new Set(clientIds.slice(i, i + 90))];
    if (!chunk.length) continue;
    const res = await env.DB.prepare(
      `SELECT client_id, type, payload_hash, result FROM wh2_operations
       WHERE client_id IN (${chunk.map(() => '?').join(',')})`,
    ).bind(...chunk).all();
    for (const r of res.results || []) state.operations.set(r.client_id, r);
  }
  const results = [];
  let stockChanged = false;
  const sendNotifications = async (notifications) => {
    for (const n of notifications) {
      for (const userId of [...new Set(n.userIds)]) {
        await notifyUser(env.DB, {
          userId, type: n.type, title: n.title, body: n.body,
          link: n.link, tableName: n.tableName,
        });
      }
    }
  };
  const recordConflict = async (op, payloadHash, err) => {
    const p = (op && op.payload) || {};
    const safe = (v, n = 128) => {
      const t = v == null ? '' : String(v).trim().slice(0, n);
      return /person|token|password|hash|signature/i.test(t) ? '' : t;
    };
    const context = {};
    const put = (k, v) => { const t = safe(v); if (t) context[k] = t; };
    put('operationType', op.type);
    put('itemCode', p.itemCode || p.code);
    put('rollCode', p.rollCode || p.code);
    put('bagCode', p.bagCode);
    put('orderNo', p.orderNo);
    put('poId', p.poId || p.purchaseOrderId);
    put('lineKey', p.lineKey);
    put('actorName', p.actorName || p.actor || p.personName);
    put('followClerk', p.followClerk || p.clerkName);
    const qty = p.qty != null ? p.qty : (p.metres != null ? p.metres :
      (p.returnedMetres != null ? p.returnedMetres : p.domesticQty));
    if (qty != null && Number.isFinite(Number(qty))) context.qty = Number(qty);
    if (err.context && typeof err.context === 'object') {
      for (const [k, v] of Object.entries(err.context)) {
        if (typeof v === 'number' && Number.isFinite(v)) context[k] = v;
        else put(k, v);
      }
    }
    const exception = {
      id: `exc-${op.client_id}`.slice(0, 160),
      client_id: op.client_id,
      type: err.code || 'conflict',
      detail: err.message,
      operationType: op.type,
      context,
      status: 'open',
      userId: user.id,
      username: user.username,
      createdAt: Date.now(),
    };
    const result = {
      client_id: op.client_id, ok: false, duplicate: false,
      conflict: true, error: err.code || 'conflict',
      detail: err.message, entity: exception,
    };
    if (!state.exceptions.has(exception.id)) {
      wh2MarkDirty(state, 'exceptions', exception);
    }
    try {
      await wh2Persist(env.DB, user, state, {
        client_id: op.client_id, type: op.type,
        payload_hash: payloadHash, result,
      });
    } catch {
      wh2RollbackDirty(state);
      state = await loadWh2State(env.DB);
    }
    state.operations.set(op.client_id, {
      client_id: op.client_id, type: op.type,
      payload_hash: payloadHash, result: JSON.stringify(result),
    });
    // Approvers hear about conflicts; nobody else is broadcast to.
    const ctx = { state, user, notifications: [] };
    wh2NotifyApprovers(ctx,
      '仓储冲突待处理 Warehouse conflict',
      `${user.username} 上传的仓储操作（${op.type}）冲突：${err.message}`);
    await sendNotifications(ctx.notifications);
    return result;
  };

  for (const op of operations) {
    if (!op || typeof op !== 'object' ||
        typeof op.client_id !== 'string' ||
        !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(op.client_id) ||
        typeof op.type !== 'string' ||
        !op.payload || typeof op.payload !== 'object' || Array.isArray(op.payload)) {
      results.push({
        client_id: op && typeof op.client_id === 'string' ? op.client_id : null,
        ok: false, duplicate: false, conflict: false,
        error: 'invalid_operation',
        detail: '操作格式不对。Invalid operation format.',
        entity: null,
      });
      continue;
    }
    const payloadHash = await sha256Hex(wh2PayloadHashInput(op));
    const existingOp = state.operations.get(op.client_id);
    if (existingOp) {
      if (existingOp.payload_hash && existingOp.payload_hash !== payloadHash) {
        const err = wh2Conflict('client_id_reused',
          '同一个操作编号被用在不同内容上，已记录异常。' +
          'This client_id was reused with different content; recorded as an exception.');
        const exception = {
          id: `exc-reuse-${op.client_id}`.slice(0, 160),
          client_id: op.client_id, type: err.code, detail: err.message,
          operationType: op.type, status: 'open',
          userId: user.id, username: user.username, createdAt: Date.now(),
        };
        if (!state.exceptions.has(exception.id)) {
          wh2MarkDirty(state, 'exceptions', exception);
          try { await wh2Persist(env.DB, user, state, null); }
          catch { wh2RollbackDirty(state); state = await loadWh2State(env.DB); }
        }
        results.push({
          client_id: op.client_id, ok: false, duplicate: false,
          conflict: true, error: err.code, detail: err.message,
          entity: exception,
        });
        continue;
      }
      let stored = null;
      try { stored = JSON.parse(existingOp.result); } catch { stored = null; }
      results.push(stored
        ? { ...stored, duplicate: true }
        : { client_id: op.client_id, ok: true, duplicate: true,
            conflict: false, error: null, entity: null });
      continue;
    }
    if (!WH2_OP_TYPES.has(op.type)) {
      results.push({
        client_id: op.client_id, ok: false, duplicate: false,
        conflict: false, error: 'unknown_operation',
        detail: `未知仓储操作 ${op.type}。Unknown warehouse operation ${op.type}.`,
        entity: null,
      });
      continue;
    }
    const opClearEpoch = Number(op.payload.clearEpoch ?? op.clearEpoch);
    if (clearEpoch && Number.isFinite(opClearEpoch) && opClearEpoch < clearEpoch) {
      results.push(await recordConflict(op, payloadHash, wh2Conflict(
        'stale_clear_epoch',
        '这条操作是清空仓储之前录的，已作废，请刷新拉取后重新操作。' +
        'This operation predates the warehouse clear and was dropped; Refresh / Pull and redo it.')));
      continue;
    }
    // Frontend payloads carry a redundant entity snapshot plus flat
    // fields; flat fields win, snapshot fills the rest.
    const flatPayload = { ...op.payload };
    for (const snapKey of ['entity', 'item', 'roll', 'bag', 'pickup',
      'count', 'approval', 'grant', 'check', 'purchaseCheck', 'person']) {
      const snap = op.payload[snapKey];
      if (snap && typeof snap === 'object' && !Array.isArray(snap)) {
        for (const [k, v] of Object.entries(snap)) {
          if (flatPayload[k] === undefined) flatPayload[k] = v;
        }
      }
    }
    const snapIdField = {
      item: 'itemId', roll: 'rollId', bag: 'bagId', pickup: 'pickupId',
      count: 'countId', approval: 'approvalId', grant: 'grantId',
      person: 'personId',
    };
    for (const [snapKey, idField] of Object.entries(snapIdField)) {
      const snap = op.payload[snapKey];
      if (snap && typeof snap === 'object' && snap.id &&
          flatPayload[idField] === undefined) {
        flatPayload[idField] = snap.id;
      }
    }
    op.payload = flatPayload;
    const at = Number.isFinite(Number(op.at)) && Number(op.at) > 0
      ? Number(op.at) : Date.now();
    const ctx = {
      state, user, op, payload: op.payload, at,
      actorPerson: null, followClerk: null, tempGrant: null,
      notifications: [], stockChanged: false,
    };
    state._dirty.clear();
    state._dirtyOrders.clear();
    try {
      const entity = await applyWh2Op(ctx);
      const result = {
        client_id: op.client_id, ok: true, duplicate: false,
        conflict: false, error: null,
        entity: entity ? wh2Clone(entity) : null,
      };
      await wh2Persist(env.DB, user, state, {
        client_id: op.client_id, type: op.type,
        payload_hash: payloadHash, result,
      });
      state.operations.set(op.client_id, {
        client_id: op.client_id, type: op.type,
        payload_hash: payloadHash, result: JSON.stringify(result),
      });
      if (ctx.stockChanged) stockChanged = true;
      await sendNotifications(ctx.notifications);
      results.push(result);
    } catch (err) {
      if (err instanceof Wh2OpError && err.persist) {
        // Keep the partial state (e.g. signaturePending) plus the
        // exception, and record the operation so a re-upload of the
        // same queue item does not loop forever.
        const exception = {
          id: `exc-${op.client_id}`.slice(0, 160),
          client_id: op.client_id, type: err.code, detail: err.message,
          operationType: op.type, status: 'open',
          userId: user.id, username: user.username, createdAt: Date.now(),
        };
        if (!state.exceptions.has(exception.id)) {
          wh2MarkDirty(state, 'exceptions', exception);
        }
        const result = {
          client_id: op.client_id, ok: false, duplicate: false,
          conflict: err.conflict, error: err.code, detail: err.message,
          entity: exception,
        };
        try {
          await wh2Persist(env.DB, user, state, {
            client_id: op.client_id, type: op.type,
            payload_hash: payloadHash, result,
          });
          state.operations.set(op.client_id, {
            client_id: op.client_id, type: op.type,
            payload_hash: payloadHash, result: JSON.stringify(result),
          });
        } catch {
          wh2RollbackDirty(state);
          state = await loadWh2State(env.DB);
        }
        results.push(result);
        continue;
      }
      const wasDirty = state._dirty.size > 0 || state._dirtyOrders.size > 0;
      wh2RollbackDirty(state);
      if (err instanceof Wh2OpError && err.conflict) {
        results.push(await recordConflict(op, payloadHash, err));
        continue;
      }
      if (err instanceof Wh2OpError) {
        // Permission / validation errors are retryable after fixing
        // the cause, so they are not written to the ledger.
        results.push({
          client_id: op.client_id, ok: false, duplicate: false,
          conflict: false, error: err.code, detail: err.message,
          entity: null,
        });
        continue;
      }
      // Unexpected failure. If it came from the persist batch, a
      // version guard or the ledger PK lost a race: reload and
      // answer duplicate/conflict instead of overwriting. Anything
      // else is reported per-operation so the rest of the queue
      // still uploads.
      const raced = await env.DB.prepare(
        'SELECT client_id, payload_hash, result FROM wh2_operations WHERE client_id = ?',
      ).bind(op.client_id).first().catch(() => null);
      state = await loadWh2State(env.DB);
      if (raced && raced.payload_hash === payloadHash) {
        let stored = null;
        try { stored = JSON.parse(raced.result); } catch { stored = null; }
        results.push(stored
          ? { ...stored, duplicate: true }
          : { client_id: op.client_id, ok: true, duplicate: true,
              conflict: false, error: null, entity: null });
        continue;
      }
      if (wasDirty) {
        results.push(await recordConflict(op, payloadHash, wh2Conflict(
          'version_conflict',
          '服务器上的数据刚被改过，这条操作没有覆盖，请刷新拉取后核对。' +
          'Server data changed underneath this operation; it was not overwritten. Refresh / Pull and check.')));
        continue;
      }
      results.push({
        client_id: op.client_id, ok: false, duplicate: false,
        conflict: false, error: 'internal_error',
        detail: '服务器处理这条操作时出错，请重试。Server error on this operation; please retry.',
        entity: null,
      });
    }
  }
  if (stockChanged) await evaluateLowStock(env.DB, {});
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'warehouse2_sync',
    tableName: 'wh2_operations', rowId: null,
    detail: JSON.stringify({
      operations: operations.length,
      ok: results.filter((r) => r.ok).length,
      conflicts: results.filter((r) => r.conflict).length,
    }),
  });
  return json({
    ok: true,
    version: ZPTB_VERSION,
    results,
    serverTime: Date.now(),
    clearEpoch,
  }, 200, req);
}
async function handleWarehouseV2Cards(req, env, user) {
  if (!wh2Perm(user, 'cardManage')) {
    throw new HttpError(403, 'forbidden',
      'missing permission warehouse2.cardManage （个人卡管理）');
  }
  const body = await readJson(req);
  const action = wh2Str(body.action, 32) || 'create';
  if (!['create', 'rotate', 'disable', 'update'].includes(action)) {
    throw new HttpError(400, 'invalid_request', 'invalid card action');
  }
  const state = await loadWh2State(env.DB);
  const people = wh2People(state);
  let person = null;
  const personId = wh2Str(body.personId || body.person_id || body.id, 128);
  const userId = wh2Str(body.userId || body.user_id, 128);
  if (personId) person = people.find((p) => p.id === personId) || null;
  if (!person && userId) person = people.find((p) => p.userId === userId) || null;
  if (action !== 'create' && !person) {
    throw new HttpError(404, 'person_not_found', '找不到这个人。Person not found.');
  }
  if (action === 'create' && person && body.allowExisting !== true) {
    throw new HttpError(409, 'person_exists',
      '这个人已有个人卡，换码请用 rotate。This person already has a card; use rotate for a new code.');
  }
  const name = wh2Str(body.name, 100) || (person && person.name) || '';
  if (!name) {
    throw new HttpError(400, 'invalid_request',
      '个人卡要有姓名。Card holder name is required.');
  }
  const id = person ? person.id
    : (personId && wh2ValidId(personId) ? personId
      : userId || `person-${crypto.randomUUID()}`);
  const permsInput = body.permissions || body.roles;
  const permissions = {};
  for (const role of WH2_CARD_ROLES) {
    permissions[role] = permsInput && typeof permsInput[role] === 'boolean'
      ? permsInput[role]
      : (person ? person.permissions[role] === true : false);
  }
  const existingOverride = state.people.get(id) ||
    [...state.people.values()].find((p) =>
      (p.userId && p.userId === (userId || (person && person.userId))));
  const override = {
    ...(existingOverride ? wh2Clone(existingOverride) : {}),
    id,
    name,
    userId: userId || (person && person.userId) || null,
    duty: wh2Str(body.duty, 64) || (person && person.duty) || '',
    permissions,
    cardVersion: person ? Number(person.cardVersion) || 0 : 0,
    cardCodeHash: person ? person.cardCodeHash : null,
    active: body.active !== undefined ? body.active !== false
      : (person ? person.active !== false : true),
    createdAt: existingOverride ? existingOverride.createdAt : Date.now(),
  };
  override.user_id = override.userId;
  override.roles = permissions;
  let rawCode = null;
  if (action === 'create' || action === 'rotate') {
    override.cardVersion = (Number(override.cardVersion) || 0) + 1;
    override.active = true;
    const randomCode = bytesToBase64Url(randomBytes(18));
    rawCode = `ZPTB-PERSON2:${id}:${override.cardVersion}:${randomCode}`;
    override.cardCodeHash = await sha256Hex(rawCode);
  } else if (action === 'disable') {
    override.active = false;
    override.cardVersion = (Number(override.cardVersion) || 0) + 1;
    override.cardCodeHash = null;
  }
  state._dirty.clear();
  state._dirtyOrders.clear();
  wh2MarkDirty(state, 'people', override);
  await wh2Persist(env.DB, user, state, null);
  await logAudit(env.DB, {
    userId: user.id, username: user.username,
    action: 'warehouse2_card_' + action,
    tableName: 'wh2_people', rowId: id,
    detail: `${name} v${override.cardVersion}`,
  });
  const freshState = await loadWh2State(env.DB);
  const saved = wh2PersonById(freshState, id);
  return json({
    ok: true,
    person: saved,
    // The raw printable code is returned exactly once, here. Only
    // its hash is stored; bootstrap returns the hash for offline
    // validation on the PDA.
    cardCode: rawCode,
    code: rawCode,
    printableCode: rawCode,
  }, action === 'create' ? 201 : 200, req);
}

// ----- low stock on warehouse v2 -----
async function evaluateLowStockV2(db) {
  const settings = await getLowStockSettings(db);
  const state = await loadWh2State(db);
  const summary = wh2CatalogSummary(state);
  // Recipients keep the configured list, but stock figures only go
  // to accounts that may query warehouse v2 (admins included).
  const usersRes = await db.prepare(
    'SELECT id, username, role, duty, permissions FROM users WHERE disabled = 0',
  ).all();
  const canQuery = new Set((usersRes.results || []).filter((u) => {
    const perms = parsePermissions(u.permissions, u.role, u.duty || '', u.username || '');
    return hasPerm(perms, 'warehouse2', 'query');
  }).map((u) => u.id));
  const recipients = settings.recipients.filter((id) => canQuery.has(id));
  const alertRes = await db.prepare('SELECT code, notified FROM low_stock_alerts').all();
  const prev = new Map((alertRes.results || []).map((r) => [r.code, r.notified === 1]));
  const now = Date.now();
  const seen = new Set();
  for (const item of summary) {
    if (item.active === false || item.mergedInto) continue;
    seen.add(item.code);
    const threshold = Number.isFinite(Number(item.lowThreshold)) &&
        item.lowThreshold !== null
      ? Number(item.lowThreshold) : settings.threshold;
    const lowUnit = wh2UnitKind(item.lowUnit);
    const qty = item.kind === 'fabric' && lowUnit === 'roll'
      ? item.rolls : item.stockQty;
    const unit = item.kind === 'fabric'
      ? (lowUnit === 'roll' ? '卷 rolls' : '米 metres')
      : (item.unit || 'pcs');
    const isLow = qty <= threshold;
    const wasNotified = prev.get(item.code) === true;
    if (isLow) {
      let notified = wasNotified;
      if (!wasNotified) {
        const namePart = item.nameZh || item.nameEn
          ? `（${item.nameZh || item.nameEn}）` : '';
        const body = `库存不足：${item.code}${namePart}仅剩 ${qty} ${unit}，` +
          `低于设定的 ${threshold} ${unit}。Low stock: ${item.code} has ${qty} ${unit} left.`;
        let delivered = 0;
        for (const userId of recipients) {
          if (await notifyUser(db, {
            userId, type: 'low_stock', title: '库存不足提醒',
            body, link: 'warehouse-lookup', tableName: 'wh2_items',
          })) delivered++;
        }
        notified = delivered > 0;
      }
      await db.prepare(
        `INSERT INTO low_stock_alerts (code, notified, threshold, quantity, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(code) DO UPDATE SET notified = excluded.notified,
           threshold = excluded.threshold, quantity = excluded.quantity,
           updated_at = excluded.updated_at`,
      ).bind(item.code, notified ? 1 : 0, threshold, qty, now).run();
    } else if (wasNotified) {
      await db.prepare(
        `INSERT INTO low_stock_alerts (code, notified, threshold, quantity, updated_at)
         VALUES (?, 0, ?, ?, ?)
         ON CONFLICT(code) DO UPDATE SET notified = 0,
           threshold = excluded.threshold, quantity = excluded.quantity,
           updated_at = excluded.updated_at`,
      ).bind(item.code, threshold, qty, now).run();
    }
  }
  for (const code of prev.keys()) {
    if (!seen.has(code)) {
      await db.prepare('DELETE FROM low_stock_alerts WHERE code = ?').bind(code).run();
    }
  }
}

// ----- AI stock facts on warehouse v2 -----
async function aiWarehouseV2Facts(db, user, q, wantStale, wantReplenish) {
  if (!wh2Perm(user, 'query')) {
    return 'The user has NO permission to view warehouse stock (warehouse2.query). Do not give any stock figures.';
  }
  const state = await loadWh2State(db);
  const summary = wh2CatalogSummary(state);
  const settings = await getLowStockSettings(db);
  const entries = summary.filter((i) => i.active !== false && !i.mergedInto)
    .map((i) => ({
      code: i.code,
      name: [i.nameZh, i.nameEn].filter(Boolean).join(' '),
      kind: i.kind,
      qty: i.stockQty,
      unit: i.kind === 'fabric' ? 'metres' : (i.unit || 'pcs'),
      rolls: i.rolls,
      reserved: i.reserved,
      available: i.available,
      threshold: i.lowThreshold !== null && i.lowThreshold !== undefined
        ? Number(i.lowThreshold) : settings.threshold,
    }));
  const parts = [];
  if (wantStale || wantReplenish) {
    const now = Date.now();
    const byItem = new Map();
    for (const m of state.movements.values()) {
      if (!m.itemId) continue;
      const id = wh2ResolveItemId(state, m.itemId);
      let rec = byItem.get(id);
      if (!rec) { rec = { lastMoveAt: 0, out30: 0, out90: 0 }; byItem.set(id, rec); }
      const at = Number(m.at) || 0;
      if (at > rec.lastMoveAt) rec.lastMoveAt = at;
      if (['issue_roll', 'accessory_issue', 'non_order_issue'].includes(m.type)) {
        if (now - at <= 30 * 86400000) rec.out30 += Number(m.qty) || 0;
        if (now - at <= 90 * 86400000) rec.out90 += Number(m.qty) || 0;
      }
    }
    const enriched = entries.map((e) => {
      const item = [...state.items.values()].find((i) => i.code === e.code);
      const rec = (item && byItem.get(item.id)) || {};
      return {
        ...e,
        idleDays: rec.lastMoveAt
          ? Math.floor((now - rec.lastMoveAt) / 86400000) : null,
        out30: rec.out30 || 0, out90: rec.out90 || 0,
      };
    });
    if (wantStale) {
      const stale = enriched
        .filter((e) => e.qty > 0 && e.idleDays !== null && e.idleDays >= 60)
        .sort((a, b) => b.idleDays - a.idleDays);
      parts.push('Slow-moving stock (qty > 0 and no warehouse movement for 60+ days): ' +
        stale.length + '.' + (stale.length
          ? '\n' + stale.slice(0, 20).map((e) =>
              `${e.code} ${e.name} | qty ${e.qty} ${e.unit} | no movement for ${e.idleDays} day(s)`).join('\n')
          : ' None.'));
    }
    if (wantReplenish) {
      const rows = [];
      for (const e of enriched) {
        const dailyOut = e.out90 / 90;
        const coverDays = dailyOut > 0 ? Math.floor(e.qty / dailyOut) : null;
        const low = e.qty <= e.threshold;
        if (!low && !(coverDays !== null && coverDays < 30)) continue;
        const suggest = dailyOut > 0
          ? Math.max(0, Math.ceil(dailyOut * 30 - e.qty)) : null;
        rows.push({ ...e, coverDays, suggest });
      }
      rows.sort((a, b) => (a.coverDays === null ? 9999 : a.coverDays) -
        (b.coverDays === null ? 9999 : b.coverDays));
      parts.push('Replenishment check (low stock, or under 30 days of stock at the ' +
        'last-90-days issue rate; suggested qty is an estimate for ~30 days, ' +
        'the human decides): ' + rows.length + ' item(s).' + (rows.length
          ? '\n' + rows.slice(0, 20).map((e) =>
              `${e.code} ${e.name} | qty ${e.qty} ${e.unit} | threshold ${e.threshold} | ` +
              `issued last 90d ${e.out90}` +
              (e.coverDays !== null ? ` | ~${e.coverDays} day(s) of stock left` : ' | no recent issue') +
              (e.suggest !== null && e.suggest > 0 ? ` | suggested restock ~${e.suggest} ${e.unit} (estimate)` : '')
            ).join('\n')
          : ' None.'));
    }
    return parts.join('\n');
  }
  const cleaned = q.replace(/库存|还剩多少|还剩|低库存|多少|查询|查一下|查|stock|inventory|low|how much|how many|left|remaining/g, ' ');
  const tokens = cleaned.split(/[\s,，。？?！!、:：;；/\\|()（）[\]"']+/).filter((t) => t.length >= 2);
  const matched = tokens.length
    ? entries.filter((e) => tokens.some((t) =>
        e.code.toLowerCase().includes(t) || e.name.toLowerCase().includes(t)))
    : [];
  const low = entries.filter((e) => e.qty <= e.threshold);
  const line = (e) => `${e.code} ${e.name} | ${e.kind === 'fabric'
    ? `${e.rolls} roll(s), ${e.qty} metres` : `qty ${e.qty} ${e.unit}`} | ` +
    `reserved ${e.reserved} | available ${e.available}`;
  if (matched.length) {
    parts.push('Matching warehouse stock:\n' + matched.slice(0, 30).map(line).join('\n'));
  } else if (tokens.length && !q.includes('低库存') && !q.includes('low stock')) {
    parts.push('No warehouse stock item matched the keyword in the question.');
  }
  if (q.includes('低库存') || q.includes('low stock') || !matched.length) {
    parts.push(`Low-stock items (at/below threshold): ${low.length}.` + (low.length
      ? '\n' + low.slice(0, 30).map(line).join('\n')
      : ' None.'));
  }
  return parts.join('\n');
}

// ---------- TV big-screen control (v43, 2026.12.28.7) ----------
//
// Factory-overview TVs register themselves (no account), show a
// one-time 6-digit pairing code, and are paired/named from the
// Workbench Settings by 老板 / 文员A / admin only. The server stores
// only SHA-256 hashes of the device token and the pairing code
// (the code hash is salted with the device id, so a leaked table
// cannot be rainbow-tabled back to live codes). Control commands
// queue in tv_commands while a TV is offline; the TV picks them up
// on heartbeat and acks each result. Unpairing deletes the device
// row, so its token stops working (next heartbeat 401) and the TV
// registers again for a fresh pairing code.

const TV_PAIRING_TTL_MS = 10 * 60 * 1000;
const TV_ONLINE_WINDOW_MS = 2 * 60 * 1000;
const TV_REGISTER_MAX_PER_WINDOW = 10; // creations per IP / 15 min
const TV_REGISTER_FAIL_MAX = 10; // bad device tokens per IP / 15 min
const TV_PAIR_FAIL_MAX = 10; // bad pairing codes per account+IP / 15 min
const TV_LATEST_APP = {
  version_code: 5,
  version_name: '1.4',
  apk_url: '/api/tv/ZPTB-Factory-Overview-TV.apk',
};
const TV_MODULE_KEYS = ['orders', 'quality', 'team', 'attendance', 'okr', 'trend', 'fsa', 'nps', 'stock', 'due_pay'];
const TV_COMMAND_TYPES = ['refresh', 'restart', 'clear_cache', 'check_update', 'hide_all', 'show_data'];

function tvDefaultSettings() {
  const modules = {};
  for (const k of TV_MODULE_KEYS) modules[k] = true;
  return {
    auto_refresh: true,
    hide_all: false,
    announcement: '',
    modules,
    thresholds: { quality_red: 95, overdue_red: 1, low_stock_red: 1 },
    schedule: { enabled: false, on_time: '07:00', off_time: '19:00' },
  };
}

// Merge-and-clean: unknown keys are dropped, wrong types keep the
// current value, numbers are clamped. Partial updates therefore
// work, and a full settings object from the control page round-trips.
function sanitizeTvSettings(input, base) {
  const out = tvDefaultSettings();
  const src = base && typeof base === 'object' ? base : {};
  const inc = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const pickBool = (v, fallback) => (typeof v === 'boolean' ? v : fallback);
  out.auto_refresh = pickBool(inc.auto_refresh, pickBool(src.auto_refresh, true));
  out.hide_all = pickBool(inc.hide_all, pickBool(src.hide_all, false));
  const ann = typeof inc.announcement === 'string' ? inc.announcement
    : (typeof src.announcement === 'string' ? src.announcement : '');
  out.announcement = ann.trim().slice(0, 120);
  const srcMod = src.modules && typeof src.modules === 'object' ? src.modules : {};
  const incMod = inc.modules && typeof inc.modules === 'object' && !Array.isArray(inc.modules) ? inc.modules : {};
  for (const k of TV_MODULE_KEYS) out.modules[k] = pickBool(incMod[k], pickBool(srcMod[k], true));
  const clampNum = (v, fallback, min, max, round) => {
    const n = typeof v === 'number' && Number.isFinite(v) ? v : fallback;
    const c = Math.min(max, Math.max(min, n));
    return round ? Math.round(c) : c;
  };
  const srcTh = src.thresholds && typeof src.thresholds === 'object' ? src.thresholds : {};
  const incTh = inc.thresholds && typeof inc.thresholds === 'object' && !Array.isArray(inc.thresholds) ? inc.thresholds : {};
  out.thresholds.quality_red = clampNum(incTh.quality_red, clampNum(srcTh.quality_red, 95, 0, 100, false), 0, 100, false);
  out.thresholds.overdue_red = clampNum(incTh.overdue_red, clampNum(srcTh.overdue_red, 1, 0, 1000000, true), 0, 1000000, true);
  out.thresholds.low_stock_red = clampNum(incTh.low_stock_red, clampNum(srcTh.low_stock_red, 1, 0, 1000000, true), 0, 1000000, true);
  const srcSch = src.schedule && typeof src.schedule === 'object' ? src.schedule : {};
  const incSch = inc.schedule && typeof inc.schedule === 'object' && !Array.isArray(inc.schedule) ? inc.schedule : {};
  const pickTime = (v, fallback) => (typeof v === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(v) ? v : fallback);
  out.schedule.enabled = pickBool(incSch.enabled, pickBool(srcSch.enabled, false));
  out.schedule.on_time = pickTime(incSch.on_time, pickTime(srcSch.on_time, '07:00'));
  out.schedule.off_time = pickTime(incSch.off_time, pickTime(srcSch.off_time, '19:00'));
  return out;
}
function parseTvSettings(raw) {
  let obj = null;
  try { obj = JSON.parse(raw || '{}'); } catch { obj = null; }
  return sanitizeTvSettings(null, obj && typeof obj === 'object' ? obj : null);
}
function tvPublicCommand(row) {
  let payload = {};
  try { payload = JSON.parse(row.payload || '{}'); } catch { payload = {}; }
  let result = row.result ?? null;
  if (typeof result === 'string' && result.startsWith('{')) {
    try { result = JSON.parse(result); } catch { /* keep raw string */ }
  }
  return {
    id: row.id,
    device_id: row.device_id,
    type: row.type,
    payload,
    status: row.status,
    result,
    created_by_name: row.created_by_name || '',
    created_at: row.created_at,
    expires_at: row.expires_at,
    delivered_at: row.delivered_at ?? null,
    acked_at: row.acked_at ?? null,
  };
}
// Never includes token_hash / pairing_code_hash.
function tvPublicDevice(row, now, pendingCount = 0, pendingList = [], recent = []) {
  return {
    id: row.id,
    name: row.name || '',
    paired: row.paired === 1,
    online: !!row.last_seen_at && now - row.last_seen_at <= TV_ONLINE_WINDOW_MS,
    last_seen_at: row.last_seen_at ?? null,
    last_data_updated_at: row.last_data_updated_at ?? null,
    app_version: row.app_version || '',
    settings: parseTvSettings(row.settings),
    pending_commands: pendingCount,
    pending_command_list: pendingList,
    recent_commands: recent,
    paired_at: row.paired_at ?? null,
    created_at: row.created_at,
  };
}
function requireTvControl(user) {
  if (user.role === 'admin' || user.duty === '老板' || user.duty === '文员A') return;
  throw new HttpError(403, 'forbidden', 'TV control requires boss / Clerk A / admin （老板/文员A/管理员）');
}
async function tvExpireCommands(db, now, deviceId = null) {
  const sql = deviceId
    ? "UPDATE tv_commands SET status = 'expired' WHERE device_id = ? AND status IN ('pending', 'delivered') AND expires_at <= ?"
    : "UPDATE tv_commands SET status = 'expired' WHERE status IN ('pending', 'delivered') AND expires_at <= ?";
  const stmt = db.prepare(sql);
  await (deviceId ? stmt.bind(deviceId, now) : stmt.bind(now)).run();
}
// Device-token auth for register-with-token / heartbeat / ack.
// Throws 401 on any mismatch (unknown device, revoked token, ...).
async function tvDeviceAuth(req, env, { countRegisterFailure = false } = {}) {
  const deviceId = (req.headers.get('X-TV-Device') || '').trim();
  const token = (req.headers.get('X-TV-Token') || '').trim();
  const failKey = `tv-register-fail:${clientIp(req)}`;
  if (countRegisterFailure) await checkRateLimit(env.DB, failKey, TV_REGISTER_FAIL_MAX);
  let row = null;
  if (deviceId && token && deviceId.length <= 128 && token.length <= 256) {
    row = await env.DB.prepare('SELECT * FROM tv_devices WHERE id = ?').bind(deviceId).first();
    if (row && (!row.token_hash || row.token_hash !== await sha256Hex(token))) row = null;
  }
  if (!row) {
    if (countRegisterFailure) await recordRateFailure(env.DB, failKey, TV_REGISTER_FAIL_MAX);
    throw new HttpError(401, 'device_unauthorized', 'TV device token invalid or revoked; register again');
  }
  return row;
}
async function tvNewPairingCode(db, deviceId, now) {
  const active = await db.prepare(
    'SELECT id, pairing_code_hash FROM tv_devices WHERE paired = 0 AND pairing_code_hash IS NOT NULL AND pairing_expires_at > ? AND id <> ?',
  ).bind(now, deviceId).all();
  const others = active.results || [];
  for (let attempt = 0; attempt < 20; attempt++) {
    const n = crypto.getRandomValues(new Uint32Array(1))[0] % 1000000;
    const code = String(n).padStart(6, '0');
    let clash = false;
    for (const other of others) {
      if (await sha256Hex(`${other.id}:${code}`) === other.pairing_code_hash) { clash = true; break; }
    }
    if (!clash) {
      return { code, hash: await sha256Hex(`${deviceId}:${code}`), expires_at: now + TV_PAIRING_TTL_MS };
    }
  }
  throw new HttpError(500, 'pairing_code_unavailable');
}
function tvAppVersion(body) {
  return body && typeof body.app_version === 'string' ? body.app_version.trim().slice(0, 64) : '';
}
function tvDataUpdatedAt(body) {
  const v = body ? body.last_data_updated_at : null;
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) return Math.round(v);
  if (typeof v === 'string' && v.trim()) {
    const t = Date.parse(v);
    if (Number.isFinite(t) && t > 0) return t;
  }
  return null;
}

// ---------- TV factory overview data (2026.12.28.17) ----------
// One aggregate feed for the factory-overview TV, from ZPTB data
// ONLY (attendance / QC / orders / warehouse / FSA / NPS in this
// system; the old factory server is not used). Aggregates only:
// no names, customers, phone numbers or money. Anything with no
// data yet is null with a '--' display, never a sample figure.
// Production output from the process table waits for the full
// import (production_output.status = 'waiting_full_import'); the
// imported samples feed only the Completion rate (completed =
// all processes ended OR QC-registered, deduped by bundle;
// total = distinct goods_id+bundling in the cutpart table),
// never today's output.
function tvRateDisplay(rate) {
  return rate === null || rate === undefined ? '--'
    : `${Math.round(rate * 1000) / 10}%`;
}
function tvOrderBucket(rows, today) {
  const due3 = attAddDays(today, 3);
  const due7 = attAddDays(today, 7);
  const out = {
    has_data: rows.length > 0, total_orders: rows.length,
    open_orders: 0, overdue_orders: 0, due_today_orders: 0,
    due_3_days_orders: 0, due_7_days_orders: 0,
    delivered_orders: 0, cancelled_orders: 0, no_due_date_orders: 0,
  };
  for (const o of rows) {
    const status = String(o.status || 'pending').trim().toLowerCase();
    if (status === 'delivered' || status === '已交货' || status === '已交付') {
      out.delivered_orders++; continue;
    }
    if (status === 'cancelled' || status === 'canceled' || status === '已取消') {
      out.cancelled_orders++; continue;
    }
    out.open_orders++;
    const dueRaw = o.delivery_date || o.deliveryDate || o.due_date || o.dueDate || '';
    const due = typeof dueRaw === 'string' ? dueRaw.slice(0, 10) : '';
    if (!attValidDate(due)) { out.no_due_date_orders++; continue; }
    if (due < today) out.overdue_orders++;
    else {
      if (due === today) out.due_today_orders++;
      if (due <= due3) out.due_3_days_orders++;
      if (due <= due7) out.due_7_days_orders++;
    }
  }
  if (!out.has_data) {
    for (const k of Object.keys(out)) {
      if (k !== 'has_data' && k !== 'total_orders') out[k] = null;
    }
    out.display = '--';
  }
  return out;
}
async function tvLoadOrderRows(db, table, where = '', params = []) {
  try {
    const res = await db.prepare(
      `SELECT data FROM ${table} WHERE deleted = 0 ${where}`,
    ).bind(...params).all();
    return (res.results || []).map((r) => parseDataObject(r.data)).filter(Boolean);
  } catch { return []; }
}
async function tvOverviewData(db) {
  const date = attToday();
  const month = date.slice(0, 7);
  const [attRaw, qc] = await Promise.all([
    attTodaySummary(db, date).catch(() => null),
    qcTvSummary(db, date).catch(() => null),
  ]);
  const attendance = attRaw && attRaw.has_data ? {
    has_data: true, date,
    present: attRaw.present, late: attRaw.late,
    leave: attRaw.leave, absent: attRaw.absent,
    total_employees: attRaw.total_employees,
    updated_at: attRaw.updated_at,
  } : {
    // No attendance taken today yet (no record / import / punch):
    // the four counts are null with a '--' display, never the
    // whole roster as present. total_employees stays the real
    // roster size so the TV can still show how many staff there are.
    has_data: false, date, present: null, late: null, leave: null,
    absent: null,
    total_employees: attRaw ? attRaw.total_employees : 0,
    display: '--', updated_at: null,
  };
  const [garmentRows, suitRows, hardwareRows, furnitureRows] = await Promise.all([
    tvLoadOrderRows(db, 'bulk_orders'),
    tvLoadOrderRows(db, 'suit_orders'),
    tvLoadOrderRows(db, 'factory_orders', "AND factory = ?", ['hardware']),
    tvLoadOrderRows(db, 'factory_orders', "AND factory = ?", ['furniture']),
  ]);
  const orderParts = {
    garment: tvOrderBucket(garmentRows, date),
    hardware: tvOrderBucket(hardwareRows, date),
    furniture: tvOrderBucket(furnitureRows, date),
    suit: tvOrderBucket(suitRows, date),
  };
  const orderTotals = { has_data: false, total_orders: 0 };
  for (const k of ['open_orders', 'overdue_orders', 'due_today_orders',
    'due_3_days_orders', 'due_7_days_orders', 'delivered_orders']) {
    orderTotals[k] = null;
  }
  for (const part of Object.values(orderParts)) {
    orderTotals.total_orders += part.total_orders;
    if (!part.has_data) continue;
    orderTotals.has_data = true;
    for (const k of ['open_orders', 'overdue_orders', 'due_today_orders',
      'due_3_days_orders', 'due_7_days_orders', 'delivered_orders']) {
      orderTotals[k] = (orderTotals[k] || 0) + (part[k] || 0);
    }
  }
  if (!orderTotals.has_data) orderTotals.display = '--';
  const orders = { ...orderParts, totals: orderTotals };

  let warehouse = {
    has_data: false, display: '--', item_count: 0,
    low_stock_items: null, fabric_rolls_in_stock: null,
    fabric_metres_in_stock: null, finished_bags_in_stock: null,
    updated_at: null,
  };
  try {
    const [state, lowSettings] = await Promise.all([
      loadWh2State(db), getLowStockSettings(db),
    ]);
    const summary = wh2CatalogSummary(state)
      .filter((i) => i.active !== false && !i.mergedInto);
    if (summary.length) {
      let low = 0, rolls = 0, metres = 0;
      for (const item of summary) {
        const threshold = Number.isFinite(Number(item.lowThreshold)) &&
            item.lowThreshold !== null
          ? Number(item.lowThreshold) : lowSettings.threshold;
        const qty = item.kind === 'fabric' &&
            wh2UnitKind(item.lowUnit) === 'roll' ? item.rolls : item.stockQty;
        if (qty <= threshold) low++;
        rolls += item.rolls || 0;
        metres += item.metres || 0;
      }
      let bags = 0;
      for (const bag of state.bags.values()) {
        if (bag.status === 'in_stock' || bag.status === 'reserved') bags++;
      }
      let updatedAt = null;
      for (const v of state.versions.values()) {
        if (typeof v === 'number' && (!updatedAt || v > updatedAt)) updatedAt = v;
      }
      warehouse = {
        has_data: true, item_count: summary.length,
        low_stock_items: low,
        fabric_rolls_in_stock: rolls,
        fabric_metres_in_stock: wh2Round(metres),
        finished_bags_in_stock: bags,
        updated_at: updatedAt,
      };
    }
  } catch { /* warehouse module stays null/-- */ }

  let fsa = {
    has_data: false, display: '--', month, employees: 0,
    deductions_today: null, points_today: null,
    deductions_month: null, points_month: null,
    average_score: null, average_score_display: '--',
    full_bonus_count: null, half_bonus_count: null,
    no_bonus_count: null, stop_training_count: null,
  };
  try {
    const [config, empsRes, sumsRes, todayRes] = await Promise.all([
      readFsaConfig(db),
      db.prepare('SELECT emp_no FROM fsa_employees WHERE active = 1').all(),
      db.prepare(
        `SELECT emp_no, COALESCE(SUM(points),0) AS deducted, COUNT(*) AS n
         FROM fsa_deductions
         WHERE substr(date,1,7) = ? AND status = 'active' GROUP BY emp_no`,
      ).bind(month).all(),
      db.prepare(
        `SELECT COALESCE(SUM(points),0) AS points, COUNT(*) AS n
         FROM fsa_deductions WHERE date = ? AND status = 'active'`,
      ).bind(date).first(),
    ]);
    const emps = empsRes.results || [];
    if (emps.length) {
      const byNo = {};
      let pointsMonth = 0, deductionsMonth = 0;
      for (const r of sumsRes.results || []) {
        byNo[r.emp_no] = Number(r.deducted) || 0;
        pointsMonth += Number(r.deducted) || 0;
        deductionsMonth += Number(r.n) || 0;
      }
      let full = 0, half = 0, none = 0, stop = 0, scoreSum = 0;
      for (const e of emps) {
        const score = FSA_FULL_SCORE - (byNo[e.emp_no] || 0);
        scoreSum += score;
        if (score >= config.bonus.full) full++;
        else if (score >= config.bonus.half) half++;
        else none++;
        if (score < config.bonus.stop) stop++;
      }
      const average = Math.round((scoreSum / emps.length) * 10) / 10;
      fsa = {
        has_data: true, month, employees: emps.length,
        deductions_today: Number(todayRes && todayRes.n) || 0,
        points_today: Number(todayRes && todayRes.points) || 0,
        deductions_month: deductionsMonth, points_month: pointsMonth,
        average_score: average,
        average_score_display: String(average),
        full_bonus_count: full, half_bonus_count: half,
        no_bonus_count: none, stop_training_count: stop,
      };
    }
  } catch { /* FSA module stays null/-- */ }

  let nps = {
    has_data: false, display: '--', nps: null, count: 0,
    average: null, promoters: null, passives: null,
    detractors: null, low_open: null, by_factory: {},
  };
  try {
    const res = await db.prepare(
      'SELECT factory, data FROM crm_surveys WHERE deleted = 0',
    ).all();
    const surveys = (res.results || []).map((r) => {
      const d = parseDataObject(r.data) || {};
      return { ...d, factory: d.factory || r.factory || '' };
    });
    const scored = surveys.filter((sv) =>
      sv.contact_result === 'contacted' &&
      typeof sv.nps === 'number' && Number.isFinite(sv.nps));
    const byFactory = {};
    for (const f of ['garment', 'hardware', 'furniture']) {
      const part = computeNps(surveys.filter((sv) => sv.factory === f));
      byFactory[f] = {
        ...part, display: part.nps === null ? '--' : String(part.nps),
      };
    }
    if (scored.length) {
      const all = computeNps(surveys);
      nps = {
        has_data: true, display: String(all.nps), nps: all.nps,
        count: all.count, average: all.average,
        promoters: scored.filter((sv) => sv.nps >= 9).length,
        passives: scored.filter((sv) => sv.nps >= 7 && sv.nps <= 8).length,
        detractors: scored.filter((sv) => sv.nps <= 6).length,
        low_open: scored.filter((sv) =>
          sv.nps <= 6 && sv.low_status === 'open').length,
        by_factory: byFactory,
      };
    } else {
      nps.by_factory = byFactory;
    }
  } catch { /* NPS module stays null/-- */ }

  const updatedCandidates = [
    attendance.updated_at, qc && qc.updated_at, warehouse.updated_at,
  ].filter((v) => typeof v === 'number');
  return {
    ok: true, version: ZPTB_VERSION, date,
    generated_at: Date.now(),
    source: 'zptb', old_server_used: false,
    attendance,
    qc,
    quality: qc,
    orders,
    warehouse,
    stock: warehouse,
    fsa,
    nps,
    production_output: qc ? qc.production_output : {
      status: 'waiting_full_import', today_bundles: null,
      today_pieces: null, display: '--',
    },
    // Which TV figures are real ZPTB data now vs still waiting.
    data_status: {
      attendance: attendance.has_data ? 'real' : 'no_data',
      qc_completion: qc && qc.completion_rate !== null
        ? (qc.sample ? 'real_sample_basis' : 'real') : 'no_data',
      qc_pass_rate: qc && qc.factory_pass_rate !== null ? 'real' : 'no_data',
      orders: orders.totals.has_data ? 'real' : 'no_data',
      warehouse_low_stock: warehouse.has_data ? 'real' : 'no_data',
      fsa: fsa.has_data ? 'real' : 'no_data',
      nps: nps.has_data ? 'real' : 'no_data',
      production_output: 'waiting_full_import',
    },
    updated_at: updatedCandidates.length
      ? Math.max(...updatedCandidates) : null,
  };
}
// GET /api/tv/overview — bare GET / TV device token (today only,
// aggregates only), same pattern as the attendance/QC TV feeds.
async function handleTvOverviewPublic(req, env) {
  await ensureAuxTables(env.DB);
  if (req.headers.get('X-TV-Device') || req.headers.get('X-TV-Token')) {
    await tvDeviceAuth(req, env);
  }
  const res = json(await tvOverviewData(env.DB), 200, req);
  res.headers.set('Cache-Control', 'no-store');
  return res;
}
async function handleTvOverview(req, env, user) {
  requireTvControl(user);
  const res = json(await tvOverviewData(env.DB), 200, req);
  res.headers.set('Cache-Control', 'no-store');
  return res;
}

async function handleTvRegister(req, env) {
  await ensureAuxTables(env.DB);
  const body = await readJson(req).catch(() => ({}));
  const appVersion = tvAppVersion(body);
  const now = Date.now();
  const hasDeviceHeaders = !!(req.headers.get('X-TV-Device') || req.headers.get('X-TV-Token'));
  if (hasDeviceHeaders) {
    const row = await tvDeviceAuth(req, env, { countRegisterFailure: true });
    await env.DB.prepare(
      'UPDATE tv_devices SET last_seen_at = ?, app_version = ?, updated_at = ? WHERE id = ?',
    ).bind(now, appVersion || row.app_version || '', now, row.id).run();
    if (row.paired === 1) {
      return json({
        ok: true, device_id: row.id, paired: true, name: row.name || '',
        settings: parseTvSettings(row.settings), server_time: now, latest_app: TV_LATEST_APP,
      }, 200, req);
    }
    const pairing = await tvNewPairingCode(env.DB, row.id, now);
    await env.DB.prepare(
      'UPDATE tv_devices SET pairing_code_hash = ?, pairing_expires_at = ?, updated_at = ? WHERE id = ? AND paired = 0',
    ).bind(pairing.hash, pairing.expires_at, now, row.id).run();
    return json({
      ok: true, device_id: row.id, paired: false, name: row.name || '',
      pairing_code: pairing.code, pairing_expires_at: pairing.expires_at,
      settings: parseTvSettings(row.settings), server_time: now, latest_app: TV_LATEST_APP,
    }, 200, req);
  }
  // No token: create a fresh unpaired device. Creation itself is
  // rate-limited per IP (reusing login_attempts) so the public
  // endpoint cannot be used to flood the device list.
  const createKey = `tv-register-create:${clientIp(req)}`;
  await checkRateLimit(env.DB, createKey, TV_REGISTER_MAX_PER_WINDOW);
  const id = crypto.randomUUID();
  const token = bytesToBase64Url(randomBytes(32));
  const pairing = await tvNewPairingCode(env.DB, id, now);
  const settings = tvDefaultSettings();
  await env.DB.prepare(
    `INSERT INTO tv_devices (id, name, token_hash, paired, pairing_code_hash,
       pairing_expires_at, settings, app_version, last_seen_at,
       last_data_updated_at, created_at, updated_at)
     VALUES (?, '', ?, 0, ?, ?, ?, ?, ?, NULL, ?, ?)`,
  ).bind(id, await sha256Hex(token), pairing.hash, pairing.expires_at,
    JSON.stringify(settings), appVersion, now, now, now).run();
  await recordRateFailure(env.DB, createKey, TV_REGISTER_MAX_PER_WINDOW);
  return json({
    ok: true, device_id: id, device_token: token, paired: false,
    pairing_code: pairing.code, pairing_expires_at: pairing.expires_at,
    settings, server_time: now, latest_app: TV_LATEST_APP,
  }, 200, req);
}

async function handleTvHeartbeat(req, env) {
  await ensureAuxTables(env.DB);
  const row = await tvDeviceAuth(req, env);
  const body = await readJson(req).catch(() => ({}));
  const now = Date.now();
  const appVersion = tvAppVersion(body);
  const dataUpdatedAt = tvDataUpdatedAt(body);
  await env.DB.prepare(
    'UPDATE tv_devices SET last_seen_at = ?, app_version = ?, last_data_updated_at = ?, updated_at = ? WHERE id = ?',
  ).bind(now, appVersion || row.app_version || '',
    dataUpdatedAt ?? row.last_data_updated_at ?? null, now, row.id).run();
  await tvExpireCommands(env.DB, now, row.id);
  let commands = [];
  if (row.paired === 1) {
    // Pending plus delivered-but-unacked: at-least-once delivery, so
    // a TV that crashes before acking still gets the command again.
    // Every command type is idempotent on the TV.
    const res = await env.DB.prepare(
      `SELECT * FROM tv_commands WHERE device_id = ?
         AND status IN ('pending', 'delivered') AND expires_at > ?
       ORDER BY created_at ASC LIMIT 20`,
    ).bind(row.id, now).all();
    const rows = res.results || [];
    for (const cmd of rows) {
      await env.DB.prepare(
        "UPDATE tv_commands SET status = 'delivered', delivered_at = ? WHERE id = ? AND status IN ('pending', 'delivered')",
      ).bind(now, cmd.id).run();
      cmd.status = 'delivered';
      cmd.delivered_at = now;
    }
    commands = rows.map((cmd) => {
      const pub = tvPublicCommand(cmd);
      return {
        id: pub.id, type: pub.type, payload: pub.payload,
        created_at: pub.created_at, expires_at: pub.expires_at,
      };
    });
  }
  return json({
    ok: true, device_id: row.id, paired: row.paired === 1, name: row.name || '',
    settings: parseTvSettings(row.settings), commands,
    server_time: now, latest_app: TV_LATEST_APP,
    // v45 QC: today's real pass rates ride the heartbeat too, so
    // the TV quality module updates without a separate fetch.
    // pass_rate is a fraction (0.95 = 95%), null until the first
    // registration today; group_name is the group chosen at
    // registration. Null qc only when the lookup itself fails.
    qc: await qcTvSummary(env.DB).catch(() => null),
    // 2026.12.28.17: full ZPTB-only overview (attendance / QC
    // Completion + pass rates / orders / warehouse / FSA / NPS).
    overview: await tvOverviewData(env.DB).catch(() => null),
  }, 200, req);
}

async function handleTvAck(req, env) {
  await ensureAuxTables(env.DB);
  const row = await tvDeviceAuth(req, env);
  const body = await readJson(req);
  if (!Array.isArray(body.results) || body.results.length > 50) {
    throw new HttpError(400, 'invalid_request', 'results must be an array of at most 50 items');
  }
  const now = Date.now();
  let acked = 0;
  const results = [];
  for (const item of body.results) {
    const id = item && typeof item.id === 'string' ? item.id.trim() : '';
    const status = item && (item.status === 'done' || item.status === 'failed') ? item.status : '';
    if (!id || id.length > 128 || !status) {
      results.push({ id: id || null, status: status || null, updated: false });
      continue;
    }
    let result = null;
    if (typeof item.result === 'string') result = item.result.slice(0, 500);
    else if (item.result && typeof item.result === 'object') result = JSON.stringify(item.result).slice(0, 2000);
    else if (item.result != null) result = String(item.result).slice(0, 500);
    // Scoped to this device and to un-acked states: a TV can never
    // ack another TV's command, and an expired command stays expired.
    const upd = await env.DB.prepare(
      `UPDATE tv_commands SET status = ?, result = ?, acked_at = ?
       WHERE id = ? AND device_id = ? AND status IN ('pending', 'delivered')`,
    ).bind(status, result, now, id, row.id).run();
    const updated = !!(upd.meta && upd.meta.changes > 0);
    if (updated) acked++;
    results.push({ id, status, updated });
  }
  return json({ ok: true, acked, results, server_time: now }, 200, req);
}

async function handleTvListDevices(req, env, user) {
  requireTvControl(user);
  const now = Date.now();
  await tvExpireCommands(env.DB, now);
  const devRes = await env.DB.prepare(
    'SELECT * FROM tv_devices ORDER BY paired DESC, last_seen_at DESC, created_at DESC',
  ).all();
  const cmdRes = await env.DB.prepare(
    'SELECT * FROM tv_commands ORDER BY created_at DESC LIMIT 500',
  ).all();
  const countRes = await env.DB.prepare(
    `SELECT device_id, COUNT(*) AS n FROM tv_commands
     WHERE status IN ('pending', 'delivered') GROUP BY device_id`,
  ).all();
  const pendingCounts = new Map((countRes.results || []).map((r) => [r.device_id, r.n]));
  const recentByDevice = new Map();
  const pendingByDevice = new Map();
  for (const cmd of cmdRes.results || []) {
    const pub = tvPublicCommand(cmd);
    if (!recentByDevice.has(cmd.device_id)) recentByDevice.set(cmd.device_id, []);
    if (recentByDevice.get(cmd.device_id).length < 10) recentByDevice.get(cmd.device_id).push(pub);
    if (cmd.status === 'pending' || cmd.status === 'delivered') {
      if (!pendingByDevice.has(cmd.device_id)) pendingByDevice.set(cmd.device_id, []);
      pendingByDevice.get(cmd.device_id).push(pub);
    }
  }
  for (const list of pendingByDevice.values()) list.sort((a, b) => a.created_at - b.created_at);
  const devices = (devRes.results || []).map((row) => tvPublicDevice(
    row, now, pendingCounts.get(row.id) || 0,
    pendingByDevice.get(row.id) || [], recentByDevice.get(row.id) || [],
  ));
  return json({ ok: true, devices, server_time: now }, 200, req);
}

async function handleTvPair(req, env, user) {
  requireTvControl(user);
  const body = await readJson(req);
  const code = typeof body.code === 'string' ? body.code.trim() : '';
  const name = typeof body.name === 'string' ? body.name.trim().slice(0, 64) : '';
  if (!/^\d{6}$/.test(code)) throw new HttpError(400, 'invalid_request', 'pairing code must be 6 digits');
  if (!name) throw new HttpError(400, 'invalid_request', 'device name is required');
  const now = Date.now();
  const failKey = `tv-pair-fail:${user.id}:${clientIp(req)}`;
  await checkRateLimit(env.DB, failKey, TV_PAIR_FAIL_MAX);
  const res = await env.DB.prepare(
    'SELECT * FROM tv_devices WHERE paired = 0 AND pairing_code_hash IS NOT NULL AND pairing_expires_at > ?',
  ).bind(now).all();
  let match = null;
  for (const row of res.results || []) {
    if (await sha256Hex(`${row.id}:${code}`) === row.pairing_code_hash) { match = row; break; }
  }
  if (!match) {
    await recordRateFailure(env.DB, failKey, TV_PAIR_FAIL_MAX);
    throw new HttpError(400, 'pairing_code_invalid', 'pairing code invalid, expired or already used');
  }
  // Atomic one-time bind: the hash is cleared in the same update, so
  // the same code can never pair twice.
  const upd = await env.DB.prepare(
    `UPDATE tv_devices SET paired = 1, name = ?, pairing_code_hash = NULL,
       pairing_expires_at = NULL, paired_at = ?, paired_by = ?, updated_at = ?
     WHERE id = ? AND paired = 0 AND pairing_code_hash = ?`,
  ).bind(name, now, user.id, now, match.id, match.pairing_code_hash).run();
  if (!upd.meta || upd.meta.changes !== 1) {
    await recordRateFailure(env.DB, failKey, TV_PAIR_FAIL_MAX);
    throw new HttpError(400, 'pairing_code_invalid', 'pairing code invalid, expired or already used');
  }
  await clearRateLimit(env.DB, failKey);
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'tv_pair',
    tableName: 'tv_devices', rowId: match.id,
    detail: JSON.stringify({ name }),
  });
  const fresh = await env.DB.prepare('SELECT * FROM tv_devices WHERE id = ?').bind(match.id).first();
  const device = tvPublicDevice(fresh, now);
  return json({ ok: true, device_id: match.id, name, paired: true, device }, 200, req);
}

async function tvGetDeviceOr404(env, id) {
  const row = await env.DB.prepare('SELECT * FROM tv_devices WHERE id = ?').bind(id).first();
  if (!row) throw new HttpError(404, 'not_found', 'TV device not found');
  return row;
}

async function handleTvCommand(req, env, user, deviceId) {
  requireTvControl(user);
  const body = await readJson(req);
  const type = typeof body.type === 'string' ? body.type.trim() : '';
  if (!TV_COMMAND_TYPES.includes(type)) {
    throw new HttpError(400, 'invalid_request', `type must be one of ${TV_COMMAND_TYPES.join('/')}`);
  }
  const row = await tvGetDeviceOr404(env, deviceId);
  if (row.paired !== 1) throw new HttpError(409, 'device_not_paired', 'TV is not paired yet');
  const now = Date.now();
  let payload = {};
  if (body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload)
      && JSON.stringify(body.payload).length <= 2000) {
    payload = body.payload;
  }
  const settings = parseTvSettings(row.settings);
  if (type === 'hide_all' || type === 'show_data') {
    // Keep settings.hide_all in sync at send time, so the state is
    // right even while the command is still queued offline; the
    // queued command itself is acked like any other.
    settings.hide_all = type === 'hide_all';
    payload = { ...payload, hide_all: settings.hide_all };
    await env.DB.prepare('UPDATE tv_devices SET settings = ?, updated_at = ? WHERE id = ?')
      .bind(JSON.stringify(settings), now, row.id).run();
  }
  const id = crypto.randomUUID();
  const expiresAt = now + (type === 'refresh' ? 2 : 24) * 60 * 60 * 1000;
  await env.DB.prepare(
    `INSERT INTO tv_commands (id, device_id, type, payload, status,
       created_by, created_by_name, created_at, expires_at)
     VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
  ).bind(id, row.id, type, JSON.stringify(payload), user.id, user.username, now, expiresAt).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'tv_command',
    tableName: 'tv_commands', rowId: id,
    detail: JSON.stringify({ device_id: row.id, device_name: row.name || '', type, hide_all: settings.hide_all }),
  });
  const command = tvPublicCommand({
    id, device_id: row.id, type, payload: JSON.stringify(payload),
    status: 'pending', result: null, created_by_name: user.username,
    created_at: now, expires_at: expiresAt, delivered_at: null, acked_at: null,
  });
  return json({ ok: true, command, settings }, 200, req);
}

async function handleTvSettings(req, env, user, deviceId) {
  requireTvControl(user);
  const body = await readJson(req);
  if (!body.settings || typeof body.settings !== 'object' || Array.isArray(body.settings)) {
    throw new HttpError(400, 'invalid_request', 'settings object is required');
  }
  const row = await tvGetDeviceOr404(env, deviceId);
  const now = Date.now();
  const settings = sanitizeTvSettings(body.settings, parseTvSettings(row.settings));
  await env.DB.prepare('UPDATE tv_devices SET settings = ?, updated_at = ? WHERE id = ?')
    .bind(JSON.stringify(settings), now, row.id).run();
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'tv_settings',
    tableName: 'tv_devices', rowId: row.id,
    detail: JSON.stringify({ device_name: row.name || '', settings }),
  });
  const fresh = { ...row, settings: JSON.stringify(settings) };
  return json({ ok: true, settings, device: tvPublicDevice(fresh, now) }, 200, req);
}

async function handleTvUnpair(req, env, user, deviceId) {
  requireTvControl(user);
  const row = await tvGetDeviceOr404(env, deviceId);
  // Revoke token + pairing by deleting the device (and its queued
  // commands): the TV's next heartbeat gets 401 and it registers
  // again for a fresh pairing code.
  await env.DB.batch([
    env.DB.prepare('DELETE FROM tv_commands WHERE device_id = ?').bind(row.id),
    env.DB.prepare('DELETE FROM tv_devices WHERE id = ?').bind(row.id),
  ]);
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'tv_unpair',
    tableName: 'tv_devices', rowId: row.id,
    detail: JSON.stringify({ device_name: row.name || '' }),
  });
  return json({ ok: true, device_id: row.id, unpaired: true }, 200, req);
}

// ---------- PDA app self-update (public, fixed keys only) ----------
// The PDA shell checks /api/pda/version.json on launch and downloads
// /api/pda/ZPTB-PDA.apk when a newer versionCode is published. Both
// files live in R2 under pda/ (uploaded with the release; see
// android-pda/upload-update.py). These two routes are deliberately
// unauthenticated — the shell must check before anyone logs in, and
// the APK/version info are not secret — but they serve ONLY these two
// fixed keys, never an arbitrary R2 path.
const PDA_UPDATE_FILES = {
  '/api/pda/version.json': {
    key: 'pda/version.json',
    contentType: 'application/json',
    disposition: 'inline',
  },
  '/api/pda/ZPTB-PDA.apk': {
    key: 'pda/ZPTB-PDA.apk',
    contentType: 'application/vnd.android.package-archive',
    disposition: 'attachment; filename="ZPTB-PDA.apk"',
  },
};
// TV shell self-update, same pattern: the factory-overview TV checks
// /api/tv/version.json and downloads the APK from R2 under tv/.
const TV_UPDATE_FILES = {
  '/api/tv/version.json': {
    key: 'tv/version.json',
    contentType: 'application/json',
    disposition: 'inline',
  },
  '/api/tv/ZPTB-Factory-Overview-TV.apk': {
    key: 'tv/ZPTB-Factory-Overview-TV.apk',
    contentType: 'application/vnd.android.package-archive',
    disposition: 'attachment; filename="ZPTB-Factory-Overview-TV.apk"',
  },
};
const PUBLIC_UPDATE_FILES = { ...PDA_UPDATE_FILES, ...TV_UPDATE_FILES };

async function handlePublicUpdateFile(req, env, path) {
  const spec = PUBLIC_UPDATE_FILES[path];
  const obj = await env.PHOTOS.get(spec.key);
  if (!obj) throw new HttpError(404, 'not_found', 'update file not published yet');
  const headers = {
    'Content-Type': spec.contentType,
    'Content-Disposition': spec.disposition,
    'X-Content-Type-Options': 'nosniff',
    // Always revalidate: a stale version.json would hide new releases.
    'Cache-Control': 'no-cache',
    ...corsHeaders(req),
  };
  if (obj.size != null) headers['Content-Length'] = String(obj.size);
  if (obj.httpEtag) headers.ETag = obj.httpEtag;
  return new Response(req.method === 'HEAD' ? null : obj.body, { status: 200, headers });
}

// ---------- router ----------

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method;

      if (method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: corsHeaders(request) });
      }

      if (path === '/api/health' && method === 'GET') {
        return json({ ok: true, version: ZPTB_VERSION }, 200, request);
      }
      // PDA / TV shell self-update: fixed public files only (see
      // handlePublicUpdateFile). Before authenticate() on purpose.
      if ((method === 'GET' || method === 'HEAD') && PUBLIC_UPDATE_FILES[path]) {
        return await handlePublicUpdateFile(request, env, path);
      }
      // TV device endpoints: authenticated by the device token
      // headers (X-TV-Device / X-TV-Token), not a user account.
      if (path === '/api/tv/device/register' && method === 'POST') {
        return await handleTvRegister(request, env);
      }
      if (path === '/api/tv/device/heartbeat' && method === 'POST') {
        return await handleTvHeartbeat(request, env);
      }
      if (path === '/api/tv/device/ack' && method === 'POST') {
        return await handleTvAck(request, env);
      }
      // Attendance today-summary for the TV: bare GET or TV device
      // token, today\'s four counts only. Requests carrying a user
      // Authorization header fall through to the authenticated route
      // (permission + history checks). See handleAttTodaySummaryPublic.
      if (path === '/api/attendance/today-summary' && method === 'GET' &&
          !request.headers.get('Authorization')) {
        return await handleAttTodaySummaryPublic(request, env);
      }
      // v45 QC TV summary: same bare-GET / TV-device pattern.
      if (path === '/api/qc/tv-summary' && method === 'GET' &&
          !request.headers.get('Authorization')) {
        return await handleQcTvSummaryPublic(request, env);
      }
      // Factory-overview TV feed: ZPTB data only, aggregates only.
      if (path === '/api/tv/overview' && method === 'GET' &&
          !request.headers.get('Authorization')) {
        return await handleTvOverviewPublic(request, env);
      }
      // Attendance clock push (reserved): key-authenticated, no user
      // account. See handleAttPunchPush.
      if (path === '/api/attendance/punches/push' && method === 'POST') {
        return await handleAttPunchPush(request, env);
      }
      if (path === '/api/auth/login' && method === 'POST') {
        return await handleLogin(request, env);
      }
      if (path === '/api/auth/exchange' && method === 'POST') {
        return await handleExchange(request, env);
      }
      // Learning-site video streaming with a short-lived ?vt= token:
      // a <video> tag cannot send Authorization, so this one path is
      // let through before authenticate() — but ONLY when vt is
      // present. Without vt the request falls through to the normal
      // Bearer check below (401 when unauthenticated). The token is
      // validated (exists / unexpired / course match) in the handler.
      const learnVideoTokenMatch = /^\/api\/learn\/video\/([^/]+)$/.exec(path);
      if (learnVideoTokenMatch && method === 'GET' && url.searchParams.has('vt')) {
        return await handleLearnVideoToken(
          request, env,
          decodeURIComponent(learnVideoTokenMatch[1]),
          url.searchParams.get('vt') || '',
        );
      }

      // Every other route requires a valid Bearer token.
      const user = await authenticate(request, env);
      // v10 tables are created lazily; make sure they exist before
      // any handler touches them. A failure here must not break the
      // pre-v10 routes, so it is swallowed (the orders handlers will
      // surface their own error if the tables are really missing).
      try { await ensureAuxTables(env.DB); } catch { /* best effort */ }

      if (path === '/api/auth/logout' && method === 'POST') {
        return await handleLogout(request, env, user);
      }
      if (path === '/api/auth/me' && method === 'GET') {
        return await handleMe(request, env, user);
      }
      if (path === '/api/auth/change-password' && method === 'POST') {
        return await handleChangePassword(request, env, user);
      }
      if (path === '/api/users' && method === 'GET') {
        return await handleListUsers(request, env, user);
      }
      if (path === '/api/pda/clerks' && method === 'GET') {
        return await handlePdaClerks(request, env, user);
      }
      if (path === '/api/auth/code' && method === 'POST') {
        return await handleMintCode(request, env, user);
      }
      if (path === '/api/warehouse-v2/bootstrap' && method === 'GET') {
        return await handleWarehouseV2Bootstrap(request, env, user);
      }
      if (path === '/api/warehouse-v2/catalog' && method === 'GET') {
        return await handleWarehouseV2Catalog(request, env, user);
      }
      if (path === '/api/warehouse-v2/sync' && method === 'POST') {
        return await handleWarehouseV2Sync(request, env, user);
      }
      if (path === '/api/warehouse-v2/cards' && method === 'POST') {
        return await handleWarehouseV2Cards(request, env, user);
      }
      if (path === '/api/warehouse-v2/translate-name' && method === 'POST') {
        return await handleTranslateGoodsName(request, env, user);
      }
      if (path === '/api/sync/push' && method === 'POST') {
        return await handlePush(request, env, user);
      }
      if (path === '/api/sync/pull' && method === 'GET') {
        return await handlePull(request, env, user);
      }
      if (path === '/api/photos' && method === 'POST') {
        return await handlePhotoUpload(request, env, user);
      }
      if (path.startsWith('/api/photos/') && method === 'GET') {
        return await handlePhotoDownload(request, env, user);
      }
      if (path === '/api/admin/users' && method === 'POST') {
        return await handleAdminCreateUser(request, env, user);
      }
      if (path === '/api/admin/users' && method === 'GET') {
        return await handleAdminListUsers(request, env, user);
      }
      const patchMatch = /^\/api\/admin\/users\/([^/]+)$/.exec(path);
      if (patchMatch && method === 'PATCH') {
        return await handleAdminPatchUser(request, env, user, decodeURIComponent(patchMatch[1]));
      }
      if (path === '/api/delete-requests' && method === 'POST') {
        return await handleDeleteRequestCreate(request, env, user);
      }
      if (path === '/api/admin/delete-requests' && method === 'GET') {
        return await handleAdminListDeleteRequests(request, env, user);
      }
      const approveMatch = /^\/api\/admin\/delete-requests\/([^/]+)\/approve$/.exec(path);
      if (approveMatch && method === 'POST') {
        return await handleAdminApproveDeleteRequest(
          request,
          env,
          user,
          decodeURIComponent(approveMatch[1]),
        );
      }
      const rejectMatch = /^\/api\/admin\/delete-requests\/([^/]+)\/reject$/.exec(path);
      if (rejectMatch && method === 'POST') {
        return await handleAdminRejectDeleteRequest(
          request,
          env,
          user,
          decodeURIComponent(rejectMatch[1]),
        );
      }
      if (path === '/api/edit-requests' && method === 'POST') {
        return await handleEditRequestCreate(request, env, user);
      }
      if (path === '/api/edit-requests' && method === 'GET') {
        return await handleListEditRequests(request, env, user);
      }
      const approveEditMatch = /^\/api\/edit-requests\/([^/]+)\/approve$/.exec(path);
      if (approveEditMatch && method === 'POST') {
        return await handleAdminApproveEditRequest(
          request,
          env,
          user,
          decodeURIComponent(approveEditMatch[1]),
        );
      }
      const rejectEditMatch = /^\/api\/edit-requests\/([^/]+)\/reject$/.exec(path);
      if (rejectEditMatch && method === 'POST') {
        return await handleAdminRejectEditRequest(
          request,
          env,
          user,
          decodeURIComponent(rejectEditMatch[1]),
        );
      }
      if (path === '/api/admin/audit-log' && method === 'GET') {
        return await handleAdminAuditLog(request, env, user);
      }
      if (path === '/api/admin/login-logs' && method === 'GET') {
        return await handleAdminLoginLogs(request, env, user);
      }
      if (path === '/api/admin/clear' && method === 'POST') {
        return await handleAdminClear(request, env, user);
      }
      if (path === '/api/admin/backup' && method === 'GET') {
        return await handleAdminBackup(request, env, user);
      }
      if (path === '/api/notifications' && method === 'GET') {
        return await handleListNotifications(request, env, user);
      }
      if (path === '/api/notifications/read' && method === 'POST') {
        return await handleMarkNotificationsRead(request, env, user);
      }
      if (path === '/api/push/vapid-public-key' && method === 'GET') {
        return await handlePushVapidKey(request, env, user);
      }
      if (path === '/api/push/subscribe' && method === 'POST') {
        return await handlePushSubscribe(request, env, user);
      }
      if (path === '/api/push/unsubscribe' && method === 'POST') {
        return await handlePushUnsubscribe(request, env, user);
      }
      if (path === '/api/push/preferences' && method === 'GET') {
        return await handleGetNotificationPrefs(request, env, user);
      }
      if (path === '/api/push/preferences' && method === 'POST') {
        return await handlePostNotificationPrefs(request, env, user);
      }
      if (path === '/api/push/test' && method === 'POST') {
        return await handlePushTest(request, env, user);
      }
      if (path === '/api/announcements' && method === 'GET') {
        return await handleGetAnnouncement(request, env, user);
      }
      if (path === '/api/announcements/ack' && method === 'POST') {
        return await handleAckAnnouncement(request, env, user);
      }
      // TV big-screen control （老板 / 文员A / admin only, enforced in
      // each handler via requireTvControl).
      if (path === '/api/tv/overview' && method === 'GET') {
        return await handleTvOverview(request, env, user);
      }
      if (path === '/api/tv/devices' && method === 'GET') {
        return await handleTvListDevices(request, env, user);
      }
      if (path === '/api/tv/devices/pair' && method === 'POST') {
        return await handleTvPair(request, env, user);
      }
      const tvCommandMatch = /^\/api\/tv\/devices\/([^/]+)\/command$/.exec(path);
      if (tvCommandMatch && method === 'POST') {
        return await handleTvCommand(request, env, user, decodeURIComponent(tvCommandMatch[1]));
      }
      const tvSettingsMatch = /^\/api\/tv\/devices\/([^/]+)\/settings$/.exec(path);
      if (tvSettingsMatch && method === 'POST') {
        return await handleTvSettings(request, env, user, decodeURIComponent(tvSettingsMatch[1]));
      }
      const tvUnpairMatch = /^\/api\/tv\/devices\/([^/]+)\/unpair$/.exec(path);
      if (tvUnpairMatch && method === 'POST') {
        return await handleTvUnpair(request, env, user, decodeURIComponent(tvUnpairMatch[1]));
      }
      if (path === '/api/settings' && method === 'GET') {
        return await handleGetSettings(request, env, user);
      }
      if (path === '/api/settings' && method === 'POST') {
        return await handlePostSettings(request, env, user);
      }
      if (path === '/api/po-stock-in' && method === 'POST') {
        return await handlePoStockIn(request, env, user);
      }
      if (path === '/api/po-stock-in' && method === 'GET') {
        return await handleListPoStockedIn(request, env, user);
      }
      // v10 bulk orders. NOTE: /api/bulk/status-requests must be
      // matched before /api/bulk/:id/status would swallow it —
      // the :id pattern below only matches a trailing /status, and
      // 'status-requests' has no such suffix, so order is safe; keep
      // the explicit routes first anyway.
      // v17 style library. /lookup before /styles/:id/delete.
      if (path === '/api/bulk/styles' && method === 'GET') {
        return await handleListBulkStyles(request, env, user);
      }
      if (path === '/api/bulk/styles/lookup' && method === 'GET') {
        return await handleLookupBulkStyle(request, env, user);
      }
      if (path === '/api/bulk/styles' && method === 'POST') {
        return await handleUpsertBulkStyle(request, env, user);
      }
      const bulkStyleDeleteMatch = /^\/api\/bulk\/styles\/([^/]+)\/delete$/.exec(path);
      if (bulkStyleDeleteMatch && method === 'POST') {
        return await handleDeleteBulkStyle(request, env, user, decodeURIComponent(bulkStyleDeleteMatch[1]));
      }
      if (path === '/api/bulk/config' && method === 'GET') {
        return await handleGetBulkConfig(request, env, user);
      }
      if (path === '/api/bulk/config' && method === 'POST') {
        return await handlePostBulkConfig(request, env, user);
      }
      if (path === '/api/bulk/status-requests' && method === 'GET') {
        return await handleListOrderStatusRequests(request, env, user);
      }
      const orderStatusMatch = /^\/api\/bulk\/([^/]+)\/status$/.exec(path);
      if (orderStatusMatch && method === 'POST') {
        return await handleOrderStatusChange(request, env, user, decodeURIComponent(orderStatusMatch[1]));
      }
      const approveStatusMatch = /^\/api\/bulk\/status-requests\/([^/]+)\/approve$/.exec(path);
      if (approveStatusMatch && method === 'POST') {
        return await handleDecideOrderStatusRequest(request, env, user, decodeURIComponent(approveStatusMatch[1]), true);
      }
      const rejectStatusMatch = /^\/api\/bulk\/status-requests\/([^/]+)\/reject$/.exec(path);
      if (rejectStatusMatch && method === 'POST') {
        return await handleDecideOrderStatusRequest(request, env, user, decodeURIComponent(rejectStatusMatch[1]), false);
      }
      if (path === '/api/bulk/delete-requests' && method === 'GET') {
        return await handleListBulkDeleteRequests(request, env, user);
      }
      const approveBulkDeleteMatch = /^\/api\/bulk\/delete-requests\/([^/]+)\/approve$/.exec(path);
      if (approveBulkDeleteMatch && method === 'POST') {
        return await handleDecideBulkDeleteRequest(request, env, user, decodeURIComponent(approveBulkDeleteMatch[1]), true);
      }
      const rejectBulkDeleteMatch = /^\/api\/bulk\/delete-requests\/([^/]+)\/reject$/.exec(path);
      if (rejectBulkDeleteMatch && method === 'POST') {
        return await handleDecideBulkDeleteRequest(request, env, user, decodeURIComponent(rejectBulkDeleteMatch[1]), false);
      }
      if (path === '/api/bulk/edit-requests' && method === 'GET') {
        return await handleListBulkEditRequests(request, env, user);
      }
      const orderEditMatch = /^\/api\/bulk\/([^/]+)\/edit-request$/.exec(path);
      if (orderEditMatch && method === 'POST') {
        return await handleCreateBulkEditRequest(request, env, user, decodeURIComponent(orderEditMatch[1]));
      }
      const approveBulkEditMatch = /^\/api\/bulk\/edit-requests\/([^/]+)\/approve$/.exec(path);
      if (approveBulkEditMatch && method === 'POST') {
        return await handleDecideBulkEditRequest(request, env, user, decodeURIComponent(approveBulkEditMatch[1]), true);
      }
      const rejectBulkEditMatch = /^\/api\/bulk\/edit-requests\/([^/]+)\/reject$/.exec(path);
      if (rejectBulkEditMatch && method === 'POST') {
        return await handleDecideBulkEditRequest(request, env, user, decodeURIComponent(rejectBulkEditMatch[1]), false);
      }
      // v18 payment delete approval. The fixed
      // /payment-delete-requests routes are matched before the
      // /:id/payments/... pattern (different shape, safe either way).
      if (path === '/api/bulk/payment-delete-requests' && method === 'GET') {
        return await handleListPaymentDeleteRequests(request, env, user);
      }
      const approvePaymentDeleteMatch = /^\/api\/bulk\/payment-delete-requests\/([^/]+)\/approve$/.exec(path);
      if (approvePaymentDeleteMatch && method === 'POST') {
        return await handleDecidePaymentDeleteRequest(request, env, user, decodeURIComponent(approvePaymentDeleteMatch[1]), true);
      }
      const rejectPaymentDeleteMatch = /^\/api\/bulk\/payment-delete-requests\/([^/]+)\/reject$/.exec(path);
      if (rejectPaymentDeleteMatch && method === 'POST') {
        return await handleDecidePaymentDeleteRequest(request, env, user, decodeURIComponent(rejectPaymentDeleteMatch[1]), false);
      }
      const paymentDeleteMatch = /^\/api\/bulk\/([^/]+)\/payments\/([^/]+)\/delete-request$/.exec(path);
      if (paymentDeleteMatch && method === 'POST') {
        return await handleCreatePaymentDeleteRequest(request, env, user, decodeURIComponent(paymentDeleteMatch[1]), decodeURIComponent(paymentDeleteMatch[2]));
      }
      // v33 CRM + hardware/furniture factory orders + NPS surveys.
      // Fixed sub-paths before the :id patterns that could swallow
      // them (different shapes, so order is belt-and-braces).
      if (path === '/api/factory/options' && method === 'GET') {
        return await handleGetFactoryOptions(request, env, user);
      }
      if (path === '/api/factory/options' && method === 'POST') {
        return await handlePostFactoryOptions(request, env, user);
      }
      if (path === '/api/crm/bootstrap' && method === 'GET') {
        return await handleCrmBootstrap(request, env, user);
      }
      if (path === '/api/crm/customers' && method === 'POST') {
        return await handleCreateCrmCustomer(request, env, user);
      }
      const crmCustomerMatch = /^\/api\/crm\/customers\/([^/]+)$/.exec(path);
      if (crmCustomerMatch && method === 'PATCH') {
        return await handlePatchCrmCustomer(request, env, user, decodeURIComponent(crmCustomerMatch[1]));
      }
      if (path === '/api/crm/surveys' && method === 'POST') {
        return await handleCreateCrmSurvey(request, env, user);
      }
      const crmSurveyMatch = /^\/api\/crm\/surveys\/([^/]+)$/.exec(path);
      if (crmSurveyMatch && method === 'PATCH') {
        return await handlePatchCrmSurvey(request, env, user, decodeURIComponent(crmSurveyMatch[1]));
      }
      if (path === '/api/crm/export' && method === 'POST') {
        return await handleCrmExport(request, env, user);
      }
      if (path === '/api/factory/products' && method === 'POST') {
        return await handleCreateFactoryProduct(request, env, user);
      }
      const factoryProductMatch = /^\/api\/factory\/products\/([^/]+)$/.exec(path);
      if (factoryProductMatch && method === 'PATCH') {
        return await handlePatchFactoryProduct(request, env, user, decodeURIComponent(factoryProductMatch[1]));
      }
      if (path === '/api/factory/orders' && method === 'POST') {
        return await handleCreateFactoryOrder(request, env, user);
      }
      const factoryPaymentDeleteMatch = /^\/api\/factory\/orders\/([^/]+)\/payments\/([^/]+)\/delete-request$/.exec(path);
      if (factoryPaymentDeleteMatch && method === 'POST') {
        return await handleFactoryPaymentDeleteRequest(request, env, user, decodeURIComponent(factoryPaymentDeleteMatch[1]), decodeURIComponent(factoryPaymentDeleteMatch[2]));
      }
      const factoryPaymentMatch = /^\/api\/factory\/orders\/([^/]+)\/payments$/.exec(path);
      if (factoryPaymentMatch && method === 'POST') {
        return await handleAddFactoryPayment(request, env, user, decodeURIComponent(factoryPaymentMatch[1]));
      }
      const factoryOrderDeleteMatch = /^\/api\/factory\/orders\/([^/]+)\/delete-request$/.exec(path);
      if (factoryOrderDeleteMatch && method === 'POST') {
        return await handleFactoryOrderDeleteRequest(request, env, user, decodeURIComponent(factoryOrderDeleteMatch[1]));
      }
      const factoryOrderMatch = /^\/api\/factory\/orders\/([^/]+)$/.exec(path);
      if (factoryOrderMatch && method === 'PATCH') {
        return await handlePatchFactoryOrder(request, env, user, decodeURIComponent(factoryOrderMatch[1]));
      }
      if (path === '/api/factory/approvals' && method === 'GET') {
        return await handleListFactoryApprovals(request, env, user);
      }
      const factoryApprovalDecideMatch = /^\/api\/factory\/approvals\/([^/]+)\/decide$/.exec(path);
      if (factoryApprovalDecideMatch && method === 'POST') {
        return await handleDecideFactoryApproval(request, env, user, decodeURIComponent(factoryApprovalDecideMatch[1]));
      }
      if (path === '/api/files' && method === 'POST') {
        return await handleFileUpload(request, env, user);
      }
      if (path.startsWith('/api/files/') && method === 'GET') {
        return await handleFileDownload(request, env, user);
      }

      // v13 learning site. Admin routes and the fixed sub-paths are
      // matched before /api/learn/courses/:id would swallow them
      // (different prefixes, so order is belt-and-braces).
      if (path === '/api/learn/courses' && method === 'GET') {
        return await handleLearnCourses(request, env, user);
      }
      const learnCourseMatch = /^\/api\/learn\/courses\/([^/]+)$/.exec(path);
      if (learnCourseMatch && method === 'GET') {
        return await handleLearnCourseDetail(request, env, user, decodeURIComponent(learnCourseMatch[1]));
      }
      const learnVideoMatch = /^\/api\/learn\/video\/([^/]+)$/.exec(path);
      if (learnVideoMatch && method === 'GET') {
        return await handleLearnVideo(request, env, user, decodeURIComponent(learnVideoMatch[1]));
      }
      if (path === '/api/learn/progress/heartbeat' && method === 'POST') {
        return await handleLearnHeartbeat(request, env, user);
      }
      if (path === '/api/learn/checkpoint' && method === 'POST') {
        return await handleLearnCheckpoint(request, env, user);
      }
      if (path === '/api/learn/quiz/start' && method === 'POST') {
        return await handleLearnQuizStart(request, env, user);
      }
      if (path === '/api/learn/quiz/submit' && method === 'POST') {
        return await handleLearnQuizSubmit(request, env, user);
      }
      const learnCertMatch = /^\/api\/learn\/certificates\/([^/]+)$/.exec(path);
      if (learnCertMatch && method === 'GET') {
        return await handleLearnCertificateVerify(request, env, user, decodeURIComponent(learnCertMatch[1]));
      }
      if (path === '/api/learn/admin/overview' && method === 'GET') {
        return await handleLearnAdminOverview(request, env, user);
      }
      if (path === '/api/learn/admin/access' && method === 'POST') {
        return await handleLearnAdminAccess(request, env, user);
      }
      if (path === '/api/learn/admin/assignments' && method === 'POST') {
        return await handleLearnAdminAssignments(request, env, user);
      }

      // v16 FSA audit.
      if (path === '/api/fsa/bootstrap' && method === 'GET') {
        return await handleFsaBootstrap(request, env, user);
      }
      if (path === '/api/fsa/employee' && method === 'GET') {
        return await handleFsaEmployeeLookup(request, env, user);
      }
      if (path === '/api/fsa/employees' && method === 'POST') {
        return await handleFsaUpsertEmployees(request, env, user);
      }
      if (path === '/api/fsa/employees/delete' && method === 'POST') {
        return await handleFsaDeleteEmployee(request, env, user);
      }
      if (path === '/api/fsa/config' && method === 'GET') {
        return await handleGetFsaConfig(request, env, user);
      }
      if (path === '/api/fsa/config' && method === 'POST') {
        return await handlePostFsaConfig(request, env, user);
      }
      if (path === '/api/fsa/deductions' && method === 'POST') {
        return await handleFsaCreateDeduction(request, env, user);
      }
      if (path === '/api/fsa/deductions' && method === 'GET') {
        return await handleFsaListDeductions(request, env, user);
      }
      const fsaDecideMatch = /^\/api\/fsa\/deductions\/([^/]+)\/decide$/.exec(path);
      if (fsaDecideMatch && method === 'POST') {
        return await handleFsaDecideDeduction(request, env, user, decodeURIComponent(fsaDecideMatch[1]));
      }
      if (path === '/api/fsa/ranking' && method === 'GET') {
        return await handleFsaRanking(request, env, user);
      }

      // v44 attendance （考勤）: exception-only, in the hub.
      if (path === '/api/attendance/bootstrap' && method === 'GET') {
        return await handleAttBootstrap(request, env, user);
      }
      if (path === '/api/attendance/employees' && method === 'GET') {
        return await handleAttEmployees(request, env, user);
      }
      if (path === '/api/attendance/records' && method === 'GET') {
        return await handleAttListRecords(request, env, user);
      }
      if (path === '/api/attendance/records' && method === 'POST') {
        return await handleAttCreateRecord(request, env, user);
      }
      const attCancelMatch = /^\/api\/attendance\/records\/([^/]+)\/cancel$/.exec(path);
      if (attCancelMatch && method === 'POST') {
        return await handleAttCancelRecord(request, env, user, decodeURIComponent(attCancelMatch[1]));
      }
      const attRecordMatch = /^\/api\/attendance\/records\/([^/]+)$/.exec(path);
      if (attRecordMatch && method === 'POST') {
        return await handleAttUpdateRecord(request, env, user, decodeURIComponent(attRecordMatch[1]));
      }
      if (path === '/api/attendance/import' && method === 'POST') {
        return await handleAttImport(request, env, user);
      }
      if (path === '/api/attendance/settings' && method === 'GET') {
        return await handleAttGetSettings(request, env, user);
      }
      if (path === '/api/attendance/settings' && method === 'POST') {
        return await handleAttPostSettings(request, env, user);
      }
      if (path === '/api/attendance/settings/api-key' && method === 'POST') {
        return await handleAttApiKey(request, env, user);
      }
      if (path === '/api/attendance/audit' && method === 'GET') {
        return await handleAttAudit(request, env, user);
      }
      if (path === '/api/attendance/export' && method === 'GET') {
        return await handleAttExport(request, env, user);
      }
      if (path === '/api/attendance/today-summary' && method === 'GET') {
        return await handleAttTodaySummary(request, env, user);
      }

      // v45 QC 质检登记： in the hub.
      if (path === '/api/qc/bootstrap' && method === 'GET') {
        return await handleQcBootstrap(request, env, user);
      }
      if (path === '/api/qc/search' && method === 'GET') {
        return await handleQcSearch(request, env, user);
      }
      const qcBundleMatch = /^\/api\/qc\/bundle\/([^/]+)$/.exec(path);
      if (qcBundleMatch && method === 'GET') {
        return await handleQcBundle(request, env, user, decodeURIComponent(qcBundleMatch[1]));
      }
      if (path === '/api/qc/records' && method === 'GET') {
        return await handleQcListRecords(request, env, user);
      }
      if (path === '/api/qc/records' && method === 'POST') {
        return await handleQcCreateRecord(request, env, user);
      }
      const qcRecordMatch = /^\/api\/qc\/records\/([^/]+)$/.exec(path);
      if (qcRecordMatch && method === 'PATCH') {
        return await handleQcPatchRecord(request, env, user, decodeURIComponent(qcRecordMatch[1]));
      }
      if (qcRecordMatch && method === 'DELETE') {
        return await handleQcDeleteRecord(request, env, user, decodeURIComponent(qcRecordMatch[1]));
      }
      if (path === '/api/qc/import' && method === 'POST') {
        return await handleQcImport(request, env, user);
      }
      if (path === '/api/qc/export' && method === 'GET') {
        return await handleQcExport(request, env, user);
      }
      if (path === '/api/qc/settings' && method === 'GET') {
        return await handleQcGetSettings(request, env, user);
      }
      if (path === '/api/qc/settings' && method === 'POST') {
        return await handleQcPostSettings(request, env, user);
      }
      if (path === '/api/qc/tv-summary' && method === 'GET') {
        return await handleQcTvSummary(request, env, user);
      }

      // v48 data import (Settings -> Data Import, IT whole-table).
      if (path === '/api/data-import' && method === 'POST') {
        return await handleDataImport(request, env, user);
      }
      if (path === '/api/data-import/status' && method === 'GET') {
        return await handleDataImportStatus(request, env, user);
      }

      if (path === '/api/ai/chat' && method === 'POST') {
        return await handleAiChat(request, env, user);
      }

      throw new HttpError(404, 'not_found');
    } catch (err) {
      return errJson(err, request);
    }
  },

  // Scheduled weekly backup + housekeeping. Retention policy:
  // backups kept 90 days in R2; read notifications 180 days, unread
  // 365 days; audit log 2 years; expired sessions/codes/login
  // attempts deleted. Failures leave an audit trace instead of
  // vanishing silently.
  async scheduled(event, env, ctx) {
    const now = Date.now();
    try {
      const exportObj = await buildExport(env.DB);
      const date = new Date(event.scheduledTime).toISOString().slice(0, 10);
      await env.PHOTOS.put(`backups/${date}/tables.json`, JSON.stringify(exportObj));
      // Retention: delete backups older than 90 days.
      if (env.PHOTOS.list) {
        const cutoff = now - BACKUP_RETENTION_DAYS * 24 * 60 * 60 * 1000;
        let cursor;
        do {
          const page = await env.PHOTOS.list({ prefix: 'backups/', cursor });
          for (const obj of page.objects || []) {
            const m = obj.key.match(/^backups\/(\d{4}-\d{2}-\d{2})\//);
            if (m && Date.parse(m[1] + 'T00:00:00Z') < cutoff) await env.PHOTOS.delete(obj.key);
          }
          cursor = page.truncated ? page.cursor : undefined;
        } while (cursor);
      }
      await logAudit(env.DB, {
        userId: 'system', username: 'system', action: 'backup_scheduled',
        tableName: null, rowId: null, detail: JSON.stringify(exportObj.manifest.counts),
      });
    } catch (err) {
      console.error('scheduled backup failed', err);
      try {
        await logAudit(env.DB, {
          userId: 'system', username: 'system', action: 'backup_failed',
          tableName: null, rowId: null, detail: String(err && err.message || err).slice(0, 500),
        });
      } catch { /* audit itself unavailable */ }
    }
    try {
      await ensureAuxTables(env.DB);
      const day = 24 * 60 * 60 * 1000;
      await env.DB.batch([
        env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?').bind(now),
        env.DB.prepare('DELETE FROM auth_codes WHERE expires_at <= ?').bind(now),
        env.DB.prepare('DELETE FROM learn_video_tokens WHERE expires_at <= ?').bind(now),
        env.DB.prepare('DELETE FROM login_attempts WHERE updated_at <= ?').bind(now - day),
        env.DB.prepare('DELETE FROM notifications WHERE read_at IS NOT NULL AND read_at <= ?').bind(now - 180 * day),
        env.DB.prepare('DELETE FROM notifications WHERE read_at IS NULL AND created_at <= ?').bind(now - 365 * day),
        env.DB.prepare('DELETE FROM audit_log WHERE created_at <= ?').bind(now - 730 * day),
      ]);
    } catch (err) {
      console.error('scheduled cleanup failed', err);
    }
  },
};
