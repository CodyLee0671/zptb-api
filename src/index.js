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
    // v10: the bulk-orders site reads warehouse stock to show
    // remaining quantities while picking fabric/accessories, so
    // bulk.view alone may pull this table (read-only; push still
    // needs the warehouse write permissions).
    altView: ['bulk', 'view'],
  },
  warehouse_checks: {
    view: ['warehouse', 'view'],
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
const PBKDF2_ITERATIONS = 600000;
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
  styles: ['T恤', 'Polo', '校服', '军装', '衬衫', '裤子', '裙子', '外套'],
  colors: ['白色', '黑色', '红色', '黄色', '蓝色', '绿色', '灰色', '藏青色', '粉色', '橙色', '紫色', '棕色'],
};
const BULK_CONFIG_KEYS = {
  sizes: 'bulk_sizes',
  styles: 'bulk_styles',
  colors: 'bulk_colors',
};

const enc = new TextEncoder();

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
  const expected = hashB64.startsWith('pbkdf2-sha256$')
    ? hashB64.slice(hashB64.lastIndexOf('$') + 1)
    : hashB64;
  return timingSafeEqual(await derivePassword(password, saltB64, iterations), expected);
}

// ---------- permissions ----------

function defaultPermissions(role) {
  if (role === 'admin') {
    return {
      warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: true },
      suit: { view: true, create: true, edit: true, export: true },
      procurement: { view: true, create: true, edit: true, export: true },
      bulk: { view: true, create: true, edit: true, approve: true, export: true },
      admin: { users: true, permissions: true, approveDelete: true, clear: true },
    };
  }
  return {
    // outbound defaults to true for staff: every existing account was
    // created before this key existed, so their stored JSON has no
    // outbound field and they must keep being able to stock out.
    // An admin can turn it off per user in the hub; the stored false
    // then wins over this default (see normalizePermissions).
    warehouse: { view: true, add: true, edit: true, check: false, inbound: false, outbound: true, export: true, manage: false },
    suit: { view: true, create: true, edit: true, export: true },
    procurement: { view: true, create: true, edit: true, export: true },
    // bulk defaults to all-false here: access for accounts created
    // before v10 is derived from duty in parsePermissions (their
    // stored JSON has no bulk key at all), and new accounts are
    // stored complete, so an omitted bulk section stays off.
    bulk: { view: false, create: false, edit: false, approve: false, export: false },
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
  '文员': { view: true, create: true, edit: true, approve: false, export: true },
  '文员A': { view: true, create: true, edit: true, approve: true, export: true },
  '文员B': { view: true, create: true, edit: true, approve: false, export: true },
  '采购': { view: true, create: true, edit: true, approve: false, export: true },
  '老板': { view: true, create: true, edit: true, approve: true, export: true },
  '程序员': { view: true, create: true, edit: true, approve: false, export: true },
};

// Overlay caller-supplied values on a base permission object; unknown
// keys and non-boolean values are ignored.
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
function parsePermissions(raw, role, duty = '') {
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
    return role === 'admin' ? defaultPermissions('admin') : blankPermissions();
  }
  if (role === 'admin') {
    // Missing admin keys default to allowed (existing admins are not
    // locked out), but an explicitly stored false now wins, so a
    // limited admin really is limited.
    return normalizePermissions('admin', parsed, defaultPermissions('admin'));
  }
  if (Object.keys(parsed).length === 0) return blankPermissions();
  // Stored staff permissions are authoritative: missing keys are
  // false, never auto-completed from the broad staff defaults. The
  // one legacy exception is warehouse.outbound — accounts created
  // before that key existed have no outbound field and must keep
  // being able to stock out. New accounts are stored complete (see
  // completePermissions), so an omitted outbound is explicit false.
  const out = normalizePermissions(role, parsed, blankPermissions());
  const wh = parsed.warehouse;
  if (!wh || typeof wh !== 'object' || typeof wh.outbound !== 'boolean') {
    out.warehouse.outbound = true;
  }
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
  return out;
}

// ---------- CORS / responses ----------

function corsHeaders(req) {
  const origin = req.headers.get('Origin');
  const h = {
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Photo-Id, X-Photo-Site',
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
    db.prepare(`CREATE TABLE IF NOT EXISTS file_objects (
      key TEXT PRIMARY KEY, site TEXT NOT NULL, owner_id TEXT,
      name TEXT NOT NULL, content_type TEXT NOT NULL,
      size INTEGER NOT NULL, created_at INTEGER NOT NULL)`),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_file_objects_site ON file_objects(site, created_at)'),
  ]);
  // Structured scope on notifications so clear does not have to match
  // generated body text for new notifications.
  try {
    const cols = await db.prepare('PRAGMA table_info(notifications)').all();
    const names = new Set((cols.results || []).map((r) => r.name));
    if (names.size && !names.has('table_name')) {
      await db.prepare('ALTER TABLE notifications ADD COLUMN table_name TEXT').run();
    }
  } catch { /* older DB without notifications: notify stays best-effort */ }
  auxReady.add(db);
}
function clientIp(req) {
  return req.headers.get('CF-Connecting-IP') ||
    (req.headers.get('X-Forwarded-For') || '').split(',')[0].trim() || 'unknown';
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
    permissions: parsePermissions(row.permissions, row.role, row.duty || ''),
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

// Best-effort: never throws, so a notification failure can never fail
// the request it announces. Same pattern as logAudit.
async function notifyUser(db, { userId, type, title, body, link, tableName = null }) {
  try {
    await ensureAuxTables(db);
    await db
      .prepare(
        'INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at, table_name) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)',
      )
      .bind(crypto.randomUUID(), userId, type, title, body, link ?? null, Date.now(), tableName)
      .run();
    return true;
  } catch {
    try {
      await db
        .prepare(
          'INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)',
        )
        .bind(crypto.randomUUID(), userId, type, title, body, link ?? null, Date.now())
        .run();
      return true;
    } catch {
      return false; // callers that dedupe (low stock) need to know
    }
  }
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
// accounts receive notifications.
async function notifyNewPurchaseOrder(db, uploader, change) {
  const { parts, visibleTo } = poSummary(change.data);
  const body = parts.join('，');
  try {
    if (!visibleTo || visibleTo.length === 0) return; // admin-only / nobody: notify nobody
    let recipients;
    if (visibleTo.includes('*')) {
      const res = await db.prepare('SELECT id FROM users WHERE disabled = 0').all();
      recipients = (res.results || []).map((r) => r.id);
    } else {
      const placeholders = visibleTo.map(() => '?').join(',');
      const res = await db
        .prepare(`SELECT id FROM users WHERE disabled = 0 AND id IN (${placeholders})`)
        .bind(...visibleTo)
        .all();
      recipients = (res.results || []).map((r) => r.id);
    }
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
  try {
    const settings = await getLowStockSettings(db);
    const latest = await collectLatestStock(db);
    const itemThresholds = await collectItemThresholds(db);
    // Recipients: the configured list (or the duty default), restricted
    // to accounts that still exist and are enabled. The user whose push
    // triggered this evaluation is included (owner decision 2026-12-05:
    // the operator's own bell should ring too).
    const enabledRes = await db.prepare('SELECT id FROM users WHERE disabled = 0').all();
    const enabled = new Set((enabledRes.results || []).map((r) => r.id));
    const recipients = settings.recipients.filter(
      (id) => enabled.has(id) && id !== excludeUserId,
    );
    const alertRes = await db.prepare('SELECT code, notified FROM low_stock_alerts').all();
    const prev = new Map((alertRes.results || []).map((r) => [r.code, r.notified === 1]));
    const now = Date.now();
    const seen = new Set();
    for (const [code, info] of latest) {
      seen.add(code);
      const threshold = itemThresholds.has(code) ? itemThresholds.get(code) : settings.threshold;
      const isLow = info.qty <= threshold;
      const wasNotified = prev.get(code) === true;
      if (isLow) {
        let notified = wasNotified;
        if (!wasNotified) {
          const namePart = info.name ? `（${info.name}）` : '';
          const unit = info.unit || '件';
          const body = `库存不足：${code}${namePart}仅剩 ${info.qty} ${unit}，低于设定的 ${threshold} ${unit}。`;
          let delivered = 0;
          for (const userId of recipients) {
            if (await notifyUser(db, {
              userId,
              type: 'low_stock',
              title: '库存不足提醒',
              body,
              link: 'warehouse-lookup',
              tableName: 'warehouse_sessions',
            })) delivered++;
          }
          // Only a delivered notification consumes the episode. No
          // recipients, or a failed write, leaves notified=0 so a later
          // evaluation can still alert.
          notified = delivered > 0;
        }
        await db
          .prepare(
            'INSERT INTO low_stock_alerts (code, notified, threshold, quantity, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(code) DO UPDATE SET notified = excluded.notified, threshold = excluded.threshold, quantity = excluded.quantity, updated_at = excluded.updated_at',
          )
          .bind(code, notified ? 1 : 0, threshold, info.qty, now)
          .run();
      } else if (wasNotified) {
        // Recovered above the threshold: the episode is over, so the
        // next drop notifies again.
        await db
          .prepare(
            'INSERT INTO low_stock_alerts (code, notified, threshold, quantity, updated_at) VALUES (?, 0, ?, ?, ?) ON CONFLICT(code) DO UPDATE SET notified = 0, threshold = excluded.threshold, quantity = excluded.quantity, updated_at = excluded.updated_at',
          )
          .bind(code, threshold, info.qty, now)
          .run();
      }
    }
    // Codes no longer in stock data: their episode is over too.
    for (const code of prev.keys()) {
      if (!seen.has(code)) {
        await db.prepare('DELETE FROM low_stock_alerts WHERE code = ?').bind(code).run();
      }
    }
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
      if (v.startsWith('photos/') && !v.includes('..')) out.add(v);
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
  ['settings', 'SELECT key, value, updated_at FROM settings', false],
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
  await checkRateLimit(env.DB, rateKey, LOGIN_MAX_FAILURES);
  const row = await env.DB.prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE')
    .bind(name)
    .first();
  // Same generic error for unknown user, disabled user, wrong password:
  // never reveal which one failed.
  if (!row || row.disabled === 1 || !(await verifyPassword(password, row.salt, row.password_hash))) {
    await recordRateFailure(env.DB, rateKey, LOGIN_MAX_FAILURES);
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

// Hub mints a one-time code after login, then redirects to a site as
// ?code=... ; the site exchanges it for a real token.
async function handleMintCode(req, env, user) {
  const code = bytesToBase64Url(randomBytes(32));
  const codeHash = await sha256Hex(code);
  const expiresAt = Date.now() + CODE_TTL_MS;
  await env.DB.batch([
    env.DB.prepare('DELETE FROM auth_codes WHERE user_id = ? OR expires_at <= ?').bind(user.id, Date.now()),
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
function requiredPushPerms(change, existing) {
  const exists = !!existing;
  if (change.table === 'warehouse_sessions') {
    const permFor = (type) => type === 'stockout'
      ? ['warehouse', 'outbound']
      : type === 'stockin'
        ? ['warehouse', 'inbound']
        : ['warehouse', exists ? 'edit' : 'add'];
    const newType = warehouseSessionType(change.data);
    if (!exists) return [permFor(newType)];
    const oldType = warehouseSessionType(existing.data);
    // Changing a record's type needs BOTH permissions, so relabelling
    // a stock-out as a count sheet (or vice versa) cannot bypass the
    // outbound/inbound gate.
    return oldType === newType ? [permFor(newType)] : [permFor(oldType), permFor(newType)];
  }
  if (change.table === 'warehouse_checks') {
    const permFor = (data) => dataKind(data) === 'domestic'
      ? ['warehouse', 'inbound'] : ['warehouse', 'check'];
    if (!exists) return [permFor(change.data)];
    const a = permFor(existing.data), b = permFor(change.data);
    return a[1] === b[1] ? [b] : [a, b];
  }
  if (change.table === 'suit_orders') return [exists ? ['suit', 'edit'] : ['suit', 'create']];
  if (change.table === 'bulk_orders' || change.table === 'customers') {
    return [exists ? ['bulk', 'edit'] : ['bulk', 'create']];
  }
  return [exists ? ['procurement', 'edit'] : ['procurement', 'create']];
}

async function handlePush(req, env, user) {
  const body = await readJson(req);
  const changes = body.changes;
  if (!Array.isArray(changes)) throw new HttpError(400, 'invalid_request');
  if (changes.length > MAX_PUSH_CHANGES) {
    throw new HttpError(400, 'invalid_request', `too many changes (max ${MAX_PUSH_CHANGES})`);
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
  for (const c of changes) {
    const key = c.table + ':' + c.id;
    const existing = simulated.has(key) ? simulated.get(key) : existingByTable[c.table].get(c.id);
    const isDelete = c.deleted === 1 || c.deleted === true;
    if (existing && existing.deleted === 1 && !isDelete) {
      skippedDeleted.push({ table: c.table, id: c.id });
      continue;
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
      for (const perm of requiredPushPerms(c, existing)) {
        if (!hasPerm(user.permissions, perm[0], perm[1])) {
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
        if (newStatus !== oldStatus && !hasPerm(user.permissions, 'bulk', 'approve')) {
          throw new HttpError(403, 'forbidden', 'changing order status needs approval (missing permission bulk.approve); use the status request flow');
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
        "SELECT key, value FROM settings WHERE key IN ('clear_epoch_warehouse', 'clear_epoch_suit', 'clear_epoch_procurement', 'clear_epoch_bulk')",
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
        !(alt && hasPerm(user.permissions, alt[0], alt[1]))) continue;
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
  if (!hasPerm(user.permissions, section, key)) {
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
  const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
  if (!target) throw new HttpError(404, 'not_found');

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
    const perms = normalizePermissions(newRole, body.permissions, parsePermissions(target.permissions, target.role, typeof body.duty === 'string' ? body.duty : target.duty || ''));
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
  const mine = await env.DB.prepare(
    "SELECT id FROM delete_requests WHERE table_name = ? AND row_id = ? AND status = 'pending' AND requested_by = ?",
  ).bind(table, rowId, user.id).first();
  if (mine) throw new HttpError(400, 'request_pending', 'you already have a pending request for this row');
  const id = crypto.randomUUID();
  const now = Date.now();
  await env.DB.prepare(
    'INSERT INTO delete_requests (id, table_name, row_id, requested_by, requested_by_name, reason, status, created_at, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)',
  )
    .bind(id, table, rowId, user.id, user.username, reason, 'pending', now)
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
  const notifyBody = table === 'bulk_orders'
    ? `${user.username} 申请删除大货订单 ${orderDisplayNo(row.data, rowId)}${reason ? '，原因：' + reason : ''}，请审批。`
    : reason
      ? `${user.username} 申请删除${tableName}的一行数据，原因：${reason}`
      : `${user.username} 申请删除${tableName}的一行数据`;
  const adminIds = await notifyAdmins(env.DB, {
    type: 'delete_request', title: '有新的删除申请', body: notifyBody,
    link: 'admin-delete-requests', tableName: table,
  });
  if (table === 'bulk_orders') {
    await notifyOrderApprovers(env.DB, {
      type: 'delete_request', title: '有新的删除申请', body: notifyBody,
      link: 'admin-delete-requests', tableName: 'bulk_orders',
      excludeIds: adminIds,
    });
  }
  return json({ request }, 201, req);
}

async function handleAdminListDeleteRequests(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'approveDelete');
  const res = await env.DB.prepare(
    "SELECT * FROM delete_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 500",
  ).all();
  return json({ requests: res.results || [] }, 200, req);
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
  const isApprover = hasPerm(user.permissions, 'bulk', 'approve');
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
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const row = await env.DB.prepare(`SELECT id, data, deleted FROM ${request.table_name} WHERE id = ?`)
    .bind(request.row_id)
    .first();
  const isBulk = request.table_name === 'bulk_orders';
  const orderSummary = isBulk ? bulkOrderSummary(row?.data, request.row_id) : null;
  const now = Date.now();
  if (approve) {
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
    body: isBulk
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
  requireAdmin(user);
  requireAdminPerm(user, 'approveDelete');
  const { updated } = await decideDeleteRequest(env, user, requestId, true);
  return json({ request: updated }, 200, req);
}

async function handleAdminRejectDeleteRequest(req, env, user, requestId) {
  requireAdmin(user);
  requireAdminPerm(user, 'approveDelete');
  const { updated } = await decideDeleteRequest(env, user, requestId, false);
  return json({ request: updated }, 200, req);
}

// POST /api/bulk/delete-requests/:id/approve|reject
// Any bulk.approve holder （老板 / 文员A / admin) may decide a
// bulk-order delete request; other tables are 404 here.
async function handleDecideBulkDeleteRequest(req, env, user, requestId, approve) {
  if (!hasPerm(user.permissions, 'bulk', 'approve')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.approve');
  }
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
  if (!hasPerm(user.permissions, 'warehouse', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse.edit');
  }
  const body = await readJson(req);
  // Field aliases from the warehouse client: it sends item_id for the
  // goods code and row_id for the session id (and may send code as an
  // empty string when the item has no code yet). Prefer the canonical
  // names, fall back to the aliases.
  let code = typeof body.code === 'string' ? body.code.trim() : '';
  if (!code && typeof body.item_id === 'string') code = body.item_id.trim();
  code = normalizeWarehouseCode(code);
  if (!code || code.length > 64) throw new HttpError(400, 'invalid_request', 'invalid code');
  const changes = normalizeEditChanges(body.changes);
  if (!changes) throw new HttpError(400, 'invalid_request');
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
  for (const key of Object.keys(changes)) {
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
  await notifyAdmins(env.DB, {
    type: 'edit_request',
    title: '有新的修改申请',
    body: notifyBody,
    link: 'admin-edit-requests', tableName: 'warehouse_sessions',
  });
  return json({ request: publicEditRequest(request) }, 201, req);
}

// List edit requests, pending first, then newest first. Admins and
// users with warehouse.manage may read it (the hub approval page and
// the warehouse manage view); a plain clerk tracks their own request
// from the create response.
async function handleListEditRequests(req, env, user) {
  if (user.role !== 'admin' && !hasPerm(user.permissions, 'warehouse', 'manage')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse.manage');
  }
  if (user.role === 'admin') requireAdminPerm(user, 'approveDelete');
  const res = await env.DB.prepare(
    "SELECT * FROM edit_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC LIMIT 500",
  ).all();
  return json({ requests: (res.results || []).map(publicEditRequest) }, 200, req);
}

async function handleAdminApproveEditRequest(req, env, user, requestId) {
  requireAdmin(user);
  requireAdminPerm(user, 'approveDelete');
  const request = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(requestId)
    .first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const pub = publicEditRequest(request);
  const changes = pub.new_values;
  const found = await findLatestSessionWithCode(env.DB, request.code);
  if (!found) throw new HttpError(404, 'row_not_found');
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
  requireAdmin(user);
  requireAdminPerm(user, 'approveDelete');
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
async function notifyOrderApprovers(db, {
  type, title, body, link = 'bulk', tableName = 'bulk_orders', excludeIds = [],
}) {
  const excluded = new Set(excludeIds);
  try {
    const res = await db
      .prepare('SELECT id, role, duty, permissions FROM users WHERE disabled = 0')
      .all();
    for (const r of res.results || []) {
      if (excluded.has(r.id)) continue;
      if (hasPerm(parsePermissions(r.permissions, r.role, r.duty || ''), 'bulk', 'approve')) {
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
  if (hasPerm(user.permissions, 'bulk', 'approve')) {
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
  await notifyOrderApprovers(env.DB, {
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
  const isApprover = hasPerm(user.permissions, 'bulk', 'approve');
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
  if (!hasPerm(user.permissions, 'bulk', 'approve')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.approve');
  }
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

function publicBulkEditRequest(row, orderNo) {
  return {
    ...row,
    old_data: parseDataObject(row.old_data) ?? {},
    new_data: parseDataObject(row.new_data) ?? {},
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
  const serialized = JSON.stringify(newData);
  if (enc.encode(serialized).length > MAX_CHANGE_DATA_BYTES) {
    throw new HttpError(400, 'invalid_request', 'new_data too large');
  }
  await ensureAuxTables(env.DB);
  const row = await env.DB.prepare(
    'SELECT id, data, deleted FROM bulk_orders WHERE id = ?',
  ).bind(orderId).first();
  if (!row || row.deleted === 1) throw new HttpError(404, 'row_not_found');
  const current = parseDataObject(row.data);
  if (!current) throw new HttpError(400, 'invalid_request', 'order data is not an object');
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
  await notifyOrderApprovers(env.DB, {
    type: 'order_edit_request',
    title: '有新的订单修改审批',
    body: `${user.username} 申请修改大货订单 ${orderNo} 的数据${changesSummary ? '（' + changesSummary + '）' : ''}，请审批。`,
  });
  return json({ request: publicBulkEditRequest(request, orderNo) }, 201, req);
}

// GET /api/bulk/edit-requests
// Approvers see every pending request; everyone else sees their own
// requests (all states, so they can track the outcome).
async function handleListBulkEditRequests(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  await ensureAuxTables(env.DB);
  const isApprover = hasPerm(user.permissions, 'bulk', 'approve');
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
    requests.push(publicBulkEditRequest(r, orderNos.get(r.order_id)));
  }
  return json({ requests }, 200, req);
}

// POST /api/bulk/edit-requests/:id/approve|reject
async function handleDecideBulkEditRequest(req, env, user, requestId, approve) {
  if (!hasPerm(user.permissions, 'bulk', 'approve')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.approve');
  }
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
  if (!hasPerm(user.permissions, 'bulk', 'create') && !hasPerm(user.permissions, 'bulk', 'edit')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.create or bulk.edit');
  }
  const body = await readJson(req);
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
  const objectKey = `files/bulk/${crypto.randomUUID()}/${name}`;
  await env.PHOTOS.put(objectKey, bytes, { httpMetadata: { contentType } });
  try {
    await env.DB.prepare(
      'INSERT INTO file_objects (key, site, owner_id, name, content_type, size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    ).bind(objectKey, 'bulk', user.id, name, contentType, bytes.byteLength, Date.now()).run();
  } catch (err) {
    try { await env.PHOTOS.delete(objectKey); } catch { /* best effort */ }
    throw err;
  }
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'file_upload',
    tableName: 'bulk_orders', rowId: null, detail: objectKey,
  });
  return json({ key: objectKey, name, content_type: contentType, size: bytes.byteLength }, 201, req);
}

// GET /api/files/<key>
async function handleFileDownload(req, env, user) {
  if (!hasPerm(user.permissions, 'bulk', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission bulk.view');
  }
  const url = new URL(req.url);
  let objectKey;
  try {
    objectKey = decodeURIComponent(url.pathname.slice('/api/files/'.length));
  } catch {
    throw new HttpError(400, 'invalid_request', 'invalid file key');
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

// Best-effort delete for tables that only exist after a later
// migration (notifications / edit_requests / codes / ...). Returns
// the number of rows removed, or null when the table is absent, so
// the clear response only reports tables that were really purged.
async function deleteRows(db, sql, params = []) {
  try {
    const result = await db.prepare(sql).bind(...params).run();
    return result && result.meta ? result.meta.changes : 0;
  } catch {
    return null;
  }
}

async function handleAdminClear(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'clear');
  const body = await readJson(req);
  const scope = body.scope;
  if (scope !== 'all' && scope !== 'warehouse' && scope !== 'suit' && scope !== 'procurement' && scope !== 'bulk') {
    throw new HttpError(400, 'invalid_request', 'invalid clear scope');
  }
  if (body.confirm !== true) throw new HttpError(400, 'confirm_required', 'clear requires confirm:true');
  const tables = scope === 'all' ? ALL_BUSINESS_TABLES : CLEAR_SCOPE_TABLES[scope];
  const now = Date.now();
  const photoKeys = new Set();
  const newlyTombstoned = {};
  for (const table of tables) {
    const rowsRes = await env.DB.prepare(`SELECT id, data, deleted FROM ${table}`).all();
    let fresh = 0;
    for (const r of rowsRes.results || []) {
      collectPhotoKeys(r.data, photoKeys);
      if (r.deleted !== 1) fresh += 1;
    }
    newlyTombstoned[table] = fresh;
  }
  // Optional tables (later migrations) join the batch only when they
  // exist, so one missing table cannot fail the whole clear.
  const optional = async (name) => tableExists(env.DB, name);
  const has = {};
  for (const t of ['low_stock_alerts', 'codes', 'po_stocked_in', 'delete_requests', 'edit_requests', 'notifications', 'audit_log', 'photo_objects', 'order_status_requests', 'bulk_edit_requests', 'file_objects']) {
    has[t] = await optional(t);
  }
  const epochScopes = scope === 'all' ? ['warehouse', 'suit', 'procurement', 'bulk'] : [scope];
  const stmts = [];
  const labels = [];
  const add = (label, stmt) => { labels.push(label); stmts.push(stmt); };
  for (const table of tables) {
    add(table, env.DB.prepare(
      `UPDATE ${table} SET data = '{}', deleted = 1, updated_at = ?, updated_by = ?`,
    ).bind(now, user.id));
  }
  if ((scope === 'all' || scope === 'warehouse') && has.low_stock_alerts) {
    add('low_stock_alerts', env.DB.prepare('DELETE FROM low_stock_alerts'));
  }
  if ((scope === 'all' || scope === 'warehouse') && has.codes) {
    add('codes', env.DB.prepare('DELETE FROM codes'));
  }
  if ((scope === 'all' || scope === 'warehouse' || scope === 'procurement') && has.po_stocked_in) {
    add('po_stocked_in', env.DB.prepare('DELETE FROM po_stocked_in'));
  }
  if (has.delete_requests) {
    if (scope === 'all') add('delete_requests', env.DB.prepare('DELETE FROM delete_requests'));
    else {
      const placeholders = tables.map(() => '?').join(',');
      add('delete_requests', env.DB.prepare(
        `DELETE FROM delete_requests WHERE table_name IN (${placeholders})`,
      ).bind(...tables));
    }
  }
  if ((scope === 'all' || scope === 'warehouse') && has.edit_requests) {
    add('edit_requests', env.DB.prepare('DELETE FROM edit_requests'));
  }
  if ((scope === 'all' || scope === 'bulk') && has.order_status_requests) {
    add('order_status_requests', env.DB.prepare('DELETE FROM order_status_requests'));
  }
  if ((scope === 'all' || scope === 'bulk') && has.bulk_edit_requests) {
    add('bulk_edit_requests', env.DB.prepare('DELETE FROM bulk_edit_requests'));
  }
  // Order attachment files: registry rows go in the batch, the R2
  // objects are deleted after it (same best-effort pattern as photos).
  const fileKeys = new Set();
  if ((scope === 'all' || scope === 'bulk') && has.file_objects) {
    const fileRes = await env.DB.prepare('SELECT key FROM file_objects').all();
    for (const r of fileRes.results || []) if (r.key) fileKeys.add(r.key);
    add('file_objects', env.DB.prepare('DELETE FROM file_objects'));
  }
  if (has.notifications) {
    await ensureAuxTables(env.DB);
    const placeholders = tables.map(() => '?').join(',');
    const legacySql = {
      all: "type IN ('delete_request', 'delete_decision', 'edit_request', 'edit_decision', 'po_new', 'low_stock', 'order_status_request', 'order_status_decision', 'order_edit_request', 'order_edit_decision')",
      warehouse: "type IN ('edit_request', 'edit_decision', 'low_stock') OR link IN ('warehouse', 'warehouse-lookup', 'admin-edit-requests') OR (type = 'delete_request' AND body LIKE '%申请删除仓库盘点的一行数据%')",
      suit: "link = 'suit' OR (type = 'delete_request' AND body LIKE '%申请删除西装定制的一行数据%')",
      procurement: "type = 'po_new' OR link = 'procurement' OR (type = 'delete_request' AND body LIKE '%申请删除采购单的一行数据%')",
      bulk: "type IN ('order_status_request', 'order_status_decision', 'order_edit_request', 'order_edit_decision') OR link = 'bulk' OR (type = 'delete_request' AND (body LIKE '%申请删除大货订单的一行数据%' OR body LIKE '%申请删除客户的一行数据%'))",
    };
    add('notifications', env.DB.prepare(
      `DELETE FROM notifications WHERE table_name IN (${placeholders}) OR (table_name IS NULL AND (${legacySql[scope]}))`,
    ).bind(...tables));
  }
  if (has.audit_log) {
    const auditSql = {
      all: "table_name IN ('warehouse_sessions', 'warehouse_checks', 'suit_orders', 'purchase_orders', 'bulk_orders', 'customers') OR action IN ('edit_request_create', 'edit_request_approve', 'edit_request_reject', 'po_stock_in', 'po_stock_in_duplicate', 'settings_update', 'order_status_change', 'order_status_request', 'order_status_approve', 'order_status_reject', 'order_edit_request', 'order_edit_approve', 'order_edit_reject', 'file_upload', 'bulk_config_update', 'clear')",
      warehouse: "table_name IN ('warehouse_sessions', 'warehouse_checks') OR action IN ('edit_request_create', 'edit_request_approve', 'edit_request_reject', 'po_stock_in', 'po_stock_in_duplicate', 'settings_update') OR (action = 'clear' AND (detail LIKE 'warehouse:%' OR detail LIKE 'all:%'))",
      suit: "table_name = 'suit_orders' OR (action = 'clear' AND (detail LIKE 'suit:%' OR detail LIKE 'all:%'))",
      procurement: "table_name = 'purchase_orders' OR action IN ('po_stock_in', 'po_stock_in_duplicate') OR (action = 'clear' AND (detail LIKE 'procurement:%' OR detail LIKE 'all:%'))",
      bulk: "table_name IN ('bulk_orders', 'customers') OR action IN ('order_status_change', 'order_status_request', 'order_status_approve', 'order_status_reject', 'order_edit_request', 'order_edit_approve', 'order_edit_reject', 'file_upload', 'bulk_config_update') OR (action = 'clear' AND (detail LIKE 'orders:%' OR detail LIKE 'all:%'))",
    };
    add('audit_log', env.DB.prepare(`DELETE FROM audit_log WHERE ${auditSql[scope]}`));
  }
  if (has.photo_objects && photoKeys.size) {
    const keys = [...photoKeys];
    for (let i = 0; i < keys.length; i += 90) {
      const chunk = keys.slice(i, i + 90);
      add('photo_objects', env.DB.prepare(
        `DELETE FROM photo_objects WHERE key IN (${chunk.map(() => '?').join(',')})`,
      ).bind(...chunk));
    }
  }
  // Epoch stamps ride in the same batch: if they cannot be written
  // the clear fails loudly instead of reporting success while phones
  // keep their pre-clear local records.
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
    const changes = results[i]?.meta?.changes || 0;
    if (tables.includes(label)) cleared[label] = newlyTombstoned[label];
    else cleared[label] = (cleared[label] || 0) + changes;
  });
  const warnings = [];
  let photosDeleted = 0;
  for (const key of photoKeys) {
    try { await env.PHOTOS.delete(key); photosDeleted += 1; }
    catch { warnings.push(`photo delete failed: ${key}`); }
  }
  let filesDeleted = 0;
  for (const key of fileKeys) {
    try { await env.PHOTOS.delete(key); filesDeleted += 1; }
    catch { warnings.push(`file delete failed: ${key}`); }
  }
  await logAudit(env.DB, {
    userId: user.id, username: user.username, action: 'clear',
    tableName: null, rowId: null,
    detail: scope + ':' + JSON.stringify(cleared),
  });
  if (scope === 'all' || scope === 'warehouse' || scope === 'procurement') {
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
  if (user.role !== 'admin' && !hasPerm(user.permissions, 'warehouse', 'view')) {
    throw new HttpError(403, 'forbidden', 'missing permission warehouse.view');
  }
  const settings = await getLowStockSettings(env.DB);
  // Recipient ids are account metadata: only admins / warehouse
  // managers see them; plain warehouse viewers get the threshold.
  const canSeeRecipients = user.role === 'admin' || hasPerm(user.permissions, 'warehouse', 'manage');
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
  const res = await env.DB.prepare(
    'SELECT id, type, title, body, link, created_at, read_at FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?',
  )
    .bind(user.id, limit, offset)
    .all();
  const unreadRow = await env.DB.prepare(
    'SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND read_at IS NULL',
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
    result = await env.DB.prepare(
      'UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL',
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
        return json({ ok: true }, 200, request);
      }
      if (path === '/api/auth/login' && method === 'POST') {
        return await handleLogin(request, env);
      }
      if (path === '/api/auth/exchange' && method === 'POST') {
        return await handleExchange(request, env);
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
      if (path === '/api/users' && method === 'GET') {
        return await handleListUsers(request, env, user);
      }
      if (path === '/api/auth/code' && method === 'POST') {
        return await handleMintCode(request, env, user);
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
      if (path === '/api/files' && method === 'POST') {
        return await handleFileUpload(request, env, user);
      }
      if (path.startsWith('/api/files/') && method === 'GET') {
        return await handleFileDownload(request, env, user);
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
