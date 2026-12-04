// zptb-api — shared backend for the three ZPTB static sites.
//   zptb-warehouse / zptb-suit / zptb-cai-gou  (static Workers)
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
  'https://zptb-hub.1316668677.workers.dev',
]);

// Business tables and the permission each operation needs.
// view = the table is included in sync/pull results. Write/delete
// permissions are NOT decided here: handlePush decides them per row
// (new vs existing, and warehouse_checks rows with kind 'domestic'
// need warehouse.inbound), and deletes no longer go through sync at
// all — they go through delete-requests (see §5 in README).
const TABLE_PERMS = {
  warehouse_sessions: {
    view: ['warehouse', 'view'],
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
const PBKDF2_ITERATIONS = 100000;
const MAX_BATCH_STATEMENTS = 50; // D1 batch limit per call

// Low-stock notifications (v4): a warehouse item whose latest quantity
// drops to/below its threshold notifies the configured recipients.
// The admin default threshold is 10; per-item values (set at stock-in
// or when writing a purchase order) override it. Recipients default to
// every enabled user with duty 老板 or 采购.
const DEFAULT_LOW_STOCK_THRESHOLD = 10;
const LOW_STOCK_MAX_THRESHOLD = 1000000;
const LOW_STOCK_RECIPIENT_DUTIES = ['老板', '采购'];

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

async function hashPassword(password, saltB64) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: base64ToBytes(saltB64), iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    key,
    256,
  );
  return bytesToBase64(new Uint8Array(bits));
}
// NOTE: plain string comparison, not constant-time. The hash is a
// high-entropy PBKDF2 output and login is behind Cloudflare's edge;
// a timing attack on this endpoint is not a realistic risk for this
// small trusted team. Revisit if the user base ever grows.
async function verifyPassword(password, saltB64, hashB64) {
  return (await hashPassword(password, saltB64)) === hashB64;
}

// ---------- permissions ----------

function defaultPermissions(role) {
  if (role === 'admin') {
    return {
      warehouse: { view: true, add: true, edit: true, check: true, inbound: true, export: true, manage: true },
      suit: { view: true, create: true, edit: true, export: true },
      procurement: { view: true, create: true, edit: true, export: true },
      admin: { users: true, permissions: true, approveDelete: true, clear: true },
    };
  }
  return {
    warehouse: { view: true, add: true, edit: true, check: false, inbound: false, export: true, manage: false },
    suit: { view: true, create: true, edit: true, export: true },
    procurement: { view: true, create: true, edit: true, export: true },
    admin: { users: false, permissions: false, approveDelete: false, clear: false },
  };
}

// Overlay caller-supplied values on the role defaults; unknown keys and
// non-boolean values are ignored, so a partial object can never widen
// access beyond the role default by accident.
function normalizePermissions(role, input) {
  const base = defaultPermissions(role);
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    for (const section of Object.keys(base)) {
      const src = input[section];
      if (src && typeof src === 'object' && !Array.isArray(src)) {
        for (const key of Object.keys(base[section])) {
          if (typeof src[key] === 'boolean') base[section][key] = src[key];
        }
      }
    }
  }
  return base;
}
function hasPerm(perms, section, key) {
  return !!(perms && perms[section] && perms[section][key] === true);
}
function parsePermissions(raw, role) {
  // Admins always get every permission, regardless of what is stored:
  // the seeded admin row still carries the v1-shaped permissions JSON,
  // and a stale shape must never restrict an admin. Non-admin users
  // parse their stored JSON over the staff defaults.
  if (role === 'admin') return defaultPermissions('admin');
  try {
    const p = JSON.parse(raw || '{}');
    if (p && typeof p === 'object') return normalizePermissions(role, p);
  } catch {
    // fall through to defaults
  }
  return defaultPermissions(role);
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
  return json({ error: code }, status, req);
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
    permissions: parsePermissions(row.permissions, row.role),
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
    throw new HttpError(403, 'forbidden');
  }
}

// Throws 403 unless the user is an admin AND holds the given admin.*
// permission (users, permissions, approveDelete, clear). Runtime
// permissions for admins always parse to all-true, so this passes for
// any admin today; the check stays so a future stored-shape change
// cannot silently widen access.
function requireAdminPerm(user, key) {
  if (user.role !== 'admin' || !hasPerm(user.permissions, 'admin', key)) {
    throw new HttpError(403, 'forbidden');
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
};

// Hub front-end anchor for a business table (used as the notification
// link so the bell can jump to the right page).
function tableLink(table) {
  if (table === 'suit_orders') return 'suit';
  if (table === 'purchase_orders') return 'procurement';
  return 'warehouse';
}

// Best-effort: never throws, so a notification failure can never fail
// the request it announces. Same pattern as logAudit.
async function notifyUser(db, { userId, type, title, body, link }) {
  try {
    await db
      .prepare(
        'INSERT INTO notifications (id, user_id, type, title, body, link, created_at, read_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)',
      )
      .bind(crypto.randomUUID(), userId, type, title, body, link ?? null, Date.now())
      .run();
  } catch {
    // swallow: notifications must never break the request
  }
}

// Notify every enabled admin (used for delete requests).
async function notifyAdmins(db, { type, title, body, link }) {
  try {
    const res = await db
      .prepare("SELECT id FROM users WHERE role = 'admin' AND disabled = 0")
      .all();
    for (const r of res.results || []) {
      await notifyUser(db, { userId: r.id, type, title, body, link });
    }
  } catch {
    // swallow: notifications must never break the request
  }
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
  if (!obj) return { parts: [], visibleTo: ['*'] };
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
  const visibleTo = Array.isArray(obj.visible_to) ? obj.visible_to : ['*'];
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
    if (visibleTo.length === 0) return; // visible to nobody but admins; notify nobody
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

// Latest quantity per warehouse code, mirroring the warehouse site's
// goods lookup: sessions newest first (by count date, then by server
// time), the first occurrence of each code wins. Only items with a
// non-empty warehouse code and a numeric quantity count; an empty or
// non-numeric value ("—" on the site) is never low.
async function collectLatestStock(db) {
  const res = await db
    .prepare('SELECT data, updated_at FROM warehouse_sessions WHERE deleted = 0 ORDER BY updated_at ASC')
    .all();
  const rows = [];
  for (const r of res.results || []) {
    let data = null;
    try {
      data = typeof r.data === 'string' ? JSON.parse(r.data) : r.data;
    } catch {
      // ignore rows with unparseable data
    }
    if (data && Array.isArray(data.items)) rows.push({ data, updated_at: r.updated_at });
  }
  rows.sort((a, b) => {
    const da = String((a.data && a.data.date) || '');
    const dbd = String((b.data && b.data.date) || '');
    if (dbd !== da) return dbd < da ? -1 : 1;
    return b.updated_at - a.updated_at;
  });
  const latest = new Map();
  for (const { data } of rows) {
    for (const item of data.items) {
      if (!item || typeof item !== 'object') continue;
      const code = typeof item.code === 'string' ? item.code.trim() : '';
      if (!code || latest.has(code)) continue;
      const qty = parseFloat(item.value);
      if (!Number.isFinite(qty)) continue;
      latest.set(code, {
        qty,
        unit: typeof item.unit === 'string' && item.unit ? item.unit : '',
        name: typeof item.name === 'string' ? item.name : '',
      });
    }
  }
  return latest;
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
          candidates.push({ code: code.trim(), threshold: t, at: r.updated_at });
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
    // triggered this evaluation is never notified about their own push.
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
        if (!wasNotified) {
          const namePart = info.name ? `（${info.name}）` : '';
          const unit = info.unit || '件';
          const body = `库存不足：${code}${namePart}仅剩 ${info.qty} ${unit}，低于设定的 ${threshold} ${unit}。`;
          for (const userId of recipients) {
            await notifyUser(db, {
              userId,
              type: 'low_stock',
              title: '库存不足提醒',
              body,
              link: 'warehouse-lookup',
            });
          }
        }
        await db
          .prepare(
            'INSERT INTO low_stock_alerts (code, notified, threshold, quantity, updated_at) VALUES (?, 1, ?, ?, ?) ON CONFLICT(code) DO UPDATE SET notified = 1, threshold = excluded.threshold, quantity = excluded.quantity, updated_at = excluded.updated_at',
          )
          .bind(code, threshold, info.qty, now)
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
// weekly backup. Users rows exclude password_hash and salt; business
// rows are the raw stored rows.
async function buildExport(db) {
  const usersRes = await db
    .prepare('SELECT id, username, role, duty, permissions, disabled, created_at FROM users')
    .all();
  const tables = { users: usersRes.results || [] };
  for (const table of ['warehouse_sessions', 'warehouse_checks', 'suit_orders', 'purchase_orders']) {
    const res = await db
      .prepare(`SELECT id, data, updated_at, deleted, updated_by FROM ${table}`)
      .all();
    tables[table] = res.results || [];
  }
  const drRes = await db.prepare('SELECT * FROM delete_requests').all();
  tables.delete_requests = drRes.results || [];
  const alRes = await db.prepare('SELECT * FROM audit_log').all();
  tables.audit_log = alRes.results || [];
  // v4: low-stock settings and per-episode alert state, so a restore
  // keeps the admin's threshold/recipients and does not re-notify for
  // an episode that already notified. Guarded: a database that has
  // not run migrate-v4 yet must not break the backup.
  try {
    const stRes = await db.prepare('SELECT key, value, updated_at FROM settings').all();
    tables.settings = stRes.results || [];
  } catch {
    tables.settings = [];
  }
  try {
    const laRes = await db.prepare('SELECT code, notified, threshold, quantity, updated_at FROM low_stock_alerts').all();
    tables.low_stock_alerts = laRes.results || [];
  } catch {
    tables.low_stock_alerts = [];
  }
  return { exported_at: Date.now(), tables };
}

// ---------- handlers ----------

async function handleLogin(req, env) {
  const { username, password } = await readJson(req);
  if (typeof username !== 'string' || typeof password !== 'string') {
    throw new HttpError(400, 'invalid_request');
  }
  const row = await env.DB.prepare('SELECT * FROM users WHERE username = ?')
    .bind(username.trim())
    .first();
  // Same generic error for unknown user, disabled user, wrong password:
  // never reveal which one failed.
  if (!row || row.disabled === 1) throw new HttpError(401, 'invalid_credentials');
  if (!(await verifyPassword(password, row.salt, row.password_hash))) {
    throw new HttpError(401, 'invalid_credentials');
  }
  const { token } = await issueSession(env.DB, row.id);
  return json({ token, user: publicUser(row) }, 200, req);
}

async function handleLogout(req, env, user) {
  await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(user._tokenHash).run();
  return json({ ok: true }, 200, req);
}

async function handleMe(req, env, user) {
  // `user` is already parsed by authenticate() (permissions is an object,
  // duty and disabled already normalised). Do NOT run it through
  // publicUser again: re-parsing would JSON.parse the permissions object,
  // throw, and silently fall back to staff defaults — hiding a staff
  // user's custom permissions. Just strip the internal token hash.
  const { _tokenHash, ...safe } = user;
  return json({ user: safe }, 200, req);
}

// Any logged-in user may list the accounts — id, username, duty and
// role only, never password_hash or salt — so a procurement user can
// pick specific people for per-PO visibility (visible_to stores user
// ids) and anyone can see who the accounts are. Disabled accounts are
// excluded.
async function handleListUsers(req, env, user) {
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
  await env.DB.prepare('DELETE FROM auth_codes WHERE user_id = ?').bind(user.id).run();
  await env.DB.prepare('INSERT INTO auth_codes (code_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .bind(codeHash, user.id, expiresAt)
    .run();
  return json({ code, expires_at: expiresAt }, 200, req);
}

async function handleExchange(req, env) {
  const { code } = await readJson(req);
  if (typeof code !== 'string' || !code) throw new HttpError(400, 'invalid_request');
  const codeHash = await sha256Hex(code);
  const row = await env.DB.prepare('SELECT * FROM auth_codes WHERE code_hash = ?')
    .bind(codeHash)
    .first();
  // One-time use: delete whatever was found before answering.
  if (row) {
    await env.DB.prepare('DELETE FROM auth_codes WHERE code_hash = ?').bind(codeHash).run();
  }
  if (!row) throw new HttpError(401, 'invalid_code');
  if (row.expires_at <= Date.now()) throw new HttpError(401, 'code_expired');
  const userRow = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(row.user_id).first();
  if (!userRow || userRow.disabled === 1) throw new HttpError(401, 'unauthorized');
  const { token } = await issueSession(env.DB, userRow.id);
  return json({ token, user: publicUser(userRow) }, 200, req);
}

async function handlePush(req, env, user) {
  const body = await readJson(req);
  const changes = body.changes;
  if (!Array.isArray(changes)) throw new HttpError(400, 'invalid_request');
  const now = Date.now();
  for (const c of changes) {
    if (!c || typeof c !== 'object' || typeof c.table !== 'string' || typeof c.id !== 'string') {
      throw new HttpError(400, 'invalid_request');
    }
    if (!TABLE_PERMS[c.table]) throw new HttpError(400, 'unknown_table');
  }
  // New-vs-existing, decided per row: one SELECT per table for the
  // non-deleted changes, so an update of an existing row needs the
  // edit permission while a brand-new row needs the create/add/check
  // permission.
  const idsByTable = {};
  for (const c of changes) {
    if (c.deleted === 1 || c.deleted === true) continue;
    (idsByTable[c.table] ||= []).push(c.id);
  }
  const existingByTable = {};
  for (const [table, ids] of Object.entries(idsByTable)) {
    const placeholders = ids.map(() => '?').join(',');
    const res = await env.DB.prepare(`SELECT id FROM ${table} WHERE id IN (${placeholders})`)
      .bind(...ids)
      .all();
    existingByTable[table] = new Set((res.results || []).map((r) => r.id));
  }
  // Permission check first, for ALL changes: a single forbidden change
  // fails the whole push so the client can fix it and retry cleanly.
  // Deletes no longer go through sync at all (non-admins get 403);
  // deletion goes through delete-requests instead.
  for (const c of changes) {
    const isDelete = c.deleted === 1 || c.deleted === true;
    if (isDelete) {
      if (user.role !== 'admin') {
        throw new HttpError(403, 'forbidden', 'deletes must go through delete-requests');
      }
      continue;
    }
    const exists = !!existingByTable[c.table] && existingByTable[c.table].has(c.id);
    let perm;
    if (c.table === 'warehouse_sessions') {
      perm = exists ? ['warehouse', 'edit'] : ['warehouse', 'add'];
    } else if (c.table === 'warehouse_checks') {
      // Permission depends only on the row kind: inbound stock-in
      // records (kind 'domestic') need warehouse.inbound; all other
      // checks need warehouse.check, new or existing.
      perm =
        dataKind(c.data) === 'domestic' ? ['warehouse', 'inbound'] : ['warehouse', 'check'];
    } else if (c.table === 'suit_orders') {
      perm = exists ? ['suit', 'edit'] : ['suit', 'create'];
    } else {
      // purchase_orders
      perm = exists ? ['procurement', 'edit'] : ['procurement', 'create'];
    }
    if (!hasPerm(user.permissions, perm[0], perm[1])) {
      throw new HttpError(403, 'forbidden', `missing permission ${perm[0]}.${perm[1]}`);
    }
  }
  const stmts = changes.map((c) =>
    env.DB.prepare(
      `INSERT INTO ${c.table} (id, data, updated_at, deleted, updated_by) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         data = excluded.data,
         updated_at = excluded.updated_at,
         deleted = excluded.deleted,
         updated_by = excluded.updated_by`,
    ).bind(
      c.id,
      typeof c.data === 'string' ? c.data : JSON.stringify(c.data ?? null),
      now,
      c.deleted === 1 || c.deleted === true ? 1 : 0,
      user.id,
    ),
  );
  // D1 allows at most 50 statements per batch call.
  for (let i = 0; i < stmts.length; i += MAX_BATCH_STATEMENTS) {
    await env.DB.batch(stmts.slice(i, i + MAX_BATCH_STATEMENTS));
  }
  // Audit log, one entry per change. Best-effort: a logging failure
  // must not fail an already-applied push.
  try {
    const auditStmts = changes.map((c) =>
      env.DB.prepare(
        'INSERT INTO audit_log (id, user_id, username, action, table_name, row_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      ).bind(
        crypto.randomUUID(),
        user.id,
        user.username,
        'push',
        c.table,
        c.id,
        c.table + ':' + c.id,
        Date.now(),
      ),
    );
    for (let i = 0; i < auditStmts.length; i += MAX_BATCH_STATEMENTS) {
      await env.DB.batch(auditStmts.slice(i, i + MAX_BATCH_STATEMENTS));
    }
  } catch {
    // ignore: the push itself already succeeded
  }
  // New purchase orders (v3): notify the people who can see them.
  // Only rows that did not exist before this push count as new; edits
  // to an existing PO and deletes never notify. Notifications are
  // best-effort and never fail the push.
  const seenPOIds = new Set();
  for (const c of changes) {
    if (c.table !== 'purchase_orders') continue;
    if (c.deleted === 1 || c.deleted === true) continue;
    if (seenPOIds.has(c.id)) continue;
    seenPOIds.add(c.id);
    const existed = !!existingByTable.purchase_orders && existingByTable.purchase_orders.has(c.id);
    if (!existed) await notifyNewPurchaseOrder(env.DB, user, c);
  }
  // Low-stock evaluation (v4): a push that changes warehouse or
  // purchase-order data can move quantities or per-item thresholds, so
  // re-check every code. Best-effort; never fails the push. The user
  // whose push this is never gets notified about their own push.
  if (
    changes.some(
      (c) =>
        c.table === 'warehouse_sessions' ||
        c.table === 'warehouse_checks' ||
        c.table === 'purchase_orders',
    )
  ) {
    await evaluateLowStock(env.DB, { excludeUserId: user.id });
  }
  return json({ ok: true, server_time: now, applied: changes.length }, 200, req);
}

async function handlePull(req, env, user) {
  const url = new URL(req.url);
  const since = Number.parseInt(url.searchParams.get('since') || '0', 10) || 0;
  const rows = [];
  for (const table of Object.keys(TABLE_PERMS)) {
    const [section, key] = TABLE_PERMS[table].view;
    if (!hasPerm(user.permissions, section, key)) continue; // no view: table is hidden
    const res = await env.DB.prepare(
      `SELECT id, data, updated_at, deleted, updated_by FROM ${table} WHERE updated_at > ? ORDER BY updated_at ASC`,
    )
      .bind(since)
      .all();
    for (const r of res.results || []) {
      let data = r.data;
      try {
        data = JSON.parse(r.data);
      } catch {
        // keep the raw string if stored data is not valid JSON
      }
      // Per-PO visibility: a purchase order is shared only with users
      // listed in its data.visible_to (array of user ids, or ["*"] for
      // everyone; default ["*"] when absent or invalid). Admins see all.
      // The row's data is returned unchanged (visible_to stays inside).
      if (table === 'purchase_orders' && user.role !== 'admin') {
        let visibleTo = null;
        if (data && typeof data === 'object' && Array.isArray(data.visible_to)) {
          visibleTo = data.visible_to;
        }
        if (!visibleTo) visibleTo = ['*'];
        if (!visibleTo.includes('*') && !visibleTo.includes(user.id)) continue;
      }
      rows.push({
        table,
        id: r.id,
        data,
        updated_at: r.updated_at,
        deleted: r.deleted,
        updated_by: r.updated_by,
      });
    }
  }
  rows.sort((a, b) => a.updated_at - b.updated_at);
  return json({ rows, server_time: Date.now() }, 200, req);
}

async function handlePhotoUpload(req, env, user) {
  const site = req.headers.get('X-Photo-Site');
  if (!site || !SITE_PHOTO_PERMS[site]) throw new HttpError(400, 'invalid_request');
  const allowed = SITE_PHOTO_PERMS[site].some(([section, key]) =>
    hasPerm(user.permissions, section, key),
  );
  if (!allowed) throw new HttpError(403, 'forbidden');
  const photoId = req.headers.get('X-Photo-Id');
  if (!photoId || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(photoId)) {
    throw new HttpError(400, 'invalid_request');
  }
  const ct = req.headers.get('Content-Type') || '';
  if (!ct.startsWith('image/')) throw new HttpError(400, 'invalid_request');
  const body = await req.arrayBuffer();
  if (body.byteLength === 0) throw new HttpError(400, 'invalid_request');
  const objectKey = `photos/${photoId}/${Date.now()}.jpg`;
  await env.PHOTOS.put(objectKey, body);
  return json({ key: objectKey }, 200, req);
}

async function handlePhotoDownload(req, env, user) {
  const url = new URL(req.url);
  const site = url.searchParams.get('site');
  if (!site || !SITE_VIEW_PERM[site]) throw new HttpError(400, 'invalid_request');
  const [section, key] = SITE_VIEW_PERM[site];
  if (!hasPerm(user.permissions, section, key)) throw new HttpError(403, 'forbidden');
  const objectKey = decodeURIComponent(url.pathname.slice('/api/photos/'.length));
  if (!objectKey.startsWith('photos/') || objectKey.includes('..')) {
    throw new HttpError(400, 'invalid_request');
  }
  const obj = await env.PHOTOS.get(objectKey);
  if (!obj) throw new HttpError(404, 'not_found');
  return new Response(obj.body, {
    status: 200,
    headers: { 'Content-Type': 'image/jpeg', ...corsHeaders(req) },
  });
}

// ---------- admin: users ----------

async function handleAdminCreateUser(req, env, user) {
  requireAdmin(user);
  const body = await readJson(req);
  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = body.password;
  const role = body.role === 'admin' ? 'admin' : 'staff';
  if (!username || username.length > 64) throw new HttpError(400, 'invalid_request');
  if (typeof password !== 'string' || password.length < 6) {
    throw new HttpError(400, 'password_too_short');
  }
  const existing = await env.DB.prepare('SELECT id FROM users WHERE username = ?')
    .bind(username)
    .first();
  if (existing) throw new HttpError(400, 'username_taken');
  const duty = typeof body.duty === 'string' ? body.duty : '';
  if (duty.length > 64) throw new HttpError(400, 'invalid_request');
  const salt = bytesToBase64(randomBytes(16));
  const passwordHash = await hashPassword(password, salt);
  const id = crypto.randomUUID();
  const permissions = normalizePermissions(role, body.permissions);
  await env.DB.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  )
    .bind(id, username, passwordHash, salt, role, duty, JSON.stringify(permissions), Date.now())
    .run();
  const row = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'user_create',
    tableName: 'users',
    rowId: id,
    detail: username,
  });
  return json({ user: publicUser(row) }, 201, req);
}

async function handleAdminListUsers(req, env, user) {
  requireAdmin(user);
  const res = await env.DB.prepare(
    'SELECT id, username, role, duty, permissions, disabled, created_at FROM users ORDER BY created_at ASC',
  ).all();
  return json({ users: (res.results || []).map(publicUser) }, 200, req);
}

async function handleAdminPatchUser(req, env, user, targetId) {
  requireAdmin(user);
  const body = await readJson(req);
  const target = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
  if (!target) throw new HttpError(404, 'not_found');

  const sets = [];
  const params = [];
  let newRole = target.role;
  let disabling = false;
  let demoting = false;

  if (body.password !== undefined) {
    if (typeof body.password !== 'string' || body.password.length < 6) {
      throw new HttpError(400, 'password_too_short');
    }
    const salt = bytesToBase64(randomBytes(16));
    sets.push('salt = ?', 'password_hash = ?');
    params.push(salt, await hashPassword(body.password, salt));
  }
  if (body.role !== undefined) {
    if (body.role !== 'admin' && body.role !== 'staff') {
      throw new HttpError(400, 'invalid_request');
    }
    newRole = body.role;
    if (target.role === 'admin' && body.role === 'staff') demoting = true;
    sets.push('role = ?');
    params.push(body.role);
  }
  if (body.disabled !== undefined) {
    const disabled = body.disabled === true || body.disabled === 1 ? 1 : 0;
    if (target.role === 'admin' && target.disabled === 0 && disabled === 1) disabling = true;
    sets.push('disabled = ?');
    params.push(disabled);
  }
  if (body.duty !== undefined) {
    if (typeof body.duty !== 'string' || body.duty.length > 64) {
      throw new HttpError(400, 'invalid_request');
    }
    sets.push('duty = ?');
    params.push(body.duty);
  }
  // Permissions: normalized against the NEW role. If the role changes and
  // no permissions are supplied, reset to the new role's defaults.
  if (body.permissions !== undefined || (body.role !== undefined && body.role !== target.role)) {
    const perms = normalizePermissions(newRole, body.permissions);
    sets.push('permissions = ?');
    params.push(JSON.stringify(perms));
  }

  if (sets.length === 0) throw new HttpError(400, 'nothing_to_update');

  // Safety rules: an admin may not disable or demote themselves, and the
  // last enabled admin may not be disabled or demoted. At least one
  // admin must always remain, or nobody could manage accounts anymore.
  if ((demoting || disabling) && target.id === user.id) {
    throw new HttpError(400, 'cannot_change_self');
  }
  if (demoting || disabling) {
    if ((await countEnabledAdmins(env.DB)) <= 1) {
      throw new HttpError(400, 'last_admin');
    }
  }

  await env.DB.prepare(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`)
    .bind(...params, targetId)
    .run();
  if (disabling) {
    // Log the user out everywhere, immediately.
    await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(targetId).run();
  }
  const updated = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(targetId).first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'user_patch',
    tableName: 'users',
    rowId: targetId,
    detail: target.username,
  });
  return json({ user: publicUser(updated) }, 200, req);
}

// ---------- delete requests ----------

// Any logged-in user may ask for a row to be deleted; only an admin
// with admin.approveDelete may approve or reject it. Users can no
// longer delete rows via sync push.
async function handleDeleteRequestCreate(req, env, user) {
  const body = await readJson(req);
  const table = body.table;
  if (typeof table !== 'string' || !TABLE_PERMS[table]) {
    throw new HttpError(400, 'invalid_request');
  }
  const rowId = body.row_id;
  if (typeof rowId !== 'string' || !rowId) throw new HttpError(400, 'invalid_request');
  const reason = body.reason === undefined ? '' : body.reason;
  if (typeof reason !== 'string' || reason.length > 500) {
    throw new HttpError(400, 'invalid_request');
  }
  const row = await env.DB.prepare(`SELECT id, deleted FROM ${table} WHERE id = ?`)
    .bind(rowId)
    .first();
  if (!row || row.deleted === 1) throw new HttpError(404, 'row_not_found');
  const pending = await env.DB.prepare(
    "SELECT id FROM delete_requests WHERE table_name = ? AND row_id = ? AND status = 'pending'",
  )
    .bind(table, rowId)
    .first();
  if (pending) throw new HttpError(400, 'request_pending');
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
    userId: user.id,
    username: user.username,
    action: 'delete_request_create',
    tableName: table,
    rowId,
    detail: id,
  });
  // Notify all admins (v3): a delete request is waiting for review.
  const tableName = TABLE_DISPLAY_NAMES[table] || table;
  const notifyBody = reason
    ? `${user.username} 申请删除${tableName}的一行数据，原因：${reason}`
    : `${user.username} 申请删除${tableName}的一行数据`;
  await notifyAdmins(env.DB, {
    type: 'delete_request',
    title: '有新的删除申请',
    body: notifyBody,
    link: 'admin-delete-requests',
  });
  return json({ request }, 201, req);
}

async function handleAdminListDeleteRequests(req, env, user) {
  requireAdmin(user);
  const res = await env.DB.prepare(
    "SELECT * FROM delete_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC",
  ).all();
  return json({ requests: res.results || [] }, 200, req);
}

async function handleAdminApproveDeleteRequest(req, env, user, requestId) {
  requireAdmin(user);
  requireAdminPerm(user, 'approveDelete');
  const request = await env.DB.prepare('SELECT * FROM delete_requests WHERE id = ?')
    .bind(requestId)
    .first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const now = Date.now();
  const row = await env.DB.prepare(`SELECT id, deleted FROM ${request.table_name} WHERE id = ?`)
    .bind(request.row_id)
    .first();
  if (!row) throw new HttpError(404, 'row_not_found');
  // Already-deleted rows still proceed: the request is simply approved.
  await env.DB.prepare(
    `UPDATE ${request.table_name} SET deleted = 1, updated_at = ?, updated_by = ? WHERE id = ?`,
  )
    .bind(now, user.id, request.row_id)
    .run();
  await env.DB.prepare(
    "UPDATE delete_requests SET status = 'approved', decided_by = ?, decided_at = ? WHERE id = ?",
  )
    .bind(user.id, now, requestId)
    .run();
  const updated = await env.DB.prepare('SELECT * FROM delete_requests WHERE id = ?')
    .bind(requestId)
    .first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'delete_request_approve',
    tableName: request.table_name,
    rowId: request.row_id,
    detail: requestId,
  });
  // Notify the requester (v3).
  const approveTableName = TABLE_DISPLAY_NAMES[request.table_name] || request.table_name;
  await notifyUser(env.DB, {
    userId: request.requested_by,
    type: 'delete_decision',
    title: '删除申请已通过',
    body: `你申请删除${approveTableName}的一行数据已通过。`,
    link: tableLink(request.table_name),
  });
  return json({ request: updated }, 200, req);
}

async function handleAdminRejectDeleteRequest(req, env, user, requestId) {
  requireAdmin(user);
  requireAdminPerm(user, 'approveDelete');
  const request = await env.DB.prepare('SELECT * FROM delete_requests WHERE id = ?')
    .bind(requestId)
    .first();
  if (!request) throw new HttpError(404, 'not_found');
  if (request.status !== 'pending') throw new HttpError(400, 'not_pending');
  const now = Date.now();
  await env.DB.prepare(
    "UPDATE delete_requests SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ?",
  )
    .bind(user.id, now, requestId)
    .run();
  const updated = await env.DB.prepare('SELECT * FROM delete_requests WHERE id = ?')
    .bind(requestId)
    .first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'delete_request_reject',
    tableName: request.table_name,
    rowId: request.row_id,
    detail: requestId,
  });
  // Notify the requester (v3).
  const rejectTableName = TABLE_DISPLAY_NAMES[request.table_name] || request.table_name;
  await notifyUser(env.DB, {
    userId: request.requested_by,
    type: 'delete_decision',
    title: '删除申请被驳回',
    body: `你申请删除${rejectTableName}的一行数据已被驳回。`,
    link: tableLink(request.table_name),
  });
  return json({ request: updated }, 200, req);
}

// ---------- admin: audit log / clear / backup ----------

async function handleAdminAuditLog(req, env, user) {
  requireAdmin(user);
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
};

async function handleAdminClear(req, env, user) {
  requireAdmin(user);
  requireAdminPerm(user, 'clear');
  const body = await readJson(req);
  const scope = body.scope;
  if (scope !== 'all' && scope !== 'warehouse' && scope !== 'suit' && scope !== 'procurement') {
    throw new HttpError(400, 'invalid_request');
  }
  if (body.confirm !== true) throw new HttpError(400, 'confirm_required');
  const tables =
    scope === 'all'
      ? ['warehouse_sessions', 'warehouse_checks', 'suit_orders', 'purchase_orders']
      : CLEAR_SCOPE_TABLES[scope];
  const now = Date.now();
  const cleared = {};
  const photoKeys = new Set();
  for (const table of tables) {
    // Collect R2 photo keys from the rows before tombstoning them.
    const rowsRes = await env.DB.prepare(`SELECT id, data FROM ${table}`).all();
    for (const r of rowsRes.results || []) {
      collectPhotoKeys(r.data, photoKeys);
    }
    const result = await env.DB.prepare(
      `UPDATE ${table} SET deleted = 1, updated_at = ?, updated_by = ?`,
    )
      .bind(now, user.id)
      .run();
    cleared[table] = result && result.meta ? result.meta.changes : 0;
  }
  // v4: clearing warehouse data ends every low-stock episode, so the
  // alert state goes with it — otherwise the next push could silently
  // skip a notification for a code that is still low.
  if (scope === 'all' || scope === 'warehouse') {
    try {
      await env.DB.prepare('DELETE FROM low_stock_alerts').run();
    } catch {
      // ignore: the clear itself already succeeded
    }
  }
  // Best-effort R2 cleanup: failures never fail the clear.
  for (const key of photoKeys) {
    try {
      await env.PHOTOS.delete(key);
    } catch {
      // ignore
    }
  }
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'clear',
    tableName: null,
    rowId: null,
    detail: scope + ':' + JSON.stringify(cleared),
  });
  return json({ cleared }, 200, req);
}

async function handleAdminBackup(req, env, user) {
  requireAdmin(user);
  return json(await buildExport(env.DB), 200, req);
}

// ---------- low-stock settings (v4) ----------

// Any logged-in user may read the effective settings: the warehouse
// site calls this on the goods-lookup page to learn the threshold
// (it falls back to 10 when the call fails, e.g. before migrate-v4).
async function handleGetSettings(req, env, user) {
  const settings = await getLowStockSettings(env.DB);
  return json(
    {
      low_stock_threshold: settings.threshold,
      low_stock_recipients: settings.recipients,
      low_stock_recipients_default: settings.recipientsIsDefault,
    },
    200,
    req,
  );
}

// Only an admin may change the settings. Partial updates are allowed:
// only the keys present in the body change. A changed threshold or
// recipient list takes effect at once — items already below the new
// threshold notify now (no uploader to exclude here: the admin is
// configuring notifications, not pushing stock data).
async function handlePostSettings(req, env, user) {
  requireAdmin(user);
  const body = await readJson(req);
  const hasThreshold = body.low_stock_threshold !== undefined;
  const hasRecipients = body.low_stock_recipients !== undefined;
  if (!hasThreshold && !hasRecipients) throw new HttpError(400, 'invalid_request');
  const now = Date.now();
  const changed = [];
  if (hasThreshold) {
    const t = parseThresholdValue(body.low_stock_threshold);
    if (t === null) throw new HttpError(400, 'invalid_request');
    await env.DB.prepare(
      'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
    )
      .bind('low_stock_threshold', String(t), now)
      .run();
    changed.push('low_stock_threshold=' + t);
  }
  if (hasRecipients) {
    if (!Array.isArray(body.low_stock_recipients)) throw new HttpError(400, 'invalid_request');
    const ids = [];
    for (const id of body.low_stock_recipients) {
      if (typeof id !== 'string' || !id) throw new HttpError(400, 'invalid_request');
      if (!ids.includes(id)) ids.push(id);
    }
    if (ids.length > 100) throw new HttpError(400, 'invalid_request');
    if (ids.length > 0) {
      const placeholders = ids.map(() => '?').join(',');
      const res = await env.DB.prepare(`SELECT id FROM users WHERE id IN (${placeholders})`)
        .bind(...ids)
        .all();
      const found = new Set((res.results || []).map((r) => r.id));
      for (const id of ids) {
        if (!found.has(id)) throw new HttpError(400, 'invalid_request');
      }
    }
    await env.DB.prepare(
      'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
    )
      .bind('low_stock_recipients', JSON.stringify(ids), now)
      .run();
    changed.push('low_stock_recipients=[' + ids.length + ']');
  }
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'settings_update',
    tableName: 'settings',
    rowId: null,
    detail: changed.join(', '),
  });
  await evaluateLowStock(env.DB, {});
  const settings = await getLowStockSettings(env.DB);
  return json(
    {
      low_stock_threshold: settings.threshold,
      low_stock_recipients: settings.recipients,
      low_stock_recipients_default: settings.recipientsIsDefault,
    },
    200,
    req,
  );
}

// ---------- notifications (v3) ----------

// List the caller's own notifications, newest first, plus how many
// are still unread. A user can never see another user's notifications:
// every query is scoped by user_id.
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
    const ids = body.ids.filter((id) => typeof id === 'string' && id);
    if (ids.length === 0) throw new HttpError(400, 'invalid_request');
    const placeholders = ids.map(() => '?').join(',');
    result = await env.DB.prepare(
      `UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL AND id IN (${placeholders})`,
    )
      .bind(now, user.id, ...ids)
      .run();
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

      throw new HttpError(404, 'not_found');
    } catch (err) {
      return errJson(err, request);
    }
  },

  // Scheduled weekly backup: same export as GET /api/admin/backup,
  // written to R2 at backups/<YYYY-MM-DD>/tables.json. Must never
  // throw: a cron failure must not crash the Worker.
  async scheduled(event, env, ctx) {
    try {
      const exportObj = await buildExport(env.DB);
      const date = new Date(event.scheduledTime).toISOString().slice(0, 10);
      await env.PHOTOS.put(`backups/${date}/tables.json`, JSON.stringify(exportObj));
    } catch {
      // swallow: backup failures must not crash the Worker
    }
  },
};
