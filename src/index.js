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
// need warehouse.inbound, and warehouse_sessions rows with source
// 'stockout' need warehouse.outbound), and deletes no longer go
// through sync at all — they go through delete-requests (see §5 in README).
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
      warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: true },
      suit: { view: true, create: true, edit: true, export: true },
      procurement: { view: true, create: true, edit: true, export: true },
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
  const body = { error: code };
  // HttpErrors carry a human-readable message (e.g. which permission
  // a push was missing); surface it as `detail` so clients can show a
  // clear reason instead of a bare 'forbidden'. Never include the
  // message of an unexpected error: it may contain internals.
  if (err instanceof HttpError && err.message && err.message !== code) body.detail = err.message;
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
  // v6: data-edit requests, so a restore keeps pending approvals and
  // the decided history. Guarded like the v4/v5 tables above.
  try {
    const erRes = await db.prepare('SELECT * FROM edit_requests').all();
    tables.edit_requests = erRes.results || [];
  } catch {
    tables.edit_requests = [];
  }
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
  // v5: PO stock-in flags and the warehouse code registry, so a
  // restore keeps which POs are already stocked in and which codes
  // belong to which goods (otherwise a restored database would let
  // a PO be stocked in twice, or a code be re-issued for different
  // goods). Guarded like the v4 tables above.
  try {
    const psiRes = await db.prepare('SELECT po_id, stocked_in_at, stocked_in_by, session_id FROM po_stocked_in').all();
    tables.po_stocked_in = psiRes.results || [];
  } catch {
    tables.po_stocked_in = [];
  }
  try {
    const codesRes = await db.prepare('SELECT code, item_key, session_id, updated_at FROM codes').all();
    tables.codes = codesRes.results || [];
  } catch {
    tables.codes = [];
  }
  return { exported_at: Date.now(), tables };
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
  const prefix = parseWarehouseCode(typeof item.code === 'string' ? item.code : '').prefix;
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
  if (!m) return { prefix: typeof code === 'string' ? code.trim() : '', serial: 0 };
  return { prefix: m[1], serial: parseInt(m[2], 10) };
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
  const byKey = new Map();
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
      const code = typeof item.code === 'string' ? item.code.trim() : '';
      if (!code) continue;
      const key = itemKeyForServer(item);
      if (byCode.has(code)) continue; // first wins per code
      byCode.set(code, key);
      try {
        await db
          .prepare(
            'INSERT INTO codes (code, item_key, session_id, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(code) DO NOTHING',
          )
          .bind(code, key, r.id, r.updated_at)
          .run();
      } catch {
        // ignore: a concurrent seed may have inserted it
      }
    }
  }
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
async function reconcileWarehouseCodes(db, changes) {
  const renamed = [];
  await seedCodeRegistry(db);
  const regRes = await db.prepare('SELECT code, item_key FROM codes').all();
  const byCode = new Map(); // code -> item_key
  const byKey = new Map(); // item_key -> code (first registered wins)
  for (const r of regRes.results || []) {
    if (!byCode.has(r.code)) byCode.set(r.code, r.item_key);
    if (!byKey.has(r.item_key)) byKey.set(r.item_key, r.code);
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
  const register = async (code, key, sessionId) => {
    markUsed(code); // reserve the serial even if the insert loses a race
    try {
      const res = await db
        .prepare(
          'INSERT INTO codes (code, item_key, session_id, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(code) DO NOTHING',
        )
        .bind(code, key, sessionId, now)
        .run();
      const changed = res && res.meta ? res.meta.changes : 1;
      if (changed === 0) return false; // lost a race: someone else registered it
      byCode.set(code, key);
      if (!byKey.has(key)) byKey.set(key, code);
      return true;
    } catch {
      return false;
    }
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
      const code = typeof item.code === 'string' ? item.code.trim() : '';
      if (!code) continue; // uncoded rows never enter the registry
      const key = itemKeyForServer(item);
      const owner = byCode.get(code);
      if (owner === undefined) {
        // Brand-new code: register it as-is (the client-side dedup
        // is responsible for reusing a known code for known goods;
        // the server only resolves same-code conflicts, never
        // rewrites a code that is not taken).
        await register(code, key, c.id);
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
          let ok = await register(newCode, key, c.id);
          let guard = 0;
          while (!ok && guard < 10) {
            newCode = nextFreeCode(prefix || code);
            ok = await register(newCode, key, c.id);
            guard++;
          }
          if (!ok) continue; // give up on this item: keep its code, do not fail the push
        }
        item.code = newCode;
        renamed.push({ old_code: code, new_code: newCode, item_key: key });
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
    throw new HttpError(403, 'forbidden');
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
    'SELECT deleted FROM purchase_orders WHERE id = ?',
  )
    .bind(poId)
    .first();
  if (poRow && poRow.deleted === 1) throw new HttpError(404, 'row_not_found');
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
    throw new HttpError(403, 'forbidden');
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
  // New-vs-existing, decided per row: one SELECT per table for every
  // change, so an update of an existing row needs the edit permission
  // while a brand-new row needs the create/add/check permission. The
  // deleted flag matters too: a tombstoned row (deleted through the
  // approval flow, or wiped by an admin clear) must never be
  // resurrected by a stale phone re-pushing its local copy. Such
  // changes are skipped (and reported in skipped_deleted) instead of
  // failing the whole push, so the phone's other new data still syncs
  // and its next pull receives the tombstone and drops the local row.
  const idsByTable = {};
  for (const c of changes) {
    (idsByTable[c.table] ||= []).push(c.id);
  }
  const existingByTable = {};
  for (const [table, ids] of Object.entries(idsByTable)) {
    const placeholders = ids.map(() => '?').join(',');
    const res = await env.DB.prepare(
      `SELECT id, deleted FROM ${table} WHERE id IN (${placeholders})`,
    )
      .bind(...ids)
      .all();
    existingByTable[table] = new Map(
      (res.results || []).map((r) => [r.id, r.deleted === 1]),
    );
  }
  const activeChanges = [];
  const skippedDeleted = [];
  const deletedState = new Map();
  for (const c of changes) {
    const key = c.table + ':' + c.id;
    if (!deletedState.has(key)) {
      deletedState.set(
        key,
        !!(existingByTable[c.table] && existingByTable[c.table].get(c.id)),
      );
    }
    const isDelete = c.deleted === 1 || c.deleted === true;
    if (deletedState.get(key) && !isDelete) {
      skippedDeleted.push({ table: c.table, id: c.id });
      continue;
    }
    activeChanges.push(c);
    deletedState.set(key, isDelete);
  }
  // Permission check first, for ALL active changes: a single forbidden
  // change fails the whole push so the client can fix it and retry
  // cleanly. Deletes no longer go through sync at all (non-admins get
  // 403); deletion goes through delete-requests instead.
  for (const c of activeChanges) {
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
      // Stock-out records (source 'stockout') need warehouse.outbound,
      // new or existing: taking goods out is its own permission, not
      // covered by add/edit. Every other session keeps the existing
      // new → add / existing → edit rule.
      perm =
        dataSource(c.data) === 'stockout'
          ? ['warehouse', 'outbound']
          : exists
            ? ['warehouse', 'edit']
            : ['warehouse', 'add'];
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
  // v5: warehouse code registry. Rewrites conflicting codes in the
  // pushed sessions (and records the renames for the client) before
  // anything is stored, so the stored JSON already has the final
  // codes. Best-effort: a registry failure must never fail the push —
  // in that case the push proceeds exactly as v4 did.
  let renamedCodes = [];
  try {
    renamedCodes = await reconcileWarehouseCodes(env.DB, activeChanges);
  } catch {
    renamedCodes = [];
  }
  const stmts = activeChanges.map((c) =>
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
    const auditStmts = activeChanges.map((c) =>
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
  for (const c of activeChanges) {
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
    activeChanges.some(
      (c) =>
        c.table === 'warehouse_sessions' ||
        c.table === 'warehouse_checks' ||
        c.table === 'purchase_orders',
    )
  ) {
    await evaluateLowStock(env.DB, { excludeUserId: user.id });
  }
  return json(
    {
      ok: true,
      server_time: now,
      applied: activeChanges.length,
      skipped_deleted: skippedDeleted,
      renamed_codes: renamedCodes,
    },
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
        "SELECT key, value FROM settings WHERE key IN ('clear_epoch_warehouse', 'clear_epoch_suit', 'clear_epoch_procurement')",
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
  const rows = [];
  for (const table of Object.keys(TABLE_PERMS)) {
    const [section, key] = TABLE_PERMS[table].view;
    if (!hasPerm(user.permissions, section, key)) continue; // no view: table is hidden
    // >=, not >: a tombstone stamped in the same millisecond as the
    // client's watermark must not be skipped forever. Re-delivering
    // the boundary rows is harmless because clients merge by id.
    const res = await env.DB.prepare(
      `SELECT id, data, updated_at, deleted, updated_by FROM ${table} WHERE updated_at >= ? ORDER BY updated_at ASC`,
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
  return json(
    { rows, server_time: Date.now(), clear_epochs: await readClearEpochs(env.DB) },
    200,
    req,
  );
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
  rows.sort((a, b) => {
    const da = String((a.data && a.data.date) || '');
    const dbd = String((b.data && b.data.date) || '');
    if (dbd !== da) return dbd < da ? -1 : 1;
    return b.updated_at - a.updated_at;
  });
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

// ---------- edit requests (v6) ----------

// A clerk asks to change a warehouse item's data (quantity / colour /
// size / composition / remark) in 货物查询; an admin approves or
// rejects it in the hub, like delete requests. Same protocol shape as
// delete requests (201 {request}, 409 request_pending, 404
// row_not_found), except creating needs warehouse.edit and the
// duplicate-pending answer is 409, not 400.
async function handleEditRequestCreate(req, env, user) {
  if (!hasPerm(user.permissions, 'warehouse', 'edit')) {
    throw new HttpError(403, 'forbidden');
  }
  const body = await readJson(req);
  // Field aliases from the warehouse client: it sends item_id for the
  // goods code and row_id for the session id (and may send code as an
  // empty string when the item has no code yet). Prefer the canonical
  // names, fall back to the aliases.
  let code = typeof body.code === 'string' ? body.code.trim() : '';
  if (!code && typeof body.item_id === 'string') code = body.item_id.trim();
  if (!code || code.length > 64) throw new HttpError(400, 'invalid_request');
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
  const pending = await env.DB.prepare(
    "SELECT id FROM edit_requests WHERE code = ? AND status = 'pending'",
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
    link: 'admin-edit-requests',
  });
  return json({ request: publicEditRequest(request) }, 201, req);
}

// List edit requests, pending first, then newest first. Admins and
// users with warehouse.manage may read it (the hub approval page and
// the warehouse manage view); a plain clerk tracks their own request
// from the create response.
async function handleListEditRequests(req, env, user) {
  if (user.role !== 'admin' && !hasPerm(user.permissions, 'warehouse', 'manage')) {
    throw new HttpError(403, 'forbidden');
  }
  const res = await env.DB.prepare(
    "SELECT * FROM edit_requests ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC",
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
  const changes = publicEditRequest(request).new_values;
  const found = await findLatestSessionWithCode(env.DB, request.code);
  if (!found) throw new HttpError(404, 'row_not_found');
  // Apply the approved values to the stored item. Only the whitelisted
  // fields can ever be in new_values (enforced at creation), so the
  // code and every other field are untouched.
  for (const [key, value] of Object.entries(changes)) found.item[key] = value;
  const now = Date.now();
  await env.DB.prepare(
    'UPDATE warehouse_sessions SET data = ?, updated_at = ?, updated_by = ? WHERE id = ?',
  )
    .bind(JSON.stringify(found.data), now, user.id, found.sessionId)
    .run();
  // The code keeps its number, but an identity field (colour / size /
  // composition / ...) may have changed: refresh the v5 code registry
  // key so a later push does not mistake the edited goods for
  // different goods sharing the code and rename it. Best-effort: a
  // registry failure must never fail an already-applied approval.
  try {
    const newKey = itemKeyForServer(found.item);
    await env.DB.prepare('UPDATE codes SET item_key = ?, updated_at = ? WHERE code = ?')
      .bind(newKey, now, request.code)
      .run();
  } catch {
    // ignore: the registry heals itself on the next push
  }
  await env.DB.prepare(
    "UPDATE edit_requests SET status = 'approved', decided_by = ?, decided_at = ? WHERE id = ?",
  )
    .bind(user.id, now, requestId)
    .run();
  const updated = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(requestId)
    .first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'edit_request_approve',
    tableName: 'warehouse_sessions',
    rowId: found.sessionId,
    detail: requestId,
  });
  // Notify the requester (v3 pattern).
  await notifyUser(env.DB, {
    userId: request.requested_by,
    type: 'edit_decision',
    title: '修改申请已通过',
    body: `你申请修改货号 ${request.code} 的数据已通过。`,
    link: 'warehouse',
  });
  // A quantity change can move the item across its low-stock
  // threshold; re-evaluate like a push does. Best-effort, never throws.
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
  await env.DB.prepare(
    "UPDATE edit_requests SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ?",
  )
    .bind(user.id, now, requestId)
    .run();
  const updated = await env.DB.prepare('SELECT * FROM edit_requests WHERE id = ?')
    .bind(requestId)
    .first();
  await logAudit(env.DB, {
    userId: user.id,
    username: user.username,
    action: 'edit_request_reject',
    tableName: 'warehouse_sessions',
    rowId: request.session_id,
    detail: requestId,
  });
  // Notify the requester (v3 pattern).
  await notifyUser(env.DB, {
    userId: request.requested_by,
    type: 'edit_decision',
    title: '修改申请被驳回',
    body: `你申请修改货号 ${request.code} 的数据已被驳回。`,
    link: 'warehouse',
  });
  return json({ request: publicEditRequest(updated) }, 200, req);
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
const ALL_BUSINESS_TABLES = [
  'warehouse_sessions',
  'warehouse_checks',
  'suit_orders',
  'purchase_orders',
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
  if (scope !== 'all' && scope !== 'warehouse' && scope !== 'suit' && scope !== 'procurement') {
    throw new HttpError(400, 'invalid_request');
  }
  if (body.confirm !== true) throw new HttpError(400, 'confirm_required');
  const tables = scope === 'all' ? ALL_BUSINESS_TABLES : CLEAR_SCOPE_TABLES[scope];
  const now = Date.now();
  const cleared = {};
  const photoKeys = new Set();
  for (const table of tables) {
    // Collect R2 photo keys from the rows before tombstoning them.
    const rowsRes = await env.DB.prepare(`SELECT id, data FROM ${table}`).all();
    for (const r of rowsRes.results || []) {
      collectPhotoKeys(r.data, photoKeys);
    }
    // Tombstone every row in scope — count sheets, stock-in and
    // stock-out history rows, check records, orders, all of them —
    // and scrub the stored JSON payload. The tombstone keeps only
    // id / table / deleted / updated_at, which is everything a phone
    // needs to drop its local copy on the next pull; the business
    // data itself no longer sits in the database after a clear.
    // (Scrubbing a purchase order also drops its visible_to list, so
    // the tombstone is delivered to every procurement viewer,
    // including anyone the PO was restricted to.)
    const result = await env.DB.prepare(
      `UPDATE ${table} SET data = '{}', deleted = 1, updated_at = ?, updated_by = ?`,
    )
      .bind(now, user.id)
      .run();
    cleared[table] = result && result.meta ? result.meta.changes : 0;
  }
  const record = (name, count) => {
    if (count !== null) cleared[name] = count;
  };
  // Derived state goes with the data it was derived from:
  // - low-stock alert episodes and the warehouse code registry are
  //   warehouse state (a fresh warehouse may re-issue codes, and the
  //   next push must not silently skip a low-stock notification);
  // - PO stock-in flags go with a warehouse or procurement clear
  //   (the stock is gone, or the POs are gone — either way the flags
  //   no longer describe anything real).
  // Clearing only the suit scope touches none of these. The low-stock
  // settings themselves (threshold / recipients) are admin
  // configuration, not business data, and are kept.
  if (scope === 'all' || scope === 'warehouse') {
    record('low_stock_alerts', await deleteRows(env.DB, 'DELETE FROM low_stock_alerts'));
    record('codes', await deleteRows(env.DB, 'DELETE FROM codes'));
  }
  if (scope === 'all' || scope === 'warehouse' || scope === 'procurement') {
    record('po_stocked_in', await deleteRows(env.DB, 'DELETE FROM po_stocked_in'));
  }
  // Approval queues for the cleared data: pending or decided, they
  // describe rows that no longer exist, so they go too. Edit
  // requests only ever concern warehouse data.
  if (scope === 'all') {
    record('delete_requests', await deleteRows(env.DB, 'DELETE FROM delete_requests'));
  } else {
    const placeholders = tables.map(() => '?').join(',');
    record(
      'delete_requests',
      await deleteRows(
        env.DB,
        `DELETE FROM delete_requests WHERE table_name IN (${placeholders})`,
        tables,
      ),
    );
  }
  if (scope === 'all' || scope === 'warehouse') {
    record('edit_requests', await deleteRows(env.DB, 'DELETE FROM edit_requests'));
  }
  // Bell notifications about the cleared data. Delete-request
  // notifications carry no table column, so they are matched on the
  // generated body text ("<user> 申请删除<表名>的一行数据...").
  // po_new notifications belong to procurement even though their
  // link opens the warehouse domestic-check page, so a warehouse
  // clear leaves them alone.
  const notificationSql = {
    all:
      "DELETE FROM notifications WHERE type IN ('delete_request', 'delete_decision', 'edit_request', 'edit_decision', 'po_new', 'low_stock')",
    warehouse:
      "DELETE FROM notifications WHERE type IN ('edit_request', 'edit_decision', 'low_stock') OR link IN ('warehouse', 'warehouse-lookup', 'admin-edit-requests') OR (type = 'delete_request' AND body LIKE '%申请删除仓库盘点的一行数据%')",
    suit:
      "DELETE FROM notifications WHERE link = 'suit' OR (type = 'delete_request' AND body LIKE '%申请删除西装定制的一行数据%')",
    procurement:
      "DELETE FROM notifications WHERE type = 'po_new' OR link = 'procurement' OR (type = 'delete_request' AND body LIKE '%申请删除采购单的一行数据%')",
  };
  record('notifications', await deleteRows(env.DB, notificationSql[scope]));
  // Operation records (audit log) for the cleared scope go too —
  // pushes, delete/edit requests and decisions, PO stock-ins and
  // low-stock settings changes for warehouse data, plus earlier
  // clear entries for this scope (or for 'all'). Account records
  // (user_create / user_patch) are not business data and stay. The
  // one entry written below for THIS clear is kept on purpose: a
  // destructive admin action must leave a record of who did it and
  // how much was removed.
  const auditSql = {
    all:
      "DELETE FROM audit_log WHERE table_name IN ('warehouse_sessions', 'warehouse_checks', 'suit_orders', 'purchase_orders') OR action IN ('edit_request_create', 'edit_request_approve', 'edit_request_reject', 'po_stock_in', 'po_stock_in_duplicate', 'settings_update', 'clear')",
    warehouse:
      "DELETE FROM audit_log WHERE table_name IN ('warehouse_sessions', 'warehouse_checks') OR action IN ('edit_request_create', 'edit_request_approve', 'edit_request_reject', 'po_stock_in', 'po_stock_in_duplicate', 'settings_update') OR (action = 'clear' AND (detail LIKE 'warehouse:%' OR detail LIKE 'all:%'))",
    suit:
      "DELETE FROM audit_log WHERE table_name = 'suit_orders' OR (action = 'clear' AND (detail LIKE 'suit:%' OR detail LIKE 'all:%'))",
    procurement:
      "DELETE FROM audit_log WHERE table_name = 'purchase_orders' OR action IN ('po_stock_in', 'po_stock_in_duplicate') OR (action = 'clear' AND (detail LIKE 'procurement:%' OR detail LIKE 'all:%'))",
  };
  record('audit_log', await deleteRows(env.DB, auditSql[scope]));
  // Stamp the clear epoch(s) pull hands to phones (see
  // readClearEpochs), so local-only records from before the clear
  // can be dropped on devices too.
  const epochScopes = scope === 'all' ? ['warehouse', 'suit', 'procurement'] : [scope];
  for (const epochScope of epochScopes) {
    await deleteRows(
      env.DB,
      'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at',
      ['clear_epoch_' + epochScope, String(now), now],
    );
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
  return json({ ok: true, scope, cleared_at: now, cleared }, 200, req);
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
