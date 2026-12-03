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
// write = create/update a row; tombstone = delete a row (deleted=1);
// view = the table is included in sync/pull results.
const TABLE_PERMS = {
  warehouse_sessions: {
    write: ['warehouse', 'edit'],
    tombstone: ['warehouse', 'manage'],
    view: ['warehouse', 'view'],
  },
  warehouse_checks: {
    write: ['warehouse', 'check'],
    tombstone: ['warehouse', 'manage'],
    view: ['warehouse', 'view'],
  },
  suit_orders: {
    write: ['suit', 'edit'],
    tombstone: ['suit', 'delete'],
    view: ['suit', 'view'],
  },
  purchase_orders: {
    write: ['procurement', 'edit'],
    tombstone: ['procurement', 'edit'],
    view: ['procurement', 'view'],
  },
};

const SITE_EDIT_PERM = {
  warehouse: ['warehouse', 'edit'],
  suit: ['suit', 'edit'],
  procurement: ['procurement', 'edit'],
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
      warehouse: { view: true, edit: true, check: true, manage: true },
      suit: { view: true, edit: true, delete: true },
      procurement: { view: true, edit: true },
      admin: { users: true },
    };
  }
  return {
    warehouse: { view: true, edit: true, check: false, manage: false },
    suit: { view: true, edit: true, delete: false },
    procurement: { view: true, edit: true },
    admin: { users: false },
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
  // Admin routes need role=admin AND the admin.users permission.
  // Role admin defaults to all permissions true; 李雨洋 can remove
  // admin.users from an admin, which then blocks them here too.
  if (user.role !== 'admin' || !hasPerm(user.permissions, 'admin', 'users')) {
    throw new HttpError(403, 'forbidden');
  }
}

async function countEnabledAdmins(db) {
  const row = await db
    .prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0")
    .first();
  return row ? row.n : 0;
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
  return json({ user: publicUser({ ...user, disabled: user.disabled ? 1 : 0 }) }, 200, req);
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
  // Permission check first, for ALL changes: a single forbidden change
  // fails the whole push so the client can fix it and retry cleanly.
  for (const c of changes) {
    if (!c || typeof c !== 'object' || typeof c.table !== 'string' || typeof c.id !== 'string') {
      throw new HttpError(400, 'invalid_request');
    }
    const spec = TABLE_PERMS[c.table];
    if (!spec) throw new HttpError(400, 'unknown_table');
    const perm = c.deleted === 1 || c.deleted === true ? spec.tombstone : spec.write;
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
  if (!site || !SITE_EDIT_PERM[site]) throw new HttpError(400, 'invalid_request');
  const [section, key] = SITE_EDIT_PERM[site];
  if (!hasPerm(user.permissions, section, key)) throw new HttpError(403, 'forbidden');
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
  const salt = bytesToBase64(randomBytes(16));
  const passwordHash = await hashPassword(password, salt);
  const id = crypto.randomUUID();
  const permissions = normalizePermissions(role, body.permissions);
  await env.DB.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)',
  )
    .bind(id, username, passwordHash, salt, role, JSON.stringify(permissions), Date.now())
    .run();
  const row = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
  return json({ user: publicUser(row) }, 201, req);
}

async function handleAdminListUsers(req, env, user) {
  requireAdmin(user);
  const res = await env.DB.prepare(
    'SELECT id, username, role, permissions, disabled, created_at FROM users ORDER BY created_at ASC',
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
  return json({ user: publicUser(updated) }, 200, req);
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

      throw new HttpError(404, 'not_found');
    } catch (err) {
      return errJson(err, request);
    }
  },
};
