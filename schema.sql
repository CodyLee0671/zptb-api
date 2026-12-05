-- ZPTB shared backend schema v5 (Cloudflare D1 / SQLite)
-- v2 adds: users.duty, delete_requests, audit_log (see below).
-- v3 adds: notifications (hub bell).
-- v4 adds: settings (low-stock notification configuration) and
-- low_stock_alerts (per-code, per-episode dedup state).
-- v5 adds: po_stocked_in (which purchase orders are already stocked
-- in) and codes (the warehouse code registry: which code belongs to
-- which goods, so the server can rename a conflicting code on push).
-- Fresh installs only: for an existing v4 database, apply
-- migrate-v5.sql instead — do NOT re-apply this file to a live v4 DB.
-- Apply with:
--   npx wrangler d1 execute zptb-shared --remote --file=./schema.sql
--
-- Design: document-per-entity. Each business table stores one entity
-- per row as JSON text in `data`, so the frontends' exact structures
-- are preserved and the API never has to understand their fields.
-- Every row carries server-stamped updated_at (ms) and a deleted
-- tombstone flag (0/1) so offline-first sync and deletes propagate.
-- updated_by records which user last changed the row (for audit only;
-- data itself is shared factory-wide, NOT isolated per user).

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'staff', -- 'admin' or 'staff'
  duty TEXT NOT NULL DEFAULT '', -- v2: 文员 / 采购 / 程序员 / 老板 or a custom value; drives permission presets
  permissions TEXT NOT NULL DEFAULT '{}', -- JSON, see README for the shape
  disabled INTEGER NOT NULL DEFAULT 0, -- 1 = account disabled, cannot log in
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, -- SHA-256 hex of the bearer token (never the token itself)
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

-- One-time login codes for the hub SSO redirect flow:
-- the hub mints a code after login and redirects back to a site as
-- ?code=... ; the site exchanges it once for a real token.
-- Codes live 5 minutes and are deleted on first use (or on expiry).
CREATE TABLE IF NOT EXISTS auth_codes (
  code_hash TEXT PRIMARY KEY, -- SHA-256 hex of the code (never the code itself)
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS warehouse_sessions (
  id TEXT PRIMARY KEY, -- client-generated UUID (one inventory count session)
  data TEXT NOT NULL, -- JSON: the whole count session as the site stores it
  updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT
);

CREATE TABLE IF NOT EXISTS warehouse_checks (
  id TEXT PRIMARY KEY, -- client-generated UUID (one stock-check / inbound-check record)
  data TEXT NOT NULL, -- JSON: the whole check record as the site stores it
  updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT
);

CREATE TABLE IF NOT EXISTS suit_orders (
  id TEXT PRIMARY KEY, -- client-generated UUID (one suit order)
  data TEXT NOT NULL, -- JSON: the whole order as the site stores it
  updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT
);

CREATE TABLE IF NOT EXISTS purchase_orders (
  id TEXT PRIMARY KEY, -- client-generated UUID (one purchase order)
  data TEXT NOT NULL, -- JSON: the whole purchase order as the site stores it
  updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_warehouse_sessions_updated ON warehouse_sessions(updated_at);
CREATE INDEX IF NOT EXISTS idx_warehouse_checks_updated ON warehouse_checks(updated_at);
CREATE INDEX IF NOT EXISTS idx_suit_orders_updated ON suit_orders(updated_at);
CREATE INDEX IF NOT EXISTS idx_purchase_orders_updated ON purchase_orders(updated_at);

-- v2: delete requests. Users cannot delete server data directly;
-- they file a request here and an admin approves/rejects it in the hub.
CREATE TABLE IF NOT EXISTS delete_requests (
  id TEXT PRIMARY KEY, -- server-generated UUID
  table_name TEXT NOT NULL, -- which business table the row lives in
  row_id TEXT NOT NULL, -- id of the row to delete
  requested_by TEXT NOT NULL, -- user id of the requester
  requested_by_name TEXT NOT NULL, -- username of the requester
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'approved' or 'rejected'
  created_at INTEGER NOT NULL, -- ms epoch
  decided_by TEXT, -- user id of the deciding admin
  decided_at INTEGER -- ms epoch
);

CREATE INDEX IF NOT EXISTS idx_delete_requests_status_created ON delete_requests(status, created_at);

-- v6: data-edit requests. A clerk asks to change a warehouse item's
-- quantity / colour / size / composition / remark in 货物查询; an
-- admin approves or rejects it in the hub, like delete requests.
-- The warehouse code itself can never be changed through this flow.
CREATE TABLE IF NOT EXISTS edit_requests (
  id TEXT PRIMARY KEY, -- server-generated UUID
  code TEXT NOT NULL, -- warehouse code of the item to change, e.g. FG-TS-001
  session_id TEXT, -- warehouse_sessions row id holding the item (the latest one at request time)
  old_values TEXT NOT NULL DEFAULT '{}', -- JSON: the changed fields before the edit
  new_values TEXT NOT NULL DEFAULT '{}', -- JSON: the changed fields after the edit
  requested_by TEXT NOT NULL, -- user id of the requester
  requested_by_name TEXT NOT NULL, -- username of the requester
  reason TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'approved' or 'rejected'
  created_at INTEGER NOT NULL, -- ms epoch
  decided_by TEXT, -- user id of the deciding admin
  decided_at INTEGER -- ms epoch
);

CREATE INDEX IF NOT EXISTS idx_edit_requests_status_created ON edit_requests(status, created_at);

CREATE INDEX IF NOT EXISTS idx_edit_requests_code_status ON edit_requests(code, status);

-- v2: audit log. Append-only record of who changed what
-- (writes, deletes, account/permission changes).
CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY, -- server-generated UUID
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  action TEXT NOT NULL, -- 'push', 'delete_request_create', 'delete_request_approve', 'delete_request_reject', 'clear', 'user_create', 'user_patch', 'settings_update', 'po_stock_in', 'po_stock_in_duplicate'
  table_name TEXT,
  row_id TEXT,
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL -- ms epoch
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at);

-- v3: notifications (hub bell). Written by the server when something
-- needs a human's attention: a delete request is filed (admins), a new
-- purchase order is pushed (the people who can see it), a delete
-- request is approved/rejected (the requester), or a warehouse item's
-- stock drops to/below its low-stock threshold (v4: the configured
-- recipients, default 老板 + 采购). Read via
-- GET /api/notifications, marked read via POST /api/notifications/read.
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY, -- server-generated UUID
  user_id TEXT NOT NULL, -- who this notification is for
  type TEXT NOT NULL, -- 'delete_request' | 'po_new' | 'delete_decision' | 'low_stock'
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  link TEXT, -- hub front-end anchor, e.g. 'admin-delete-requests'
  created_at INTEGER NOT NULL, -- ms epoch
  read_at INTEGER, -- ms epoch when marked read; NULL = unread
  table_name TEXT -- v9: business table this notification concerns (NULL on old rows)
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_read_created ON notifications(user_id, read_at, created_at);

-- v4: low-stock notification settings + per-episode alert state.
-- settings is a key/value store for admin-set configuration (hub):
--   low_stock_threshold: integer string, default '10' when absent
--   low_stock_recipients: JSON array of user ids; absent = every enabled
--     user with duty 老板 or 采购 (resolved at read time, so newly
--     created boss/procurement accounts are picked up automatically).
-- low_stock_alerts remembers which codes already notified for the
-- current low episode, so a code notifies once until it recovers
-- above its threshold and drops again.
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, -- e.g. 'low_stock_threshold', 'low_stock_recipients'
  value TEXT NOT NULL, -- threshold: integer string; recipients: JSON array of user ids
  updated_at INTEGER NOT NULL -- ms epoch
);

CREATE TABLE IF NOT EXISTS low_stock_alerts (
  code TEXT PRIMARY KEY, -- warehouse code, e.g. FG-TS-001
  notified INTEGER NOT NULL DEFAULT 0, -- 1 = a low_stock notification was sent for the current low episode
  threshold REAL, -- effective threshold when last evaluated
  quantity REAL, -- latest quantity when last evaluated
  updated_at INTEGER NOT NULL -- ms epoch of last evaluation
);

-- v5: PO stock-in flags. One row per purchase order that has been
-- stocked into the warehouse. The first stock-in wins: a second
-- attempt for the same po_id is rejected (409 already_stocked_in)
-- with the original date and checker, so a PO can never be stocked
-- in twice — even from a different phone, which cannot see the
-- first phone's localStorage flag.
CREATE TABLE IF NOT EXISTS po_stocked_in (
  po_id TEXT PRIMARY KEY, -- purchase order id (server id; for an Excel-imported PO, the stable client-generated id)
  stocked_in_at INTEGER NOT NULL, -- ms epoch of the first stock-in
  stocked_in_by TEXT NOT NULL, -- username of the checker who stocked it in
  session_id TEXT -- warehouse_checks record id that did the stock-in (optional)
);

-- v5: warehouse code registry. The server is the authority for which
-- code belongs to which goods: every code pushed in a warehouse
-- session is checked against this table (see reconcileWarehouseCodes
-- in src/index.js). item_key is the goods identity key (same
-- partition as the warehouse site's itemKey()); codes are never
-- freed when a session is deleted, so a serial is never re-issued.
CREATE TABLE IF NOT EXISTS codes (
  code TEXT PRIMARY KEY, -- warehouse code, e.g. FG-TS-001
  item_key TEXT NOT NULL, -- identity key of the goods holding this code
  session_id TEXT, -- warehouse_sessions row id that registered the code
  updated_at INTEGER NOT NULL -- ms epoch of last registration/update
);

CREATE INDEX IF NOT EXISTS idx_codes_item_key ON codes(item_key);

-- v9: login / code-exchange rate limiting. Key is a hash, never raw
-- ip/username. Rows are cleaned up by the scheduled job.
CREATE TABLE IF NOT EXISTS login_attempts (
  key TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

-- v9: photo ownership registry. New photo keys embed the site
-- (photos/<site>/<photoId>/...); this row binds key -> site/uploader
-- so a viewer of one site cannot read another site's photos.
CREATE TABLE IF NOT EXISTS photo_objects (
  key TEXT PRIMARY KEY,
  site TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  content_type TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_photo_objects_site ON photo_objects(site);
