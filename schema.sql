-- ZPTB shared backend schema (Cloudflare D1 / SQLite)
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
