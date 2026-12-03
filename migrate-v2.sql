-- ZPTB shared backend migration v1 -> v2 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v1 database with:
--   npx wrangler d1 execute zptb-shared --remote --file=./migrate-v2.sql
--
-- What it does:
--   1. Adds users.duty (v2 duty field: 文员 / 采购 / 程序员 / 老板 or custom;
--      drives permission presets when creating accounts).
--   2. Creates delete_requests (delete-request flow: users request,
--      admins approve/reject in the hub).
--   3. Creates audit_log (append-only change log).
-- No data changes, no drops, no changes to existing tables/indexes.
--
-- Idempotency note: the CREATE TABLE / CREATE INDEX statements use
-- IF NOT EXISTS, so they are safe to re-run. The ALTER TABLE in step 1
-- does NOT have an IF NOT EXISTS form in SQLite/D1: re-running this
-- file after it has already succeeded will FAIL on the ALTER with
-- "duplicate column name: duty". That is expected — run this file ONCE.
-- If the ALTER fails for that reason, the migration has already been
-- applied and the tables/indexes below are already in place.

-- 1. Duty field on users
ALTER TABLE users ADD COLUMN duty TEXT NOT NULL DEFAULT '';

-- 2. Delete requests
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

-- 3. Audit log
CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY, -- server-generated UUID
  user_id TEXT NOT NULL,
  username TEXT NOT NULL,
  action TEXT NOT NULL, -- 'push', 'delete_request_create', 'delete_request_approve', 'delete_request_reject', 'clear', 'user_create', 'user_patch'
  table_name TEXT,
  row_id TEXT,
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL -- ms epoch
);

CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at);
