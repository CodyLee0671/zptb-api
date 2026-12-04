-- ZPTB shared backend migration v5 -> v6 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v5 database with:
--   python3 ~/workspace/custom-connectors/custom.cloudflare/bin/d1_query.py --file=./migrate-v6.sql
-- (or the Cloudflare D1 REST API with the same statements)
--
-- What it does:
--   1. Creates edit_requests (warehouse data-edit requests: a clerk
--      asks to change an item's quantity / colour / size /
--      composition / remark in 货物查询; an admin approves or rejects
--      it in the hub, like delete requests). One row per request:
--      which item (warehouse code + the session holding it), the old
--      values and the new values as JSON, who asked, status
--      pending/approved/rejected, when it was decided and by whom.
--      The code itself can never be changed through this flow.
-- No data changes, no drops, no changes to existing tables/indexes.
--
-- Idempotency: the CREATE TABLE / CREATE INDEX statements use
-- IF NOT EXISTS, so re-running is safe. Check first whether the
-- table exists already:
--   SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'edit_requests';
-- If the row comes back, the migration has already been applied.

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
