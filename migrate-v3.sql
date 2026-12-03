-- ZPTB shared backend migration v2 -> v3 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v2 database with:
--   npx wrangler d1 execute zptb-shared --remote --file=./migrate-v3.sql
-- (or the Cloudflare D1 REST API with the same statements)
--
-- What it does:
--   1. Creates notifications (hub bell: delete-request alerts for
--      admins, new-PO alerts for clerks, delete-decision alerts for
--      the requester).
-- No data changes, no drops, no changes to existing tables/indexes.
--
-- Idempotency: the CREATE TABLE / CREATE INDEX statements use
-- IF NOT EXISTS, so re-running is safe. Check first whether the table
-- exists already:
--   SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'notifications';
-- If it returns a row, the migration has already been applied.

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY, -- server-generated UUID
  user_id TEXT NOT NULL, -- who this notification is for
  type TEXT NOT NULL, -- 'delete_request' | 'po_new' | 'delete_decision'
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  link TEXT, -- hub front-end anchor, e.g. 'admin-delete-requests'
  created_at INTEGER NOT NULL, -- ms epoch
  read_at INTEGER -- ms epoch when marked read; NULL = unread
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_read_created ON notifications(user_id, read_at, created_at);
