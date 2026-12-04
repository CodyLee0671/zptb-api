-- ZPTB shared backend migration v3 -> v4 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v3 database with:
--   npx wrangler d1 execute zptb-shared --remote --file=./migrate-v4.sql
-- (or the Cloudflare D1 REST API with the same statements)
--
-- What it does:
--   1. Creates settings (low-stock notification configuration, set by
--      the admin in the hub):
--        low_stock_threshold: integer string, default '10' when absent
--        low_stock_recipients: JSON array of user ids; absent = every
--          enabled user with duty 老板 or 采购 (resolved at read time).
--   2. Creates low_stock_alerts (per-code, per-episode dedup state for
--      low-stock notifications: a code notifies once while it stays
--      low, and notifies again only after it recovers above its
--      threshold and drops again).
-- No data changes, no drops, no changes to existing tables/indexes.
--
-- Idempotency: the CREATE TABLE statements use IF NOT EXISTS, so
-- re-running is safe. Check first whether the tables exist already:
--   SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('settings', 'low_stock_alerts');
-- If both rows come back, the migration has already been applied.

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
