-- ZPTB shared backend migration v9 -> v10 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v9 database with:
--   python3 ~/workspace/custom-connectors/custom.cloudflare/bin/d1_query.py --file=./migrate-v10.sql
--
-- NOTE: the v10 Worker also creates these tables lazily
-- (ensureAuxTables) so deploying code before running this migration
-- does not break sync, orders, or file upload. Running the migration
-- is still recommended so the tables/indexes exist deterministically.
--
-- What it does (bulk orders / 大货订单）:
--   1. bulk_orders + customers: sync tables for bulk orders and the
--      customer list, same shape as the other business tables
--      (id, data, updated_at, deleted, updated_by). Pull needs
--      bulk.view, push needs bulk.create (new rows) /
-- bulk.edit (existing rows); deletes go through the
--      existing delete-request admin approval; clear scope 'bulk'
--      tombstones both and stamps clear_epoch_bulk.
--   2. order_status_requests: approval queue for order status
--      changes (pending/producing/delivered) filed by clerks without
--      bulk.approve.
--   3. file_objects: registry for generic order attachments /
--      patterns uploaded via POST /api/files (bytes in R2 under
--      files/bulk/<uuid>/<original name>).
-- Permissions need no migration: accounts whose stored JSON has no
-- bulk key derive bulk access from duty at parse time
-- （文员/文员B/采购/程序员 view+create+edit+export,
-- 文员A/老板 also approve).
-- Order pick-lists (sizes/styles/colours) live in the existing
-- settings table under bulk_sizes / bulk_styles / bulk_colors
-- and need no migration either.
-- No data changes, no drops.

CREATE TABLE IF NOT EXISTS bulk_orders (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_bulk_orders_updated ON bulk_orders(updated_at);

CREATE TABLE IF NOT EXISTS customers (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_customers_updated ON customers(updated_at);

CREATE TABLE IF NOT EXISTS order_status_requests (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL,
  from_status TEXT NOT NULL,
  to_status TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  requested_by_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL,
  decided_by TEXT,
  decided_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_order_status_requests_status_created ON order_status_requests(status, created_at);

CREATE INDEX IF NOT EXISTS idx_order_status_requests_order ON order_status_requests(order_id, status);

CREATE TABLE IF NOT EXISTS file_objects (
  key TEXT PRIMARY KEY,
  site TEXT NOT NULL,
  owner_id TEXT,
  name TEXT NOT NULL,
  content_type TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_file_objects_site ON file_objects(site, created_at);
