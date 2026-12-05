-- ZPTB shared backend migration v10 -> v11 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v10 database with:
--   python3 ~/workspace/custom-connectors/custom.cloudflare/bin/d1_query.py --file=./migrate-v11.sql
--
-- NOTE: the v11 Worker also creates this table lazily
-- (ensureAuxTables) so deploying code before running this migration
-- does not break order editing. Running the migration is still
-- recommended so the table/indexes exist deterministically.
--
-- What it does (bulk-order data-edit approval / 大货订单编辑审批）:
--   bulk_edit_requests: approval queue for editing an existing bulk
--   order's data. A clerk with bulk.edit files the full proposed
--   new_data plus a snapshot of the current data (old_data) and an
--   optional changes_summary; a bulk.approve holder （老板 / 文员A /
--   admin) approves or rejects. On approve the new data is written
--   back to bulk_orders with identity fields (order_no/orderNo,
--   status, taken_by/takenBy, created_at/createdAt) forced to the
--   order's current values. One pending request per order.
--   Clear scope 'bulk' (and 'all') empties this table; it is also
--   included in the backup export.
-- No data changes, no drops.

CREATE TABLE IF NOT EXISTS bulk_edit_requests (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL,
  old_data TEXT NOT NULL,
  new_data TEXT NOT NULL,
  changes_summary TEXT,
  requested_by TEXT NOT NULL,
  requested_by_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL,
  decided_by TEXT,
  decided_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_bulk_edit_requests_status_created ON bulk_edit_requests(status, created_at);

CREATE INDEX IF NOT EXISTS idx_bulk_edit_requests_order ON bulk_edit_requests(order_id, status);
