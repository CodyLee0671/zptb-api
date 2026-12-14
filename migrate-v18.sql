-- v18: bulk order payment records （收款/付款记录）.
-- Payments live inside the order JSON as payments[] (amount, currency
-- ZMW/USD/CNY/EUR, rate to order currency, converted amount, date,
-- method, received_by/name, remark, receipt_key/name, is_deposit).
-- Deleting an uploaded payment needs bulk.approve （文员A/老板/admin);
-- ordinary clerks file a request in this table. The Worker also
-- creates this table lazily in ensureAuxTables, so deploying code
-- before this migration is safe.
CREATE TABLE IF NOT EXISTS bulk_payment_delete_requests (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL,
  payment_id TEXT NOT NULL,
  payment_snapshot TEXT NOT NULL DEFAULT '{}',
  reason TEXT,
  requested_by TEXT NOT NULL,
  requested_by_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL,
  decided_by TEXT,
  decided_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_bulk_payment_delete_status ON bulk_payment_delete_requests(status, created_at);
CREATE INDEX IF NOT EXISTS idx_bulk_payment_delete_order ON bulk_payment_delete_requests(order_id, payment_id, status);
