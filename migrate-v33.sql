-- v33 CRM + hardware/furniture factory orders + NPS surveys:
-- one shared customer pool for garment / hardware / furniture /
-- foreign_trade (foreign_trade is a customer + NPS category only,
-- there is no foreign-trade order module), product libraries and
-- orders for the hardware and furniture factories (garment orders
-- stay in bulk_orders / suit_orders), post-delivery surveys for
-- all four categories, and the approval queue for protected
-- factory-order edits, order/payment deletes and survey edits.
-- Document-per-entity like the other business tables: the full
-- object lives in `data` JSON. The Worker also creates these
-- tables lazily (ensureAuxTables), so deploying code first is
-- safe; this file records the schema for fresh installs.
CREATE TABLE IF NOT EXISTS crm_customers (
  id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT);
CREATE INDEX IF NOT EXISTS idx_crm_customers_updated
  ON crm_customers(updated_at);

CREATE TABLE IF NOT EXISTS factory_products (
  id TEXT PRIMARY KEY, factory TEXT NOT NULL, data TEXT NOT NULL,
  updated_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT);
CREATE INDEX IF NOT EXISTS idx_factory_products_factory
  ON factory_products(factory, deleted);

CREATE TABLE IF NOT EXISTS factory_orders (
  id TEXT PRIMARY KEY, factory TEXT NOT NULL, customer_id TEXT,
  data TEXT NOT NULL, updated_at INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0, updated_by TEXT);
CREATE INDEX IF NOT EXISTS idx_factory_orders_factory
  ON factory_orders(factory, deleted);
CREATE INDEX IF NOT EXISTS idx_factory_orders_customer
  ON factory_orders(customer_id);

CREATE TABLE IF NOT EXISTS crm_surveys (
  id TEXT PRIMARY KEY, customer_id TEXT, order_source TEXT,
  order_id TEXT, factory TEXT, data TEXT NOT NULL,
  updated_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT);
CREATE INDEX IF NOT EXISTS idx_crm_surveys_order
  ON crm_surveys(order_source, order_id);
CREATE INDEX IF NOT EXISTS idx_crm_surveys_factory
  ON crm_surveys(factory, deleted);

CREATE TABLE IF NOT EXISTS factory_approval_requests (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, factory TEXT,
  order_id TEXT, survey_id TEXT, old_data TEXT, new_data TEXT,
  reason TEXT, requested_by TEXT NOT NULL,
  requested_by_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL, decided_by TEXT, decided_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_factory_approvals_status
  ON factory_approval_requests(status, created_at);
CREATE INDEX IF NOT EXISTS idx_factory_approvals_requester
  ON factory_approval_requests(requested_by, created_at);
