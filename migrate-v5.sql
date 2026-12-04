-- ZPTB shared backend migration v4 -> v5 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v4 database with:
--   npx wrangler d1 execute zptb-shared --remote --file=./migrate-v5.sql
-- (or the Cloudflare D1 REST API with the same statements)
--
-- What it does:
--   1. Creates po_stocked_in (which purchase orders are already
--      stocked into the warehouse: one row per PO, first stock-in
--      wins; a second stock-in of the same PO is rejected with 409
--      already_stocked_in). This is the server-side guarantee behind
--      the warehouse site's "已入库" flag, which used to live only in
--      phone localStorage and could not be seen by other phones.
--   2. Creates codes (the warehouse code registry: which code
--      belongs to which goods). The server checks every code pushed
--      in a warehouse session against this table and renames a
--      conflicting code on push (same code, different goods), so two
--      phones can no longer end up with the same code for different
--      goods. The registry is seeded lazily from existing sessions
--      by the Worker on the first v5 push — no data changes here.
-- No data changes, no drops, no changes to existing tables/indexes.
--
-- Idempotency: the CREATE TABLE / CREATE INDEX statements use
-- IF NOT EXISTS, so re-running is safe. Check first whether the
-- tables exist already:
--   SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('po_stocked_in', 'codes');
-- If both rows come back, the migration has already been applied.

CREATE TABLE IF NOT EXISTS po_stocked_in (
  po_id TEXT PRIMARY KEY, -- purchase order id (server id; for an Excel-imported PO, the stable client-generated id)
  stocked_in_at INTEGER NOT NULL, -- ms epoch of the first stock-in
  stocked_in_by TEXT NOT NULL, -- username of the checker who stocked it in
  session_id TEXT -- warehouse_checks record id that did the stock-in (optional)
);

CREATE TABLE IF NOT EXISTS codes (
  code TEXT PRIMARY KEY, -- warehouse code, e.g. FG-TS-001
  item_key TEXT NOT NULL, -- identity key of the goods holding this code
  session_id TEXT, -- warehouse_sessions row id that registered the code
  updated_at INTEGER NOT NULL -- ms epoch of last registration/update
);

CREATE INDEX IF NOT EXISTS idx_codes_item_key ON codes(item_key);
