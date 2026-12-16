-- v21 AI analysis + fabric estimate.
-- Optional per-piece fabric usage (metres) on the style library.
-- Nullable: existing rows keep NULL, old clients never send it, and
-- the order form only displays an estimate from it (never blocks
-- ordering, never writes back). The Worker also adds this column
-- lazily (ensureAuxTables), so deploying code before this migration
-- is safe; this file records the schema for fresh installs.
ALTER TABLE bulk_styles ADD COLUMN fabric_per_piece REAL;
