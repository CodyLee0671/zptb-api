-- v17: bulk style library （款式库）.
-- Factory styles keyed by style_no; the bulk order form auto-fills
-- name/category/fabric/accessories/default price from here, and
-- clerks can pick a style to start an order. Only 文员A
-- (bulk.approve) or admin may write; bulk.view may read.
-- Photos/patterns are files/bulk-style/... keys in R2 (file_objects
-- site 'bulk-style'). The Worker also creates this table lazily in
-- ensureAuxTables, so deploying code before this migration is safe.
CREATE TABLE IF NOT EXISTS bulk_styles (
  id TEXT PRIMARY KEY,
  style_no TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT '',
  fabric TEXT NOT NULL DEFAULT '',
  accessories TEXT NOT NULL DEFAULT '',
  customer TEXT NOT NULL DEFAULT '',
  company TEXT NOT NULL DEFAULT '',
  remark TEXT NOT NULL DEFAULT '',
  photo_key TEXT,
  photo_name TEXT NOT NULL DEFAULT '',
  photo_type TEXT NOT NULL DEFAULT '',
  pattern_files TEXT NOT NULL DEFAULT '[]',
  default_price REAL,
  currency TEXT NOT NULL DEFAULT 'K',
  active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT,
  created_by_name TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bulk_styles_category ON bulk_styles(category, active);
CREATE INDEX IF NOT EXISTS idx_bulk_styles_active ON bulk_styles(active, style_no);
