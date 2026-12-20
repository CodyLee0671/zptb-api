-- v32 what's-new announcement popup (Workbench + Learning only):
-- one row per account+site+version once the user confirms, so the
-- popup shows once per account even across devices. The Worker
-- also creates this table lazily (ensureAuxTables), so deploying
-- code first is safe.
CREATE TABLE IF NOT EXISTS announcement_seen (
  user_id TEXT NOT NULL, site TEXT NOT NULL, version TEXT NOT NULL,
  seen_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, site, version));
