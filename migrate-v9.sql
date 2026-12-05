-- ZPTB shared backend migration v8 -> v9 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v8 database with:
--   python3 ~/workspace/custom-connectors/custom.cloudflare/bin/d1_query.py --file=./migrate-v9.sql
--
-- NOTE: the v9 Worker also creates these lazily (ensureAuxTables) so
-- deploying code before running this migration does not break login
-- or photo upload. Running the migration is still recommended so the
-- tables/indexes exist deterministically.
--
-- What it does:
--   1. login_attempts: per-key login / code-exchange failure counters
--      for rate limiting and lockout.
--   2. photo_objects: registry binding every uploaded photo key to
--      its site and uploader, so downloads can enforce ownership.
--   3. notifications.table_name: structured business table for a
--      notification (clear uses it instead of matching body text;
--      old rows keep NULL and the legacy text match still applies).
--      SQLite has no ADD COLUMN IF NOT EXISTS: if this statement
--      errors with "duplicate column name", it was already applied.
-- No data changes, no drops.

CREATE TABLE IF NOT EXISTS login_attempts (
  key TEXT PRIMARY KEY, -- sha256 of ip (+ username for login), never the raw values
  failures INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS photo_objects (
  key TEXT PRIMARY KEY, -- R2 object key, photos/<site>/<photoId>/<ts>-<uuid>.<ext>
  site TEXT NOT NULL, -- warehouse | suit | procurement
  owner_id TEXT NOT NULL, -- uploading user id
  content_type TEXT NOT NULL, -- sniffed from magic bytes, not client-claimed
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_photo_objects_site ON photo_objects(site);

ALTER TABLE notifications ADD COLUMN table_name TEXT;

CREATE INDEX IF NOT EXISTS idx_notifications_table ON notifications(table_name);
