-- v15: login records (Settings -> 登录记录 Login Records).
-- Every login attempt, success and failure. The Worker also creates
-- this lazily in ensureAuxTables, so deploying code before running
-- this migration is safe. History starts from deployment; earlier
-- logins were never recorded.
CREATE TABLE IF NOT EXISTS login_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  username TEXT NOT NULL,
  success INTEGER NOT NULL DEFAULT 0,
  ip TEXT,
  device TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_logs_created ON login_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_logs_username ON login_logs(username, created_at DESC);
