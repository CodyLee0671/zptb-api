-- v24 per-account push preferences by category (bell unaffected)
CREATE TABLE IF NOT EXISTS notification_prefs (
  user_id TEXT PRIMARY KEY, prefs_json TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL);
