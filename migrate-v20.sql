-- v20 AI assistant: per-user daily usage counter (rate limit only,
-- no message content stored). The Worker also creates this lazily
-- in ensureAuxTables, so deploying code before this migration is safe.
CREATE TABLE IF NOT EXISTS ai_usage (
  user_id TEXT NOT NULL,
  day TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, day)
);
