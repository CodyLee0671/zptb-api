-- v23 Web Push notifications.
-- One row per subscribed browser/device endpoint, owned by the
-- account that subscribed on it. Re-subscribing the same endpoint
-- under another account moves the row (endpoint is UNIQUE).
-- The VAPID key pair lives in settings under 'vapid_keys',
-- generated lazily by the Worker on first use; it is excluded from
-- backup exports. The Worker also creates this table lazily
-- (ensureAuxTables), so deploying code before this migration is
-- safe; this file records the schema for fresh installs.
CREATE TABLE IF NOT EXISTS push_subscriptions (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL,
  endpoint TEXT NOT NULL UNIQUE, keys_json TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user ON push_subscriptions(user_id);
