-- ZPTB shared backend migration v12 -> v13 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v12 database with:
--   python3 ~/workspace/custom-connectors/custom.cloudflare/bin/d1_query.py --file=./migrate-v13.sql
--
-- NOTE: the v13 Worker also creates these tables lazily
-- (ensureAuxTables) so deploying code before running this migration
-- does not break the learning site. Running the migration is still
-- recommended so the tables/indexes exist deterministically.
--
-- What it does (learning site / 学习网站）:
--   learn_assignments: which courses an admin assigned to a user,
--     with an optional deadline (ms epoch; NULL = no deadline).
--     Replaced wholesale per user by POST /api/learn/admin/assignments.
--   learn_progress: server-validated watch progress per user/course.
--     watched_seconds only grows by real elapsed time between
--     heartbeats; max_position is the furthest accepted position;
--     completed_at is set once max_position reaches 98% of duration.
--   learn_quiz_sessions: one quiz attempt in flight — the 10 sampled
--     question ids and each question's shuffled option order (JSON),
--     so grading happens server-side and answers never ship.
--   learn_quiz_attempts: every submitted quiz (score/total/passed;
--     passed means a perfect score).
--   learn_certificates: one certificate per user/course, issued on
--     the first perfect quiz. cert_no looks like
--     ZPTB-LEARN-YYYYMMDD-XXXXXX and is publicly verifiable by any
--     logged-in user via GET /api/learn/certificates/:certNo.
--   learn_video_tokens: 2h ?vt= stream tokens for <video> playback
--     (see the table comment at the end of this file).
--   learn_deadline_alerts: dedupe ledger for deadline reminders —
--     one row per (user, course, deadline) ever alerted, so the
--     learn_deadline notification fires once per deadline value.
-- Course catalogue, durations and the question bank live in code
-- (src/index.js), not in D1. Videos live in R2 bucket zptbphotos
-- under learn/videos/<course_id>.mp4.
-- No data changes, no drops.

CREATE TABLE IF NOT EXISTS learn_assignments (
  user_id TEXT NOT NULL,
  course_id TEXT NOT NULL,
  deadline INTEGER,
  assigned_by TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, course_id)
);

CREATE TABLE IF NOT EXISTS learn_progress (
  user_id TEXT NOT NULL,
  course_id TEXT NOT NULL,
  watched_seconds REAL NOT NULL DEFAULT 0,
  max_position REAL NOT NULL DEFAULT 0,
  completed_at INTEGER,
  last_heartbeat_at INTEGER,
  PRIMARY KEY (user_id, course_id)
);

CREATE TABLE IF NOT EXISTS learn_quiz_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  course_id TEXT NOT NULL,
  question_ids TEXT NOT NULL,
  option_orders TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  submitted_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_learn_quiz_sessions_user_course
  ON learn_quiz_sessions(user_id, course_id, created_at);

CREATE TABLE IF NOT EXISTS learn_quiz_attempts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  course_id TEXT NOT NULL,
  score INTEGER NOT NULL,
  total INTEGER NOT NULL,
  passed INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_learn_quiz_attempts_user_course
  ON learn_quiz_attempts(user_id, course_id, created_at);

CREATE TABLE IF NOT EXISTS learn_certificates (
  cert_no TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  course_id TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  UNIQUE (user_id, course_id)
);

CREATE TABLE IF NOT EXISTS learn_deadline_alerts (
  user_id TEXT NOT NULL,
  course_id TEXT NOT NULL,
  deadline INTEGER NOT NULL,
  alerted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, course_id, deadline)
);

-- Short-lived video stream tokens: GET /api/learn/courses/:id mints
-- one (2h) and returns course.video_url =
-- /api/learn/video/<course_id>?vt=<token>, so the <video> tag (which
-- cannot send an Authorization header) can stream with Range
-- requests. The token is bound to its course; expired rows are swept
-- on mint and by the scheduled cleanup. Not part of backups.
CREATE TABLE IF NOT EXISTS learn_video_tokens (
  token TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  course_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_learn_video_tokens_expires
  ON learn_video_tokens(expires_at);
