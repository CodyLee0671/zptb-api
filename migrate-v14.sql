-- ZPTB shared backend migration v13 -> v14 (Cloudflare D1 / SQLite)
-- Apply ONCE to a live v13 database with:
--   python3 ~/workspace/custom-connectors/custom.cloudflare/bin/d1_query.py --file=<full path to migrate-v14.sql>
--
-- NOTE: the v14 Worker also adds these columns lazily
-- (ensureAuxTables) so deploying code before running this migration
-- does not break the learning site. Running the migration is still
-- recommended so the columns exist deterministically.
--
-- What it does (learning site video versions / 学习网站视频版本）:
--   The procurement course gains a Chinese video version alongside
--   the English one. It stays ONE course: same assignments, same
--   quiz, same certificate, one shared learn_progress row.
--   learn_progress.variant_progress: JSON furthest accepted position
--     per video version, e.g. {"en": 60, "zh": 25}. Anti-skip is
--     enforced per version, so progress in one version does not
--     unlock unseen parts of the other. Rows written before v14 have
--     NULL here; their max_position was recorded against the English
--     video and counts as the English version's furthest position.
--     watched_seconds (study time) and completed_at stay shared.
--   learn_video_tokens.variant: the version a stream token was
--     minted for ('en' / 'zh'); NULL on old tokens means English.
--   Videos live in R2 bucket zptbphotos:
--     learn/videos/procurement.mp4    (English, 137s)
--     learn/videos/procurement-zh.mp4 (Chinese, 103s)
-- No data changes, no drops.

ALTER TABLE learn_progress ADD COLUMN variant_progress TEXT;

ALTER TABLE learn_video_tokens ADD COLUMN variant TEXT;
