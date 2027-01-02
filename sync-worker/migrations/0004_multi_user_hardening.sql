-- Multi-user scaling & free-tier quota hardening:
-- 1. Rotating `author_cursor` so rosters of 20–60 authors are 100% swept across passes
--    without increasing per-run subrequest budgets.
-- 2. Hashed-bucket sliding-window rate limiter (stores only SHA-256 bucket keys, never raw IPs).
ALTER TABLE scan_steering ADD COLUMN author_cursor INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_reset ON rate_limits (reset_at);
