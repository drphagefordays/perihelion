-- Anonymized, opt-in per-vault scan steering signal for multi-user weekly scans.
-- Stores ONLY non-identifying discovery signals (subgenre weights, top discovery_focus,
-- active author names/tiers, and edition language).
-- Personal ratings, reading log, read/DNF dates, notes, and profile names remain
-- strictly inside the zero-knowledge E2E-encrypted `vaults` table.
CREATE TABLE IF NOT EXISTS scan_steering (
  vault_id TEXT NOT NULL,
  app TEXT NOT NULL CHECK (app IN ('perihelion', 'emberglass')),
  auth_hash TEXT NOT NULL,
  discovery_focus_json TEXT NOT NULL DEFAULT '[]',
  tag_weights_json TEXT NOT NULL DEFAULT '{}',
  authors_json TEXT NOT NULL DEFAULT '[]',
  edition_language TEXT NOT NULL DEFAULT 'en',
  updated_at TEXT NOT NULL,
  last_scanned_at TEXT,
  PRIMARY KEY (vault_id, app)
);

CREATE INDEX IF NOT EXISTS idx_scan_steering_due ON scan_steering (last_scanned_at);
CREATE INDEX IF NOT EXISTS idx_scan_steering_app ON scan_steering (app, updated_at);

-- Private per-vault weekly scan drops (one compacted latest drop per vault + app).
-- Strictly authenticated by `vault_id` + `auth_hash`: discrete users never see each other's drops.
CREATE TABLE IF NOT EXISTS scan_drops (
  vault_id TEXT NOT NULL,
  app TEXT NOT NULL CHECK (app IN ('perihelion', 'emberglass')),
  auth_hash TEXT NOT NULL,
  scanned_at TEXT NOT NULL,
  books_json TEXT NOT NULL DEFAULT '[]',
  stats_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (vault_id, app)
);

CREATE INDEX IF NOT EXISTS idx_scan_drops_scanned ON scan_drops (scanned_at);
