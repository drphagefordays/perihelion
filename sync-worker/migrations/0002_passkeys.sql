-- Single-use, short-lived WebAuthn ceremony challenges (120-second TTL).
CREATE TABLE IF NOT EXISTS passkey_challenges (
  challenge_id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'authenticate')),
  rp_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_passkey_challenges_expires ON passkey_challenges (expires_at);

-- Zero-knowledge Passkey credentials:
-- `wrapped_sync_key` is AES-256-GCM encrypted client-side under a 256-bit KEK
-- derived via HKDF-SHA256 from the authenticator's WebAuthn `prf` hardware output
-- (or 600,000-iteration PBKDF2-HMAC-SHA256 fallback). Cloudflare D1 never sees
-- the raw Sync Key or the KEK.
CREATE TABLE IF NOT EXISTS passkey_credentials (
  credential_id TEXT PRIMARY KEY,
  vault_id TEXT NOT NULL,
  vault_auth_hash TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  public_key_jwk TEXT NOT NULL,
  cose_alg INTEGER NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  kdf TEXT NOT NULL CHECK (kdf IN ('webauthn-prf-hkdf-v1', 'pbkdf2-sha256-600k')),
  wrapped_sync_key TEXT NOT NULL,
  wrap_iv TEXT NOT NULL,
  wrap_salt TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT 'Passkey',
  created_at TEXT NOT NULL,
  last_used_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_passkey_credentials_vault ON passkey_credentials (vault_id);
