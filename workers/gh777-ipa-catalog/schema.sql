PRAGMA foreign_keys = ON;

-- Session tokens, license/device identifiers are stored only as SHA-256 hashes.
-- session_key is AES-GCM ciphertext under SESSION_STATE_KEY; never plaintext.
CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY NOT NULL,
  token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash) = 64),
  license_hash TEXT NOT NULL CHECK(length(license_hash) = 64),
  device_hash TEXT NOT NULL CHECK(length(device_hash) = 64),
  client_nonce TEXT NOT NULL UNIQUE,
  key_nonce TEXT NOT NULL,
  key_cipher TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK(expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS sessions_device_idx ON sessions(device_hash, expires_at);

CREATE TABLE IF NOT EXISTS tickets (
  ticket_hash TEXT PRIMARY KEY NOT NULL CHECK(length(ticket_hash) = 64),
  session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
  patch_id TEXT NOT NULL,
  client_nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  package_size INTEGER NOT NULL CHECK(package_size > 0 AND package_size <= 26214400),
  package_sha256 TEXT NOT NULL CHECK(length(package_sha256) = 64),
  package_format_version INTEGER NOT NULL CHECK(package_format_version BETWEEN 1 AND 3),
  password_protected INTEGER NOT NULL CHECK(password_protected IN (0, 1)),
  nonce TEXT NOT NULL,
  ciphertext_sha256 TEXT NOT NULL CHECK(length(ciphertext_sha256) = 64),
  used_at INTEGER,
  CHECK(expires_at > created_at),
  UNIQUE(session_id, client_nonce)
);
CREATE INDEX IF NOT EXISTS tickets_expiry_idx ON tickets(expires_at);
CREATE INDEX IF NOT EXISTS tickets_session_patch_idx ON tickets(session_id, patch_id, expires_at);
