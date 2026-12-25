-- TapeSob D1 schema (free tier). Run once after creating the database.
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  wallet TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  room TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id),
  username TEXT NOT NULL,
  name TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_room_time ON messages(room, created_at DESC);

CREATE TABLE IF NOT EXISTS dm_messages (
  id TEXT PRIMARY KEY,
  from_user_id TEXT NOT NULL REFERENCES users(id),
  to_user_id TEXT NOT NULL REFERENCES users(id),
  from_username TEXT NOT NULL,
  to_username TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dm_pair_time ON dm_messages(from_user_id, to_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS red_packets (
  id TEXT PRIMARY KEY, contract TEXT NOT NULL, packet_id INTEGER NOT NULL,
  creator TEXT NOT NULL, token TEXT NOT NULL, total TEXT NOT NULL,
  count INTEGER NOT NULL, msg TEXT, tx_hash TEXT, expiry INTEGER,
  verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS red_claims (
  id TEXT PRIMARY KEY, packet_key TEXT NOT NULL, claimer TEXT NOT NULL,
  tx_hash TEXT, created_at INTEGER NOT NULL, UNIQUE(packet_key, claimer)
);
