-- Apply to a NEW staging D1 only. No production data is overwritten.
CREATE TABLE IF NOT EXISTS state_head (
  id INTEGER PRIMARY KEY CHECK(id=1),
  revision INTEGER NOT NULL DEFAULT 0,
  lease TEXT,
  lease_until INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO state_head(id,revision) VALUES(1,0);
CREATE TABLE IF NOT EXISTS state_chunks (
  seq INTEGER PRIMARY KEY,
  payload TEXT NOT NULL
);
