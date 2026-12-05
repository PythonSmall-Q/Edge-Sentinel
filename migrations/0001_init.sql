CREATE TABLE IF NOT EXISTS ip_findings (
  zone_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  malicious_hits INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'watching' CHECK (status IN ('watching', 'challenged', 'released')),
  rule_id TEXT,
  challenged_at TEXT,
  released_at TEXT,
  baseline_failed REAL,
  last_score INTEGER,
  last_reason TEXT,
  last_seen_at TEXT,
  PRIMARY KEY (zone_id, ip)
);

CREATE INDEX IF NOT EXISTS idx_ip_findings_status ON ip_findings (status);

CREATE TABLE IF NOT EXISTS asn_cache (
  asn INTEGER PRIMARY KEY,
  asn_type TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
