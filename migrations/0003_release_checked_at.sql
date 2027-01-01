ALTER TABLE ip_findings ADD COLUMN release_checked_at TEXT;

CREATE INDEX idx_ip_findings_release_queue
  ON ip_findings (status, release_checked_at, challenged_at, zone_id, ip);
