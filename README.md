# edge-sentinel

[中文 README](README.zh.md)

edge-sentinel is a security-automation project running on Cloudflare Workers (pure TypeScript, no framework, no runtime dependencies). It periodically analyzes edge traffic across all zones in an account, identifies suspected malicious IPs (scanners, brute-force probes, error-code flooding, etc.), automatically applies JS Challenge IP Access Rules to them, and releases them once they quiet down — a full "detect → challenge → review → release" loop.

## Architecture

The project consists of two cron loops (see `[triggers]` in `wrangler.toml`):

- **Analysis loop (every 15 minutes, `*/15 * * * *`)**: queries GraphQL analytics per zone, aggregates per-IP feature vectors (including sensitive-path probes across **all** status codes, so scanners hitting a 200 SPA fallback page are still caught), and asks Workers AI (JSON mode) for a verdict. High-confidence scanners (`score >= 90` with ≥ 5 probe hits) are challenged immediately; other malicious IPs accumulate `malicious_hits` in D1 within a 24-hour rolling window (decaying by 1 on a benign verdict) and are challenged at 3 hits.
- **Release loop (daily, `23 3 * * *`)**: reviews a bounded batch of challenged IPs, least recently checked first. If an IP's 404/429 volume has dropped ≥ 90% relative to the challenge-time baseline, or it has stayed quiet past the 7-day window, the Access Rule is deleted and the IP marked `released`. Large backlogs take multiple daily runs.

The cron entry point lives in `src/index.ts`, dispatching on `event.cron` to `runAnalysisLoop` / `runReleaseLoop`, with `ctx.waitUntil` guaranteeing the async work completes.

## Data sources

- **GraphQL Analytics**
  - `firewallEventsAdaptive`: up to 1,000 recent raw WAF / firewall events per zone, grouped locally by IP / ASN / user agent. This dataset is available on the Free plan; `firewallEventsAdaptiveGroups` is not.
  - `httpRequestsAdaptiveGroups`: all failed responses (`edgeResponseStatus >= 400`), plus a separate all-status query filtered to sensitive-path probes (`clientRequestPath_like` wildcards) to catch 200-fallback scanners.
  - HTTP queries use the `lower` 95% confidence bound, never the estimate. Raw firewall events are counted as observed, without extrapolation.
- **Radar ASN classification + D1 cache**: ASN types (ACCESS_ISP / HOSTING_CLOUD_CONTENT / ORGANIZATION / UNKNOWN) are looked up via Cloudflare Radar and cached in the D1 `asn_cache` table (7-day TTL). IPs identified as ACCESS_ISP sources or search-engine crawlers in the returned firewall events are excluded from banning decisions; IPs without matching events cannot be classified this way.

Workers Observability is not queried: account-level logs may lack client IPs and cannot reliably be attributed to a zone or deduplicated against GraphQL. This also eliminates the telemetry discovery failure and its subrequests.

Each invocation is capped at 45 external subrequests, below the Free plan's 50-request limit. Analysis combines all four datasets into one request per zone, rotates the starting zone and processes at most 100 AI verdicts and 200 distinct ASN lookups per run. If a budget is exhausted, some traffic windows may not be analyzed. Release checks use one GraphQL request per IP and a second request only when deleting a rule; the query looks back at most 29 days to stay within GraphQL retention limits.

## D1 schema

See `migrations/`:

### `ip_findings` — IP verdict and challenge state

| Column | Type | Description |
| --- | --- | --- |
| `zone_id` | TEXT | Zone ID (primary key together with `ip`) |
| `ip` | TEXT | Client IP |
| `malicious_hits` | INTEGER | Cumulative AI malicious verdicts in the rolling window (default ≥ 3 triggers a challenge; instant threats challenge at 1) |
| `first_hit_at` | TEXT | Start of the current rolling hit window (ISO string) |
| `status` | TEXT | `watching` / `challenged` / `released` |
| `rule_id` | TEXT | ID of the created Access Rule (used to delete it on release) |
| `challenged_at` | TEXT | Challenge time (ISO string) |
| `released_at` | TEXT | Release time |
| `release_checked_at` | TEXT | Last release review time, used to rotate the daily queue |
| `baseline_failed` | REAL | 404/429 volume baseline at challenge time (reference for release review) |
| `last_score` | INTEGER | Most recent AI score (0–100) |
| `last_reason` | TEXT | Most recent AI verdict reason |
| `last_seen_at` | TEXT | Last time the IP appeared in traffic |

Index: `idx_ip_findings_status(status)`.

### `asn_cache` — ASN classification cache

| Column | Type | Description |
| --- | --- | --- |
| `asn` | INTEGER | ASN number (primary key) |
| `asn_type` | TEXT | `ACCESS_ISP` / `HOSTING_CLOUD_CONTENT` / `ORGANIZATION` / `UNKNOWN` |
| `fetched_at` | INTEGER | Cache write time (Unix seconds), 7-day TTL |

## Deployment

```bash
# 1. Install dependencies
npm install

# 2. Create the D1 database and paste the printed database_id into
#    [[d1_databases]] database_id in wrangler.toml
wrangler d1 create edge-sentinel

# 3. Apply migrations (create tables)
wrangler d1 migrations apply edge-sentinel --remote

# 4. Store the Cloudflare API token (as a secret — never in any file)
wrangler secret put CF_API_TOKEN

# 5. Fill in ACCOUNT_ID under [vars] in wrangler.toml

# 6. Deploy
wrangler deploy
```

Existing deployments must apply `0003_release_checked_at.sql` before deploying this version.

## Minimum API token permissions

`CF_API_TOKEN` only needs:

- **Zone Read** (list zones, query analytics)
- **Analytics Read** (GraphQL Analytics)
- **Firewall Services Edit** (create / delete IP Access Rules)

## Tunable thresholds (`[vars]` in wrangler.toml)

| Variable | Default | Description |
| --- | --- | --- |
| `AI_MODEL` | `@cf/openai/gpt-oss-20b` | Workers AI model used for verdicts |
| `SCORE_THRESHOLD` | `70` | AI score (0–100) required to count as one malicious hit |
| `MALICIOUS_HITS_THRESHOLD` | `3` | Cumulative malicious hits required before a JS Challenge rule is created |
| `MIN_SAMPLE_SIZE` | `30` | IPs whose confidence-interval sample size falls below this are skipped unless they have ≥ 3 probe hits with ≥ 10 samples |
| `INSTANT_SCORE_THRESHOLD` | `90` | AI score at or above which a scanner with repeated probe hits is challenged on the first hit |
| `INSTANT_PROBE_HITS` | `5` | Minimum probe-path hits required for an instant first-hit challenge |
| `HIT_WINDOW_HOURS` | `24` | Rolling window for accumulating `malicious_hits`; benign verdicts decay the count by 1 |
| `RELEASE_DROP_RATIO` | `0.9` | Release condition: 404/429 volume drop relative to baseline ≥ this value |
| `RELEASE_WINDOW_DAYS` | `7` | IPs still quiet after this many days post-challenge are released |

## Operations notes

- **Manually overriding an ASN classification**: insert a row into `asn_cache` to force the classification of an ASN (takes effect within the 7-day TTL):

  ```sql
  INSERT OR REPLACE INTO asn_cache (asn, asn_type, fetched_at)
  VALUES (12345, 'HOSTING_CLOUD_CONTENT', unixepoch());
  ```

- **Never write real secrets into any file.** `CF_API_TOKEN` must be injected via `wrangler secret put`. The `database_id` and `ACCOUNT_ID` in `wrangler.toml` are account identifiers rather than secrets, but avoid committing real production values to a public repository anyway.
