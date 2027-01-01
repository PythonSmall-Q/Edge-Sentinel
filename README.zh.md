# edge-sentinel

[English README](README.md)

edge-sentinel 是一个运行在 Cloudflare Workers 上的安全自动化项目（纯 TypeScript，无框架、无运行时依赖）。它定时分析账户下所有 Zone 的边缘流量，找出疑似恶意 IP（扫描器、暴力探测、刷错误码等），自动为其添加 JS Challenge 级别的 IP Access Rule，并在其收敛后自动释放，实现"检测 → 挑战 → 复核 → 释放"的闭环。

## 架构

项目由两个 Cron 闭环组成（见 `wrangler.toml` 的 `[triggers]`）：

- **分析循环（每 15 分钟，`*/15 * * * *`）**：按 Zone 查询 GraphQL 分析数据并聚合 IP 特征（包含**全状态码**的敏感路径探测），调用 Workers AI 判定。高置信度扫描单次即封；其余恶意 IP 在 24 小时窗口内累计命中，达到 3 次后创建 JS Challenge 规则。
- **释放循环（每日，`23 3 * * *`）**：优先复查最久未检查的 challenged IP，单次处理数量受限。404/429 流量相对基线下降 ≥ 90%，或超过 7 天窗口仍安静时，删除规则并标记为 released。大量积压需多个每日周期处理。

Cron 调度入口在 `src/index.ts`，按 `event.cron` 分发到 `runAnalysisLoop` / `runReleaseLoop`，并通过 `ctx.waitUntil` 保证异步任务执行完整。

## 数据源

- **GraphQL Analytics**
  - `firewallEventsAdaptive`：每个 Zone 最多获取 1,000 条近期原始 WAF / 防火墙事件，在本地按 IP / ASN / User-Agent 分组。此数据集支持免费套餐；`firewallEventsAdaptiveGroups` 不支持。
  - `httpRequestsAdaptiveGroups`：所有失败响应（`edgeResponseStatus >= 400`），外加一条**全状态码**敏感路径探测查询（`clientRequestPath_like` 通配符），用于识别返回 200 兜底页的扫描器。
  - HTTP 查询使用 95% 置信区间的 `lower` 下界，不使用估计值。原始防火墙事件按观测数量统计，不外推。
- **Radar ASN 分类 + D1 缓存**：通过 Cloudflare Radar 查询 ASN 类型（ACCESS_ISP / HOSTING_CLOUD_CONTENT / ORGANIZATION / UNKNOWN），结果缓存到 D1 `asn_cache` 表（7 天 TTL）。返回的防火墙事件中识别出的 ACCESS_ISP 和搜索引擎爬虫会被排除；没有匹配事件的 IP 无法通过此方式分类。

不再查询 Workers Observability：账户级日志可能缺少客户端 IP，且无法可靠地归属 Zone 或与 GraphQL 去重，同时避免了字段发现错误及其子请求。

每次调用最多发出 45 个外部子请求，低于免费套餐的 50 次限制。分析将四组数据合并为每个 Zone 一次请求，轮换起始 Zone，每次最多进行 100 次 AI 判定和 200 次不同 ASN 查询；预算耗尽时可能有部分流量窗口未被分析。释放复查每个 IP 发出一次 GraphQL 请求，仅删除规则时发出第二次请求；查询最多回溯 29 天以符合 GraphQL 保留期限。

## D1 表结构

见 `migrations/`：

### `ip_findings` —— IP 判定与封禁状态

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `zone_id` | TEXT | Zone ID（与 `ip` 组成主键） |
| `ip` | TEXT | 客户端 IP |
| `malicious_hits` | INTEGER | 滚动窗口内累计被 AI 判定为恶意的次数（默认 ≥ 3 触发封禁；高置信度扫描 1 次即封） |
| `first_hit_at` | TEXT | 当前滚动命中窗口的起点（ISO 字符串） |
| `status` | TEXT | `watching` / `challenged` / `released` |
| `rule_id` | TEXT | 已创建的 Access Rule ID（释放时据此删除） |
| `challenged_at` | TEXT | 封禁时间（ISO 字符串） |
| `released_at` | TEXT | 释放时间 |
| `release_checked_at` | TEXT | 上次释放复查时间，用于轮换每日队列 |
| `baseline_failed` | REAL | 封禁时 404/429 流量基线（释放复核的对照值） |
| `last_score` | INTEGER | 最近一次 AI 评分（0–100） |
| `last_reason` | TEXT | 最近一次 AI 判定理由 |
| `last_seen_at` | TEXT | 最近一次在流量中出现的时间 |

另有索引 `idx_ip_findings_status(status)`。

### `asn_cache` —— ASN 分类缓存

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `asn` | INTEGER | ASN 号（主键） |
| `asn_type` | TEXT | `ACCESS_ISP` / `HOSTING_CLOUD_CONTENT` / `ORGANIZATION` / `UNKNOWN` |
| `fetched_at` | INTEGER | 缓存写入时间（Unix 秒），7 天 TTL |

## 部署步骤

```bash
# 1. 安装依赖
npm install

# 2. 创建 D1 数据库，并把输出的 database_id 填入 wrangler.toml 的
#    [[d1_databases]] database_id
wrangler d1 create edge-sentinel

# 3. 应用迁移（建表）
wrangler d1 migrations apply edge-sentinel --remote

# 4. 写入 Cloudflare API Token（作为 secret，不要写进任何文件）
wrangler secret put CF_API_TOKEN

# 5. 在 wrangler.toml 的 [vars] 中填写 ACCOUNT_ID

# 6. 部署
wrangler deploy
```

现有部署必须先应用 `0003_release_checked_at.sql` 迁移，再部署此版本。

## API Token 最小权限

`CF_API_TOKEN` 只需授予以下权限：

- **Zone Read**（列出 Zone、查询分析数据）
- **Analytics Read**（GraphQL Analytics）
- **Firewall Services Edit**（创建 / 删除 IP Access Rule）

## 可调阈值变量（wrangler.toml `[vars]`）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AI_MODEL` | `@cf/openai/gpt-oss-20b` | Workers AI 判定所用模型 |
| `SCORE_THRESHOLD` | `70` | AI 评分（0–100）达到该值才计为一次恶意判定 |
| `MALICIOUS_HITS_THRESHOLD` | `3` | 累计恶意判定次数达到该值才创建 JS Challenge 规则 |
| `MIN_SAMPLE_SIZE` | `30` | 置信区间样本量低于该值的 IP 不参与判定（若探测命中 ≥ 3 且样本量 ≥ 10 仍会判定，覆盖慢扫描） |
| `INSTANT_SCORE_THRESHOLD` | `90` | 单次直封所需的最低 AI 评分（需同时满足探测命中数） |
| `INSTANT_PROBE_HITS` | `5` | 单次直封所需的最低敏感路径探测命中数 |
| `HIT_WINDOW_HOURS` | `24` | `malicious_hits` 滚动累计窗口（小时），每次良性判定衰减 1 次 |
| `RELEASE_DROP_RATIO` | `0.9` | 释放条件：404/429 流量相对基线下降比例 ≥ 该值 |
| `RELEASE_WINDOW_DAYS` | `7` | 封禁后超过该天数仍安静的 IP 直接释放 |

## 运维备注

- **手工覆盖 ASN 分类**：直接向 `asn_cache` 插入一行即可强制某个 ASN 的分类（7 天 TTL 内生效）：

  ```sql
  INSERT OR REPLACE INTO asn_cache (asn, asn_type, fetched_at)
  VALUES (12345, 'HOSTING_CLOUD_CONTENT', unixepoch());
  ```

- **不要在任何文件中写入真实密钥**。`CF_API_TOKEN` 一律通过 `wrangler secret put` 注入；`wrangler.toml` 中的 `database_id`、`ACCOUNT_ID` 属于账号标识而非密钥，但也请勿提交真实生产值到公开仓库。
