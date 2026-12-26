# Operator Runbook — bv-mcp platform operations

Platform-level procedures for anyone operating the hosted deployment. Tenant-level
operations (tenant D1 restore drills, erasure, quota sharding) live in
[tenant-ops-runbook.md](./tenant-ops-runbook.md). Run commands from the repo root
with the Node version in `.nvmrc`. Actual IDs and hostnames live in the
operator secret manager.

Production load and capacity testing has a separate [capacity-testing runbook](./load-testing/README.md). If a test activates Cloudflare mitigation, it measures a mitigation or source-path boundary rather than the application ceiling.

## 1. Deploying (any operator, not just the primary)

Prerequisites:

1. Run `nvm use` and `npm ci` from the repo root.
2. `npx wrangler login` against the production Cloudflare account, and `cf auth login` for the `cf` CLI (device flow; it does not reuse the wrangler token).
3. Reconstruct `.dev/wrangler.deploy.jsonc` (gitignored, machine-local). It is the
   private overlay merged over the public `wrangler.jsonc` by
   `scripts/inject-private-config.cjs`, and must supply every private binding kind
   the script enumerates (vars, kv_namespaces, r2_buckets, services,
   durable_objects, queues, d1_databases, analytics_engine_datasets). The
   authoritative copy of this file's current contents is stored in the operator
   secret manager under `bv-mcp/deploy-overlay`; KV/D1/queue IDs can be
   re-derived from the Cloudflare dashboard if the secret-manager copy is stale
   (stale KV IDs → wrangler 422 on deploy).
4. Secrets (`wrangler secret list` to see which are set): BV_API_KEY, BV_ROAMING_OWNER_KEY,
   OAUTH_SIGNING_SECRET, BV_WEB_INTERNAL_KEY, BV_MCP_OAUTH_MINT_KEY,
   BV_MCP_OAUTH_REVOKE_KEY, BV_MCP_EMA_ADMIN_KEY, BV_MCP_TENANT_KEY, BV_MCP_TOOL_DELEGATION_KEY,
   BV_MCP_WATCH_CLEANUP_KEY,
   BV_MCP_M365_KEY, BV_MCP_BRAND_WEBHOOK_KEY, BV_RECON_KEY, BV_TLS_PROBE_KEY,
   BV_BROWSER_RENDERER_KEY, KV_ENVELOPE_KEY, MCP_ACCESS_LOG_IP_ENCRYPTION_KEY,
   BV_DOH_ENDPOINT, BV_DOH_TOKEN, CF_ANALYTICS_TOKEN, ALERT_WEBHOOK_URL.
   Values in the secret manager; secrets survive deploys (only re-`put` when
   rotating). `BV_DOH_ENDPOINT`/`BV_DOH_TOKEN` are optional — see §9.
   `BV_MCP_DMARC_ENRICHMENT_KEY` is optional. Provision the same independent
   256-bit value on bv-mcp and `bv-dmarc-worker` for the single-call SPF fallback.
   `BV_MCP_ASSESS_KEY` is optional. It opens twelve single-domain checks on
   `/internal/tools/call` and nothing else. Unset, or shorter than 32 bytes, it opens nothing.
   Generate a new value. If it equals any other secret, the whole Worker answers 503 and its
   scheduled and queued work stops.
   `ALERT_WEBHOOK_URL` (#1073, §8) is required —
   `scripts/inject-private-config.cjs` fails the deploy closed unless
   `wrangler secret list` shows it provisioned.

Deploy:

    npm run deploy:prod

When a preflight cannot pass and the fix is urgent, the sanctioned paths are `npx wrangler rollback` (§2) to restore the last-good version, or a direct Worker deploy (`npm -w packages/bv-dns-security-mcp run deploy`) that skips the gate chain, including the dns-checks dist build and the injector's required-secrets (`ALERT_WEBHOOK_URL`) and production-vars gates; neither has an env override, and the second needs an operator who accepts the unchecked risk.

Verify (MANDATORY after every deploy):

    curl -s https://<worker-host>/mcp -X POST -H 'content-type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"deploy-check","version":"0"}}}' \
      | grep -o '"version":"[^"]*"'

The reported serverInfo version must match `package.json`.

### 1a. Deploying the sidecar Workers (bv-whois, bv-infra-probe, bv-ct-index)

`deploy:prod` deploys the MCP Worker ONLY. The three sidecar Workers ship via
their own commands, each running from the repo root:

    npm run deploy:whois
    npm run deploy:infra-probe
    npm run deploy:ct-index

All three run `check:deploy-freshness` (checkout not behind
`origin/main`) and `check:release-integrity:sidecar` (clean working tree only;
unlike `deploy:prod`'s `check:release-integrity`, no exact-tag requirement)
before their own deploy call
(`deploy:whois` runs `cf deploy` from `packages/bv-whois/` using its
`cloudflare.config.ts`; `deploy:infra-probe` runs `cf deploy`
from `packages/bv-infra-probe/`, a config-only package whose
`cloudflare.config.ts` points at the unmoved `src/workers/infra-probe.ts`).
The root `wrangler.infra-probe.jsonc` is retired (SQ-240): to roll the probe back use
`npx wrangler rollback --name bv-infra-probe` (no config file needed), and the
`check:sidecar-freshness` drift gate reads its live deployment with
`wrangler deployments list --json --name bv-infra-probe` (Wrangler cannot load a cf
`cloudflare.config.ts`). `packages/bv-whois/wrangler.jsonc` is retained as the
vitest config only (an audit asserts parity with the cf config); roll bv-whois back
with `npx wrangler rollback --name bv-whois`, and the drift gate reads it via an
explicit `--name bv-whois`. cf finds wrangler only at
`packages/bv-whois/node_modules/wrangler`, so that package pins a wrangler the root
does not hold. None of the three sidecar deploys runs `check:sidecar-freshness`: that gate exists to block the
MCP Worker deploy on the sidecars being current, so wiring it into a sidecar's
own deploy would block the exact command that fixes staleness.

A third sidecar, `bv-ct-index` (the owned Certificate Transparency names index behind `BV_CERTSTREAM`), ships with
`npm run deploy:ct-index`. It has its own provisioning, benchmark and cut-over steps, and a kill switch: see
[`bv-ct-index-runbook.md`](./bv-ct-index-runbook.md).

The gates use their existing one-shot overrides, same as `deploy:prod`:
`BV_ALLOW_STALE_DEPLOY=1` bypasses the freshness check, and
`BV_ALLOW_UNPINNED_DEPLOY=1` bypasses the release-tag check. Both warn loudly
on use — treat either as a signal to fix the checkout, not a habit.

## 2. Rolling back a bad deploy

Workers keeps prior versions. Fastest path:

    npx wrangler deployments list          # find the last-good version id
    npx wrangler rollback <version-id> --name bv-dns-security-mcp -y   # non-interactive

Caveats:

- Rollback restores CODE + bound config as of that version; it does NOT revert
  KV/D1 data or secrets. If the bad deploy ran a D1 migration, see §3.
- If the bad deploy came from a bad overlay (not bad code), fix
  `.dev/wrangler.deploy.jsonc` and redeploy forward instead.
- Rollback does NOT revert Durable Object storage or Durable Object migrations
  either. Whatever state the bad version wrote into a Durable Object stays
  there, and a migration it applied is not undone. Rehearse the first rollback
  across a migrations boundary (a version that added or changed a Durable
  Object class) outside an incident, never for the first time during one; the
  rehearsal steps are in the `bv-mcp-operations` skill (`.claude/skills/bv-mcp-operations/SKILL.md`).
- After rollback, confirm the Durable Object-backed features are answering
  before calling the rollback done: quota and rate-limit coordination (the
  `QUOTA_COORDINATOR` binding) and the registry instance that lives in the same
  coordinator class (see §8a). Do this with a real call, not by trusting that
  the deploy succeeded.
- After rollback, re-run the §1 verification and re-deploy forward from a fixed
  commit as soon as possible — rollback is a stopgap, not a state.

Lower-risk path: prefer the staged deploy to a straight `deploy:prod`.
`npm run deploy:prod:staged` uploads the new version without sending it traffic,
and `npm run deploy:prod:promote -- <version-id>` (see
`scripts/deploy-prod-promote.mjs`) moves traffic to it afterwards, so a bad
version can be caught before it serves requests and no rollback is needed.

## 3. D1 backup & restore (INTELLIGENCE_DB, BRAND_AUDIT_DB)

`INTELLIGENCE_DB` is the access-log store (`mcp_access_log`, `mcp_access_log_audit`).
Its database is `mcp-access-log-v1` once the §3a cut-over is done; until then it
is still the decommissioned `bv-intelligence`.

Posture: **D1 Time Travel is the primary recovery mechanism** (30-day
point-in-time window on the paid plan, zero standing cost), with monthly manual
exports as a belt-and-braces archive.

Point-in-time restore (DESTRUCTIVE — restores the whole DB to the bookmark):

    npx wrangler d1 time-travel info <db-name> --timestamp <unix-or-iso>
    npx wrangler d1 time-travel restore <db-name> --bookmark <bookmark-id>

Monthly export (store in the operator vault, not the repo):

    npx wrangler d1 export <db-name> --remote --output <db-name>-$(date +%Y%m%d).sql

Restore rehearsal (do quarterly; ~15 min):

1. `npx wrangler d1 create restore-drill-tmp`
2. `npx wrangler d1 execute restore-drill-tmp --remote --file <latest-export>.sql`
3. Row-count sanity: `npx wrangler d1 execute restore-drill-tmp --remote --command "SELECT count(*) FROM mcp_access_log"`
4. `npx wrangler d1 delete restore-drill-tmp`
5. Log the drill date + outcome in the operator vault.

Note: the access-log retention cron hard-DELETEs rows past
`ANALYTICS_RETENTION_DAYS`; enable `ANALYTICS_ARCHIVE_ENABLED=true` +
`MCP_ACCESS_LOG_ARCHIVE` R2 binding if pre-deletion archiving is wanted.

The two databases above are the only stores this runbook covers. The tenant D1
databases have their own drill in [tenant-ops-runbook.md](./tenant-ops-runbook.md).
No backup or restore procedure is documented anywhere for the Workers KV
namespaces (rate-limit counters, scan cache, sessions and OAuth state, async
batch jobs), for Durable Object storage (the quota coordinator, including its
registry instance, and the profile accumulator), or for the R2 buckets (report
storage and the optional access-log archive). Treat those as having no recovery
path until one is written.

### 3a. Moving the access log to mcp-access-log-v1 (SQ-187 cut-over)

`bv-intelligence` is bv-web-prod's decommissioned database (bv-web-prod #663,
#3749), and bv-mcp is its only live writer. The access log moves to a bv-mcp-owned
D1, `mcp-access-log-v1`, by copy-then-switch with every row id preserved. The
binding name stays `INTELLIGENCE_DB`; no code changes. Every step is
operator-run from the repo root.

Why not something simpler:

- `wrangler d1 export` blocks every other request to the source while it runs,
  which would stall live inserts and bv-web-prod's ETL.
- The R2 archive path is dark, and it drops the PII columns.
- A dual-write window needs code on every write path, plus two deploys.

The tool is `scripts/access-log/copy-from-intelligence.mjs`. It is read-only on
both databases: it sends only single `SELECT`s, writes `.sql` files, and prints
the command that applies them. It addresses databases by name through the
account API, with no `--config`. Set `CLOUDFLARE_ACCOUNT_ID` if your wrangler
login sees more than one account.

⚠️ The generated files hold access-log PII (`ip_hash`, `ip_masked`, user agents).
Write them outside the repo (for example `~/access-log-cutover/`, one fresh
directory per step) and delete them when the cut-over is done.

1. **Bookmark the source.** Rollback insurance only, since a restore rewinds the
   whole database. Record the result in the operator vault:
   `npx wrangler d1 time-travel info bv-intelligence`
2. **Create the target and apply the baseline** (`docs/provisioning/analytics-capture.md` §1):

       npx wrangler d1 create mcp-access-log-v1 --location oc
       npx wrangler d1 execute mcp-access-log-v1 --remote --file scripts/access-log/sql/0001_baseline.sql
       npx wrangler d1 execute mcp-access-log-v1 --remote --file scripts/access-log/sql/0002_drop_unused_indexes.sql

   The second file drops three unused indexes before any rows land, so the bulk
   copy does not pay to maintain them.

3. **Bulk copy.** Run:

       node scripts/access-log/copy-from-intelligence.mjs --bulk --out ~/access-log-cutover/bulk

   It pages the source by id (5,000 rows per read) and writes one file per page.
   Each file holds INSERTs of at most 200 rows, with the original `id` and
   `created_at`. It prints a JSON summary. Record `maxId` (called **H** below)
   and `startedAt`. Run the printed `apply` loop. It uses `--file` imports, which
   block the target while they run; that is safe because nothing reads the
   target yet.

4. **Raise the target's id floor.** Run the summary's `next.idFloor` command. It
   inserts and deletes a sentinel row at H + 100000, so the Worker's own rows
   land above every id the delta will copy. Confirm with `next.checkFloor`:
   `seq` must be H + 100000.
5. **Reconcile the bulk copy.**
   `node scripts/access-log/copy-from-intelligence.mjs --verify --to-id <H> --since <unix-seconds>`
   compares COUNT, SUM(id), MIN/MAX(created_at), per-day counts and the id sets
   of both sides. It exits 1 unless everything matches. Pass `--since` a
   timestamp a day or more inside the retention window, because the source's
   retention cron is still deleting its oldest rows.
6. **Repoint and deploy.** In `.dev/wrangler.deploy.jsonc`, set the
   `INTELLIGENCE_DB` entry's `database_name` **and** `database_id` to the new
   database. A stale `database_name` next to the new id makes name-based wrangler
   commands resolve `bv-intelligence` to the new database. Then run
   `npm run deploy:prod`. The access-log schema preflight must print
   `passed for mcp-access-log-v1`. Update the `bv-mcp/deploy-overlay` copy in
   the secret manager.
7. **Settle, then copy the delta.** Wait until two reads of the source's
   `MAX(id)`, taken 15 minutes apart, are equal. That shows the old version and
   its `waitUntil` tails have drained. Read it with:
   `npx wrangler d1 execute bv-intelligence --remote --command "SELECT MAX(id) FROM mcp_access_log"`.
   Then run
   `node scripts/access-log/copy-from-intelligence.mjs --delta --from-id <H> --out ~/access-log-cutover/delta`
   and its printed `apply` loop. The loop applies one statement per file with
   `--command`, because the target is live now and a `--file` import would
   block it and drop live inserts. Delta rows are missing from `/usage` and the
   client-IP audit only for this window.
8. **Final reconciliation.**
   `node scripts/access-log/copy-from-intelligence.mjs --verify --since <unix-seconds>`
   The upper id bound defaults to the source's `MAX(id)`, which leaves out the
   target's own rows above the floor. Every source id must be on the target. The
   only allowed differences come from erasures run since step 3 (audit rows with
   `action = 'analytics.subject.erase'`). Rows an erasure removed from the source
   show as `extraOnTarget`, and rows one removed from the target show as
   `missingOnTarget`. Step 9 replays those erasures. Any other difference means
   the copy failed. Also compare `GET /internal/analytics/usage?days=90` totals from before
   step 6 with totals now. They must match, allowing for calls made in between.
9. **Replay erasures.** Run
   `node scripts/access-log/copy-from-intelligence.mjs --replay-erasures --since <startedAt from step 3> --out ~/access-log-cutover/erasures`
   and its printed `apply` loop; there is nothing to apply when `erasures` is 0.
   The script reads every `analytics.subject.erase` audit row on either database
   and emits one `DELETE` per erasure. Each `DELETE` is bounded to rows created at
   or before that erasure, so a copied row erased on the source cannot come
   back. Re-running `--verify` afterwards should show only the replayed
   erasures' rows as differences.
10. **Freeze, then drop.** Leave the two tables on `bv-intelligence` untouched
    for 14 days as the rollback, which is inside the 30-day Time Travel window.
    Then drop `mcp_access_log` and `mcp_access_log_audit` there, and note the
    drop on bv-web-prod #3749.

Rollback, before step 10: point `INTELLIGENCE_DB` back at `bv-intelligence` (both
fields) and run `npm run deploy:prod`. Then copy the target's own rows back with
the same tool, roles swapped:
`--delta --from-id <H + 100000> --source mcp-access-log-v1 --target bv-intelligence`.

## 4. Spend monitoring (operator console — one-time setup)

- [ ] Cloudflare dashboard → Notifications → create **Usage Based Billing**
      alerts for: Workers requests, Workers subrequests, D1 rows read/written,
      R2 storage + Class A ops, Queues operations, Browser Rendering usage.
      Route to the ops email + the alert webhook.
- [ ] Set a monthly account **billing threshold** notification.
- [ ] Record thresholds chosen + date configured in the operator vault.

In-app levers if spend spikes: `GLOBAL_DAILY_TOOL_LIMIT` env var (wired — `parseGlobalDailyLimit()` in `src/lib/config.ts` clamps it to [10000, 5000000] and `src/mcp/execute.ts` honours it at every `tools/call`; overriding it needs a redeploy since it is a `vars` entry, not a secret), per-tool `FREE_TOOL_DAILY_LIMITS` (a code constant — code change + deploy), `SCAN_TIMEOUT_MS` (env var, clamped [5000, 30000]). Queue-heavy features degrade to `unprovisioned` if their
bindings are removed from the overlay — the blunt but immediate kill switch.

`WEB_POSTURE_ENABLED` (env var, default on; only the literal `"false"` turns it off) controls
`scan_domain`'s non-scoring web posture section (US-16): web content, CSP quality, HSTS preload,
HTTP redirects, security.txt and certificate posture. The section never changes a score or grade,
but on a scan that misses the cache it makes its own outbound requests: one homepage GET per host,
the redirect walks, hstspreload.org, `/.well-known/security.txt` and one `BV_CERTSTREAM` `/cert-meta`
read. Only the `scan_domain` tool runs it. `batch_scan`, `compare_domains`, `compare_baseline`, the
other tools that scan internally, and the badge route make none of these requests. At most 2 of
them are open at once, and they start after the scored checks. The score never waits more than
750 ms for the section: a check still running then is shown as not assessed and finishes in the
background. Setting it to `"false"` stops those requests and drops the section, even from cached
results. It is a `vars` entry, so changing it needs a redeploy.

## 5. Queue dead-lettering (decision record + optional setup)

- `MCP_ANALYTICS_QUEUE`: **deliberately no DLQ** — messages carry raw IP
  pre-encryption; a DLQ would persist raw PII outside the encrypt path. Failed
  messages drop (fail-open). Do not add a DLQ here.
- `BRAND_AUDIT_QUEUE` / `BRAND_AUDIT_PDF_QUEUE`: currently `max_retries: 3` then
  drop. The stuck-job reaper only looks at targets that a consumer started: one
  that is still `running` after 10 minutes is marked failed, or goes back to its
  first result, with its PDF queued, when only its second pass died. A message
  dropped before a consumer started it leaves its target `queued`, and nothing
  changes that: the audit stays `queued` or `running`, and the `warnings`
  field of `brand_audit_status` says so after 5 minutes. To add DLQs:

      npx wrangler queues create brand-audit-dlq
      # then in .dev/wrangler.deploy.jsonc, on each consumer:
      #   "dead_letter_queue": "brand-audit-dlq"

  and add DLQ depth to the §4 notification set. Until then, this is a recorded,
  accepted tradeoff: a dropped brand-audit job surfaces as an audit that stays
  queued, and the customer has to start a new one.

## 6. R2 report retention (operator console — one-time setup)

Brand-report PDFs currently never expire. Set a bucket lifecycle rule (align
with the customer-facing retention promise; 180 days suggested):

    npx wrangler r2 bucket lifecycle add <brand-reports-bucket> --expire-days 180

Verify: `npx wrangler r2 bucket lifecycle list <brand-reports-bucket>`.

## 7. Alerting dead-man switch (operator console — one-time setup)

The 15-min cron self-alerts through the webhook when its AE queries fail, but
nothing external notices if the cron itself stops or the webhook config is
unset. Set up an external heartbeat:

- [ ] Cloudflare dashboard → the worker → Settings → Triggers: confirm the cron
      trigger exists after every deploy (the overlay must carry it).
- [ ] Configure a Cloudflare **Health Check** (or healthchecks.io ping) against
      `GET /health` with alerting to the ops email.

### 7a. Scan-path canary (every 15 minutes)

`/health` is static and the traffic-driven alert lanes abstain below their
sample floor, so a scan path that is broken end to end at low traffic would not
page. The 15-min cron therefore runs ONE full `scan_domain` against a fixed
control domain (cache bypassed, hard 12 s budget) and logs the outcome as
`result: "scan_canary"` on every tick, healthy or not.

- **Healthy** = the scan returned, the apex resolved, the result is graded and
  its completed-check ratio meets the engine's evidence-sufficiency threshold.
  It never asserts a score or grade, so the control's posture changing does not
  page.
- **Paging**: the SECOND consecutive unhealthy run sends one critical alert
  (`threshold: scan_canary`); repeats are suppressed by the shared
  repeat-alert helper (a flapping failure reason does not re-page), and the
  first healthy run afterwards sends an "Alert recovered: scan_canary" notice.
  The consecutive-failure count lives in the `RATE_LIMIT` KV
  (`scan-canary:consecutive-failures`); without that KV it logs but cannot page.
- It runs on the fully-configured alerting path (alert webhook + Analytics
  Engine credentials), like the other lanes; an unconfigured self-host makes no
  outbound scan.

| Variable | Default | Effect |
|---|---|---|
| `SCAN_CANARY_DOMAIN` | `blackveilsecurity.com` | Control domain. The canary scans it every 15 minutes, including HTTP fetches to its hosts, so use only a domain the operator owns or has permission to scan on that cadence. The health check asserts that a graded scan with enough evidence came back, never a particular score. An invalid value falls back to the default. |
| `SCAN_CANARY_ENABLED` | on | Kill switch: the literal string `false` skips the scan entirely. Any other value (or unset) leaves it on. |

## 8. Secret rotation quick reference

| Secret                             | Rotate with                                                                                          | Coordinate                                                                                                                                                                                                                    |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `BV_WEB_INTERNAL_KEY`              | `npx wrangler secret put BV_WEB_INTERNAL_KEY`                                                        | Set the SAME value in bv-web-prod first (it is the caller); brief 401 window is expected                                                                                                                                      |
| `BV_MCP_OAUTH_MINT_KEY`            | `npx wrangler secret put BV_MCP_OAUTH_MINT_KEY`                                                      | Same strong value on bv-mcp + bv-web-prod only; grants/trial issuance; never provision to ops                                                                                                                                 |
| `BV_MCP_OAUTH_REVOKE_KEY`          | `npx wrangler secret put BV_MCP_OAUTH_REVOKE_KEY`                                                    | Same distinct strong value on bv-mcp + bv2-ops only; revocation cannot mint                                                                                                                                                   |
| `BV_MCP_EMA_ADMIN_KEY`             | `npx wrangler secret put BV_MCP_EMA_ADMIN_KEY`                                                       | Operator-only, never on bv-web-prod; strong distinct 32+ byte value for the `/internal/oauth/ema-tenants*` routes (seed, list, approve, reject). Unset = those routes answer 503                                            |
| `BV_MCP_TENANT_KEY`                | `npx wrangler secret put BV_MCP_TENANT_KEY`                                                          | Strong distinct 32+ byte key set only on the all-tenant orchestrator; prefer a fail-closed `TENANT_KEY_SCOPE` mapping. Without one, the key is intentionally global and every call must assert a narrowed `X-Tenant-Scope`    |
| `BV_MCP_TOOL_DELEGATION_KEY`       | `npx wrangler secret put BV_MCP_TOOL_DELEGATION_KEY`                                                 | Same distinct strong value on bv-mcp + bv-web-prod only; Brand Watch register/list/delete with tenant context                                                                                                                 |
| `BV_MCP_WATCH_CLEANUP_KEY`         | `npx wrangler secret put BV_MCP_WATCH_CLEANUP_KEY`                                                   | Separate value on bv-mcp + bv2-ops only; Brand Watch list/delete cleanup, never registration                                                                                                                                  |
| `BV_MCP_M365_KEY`                  | `npx wrangler secret put BV_MCP_M365_KEY`                                                            | Set the same dedicated value only on bv-mcp and bv-web-prod; never reuse the fleet-wide `BV_WEB_INTERNAL_KEY`                                                                                                                 |
| `BV_MCP_BRAND_WEBHOOK_KEY`         | `npx wrangler secret put BV_MCP_BRAND_WEBHOOK_KEY`                                                   | Same distinct strong value on bv-mcp + bv-web-prod only; carried only over `BV_WEB` to the exact first-party Brand Drift receiver                                                                                             |
| `BV_API_KEY`                       | `npx wrangler secret put BV_API_KEY`                                                                 | Update Claude Desktop MCPB extension/connector configs                                                                                                                                                                        |
| `OAUTH_SIGNING_SECRET`             | `npx wrangler secret put OAUTH_SIGNING_SECRET`                                                       | Rotating it directly invalidates ALL outstanding OAuth JWTs — customers re-consent. Use the zero-downtime procedure below (`OAUTH_SIGNING_SECRET_PREVIOUS`) instead                                                          |
| `WATCH_WEBHOOK_SIGNING_SECRET`     | `npx wrangler secret put WATCH_WEBHOOK_SIGNING_SECRET`                                               | Optional; unset means watch webhooks to caller-supplied URLs go unsigned. Needs 32+ bytes, distinct from every other secret. Rotating changes every per-watch secret: owners re-register their watches to get new ones       |
| `MCP_ACCESS_LOG_IP_ENCRYPTION_KEY` | `npx wrangler secret put ...` + bump `MCP_ACCESS_LOG_IP_KEY_VERSION`                                 | Old ciphertexts need the old key retained in the vault for forensics                                                                                                                                                          |
| `BV_DOH_TOKEN`                     | `npx wrangler secret put BV_DOH_TOKEN`                                                               | Rotate `BLACKVEIL_DOH_TOKEN` on the bv-dns host to the SAME value. A mismatch is non-fatal — see §9                                                                                                                           |
| `ALERT_WEBHOOK_URL`                | `printf %s "<url>" \| npx wrangler secret put ALERT_WEBHOOK_URL --config .dev/wrangler.deploy.jsonc` | Static fallback only — `resolveAlertWebhookUrl` tries the dynamic bv-web-prod lookup first (§ "Two exceptions" in the bv-mcp-operations skill). Pipe the value; never pass it as an argv, which would leak into shell history |

Trial-key revocation requires `QUOTA_COORDINATOR`: the revoke route writes an
authoritative deny marker before deleting the eventually consistent KV record.
If strong state is unavailable it returns 503 and leaves the KV record intact;
do not treat that response as a completed revocation.

### Rotating `OAUTH_SIGNING_SECRET` without signing customers out

`OAUTH_SIGNING_SECRET_PREVIOUS` is an optional secret that holds the retired
signing secret during a rotation. The Worker signs only with
`OAUTH_SIGNING_SECRET`; a token that does not verify under the current secret is
retried against the previous one, and every other check (algorithm, expiry,
issuer, audience, token version, revocation) still applies. It is never
required for deploy. Unset, empty or whitespace-only means rotation is off and
behaviour is unchanged. A previous value shorter than 32 bytes, or equal to the
current secret, is ignored and logged once per isolate as
`oauth_previous_signing_secret_ignored` (the value is never logged), so a
half-finished rotation cannot weaken verification or take the Worker down.

1. `npx wrangler secret put OAUTH_SIGNING_SECRET_PREVIOUS` with the CURRENT
   signing secret value (pipe it on stdin; never pass it as an argument).
2. `openssl rand -hex 32 | npx wrangler secret put OAUTH_SIGNING_SECRET` with the
   NEW value.
3. Deploy. New tokens are now signed with the new secret; tokens minted under the
   old one keep verifying.
4. Wait at least the longest token lifetime the server issues:
   `OAUTH_JWT_TTL_SECONDS` in `src/lib/config.ts` is 3600 seconds (one hour; an
   entitlement-bounded token is shorter), plus the 30 second
   `OAUTH_JWT_CLOCK_SKEW_SECONDS`. Allow a few minutes of margin past one hour.
5. `npx wrangler secret delete OAUTH_SIGNING_SECRET_PREVIOUS` and deploy again.

**Do not use this procedure when the current secret may be compromised.**
Setting `OAUTH_SIGNING_SECRET_PREVIOUS` to a leaked value keeps tokens forged
with it valid for the whole window. In that case rotate `OAUTH_SIGNING_SECRET`
directly, leave the previous secret unset, and accept that customers
re-consent.

Only the OAuth bearer path and the Brand Audit legacy owner proof read the
previous secret. The access-context principal pseudonym, the OAuth token
minting path and every other use of `OAUTH_SIGNING_SECRET` keep using the
current secret only.

### Temporary roaming owner access

`BV_ROAMING_OWNER_KEY` is a separate, optional owner credential for a trusted
operator connecting over a changing network, including 3G. Only this dedicated
credential bypasses `OWNER_ALLOW_IPS`; keep the existing allowlist and existing
owner credentials in place. This grants full owner access, so never issue it to
customers or share it as an alternative customer authentication method.

1. After deploying support, use `scripts/roaming-owner-key.mjs create` with an
   absolute, gitignored `--output` path. The script generates 256 random bits,
   defaults to seven days (`--days` accepts 1 through 30), checks the production
   secret inventory, and refuses to overwrite an existing roaming credential.
   `--dry-run` prints only the plan, never a key. Keep the generated mode-0600
   record in the operator's private storage; never put its key in an argument,
   tracked file, log, or chat.
2. The script provisions `BV_ROAMING_OWNER_KEY` and the required expiry metadata
   `BV_ROAMING_OWNER_EXPIRES_AT` together through `wrangler secret bulk` stdin.
   The expiry is canonical UTC (`YYYY-MM-DDTHH:mm:ss.sssZ`); missing, malformed,
   or expired values fail closed. An ambiguous remote failure retains a private
   recovery record and is never automatically retried. Neither binding is a
   required deployment secret, allowing intentional removal.
3. Install the new credential only in the trusted operator connector and verify
   owner access from the roaming network. If owner verification fails, repair
   the configuration; never fall back to customer, free, or anonymous access.
4. Revoke independently by deleting `BV_ROAMING_OWNER_KEY` with `wrangler secret
   delete BV_ROAMING_OWNER_KEY --config .dev/wrangler.deploy.jsonc`. Verify that
   the old credential is rejected after propagation. Before renewal, also delete
   `BV_ROAMING_OWNER_EXPIRES_AT` with the same command and that secret name: the
   provisioning script refuses replacement while either roaming secret exists.
   Re-run provisioning to generate a fresh distinct key and bounded expiry, then
   verify owner access again.

The roaming secret deliberately stays out of the deployment required-secret
list so removal remains a supported revocation mechanism. An absent secret
disables roaming owner access. Do not copy it to customer or cross-worker
integrations, and do not broaden `OWNER_ALLOW_IPS` to enable roaming.

### Migrating ALERT_WEBHOOK_URL from a var to a secret (#1073)

`ALERT_WEBHOOK_URL` was a plaintext `vars` entry until #1073: `wrangler types
--config wrangler.production.jsonc` (run by `check:bindings:prod`, immediately
after `scripts/inject-private-config.cjs`) renders every plaintext var inline,
so the webhook URL — its path token alone is sufficient to post to the ops
alert endpoint — printed in full on every prod deploy. It is now a Worker
secret. `scripts/inject-private-config.cjs`'s `assessAlertWebhookSecretGate`
fails the deploy closed unless `wrangler secret list` shows it provisioned,
and ALSO fails closed (a different message) if the name is still present in
`vars` — a binding name cannot be both: `wrangler secret put` fails with
`[code: 10053]` while it is.

As defence in depth, `check:bindings`/`check:bindings:prod` now run through
`scripts/check-bindings.mjs`, which captures `wrangler types`' stdout instead
of printing it and shows only a `bindings check: OK (N vars, M bindings)`
summary — the full generated `worker-configuration.d.ts` (still written to
disk, gitignored and pre-commit-blocked) is the only place literal values
appear.

Use the two-step procedure below. An earlier revision of this section also gave a one-command path,
`npm run deploy:prod -- --secrets-file <file>`, which relied on the flag reaching a trailing
`npx wrangler deploy`. That no longer holds: `deploy:prod` now ends with
`npm -w packages/bv-dns-security-mcp run deploy` (`cf deploy --mode production`), so an appended flag
reaches the inner `npm run` without a `--` and is not forwarded to the deploy. Do not use it.

1. Remove `ALERT_WEBHOOK_URL` from `.dev/wrangler.deploy.jsonc`'s `vars`.
2. Deploy once with the one-shot override, since the secret is not yet
   provisioned. Set it inline on this one command only — never `export`ed
   from a shell profile, since a persisted override silently disables the
   alerting guarantee on every deploy from then on:

       BV_ALLOW_MISSING_ALERT_SECRET=1 npm run deploy:prod

   This logs a loud warning that alerting fallback is UNVERIFIED for this one
   deploy. It does not touch `resolveAlertWebhookUrl`'s dynamic bv-web-prod
   lookup, which is tried first regardless and is unaffected either way.

3. Provision the secret, piped on stdin (never as an argv):

       printf %s "https://your-alert-webhook" | npx wrangler secret put ALERT_WEBHOOK_URL --config .dev/wrangler.deploy.jsonc

4. The next `npm run deploy:prod` (no override) runs the gate normally and
   confirms the secret is live — this is what proves the migration is
   complete, not the overridden deploy in step 2.

### 8a. Seeding an Enterprise Managed Auth tenant

An Enterprise Managed Auth (EMA) tenant is the explicit allowlist entry that
makes one customer IdP issuer trusted. The grant refuses a token request from an
unregistered issuer before it looks at the signature, so a well-signed assertion
from the wrong IdP buys nothing. Tenants are seeded
over the service binding (no `cf-connecting-ip`), through `/internal/oauth/ema-tenants`,
which is gated by the operator-only `BV_MCP_EMA_ADMIN_KEY` bearer.

> **Prerequisite: provision `BV_MCP_EMA_ADMIN_KEY` BEFORE deploying the release that adds it.**
> Every `/internal/oauth/ema-tenants*` route answers `503 internal_auth_not_configured` until it is
> set. It must be a distinct value of at least 32 bytes and must never be given to bv-web-prod:
> bv-web holds `BV_MCP_OAUTH_MINT_KEY` and reaches EMA only through the customer self-serve route
> (`/internal/oauth/ema-self-serve/<tenant_id>`), which cannot approve anything.

> **Storage: the EMA registry.** Tenant records, the approved-issuer index and each tenant's
> floor (the highest token epoch and revision the id ever had) live in ONE dedicated
> QuotaCoordinator Durable Object instance named `ema-registry` (not a shared security shard),
> under `ema:` keys, outside the `quota:` prefix the cleanup alarm sweeps, so nothing expires
> them. Every read and write is one Durable Object call that runs inside a storage transaction: a
> write is decided on the record as it is now, never on a snapshot the Worker read earlier. The
> coordinator's full reset (`resetQuotaCoordinatorState`) deletes every tenant; it is a test helper
> only, and an audit test fails if any production module calls it.
>
> **Plaintext at rest.** Records are no longer sealed with `KV_ENVELOPE_KEY`. The platform encrypts
> Durable Object storage at rest and only this Worker's binding can call the registry, but account
> members whose Cloudflare role lets them browse Durable Object storage in the dashboard (Data
> Studio) can read the records: tenant ids and names, issuers, `jwks_uri`, client ids, tiers and
> entitlement dates. None of these is key material or a token. Keep that access to operators.
>
> **Throughput.** That one instance serves every EMA mint and every EMA bearer request (one call
> each). A single Durable Object handles roughly 1,000 requests a second; that is accepted for
> current volume, so watch its latency and errors if EMA traffic grows. The mint's per-(IP, issuer)
> limit (120 a minute) and per-IP ceiling (600 a minute) run before any registry call. Nothing
> caches a registry answer; if a cache is ever added, it may only hold a dead verdict, never a live one.
>
> **The one-time import of older records.** A tenant written by an older release sits in
> `SESSION_STORE` (`oauth:ema-tenant:<id>`, sealed with `KV_ENVELOPE_KEY`). Until the registry has
> imported them it serves nothing: the first EMA call of any kind after the deploy reads EVERY
> legacy tenant and imports them all in one transaction, then sets the `ema:migrated` marker. Each
> keeps its token epoch, so its live tokens keep working; where two approved records list one
> issuer, the one the old KV issuer index named keeps it. After the marker KV is never read again.
> No operator step is needed. If any legacy record cannot be read (a sealed record while
> `KV_ENVELOPE_KEY` is unset or wrong, a record that does not parse, more than 500 records),
> nothing is imported and EVERY EMA call answers 503 until it is fixed: restore the key that sealed
> them, or delete the broken `oauth:ema-tenant:<id>` key, and the next call imports. `KV_ENVELOPE_KEY`
> now only matters for that import. While `ENABLE_OAUTH` is `true` and the key is unset (or does not
> parse), the write routes still answer `409 envelope_key_required`.
>
> **Rollback and the deploy freeze.** The import never deletes or writes KV: the legacy copies stay
> for one release so a rollback to the previous Worker finds them. Changes made after the deploy
> live only in the registry and are lost by a rollback: a tenant deleted, rejected or disabled after the deploy comes back ACTIVE from its retained KV copy, so re-apply those revocations by hand after any rollback. KV reads can lag about 60s, so an edit made just before the import may be missed. Make no operator EMA edits while this
> release deploys (old isolates may still write KV), nor while a rollback is still possible. Delete
> the legacy `oauth:ema-tenant:*` and `oauth:ema-issuer:*` keys in the release after.

    PUT /internal/oauth/ema-tenants
    Authorization: Bearer <BV_MCP_EMA_ADMIN_KEY>
    Content-Type: application/json

    {
      "tenant_id": "example-tenant",
      "name": "Example Tenant",
      "issuer": "https://idp.example.com/oauth2/default",
      "allowed_client_ids": ["https://claude.ai/oauth/mcp-oauth-client-metadata"],
      "tier": "enterprise",
      "enabled": true,
      "entitlement_expires_at": 1798761600
    }

- `jwks_uri` is optional. When omitted it is resolved from
  `{issuer}/.well-known/openid-configuration`, whose own `issuer` must equal the
  configured one; otherwise the call fails `400 issuer_discovery_failed`. Either way
  (supplied or discovered) it must be a public `https` URL: userinfo, `localhost`,
  IP literals and internal hostnames are rejected (`400`) and nothing is stored.
- `issuer` is stored normalized (https, lowercase host, all trailing slashes stripped,
  so `https://IDP.example.com/x//` and `https://idp.example.com/x/` are the same issuer).
  One issuer belongs to one APPROVED tenant: approving or seeding a second tenant for it gets
  `409 issuer_conflict`. An index entry whose owner is missing, unapproved or unreadable is free.
- `allowed_client_ids` defaults to the Claude web CIMD client; `tier` is `developer`
  or `enterprise` (never `owner`); `entitlement_expires_at` is epoch seconds.
- Re-PUT the same `tenant_id` to update (`created_at` is preserved). A PUT replaces
  the whole record and does not merge: to suspend a tenant, PUT the full record with
  `"enabled": false` **and the stored `jwks_uri` resent**. Discovery is not re-run
  for a suspend, so omitting `jwks_uri` makes the PUT depend on the IdP's discovery
  endpoint being reachable right now, and a failure leaves the tenant enabled. When
  in doubt, or when the IdP is down, `DELETE` is the kill switch (it needs no discovery).
- Suspending (an `enabled` true→false PUT) or deleting a tenant also invalidates every
  access token already issued for it, at once: each `/mcp` request with an EMA bearer reads the
  tenant record from the registry, and a token whose tenant is missing, disabled, unapproved, past
  `entitlement_expires_at`, on another `tier`, or on an older token epoch gets the normal 401
  challenge. Claude recovers by exchanging a fresh assertion.
- The token epoch is the record's `token_epoch` (server-managed, never accepted in a PUT body). It
  only moves forward. Every revoking write (create, disable, an issuer or `jwks_uri` change, any
  `tier` change, removing an `allowed_client_ids` entry, leaving approval, an earlier
  `entitlement_expires_at`) moves it inside the same
  transaction that changes the record; a mint validates the assertion against one record and stamps
  that record's epoch as `tep`. A token minted against the record before a revoke therefore carries
  the old epoch and dies, and re-enabling, re-approving or a tier round trip never revives it. A
  DELETE moves the id's floor one past its last epoch, so a re-created tenant starts above every
  token the id ever minted. If the
  registry cannot answer, a mint or a bearer request answers 503 (retryable, never a 401) and a
  write answers `503 ema_store_unavailable` and changes nothing.
- `GET /internal/oauth/ema-tenants` lists one page (at most 100, in `tenant_id` order; a
  `next_cursor` in the answer is the `?cursor=` of the next page), `GET
/internal/oauth/ema-tenants/<tenant_id>` reads one, `DELETE /internal/oauth/ema-tenants/<tenant_id>`
  removes it (204). DELETE also releases the issuer even when the record can no longer be read.
- Self-serve compare-and-set. `GET /internal/oauth/ema-self-serve/<tenant_id>` answers the record's
  `rev` and an `ETag` header (for example `"7"`). A conditional `PUT` sends that header value back as
  `If-Match: "7"`. Only a single strong revision ETag is supported; weak tags, lists, wildcards and
  malformed values answer 400. Alternatively, the body may carry `expected_rev` (a non-negative integer,
  never stored); if both are supplied they must agree, otherwise the PUT answers 400.
  The registry compares the revision inside its transaction: a mismatch, or an absent record, answers
  `409 ema_record_changed` and writes nothing. Successful PUTs also return the new `ETag`.
  Without either precondition the PUT is last-write-wins as before (settings saves and event refreshes).
  bv-web's entitlement lapse sweep should copy the GET's `ETag` into its disabling PUT's `If-Match` and
  treat `409 ema_record_changed` as “record changed meanwhile, nothing to do”; that caller adoption is
  tracked separately in bv-web-prod after release.
- Approval queue (all with the `BV_MCP_EMA_ADMIN_KEY` bearer). A self-serve tenant is
  created `pending` and mints nothing until approved; an operator-seeded tenant without an
  `approval` field counts as approved.

      GET  /internal/oauth/ema-tenants?approval=pending        # also approved | rejected
      POST /internal/oauth/ema-tenants/<tenant_id>/approve
      {"issuer": "<issuer>", "jwks_uri": "<jwks_uri>", "rev": <rev>}
      POST /internal/oauth/ema-tenants/<tenant_id>/reject

  Copy the three approve fields from the record you reviewed (`GET .../<tenant_id>` shows `rev`,
  which every write raises); if the record changed since, even within the same second, the
  approve answers `409 approval_stale` and you review again. Approving claims the issuer:
  `409 issuer_conflict` means another approved tenant already holds it. A reject is a ban
  on that issuer for that tenant: the customer's own DELETE of a rejected tenant leaves a
  disabled, lapsed tombstone that stays `rejected` (still `204`), so deleting and re-saving
  the same issuer does not start over. The record keeps `rejected_issuer_hashes` (sha256 of
  each issuer you rejected for that tenant, newest last, at most 16): saving any of them
  again stays `rejected` even after the customer moved to another issuer in between, and
  the tombstone is kept while the list is non-empty. A different issuer starts `pending`.
  It ends when you approve that issuer (it leaves the list) or you
  `DELETE /internal/oauth/ema-tenants/<tenant_id>` with the admin key, which removes the
  record, its history and its issuer outright. The self-serve DELETE, like the PUT, answers
  `409 envelope_key_required` while OAuth is on and `KV_ENVELOPE_KEY` is unset. The self-serve route refuses shared
  issuers (`isSharedIssuer` in `src/oauth/ema-tenants.ts`); the operator PUT does not check them.

- `KV_ENVELOPE_KEY` no longer seals tenant records. Before the one-time import has run,
  changing or removing it makes the import fail (every EMA call 503) until the key that
  sealed the legacy records is back; once the import has run it no longer affects EMA.
- A tenant whose exchanges answer `503 temporarily_unavailable` ("Issuer signing keys are
  unavailable") has a stored `jwks_uri` that cannot be fetched right now: the IdP is down, the
  URL is blocked by the outbound fetch policy, or the response is not a usable key set. Each
  occurrence logs one `ema_jwks_unavailable` line carrying the tenant id and the failure class
  (never the URL or the response body). An unknown `kid` after a good fetch stays `invalid_grant`.

#### Verify live

Run after the Worker deploy, and again once a tenant is seeded:

1. `npm run check:ema` (`scripts/verify-ema.sh`; default base is production, `--base <url>` for another). It checks the authorization-server metadata (jwt-bearer grant, the ID-JAG grant profile, CIMD support, auth method `none`, PKCE S256), the protected-resource metadata, the unauthenticated paid-tool 401 challenge, and that a junk assertion gets `invalid_grant`. Every check must print PASS; `unsupported_grant_type` on the probe means the grant is not deployed. After the first deploy of the registry release, also run `GET /internal/oauth/ema-tenants` once: it runs the one-time import if no call has yet, and must list every tenant seeded before. A `503 ema_store_unavailable` means a legacy record could not be read (see "The one-time import of older records" above).
2. With a real assertion, `npm run check:ema -- --assertion <file>` exchanges it and prints the error code or `expires_in`/scope and the token length only. The tenant for its issuer must already be seeded.
3. Email mcp-review@anthropic.com to flag the directory listing for Enterprise Managed Auth. Send it only after step 1 is green.
4. In the directory listing, add the guide URL (`docs/enterprise-managed-auth.md` in this repository, or its published copy).
5. Set the listing's authentication to "Required when the server asks" (OAuth sign-in, with CIMD client identity).

## 9. Secondary DoH resolver (bv-dns) — optional, default-OFF

### What it is

`src/lib/dns-transport.ts` resolves through Cloudflare DoH as primary. When a
primary lookup returns **no answers of the requested type**, `queryDns` calls
`confirmWithSecondaryResolvers` to double-check the absence before a check
reports "not present". That confirmation always queries Google DoH, and
additionally queries a **private BlackVeil-operated DoH resolver** when — and
only when — both of these are populated:

| Env               | Kind       | Purpose                                                                                        |
| ----------------- | ---------- | ---------------------------------------------------------------------------------------------- |
| `BV_DOH_ENDPOINT` | **Secret** | Full `…/dns-query` URL of the private resolver                                                 |
| `BV_DOH_TOKEN`    | **Secret** | Sent as the `X-BV-Token` request header; must equal `BLACKVEIL_DOH_TOKEN` on the resolver host |

Unset `BV_DOH_ENDPOINT` → the seam is **inert**: `opts.secondaryDoh` is
`undefined` at every call site, no request is issued, and confirmation behaves
exactly as it does today (Google only). This is the shipped default and the
instant kill switch.

### Why the endpoint is a Secret and not a `vars` entry

This repo is source-available. `.gitleaks.toml` carries an `internal-hostname`
rule that fails CI on any commit reintroducing the resolver's hostname, which
was deliberately scrubbed from history. Workers expose **`vars` and secrets on
the same `env` object**, so a secret satisfies the reader
(`c.env.BV_DOH_ENDPOINT`) identically while keeping the hostname out of the
repo. No code, type, or `wrangler.jsonc` change is required to activate it:

- `BV_DOH_ENDPOINT?: string` / `BV_DOH_TOKEN?: string` are already declared on
  the hand-written env types in `src/index.ts`, `src/internal.ts`,
  `src/tenants/routes.ts`, and `src/tenants/queue-consumer.ts` — not on the
  `wrangler types`-generated ambient `Env`, so regenerating types cannot drop
  them and no `vars` entry is needed to typecheck.
- Nothing validates the pair. `REQUIRE_PRODUCTION_BINDINGS` checks only KV /
  D1 / R2 / queue / DO bindings and the alert webhook; an absent secondary
  resolver is not a degraded `/health`.

The alternative — a `vars` entry in the gitignored `.dev/wrangler.deploy.jsonc`
overlay — also keeps the hostname out of the repo, but couples activation to
the overlay copy in the secret manager and to a redeploy. Prefer the secret.

### Activate

Run from repo root against the production account (`npx wrangler login` first):

    npx wrangler secret put BV_DOH_ENDPOINT --config .dev/wrangler.deploy.jsonc
    # paste the full https://<resolver-host>:<port>/dns-query URL

    npx wrangler secret put BV_DOH_TOKEN --config .dev/wrangler.deploy.jsonc
    # paste the SAME value as BLACKVEIL_DOH_TOKEN on the resolver host

Secrets apply to the running Worker immediately — **no deploy needed**, and
they survive subsequent deploys. Record both values in the operator secret
manager under `bv-mcp/secondary-doh` before setting them.

Pre-flight the resolver first (values from the secret manager, never inline in
a commit or a shared log):

    curl -s -o /dev/null -w '%{http_code} verify=%{ssl_verify_result}\n' "$BV_DOH_HEALTH_URL"
    # expect: 200 verify=0   (strict TLS; do NOT use -k)

    curl -s -H "X-BV-Token: $TOKEN" "$BV_DOH_ENDPOINT?name=example.com&type=TXT"
    # expect: application/dns-json body. 401 ⇒ token mismatch.

### Deactivate / roll back

    npx wrangler secret delete BV_DOH_ENDPOINT --config .dev/wrangler.deploy.jsonc

Deleting the endpoint alone is sufficient — the token is only read when the
endpoint is set. Takes effect immediately, no deploy.

### Failure semantics (why this is safe to enable)

The secondary resolver **cannot change a result that the primary already
answered**, and it cannot turn a good result into a bad one:

| Condition                                                | Behaviour                                                                                                                                                                                     |
| -------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Primary (Cloudflare) returns typed answers               | Secondary confirmation never runs. bv-dns is never contacted on the overwhelming majority of lookups.                                                                                         |
| bv-dns down, DNS-unresolvable, or TCP-refused            | `fetchDohOutcome` catches and returns `{ kind: 'error', reason: 'network' }`. Google's answer is used. Identical to today.                                                                    |
| bv-dns returns 401 (token mismatch), 5xx, or any non-2xx | `{ kind: 'error', reason: 'http' }`, logged at `warn` under `category: 'dns-transport'`. Google's answer is used. **A wrong token degrades to today's behaviour, it does not fail the scan.** |
| bv-dns returns malformed JSON                            | `{ kind: 'error', reason: 'parse' }`. Google's answer is used.                                                                                                                                |
| bv-dns hangs                                             | `AbortSignal.timeout(DNS_TIMEOUT_MS)` (3 s) aborts it → `reason: 'timeout'`. Google's answer is used.                                                                                         |
| bv-dns AND Google both fail                              | `{ kind: 'unconfirmed' }` → `queryDns` returns the **primary** response unchanged. Confirmation is best-effort; it never substitutes an empty result for a primary one.                       |

Latency is the only real exposure, and it is bounded. The two secondaries run
under `Promise.allSettled`, which waits for **both** to settle — so on the
empty-answer path the confirmation costs `max(google, bv-dns)` rather than
`google` alone. A blackholed bv-dns (packets dropped, no RST) therefore adds up
to `DNS_TIMEOUT_MS` = **3 s** to that one lookup. That is contained by the
per-check budget (`PER_CHECK_TIMEOUT_MS`, 8 s default, clamped 2–15 s) and the
whole-scan budget (`SCAN_TIMEOUT_MS`, 15 s default, clamped 5–30 s), so the
worst case is a single check timing out — not a hung scan. If the resolver is
known-flapping, delete `BV_DOH_ENDPOINT` rather than waiting it out.

Answer precedence when several resolvers reply: the first candidate holding
answers **of the requested type** wins, evaluated bv-dns → Google. bv-dns is a
trusted first-party resolver; treat that precedence as part of its blast
radius when rotating or repointing the endpoint.

## 10. WAF interception of our own scanner (issue #638)

### Symptom

A Cloudflare-fronted zone answers the scanner's probe with a challenge or block
page instead of the resource, so the check never reaches the origin. Two checks
carry this exposure because they are the only scan-included checks that fetch
the scanned domain's own web server:

| Check                 | Fetches                                                                 | Finding title on interception                                                                                                                                                                                 | `checkStatus` |
| --------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------- |
| `check_http_security` | `HEAD https://<domain>/` (×2, plus redirect follows and a GET fallback) | `Cloudflare WAF challenge intercepted` · `Cloudflare WAF blocked external header inspection` · `Cloudflare edge challenged the HTTP security probe`                                                           | `error`       |
| `check_mta_sts`       | `GET https://mta-sts.<domain>/.well-known/mta-sts.txt`                  | `Cloudflare WAF challenge intercepted — policy accessibility inconclusive` · `Cloudflare WAF blocked policy fetch — accessibility inconclusive` · `MTA-STS policy fetch stalled — accessibility inconclusive` | `error`       |

All of these are `info` severity and carry `inconclusive: true` (never
`missingControl` — see the contract note on `buildWafFinding` in
`src/lib/waf-detection.ts`). A challenge that _stalls_ the probe instead of
answering it lands one step further along: `check_http_security` gives up at its
10s budget as `HTTP security check timed out` with `checkStatus: 'timeout'`
(`errorKind: 'timeout'`, still `inconclusive`, still not `missingControl` —
#662), so match on both statuses, not just `error`. The category is EXCLUDED
from scoring rather than
zeroed, so the reported score is honest about what it measured but the headline
grade rests on fewer checks than it appears to. In a `scan_domain` result:

    "checkStatuses": {"mta_sts": "error", "http_security": "error"},
    "inconclusiveCategories": ["mta_sts", "http_security"],
    "evidence": {"attempted": 19, "completed": 17, "ratio": 0.894…}

Do not confuse this with the adjacent robots.txt case — `HTTP security check
skipped (robots.txt)` means the target's own robots.txt disallows us (a
voluntary abstention, not a block), and it is not fixed by a WAF rule.

### What the scanner actually sends — and what it does not

Verified in code before writing any rule:

- **User-Agent is the only identifying signal we emit.**
  `SCANNER_USER_AGENT` in `packages/dns-checks/src/robots-gate.ts` is the single
  source of truth, stamped by `withRobotsGate` on every outbound request unless
  the call site already set one:

      BlackVeil-Security-Scanner/1.0 (+https://www.blackveilsecurity.com/bot-policy; security@blackveilsecurity.com)

- **There is no custom outbound header today.** Nothing in `src/tools/` or
  `packages/dns-checks/src/checks/` sets a proprietary request header on a scan
  fetch. (`X-BV-Token` in §9 is _inbound_ auth to our own DoH resolver, not
  anything a scanned domain ever sees.) If a stronger signal is ever wanted, the
  place to add it is the `withRobotsGate` chokepoint — but see the trade-off
  below for why that only helps on zones we control.
- **Do NOT allowlist by source IP.** The scanner runs inside a Cloudflare
  Worker, so its subrequests egress from Cloudflare's shared address space —
  the same space every other customer's Workers egress from. An IP allowlist
  there is an allowlist for arbitrary third-party code, which is strictly worse
  than the User-Agent rule it would be replacing.
- Cloudflare may attach its own worker-provenance header to Worker-issued
  subrequests. That is platform behaviour we neither set nor control, and it is
  **not verified here** — if you want to use it in an expression, confirm it
  appears on a real intercepted request in Firewall Events first, and never make
  it the only condition.

### Both hostnames need coverage

`check_mta_sts` fetches a **different host** from `check_http_security` —
`mta-sts.<domain>` versus the apex (confirmed at
`src/tools/check-mta-sts.ts` and the memo comment in `src/tools/scan-domain.ts`,
which declines to share the apex robots memo for exactly this reason). A rule
scoped to the apex covers `http_security` and leaves `mta_sts` blocked.
`check_http_security` also **follows HTTPS redirects**, so if the apex redirects
to `www`, the redirect target needs coverage too.

### The rule, and the trade-off to accept before creating it

Create a **Skip** rule (skip Bot Fight Mode / the managed rulesets that fire) —
never an "Allow all", and leave rate limiting and DDoS protection ON. Scope it
by host **and** path **and** method, so it is not a zone-wide bypass:

    (http.host in {"<apex>" "www.<apex>"}
      and http.request.uri.path in {"/" "/robots.txt"}
      and http.request.method in {"GET" "HEAD"}
      and http.user_agent contains "BlackVeil-Security-Scanner")
    or (http.host eq "mta-sts.<apex>"
      and http.request.uri.path eq "/.well-known/mta-sts.txt"
      and http.request.method in {"GET" "HEAD"}
      and http.user_agent contains "BlackVeil-Security-Scanner")

**State the risk plainly: that User-Agent is trivially forgeable.** It is
published on our own public bot-policy page and it is a string constant in this
source-available repo — anyone can send it. A rule keyed on it is, functionally,
a WAF bypass token that we have already published. There is no signed or secret
component to fall back on, because no custom header exists (above).

What makes the narrow form defensible is the _scope_, not the credential: every
resource it exposes is content whose entire purpose is to be world-readable
anonymously — the site root's response headers, `/robots.txt`, and a published
MTA-STS policy file. A forger gains nothing a normal browser is not already
given. That reasoning collapses the moment the rule widens: a zone-wide
"skip security rules when the User-Agent matches" rule is a self-service bypass
for the whole site and must not be created, on our zone or anyone's. If you
cannot express the rule with an explicit path list, do not create it — take the
blind spot and report it instead.

### Verify the fix

**A `curl` probe does not verify this.** A request from an operator laptop
differs from the Worker's in source network and TLS/HTTP fingerprint, and this
fleet has already been burned by exactly that gap (a Worker→zone fetch being
challenged while `curl` got a clean 200). Verify through the scanner itself,
with the cache bypassed — the 5-minute scan cache will otherwise replay the
pre-fix result:

    SID=$(curl -si https://<worker-host>/mcp -X POST -H 'content-type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"waf-check","version":"0"}}}' \
      | awk -F': ' 'tolower($1)=="mcp-session-id"{print $2}' | tr -d '\r')

    curl -s https://<worker-host>/mcp -X POST -H 'content-type: application/json' \
      -H "Mcp-Session-Id: $SID" -H 'MCP-Protocol-Version: 2025-06-18' \
      -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan_domain","arguments":{"domain":"<apex>","force_refresh":true,"format":"full"}}}'

Pass criteria, read off `structuredContent` (or the `STRUCTURED_RESULT`
comment):

| Field                                       | Required value            |
| ------------------------------------------- | ------------------------- |
| `checkStatuses.http_security`               | `"completed"`             |
| `checkStatuses.mta_sts`                     | `"completed"`             |
| `inconclusiveCategories`                    | contains neither category |
| `evidence.completed` / `evidence.attempted` | equal (`ratio` = 1)       |

`evidence.ratio` is the single field to watch: if it is still below 1 the rule
did not take, regardless of what the score says. Re-check it after any WAF or
Bot Fight Mode change, since a later ruleset update can silently re-block.

### Customer domains — where we cannot change the WAF

This is the commercially important half. The same wall stands in front of every
Cloudflare-fronted customer, and we have no lever on their configuration.

1. **Report the shortfall; never launder it.** The scan output is already
   honest — publish `evidence.ratio` and the `inconclusiveCategories` list
   beside any grade. A score derived from 17 of 19 checks must never be
   presented as a full-coverage result, in a report, a dashboard, or a sales
   conversation.
2. **Offer the narrow rule, never a blanket one.** Hand the customer the
   path-scoped expression above with their own hostnames, plus the forgeability
   caveat stated in full. A customer who declines has made a reasonable
   security decision, and the correct response is (1), not pressure.
3. **First establish whether the block is scanner-shaped or universal — this
   changes the finding.** Probe the same URL from an off-Cloudflare vantage with
   a neutral client, then with our User-Agent. If _both_ are challenged, the
   interception is not aimed at us, and for `mta-sts.<domain>` that is a real
   defect rather than a scan artefact: sending MTAs fetch that exact URL with a
   non-browser client and cannot solve an interactive challenge, so MTA-STS is
   genuinely unenforceable for those senders. Escalate it as a true finding.
   Our own wording no longer prejudges this (3.48.0, #664): both MTA-STS prose
   paths — `buildPolicyWafFinding` and `excludeForPolicyThrow` in
   `src/tools/check-mta-sts.ts` — state that reachability for real senders is
   undetermined, name both branches, and point at the distinguishing test. Quote
   them as they stand. What you must not do is resolve the ambiguity for the
   customer on the strength of one intercepted fetch, in either direction — run
   the vantage probe above and report what it shows.
4. **The durable answer is a verifiable identity, not a string.** A signature-
   based bot-authentication scheme (or a platform verified-bot listing) would
   let a customer allowlist something an impersonator cannot mint, which is the
   only version of this that is safe to recommend at scale. It needs a change at
   the `withRobotsGate` chokepoint plus programme eligibility we have not
   confirmed — an operator decision, not a config edit, and out of scope for
   this runbook.
5. **Quantify it before deciding.** The interception findings carry `wafEvent` /
   `wafKind` metadata, so the affected share of a domain corpus is measurable
   with a `batch_scan` rather than guessed at.

## 11. Incident quick path

1. Symptom triage: `npx wrangler tail` (live) / Workers dashboard logs.
2. Bad deploy → §2 rollback. Data damage → §3 Time Travel.
3. Cost/abuse spike → §4 levers.
4. Leaked secret → §8 rotation, then check `/internal/analytics/forensics`
   (strict bearer) for misuse windows.
5. Post-incident: note timeline + actions in the operator vault.

## Operator configuration

These settings apply to operators running their own deployment. They are optional — self-hosted (BUSL) deployments fall back to privacy-preserving defaults when they are unset.

### Detailed analytics capture

With a configured access-log sink, domain-bearing `tools/call` requests can write one row per distinct domain in plaintext. Calls without domains and early authentication refusals bypass this log. The write path, PII depth, and retention are operator-controlled:

| Binding / var             | Type  | Purpose                                                                                                                                                                                              |
| ------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MCP_ANALYTICS_QUEUE`     | Queue | **Operator-deploy only.** Batches access-log writes off the request path. Absent on self-hosts → inline-insert fallback (no reverse-DNS lookup).                                                      |
| `ANALYTICS_PII_LEVEL`     | var   | `coarse` (default) \| `standard` \| `full`. Controls access-log PII depth: `coarse` = country/region/ASN + hashed/masked IP; `standard` adds encrypted IP, user agent and city; `full` adds lat/long + reverse-DNS (PTR). |
| `ANALYTICS_RETENTION_DAYS` | var   | Access-log retention window in days (default `90`, clamped `1`–`365`). Rows older than the window are pruned by the scheduled handler.                                                                |
| PTR third-party disclosure | — | At `ANALYTICS_PII_LEVEL=full`, caller-IP PTR lookups resolve through the configured DoH chain, whose final fallback is Google Public DNS — an external disclosure of caller-IP-derived queries that operators should weigh before enabling `full`. Per-subject erasure: `POST /internal/analytics/erase?key_hash=…\|ip_hash=…` (strict internal bearer; self-audited). |

### Internal analytics endpoints

These live under the internal auth gate (`/internal/*`) and are called by bv-web, not the public surface:

| Endpoint                                                   | Source           | Notes                                                                                                                |
| --------------------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------- |
| `GET /internal/analytics/usage?days=&key_hash=`           | D1               | Precise per-customer usage report.                                                                                  |
| `GET /internal/analytics/geo?days=`                       | Analytics Engine | Geographic rollup (country/region/city/ASN) for dashboards.                                                          |
| `GET /internal/analytics/forensics?days=&ip_hash=&key_hash=` | D1            | **STRICT-gated, operator-only.** Returns decrypted client IP + PTR for abuse investigation; every call writes a self-audit row. |
