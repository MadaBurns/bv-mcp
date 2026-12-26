# Tenant Operations Runbook

> Platform-level operations (deploy, rollback, restore, spend): see [operator-runbook.md](./operator-runbook.md).

Public-safe reference for the tenant pipeline. Keep real tenant IDs, customer
names, Cloudflare resource IDs, private queue/database names, and emergency
procedures in ignored operator notes, not in this repository.

## Provisioning

Use the tenant provisioning CLI with placeholder IDs in examples:

```bash
node scripts/tenants/provision-tenant.mjs \
  --super-tenant=super-tenant-example \
  --sub-tenant=tenant-example \
  --display-name="Example Tenant" \
  --dry-run
```

Dry-run prints the planned Cloudflare and registry operations. When run without
`--dry-run`, the command creates a tenant database, applies migrations, inserts
registry rows, and prints the raw tenant API key once. Store real keys in an
approved secret manager only.

Private deployment bindings belong in `.dev/wrangler.deploy.jsonc`, which is
ignored and merged into `wrangler.production.jsonc` at deploy time.

## Production Overlay Gates

`npm run deploy:prod` runs `scripts/inject-private-config.cjs` before Wrangler.
The injector must fail closed unless the private overlay provides these
production safety vars:

- `OAUTH_ISSUER`: `https://dns-mcp.blackveilsecurity.com`.
- `REJECT_QUERY_API_KEY`: `true`, so hosted production ignores URL credentials.
- `REQUIRE_PRODUCTION_BINDINGS`: `true`, so `/health?deep=1` degrades on missing
  tenant, brand-audit, queue, storage, or alert bindings.
- `ALERT_WEBHOOK_URL`: provisioned as a **Worker secret** (`wrangler secret
  list`, not a `vars` entry — #1073, `wrangler types` renders plaintext vars
  inline on every deploy). Keep the real webhook URL in the secret manager,
  never in tracked docs. The injector fails the deploy closed if it is
  missing as a secret, or if it reappears as a var.

Run `npm run deploy:prod` from a clean checkout. If the injector rejects the
overlay, fix the private deployment config instead of bypassing the gate.

## Scheduled Work

Tenant jobs are handled by scheduled handlers:

| Job | Cadence | Handler |
|---|---|---|
| Analytics and fuzzing alert sweep | every 15 minutes | `handleFuzzingScan` |
| Public-door `cf-connecting-ip` presence audit (#896) | every 15 minutes | `handleClientIpHeaderAudit` |
| Tenant weekly rescan dispatch | weekly | `handleTenantWeeklyRescan` |
| Tenant cycle-alert sweep | every 15 minutes | `handleTenantCycleAlerts` |

Cron expressions live in `wrangler.jsonc`. Avoid running duplicate dispatchers
for the same tenant cycle.

**Weekly double-fire guard.** Cloudflare can deliver the weekly `0 2 * * SUN`
trigger twice, or let a slow tick overlap the next invocation.
`handleTenantWeeklyRescan` inserts each tenant's `tenant_cycles` row with one
guarded `INSERT … SELECT … WHERE NOT EXISTS` statement. When the tenant already
has a cycle whose `started_at` is within 6 hours of the tick, the insert changes
no row and nothing is queued for that tenant. The handler then logs
`tenant_weekly_rescan_skipped_duplicate` with the `existingCycleId`. A double
delivery therefore yields exactly one cycle and one queue message per due domain.
The log line is informational. A deliberate re-dispatch within 6 hours of a
tenant's last cycle is refused the same way, so wait out the window first.

## Alerts

Cycle alerts are sent to `ALERT_WEBHOOK_URL` when a completed cycle differs
from its baseline. See `src/schemas/tenant-alerts.ts` for the payload schema.

When a scoring policy changes, look up `tenant_alert_scoring_change` by
`cycleId`. The log counts domains with a known model or configuration change
against their latest eligible prior scan (`modelChanges` and `configChanges`).
A domain can count in both. Missing historical values cannot establish a
change. The webhook still reports measured finding changes independently.

General triage:

- Critical findings gained: urgent operator review.
- Severity increased on customer-owned domains: notify the owning team.
- Only lost findings: usually no action.
- Repeated webhook hashes with the same cycle ID: inspect webhook delivery.

**Checks that did not complete.** A stored scan lists the checks that timed out
or errored, as `unmeasured` inside `scans.result_json`. A cycle reports nothing
for a check its own scan lists, nor for the findings of other checks that the
failure can move (`src/tenants/alerts/unmeasured.ts`). When the earlier scan is
the one that missed the check, the comparison goes back to the latest scan that
measured it. A change made while a check was failing is therefore reported late,
in the first cycle that measures the check again, and it is reported once. The
look-back stops 26 scans before the latest earlier one. A check that no scan in
that range measured adds nothing: its first result is the new starting point.
A scan stored before the list existed is compared as if every check had completed.

`subdomain_takeover` is also listed when its sweep finished with names it could
not check, a fingerprint request that was cut short, or no answer from the
certificate index. A problem such a sweep did find is still reported as gained.
A finding it no longer shows is reported as lost only after a complete sweep.

**Customer-alert claim.** The cycle-alert sweep claims a settled cycle before it
delivers the customer alert. It stamps `alert_sent_at` with
`alert_outcome = 'sending'` through an UPDATE guarded on `alert_sent_at IS NULL`,
and only the sweep whose UPDATE changed the row calls the webhook. That sweep
then replaces `sending` with `sent` or `webhook_failed`. Two overlapping sweeps
therefore deliver one alert per cycle, not two. Delivery is at most once: a row
left at `alert_outcome = 'sending'` means the isolate died between the claim and
the delivery result, so the customer may not have been alerted. Check the
receiver for that cycle ID before re-sending by hand.

**Unreconcilable cycles.** A cycle still incomplete 6 hours after it started is
normally settled partial (`tenant_cycle_settled_partial`, one operator alert).
Settling needs the cycle's progress, read from the sub-tenant's D1. When that D1
cannot be read, or the registry lookup returns `Tenant not found`, the sweep
cannot measure the cycle and does not settle it. Instead, the first sweep past
the 6-hour deadline whose reconcile fails sends ONE operator alert, "Tenant
monitoring cycle unreconcilable" (log `tenant_cycle_unreconcilable`, with the
failure reason). It also marks the cycle `alert_outcome = 'unreconcilable'` and
leaves `alert_sent_at` NULL. The mark is guarded on `alert_outcome IS NULL`, so
later sweeps keep retrying the reconcile and logging
`tenant_cycle_reconcile_failed` without alerting again. If the D1 recovers, the
next sweep settles the cycle normally and its alert stamp replaces the marker.
If the tenant is gone for good, close the cycle by hand:
`UPDATE tenant_cycles SET alert_sent_at = <epoch-ms>, alert_outcome = 'skipped_no_tenant_binding' WHERE id = '<cycle-id>' AND alert_sent_at IS NULL`.

## Scan, Report and Discovery Answers

**Direct scan** (`POST /scan`, up to 50 domains). `completed` counts the domains
saved for this cycle, so it equals `summary.domains` in `/report/:cycle_id` when
the cycle id is used for one scan. `total` is `completed` + `errored` + the
length of `not_in_portfolio`; a domain named twice counts once.

- `errored`: the scan failed, its result could not be saved
  (log `tenant_scan_persist_failed`), or the DNS resolver refused some of its
  lookups (HTTP 429). Nothing is saved, so scan the domain again under the same
  cycle id.
- `not_in_portfolio`: domains that were scanned but not saved, because stored
  scans belong to portfolio domains. Add them with `/portfolio`, then scan again.
- Reuse requires unchanged DNS and an eligible result measured less than 24 hours
  ago. Reuse preserves the original measurement time. `force_refresh` scans anew.
- A cycle id that already holds a scan of the domain keeps that scan, also with
  `force_refresh`. Use a new cycle id for a new measurement.

**Queued scan.** The answer comes before any scan runs, so it has no `completed`.
`not_in_portfolio` lists the queued domains that will not reach the report.

**Report.** An unknown cycle id answers 404 `Cycle not found`, as does a cycle of
another tenant. A cycle with no saved scan answers 200 with `domains: 0` when it
is a weekly cycle, or when the audit log holds its `scan.start` from the last 7
days.

**Discovery** (`POST /discover`). `seeds_failed` counts seeds for which no lookup
answered, `seeds_incomplete` those for which at least one lookup failed or was
cut short. An empty `candidates` list says nothing about a failed seed. The audit
row carries both numbers, and its outcome is `error` when every seed failed.

## Audit Log

Cross-tenant `/internal/tenants/*` calls write audit rows through
`recordAuditEvent`. Use placeholder tenant IDs in shared docs:

```bash
npx wrangler d1 execute <tenant-registry-db> --remote \
  --command "SELECT timestamp, action, sub_tenant_id, resource_id, outcome FROM audit_events WHERE sub_tenant_id='tenant-example' ORDER BY timestamp DESC LIMIT 50;"
```

Treat unexpected anonymous internal-route audit rows as an authentication
configuration issue.

## Reserved Registry Columns

Key-rotation and dormancy decisions must not use `tenant_keys.last_used_at`: it is not tracked, and NULL is never evidence a key is unused (SQ-178). `billing_events` is likewise reserved; bv-mcp never writes it and the billing SSOT is bv-web-prod, so an empty table does not mean no billing.

## Queue Troubleshooting

The queue consumer in `src/tenants/queue-consumer.ts` is idempotent and
fail-soft. Common checks:

| Symptom | Likely cause | Action |
|---|---|---|
| Cycle stalls below expected total | Consumer timeout or exhausted retries | Inspect queue-category findings for the cycle. |
| Alert never fires for first cycle | No baseline yet | Wait for the next completed cycle. |
| Webhook failures repeat | Receiver outage | Fix receiver, then re-trigger deliberately. |
| Duplicate cycle/domain rows | Schema drift | Verify the unique index migration. |

### Scheduled scan rollout

Deploy the queue consumer before the scheduled producer, or update both atomically.
The new consumer accepts legacy messages. Older strict consumers reject scheduled
messages carrying `force_refresh`, `fingerprint` and `fingerprint_at` and can acknowledge
them as malformed without scanning the domain. Before rolling back the consumer,
stop the new producer and drain outstanding messages, including delayed retries,
with the compatible consumer.

### Dead-Letter Queue Setup

`bv-scanner-queue` has no dead-letter queue by default. A message that
exhausts `max_retries` (3) is dropped with no durable marker anywhere —
SQ-169's queue analytics found 260 of 500 messages lost this way across the
09-13 and 09-20 tenant cycles (`DeleteMessage` failures, ~3x redelivery, then
silence). `npm run check:bindings:prod` warns (without failing) when the
`bv-scanner-queue` consumer in the generated `wrangler.production.jsonc` has
no `dead_letter_queue`, so an unset DLQ is visible before every deploy.

To wire one in:

```bash
npx wrangler queues create bv-scanner-dlq
```

Then add the field to the `bv-scanner-queue` consumer in
`.dev/wrangler.deploy.jsonc` (see `wrangler.private.example.jsonc` for the
shape):

```jsonc
{
	"queues": {
		"consumers": [
			{
				"queue": "bv-scanner-queue",
				"max_batch_size": 1,
				"max_retries": 3,
				"dead_letter_queue": "bv-scanner-dlq"
			}
		]
	}
}
```

Keep `max_batch_size` at 1 (it was 25). One consumer run scans its batch one
domain after another, while separate runs work side by side. Measured on 40
domains: 88 s at batch size 25 against 28 s at 1, with identical results. A run
with one domain also stays well inside the per-invocation subrequest limit.

Redeploy (`npm run deploy:prod`) so `scripts/inject-private-config.cjs`
regenerates `wrangler.production.jsonc` with the field and the final
`cf deploy --mode production` step (`packages/bv-dns-security-mcp/cloudflare.config.ts`)
applies the consumer.

A dead-letter queue is consumed like any other queue — Cloudflare has no
separate "peek"/"inspect" verb for it. For a one-off look without deploying a
Worker, attach an HTTP pull consumer and drain it via the Queues HTTP Pull API:

```bash
npx wrangler queues consumer http add bv-scanner-dlq
```

then `POST /accounts/{account_id}/queues/{queue_id}/messages/pull` (and
`.../ack` to remove read messages) with an API token, per Cloudflare's Queues
HTTP Pull Consumer docs. For ongoing handling, attach a real Worker consumer
instead:

```bash
npx wrangler queues consumer worker add bv-scanner-dlq <inspection-worker-name>
```

Each dead-lettered message is the original scan payload (`{ cycle_id,
sub_tenant_id, domain }`), so a recovered message can be re-`send()`ed onto
`bv-scanner-queue` to retry the scan once the underlying failure (see Schema
Drift below, or a D1/CPU-limit issue) is fixed. Add DLQ depth to the
spend-monitoring notification set in
[operator-runbook.md](./operator-runbook.md) §4 once this is live.

## Schema Drift

Tenant migrations are applied as raw SQL files by `provision-tenant.mjs` at
provisioning time — there is no `d1_migrations` / `__drizzle_migrations`
ledger recording what a live database actually has, so a migration added
after a tenant was provisioned does not reach that tenant's database on its
own.

Run the read-only checker before and after any change to
`src/tenants/db/migrations/`:

```bash
npm run check:tenant-schema
```

It compares the registry D1 and every `TENANT_DB_*` D1 listed in
`wrangler.production.jsonc` against the schema derived from
`src/tenants/db/migrations/{registry,tenant}/*.sql`, and exits non-zero
naming each missing table, column, or index. It never executes DDL — only
`SELECT` against `sqlite_master` / `pragma_table_info`. A D1 binding with no
known migration source (for example `BRAND_AUDIT_DB`, which is hand-schema'd
via `src/lib/db/brand-audit-schema.ts`) is reported as skipped, not silently
ignored.

`npm run deploy:prod` and `npm run deploy:prod:staged` run this checker
automatically (after private-config injection, before the Worker ships) and
fail closed: drift, an unreachable live database, or an unreadable config
blocks the deploy. Apply the missing migration (below), then re-run the deploy.

Applying a missing migration file to a live database is an operator action —
this repository does not automate it. Use `wrangler d1 execute <db> --remote
--file=<migration>` with the exact source file — for example, the two files
that were missing on 2026-09-24, per a read-only measurement taken that day
(both were applied by an operator later the same day):

```bash
npx wrangler d1 execute <tenant-registry-db> --remote \
  --file=src/tenants/db/migrations/registry/0003_sad_frank_castle.sql

npx wrangler d1 execute <tenant-db-name> --remote \
  --file=src/tenants/db/migrations/tenant/0002_findings_scan_id_index.sql
```

Re-run `npm run check:tenant-schema` after applying to confirm the drift is
gone. A restore drill (see Data Lifecycle and Recovery below) should include
running this checker against the restored database before treating it as
production-ready.

## Rate Limits

Per-tenant limits live in `src/tenants/per-tenant-rate-limit.ts`. The limiter is
KV-backed and fail-soft in local development when `RATE_LIMIT` is unbound. Use
tenant scope/tier data, not hardcoded customer identifiers, when changing
limits.

## Data Lifecycle and Recovery

Use bounded, operator-owned procedures for tenant data. Keep real identifiers and
export locations in ignored notes.

- retention: access-log rows are pruned by the scheduled job according to
  `ANALYTICS_RETENTION_DAYS` or the 90-day default. Tenant scan/finding retention
  should be set per contract in the private tenant inventory before provisioning.
- export: use D1 export or read-only SQL against placeholder tenant IDs first,
  then write customer exports only to approved private storage. Do not commit
  exports, generated reports, PDFs, client-engagement output, or tenant databases.
- erasure: deactivate the `sub_tenants` row, revoke tenant keys, stop scheduled
  scans, delete or tombstone per-tenant D1 data under the approved retention
  policy, remove the tenant's `TENANT_DB_*` binding from the private overlay
  (`.dev/wrangler.deploy.jsonc`) so the schema-drift deploy gate stops checking
  a database that no longer exists and the next deploy does not fail on it,
  then record the operator action in the registry audit log.
- restore drill: at least once per release window that changes tenant schema or
  migrations, restore a synthetic tenant backup into a disposable D1 database,
  run the tenant schema/audit tests, and verify a queued scan can complete.

### Legacy `scans` rows with a null score

Two past defects and one by-design outcome all leave a null score in the
`scans` table. They need different handling, so identify which one produced a
given row before acting on it. In practice the third case dominates: a 09-20
cycle sample of 17 null rows was 14 ungraded-by-design and 3 DLQ, zero pre-fix
capture-gap rows (that defect is fixed and its rows age out over the retention
window).

**1. Pre-fix rows: the capture hook never fired.** Until `scanResultCapture` was
added (`src/handlers/tools.ts`, with the projection in
`src/tenants/scan-snapshot.ts`), both tenant scan paths collected their
`scan_domain` result through a hook that only fired on the single-`CheckResult`
`TOOL_REGISTRY` path. `scan_domain` is an orchestrator and never invoked it, so
every row landed with null `score`, null `grade`, null `result_json` and
`finding_count` 0, and no rows reached the `findings` table.

**These rows cannot be backfilled.** The scan output was never written anywhere —
`result_json` is null and the per-finding rows never existed — so there is nothing
to recompute from. A re-scan measures the domain's DNS *today*, which is a new
observation, not a reconstruction of the historical one. Do not present a re-scan
as a backfill of a past cycle.

**2. DLQ rows: a domain that was never measured.** `writeDlqRow` in the queue
consumer writes a marker row when a domain exhausts its retries or times out.
These rows carry `result_json = {"error": ...}` and a `queue_dlq` finding. They
now write a **null** score; before that fix they wrote a hardcoded `0`, which
misreported an unmeasured domain as a real catastrophic score and, being
non-null, survived any null-skipping filter.

**3. Ungraded by design: the scanner measured and declined to grade.** This is
the dominant live case, not a defect. `buildNonResolvingResult` and
`buildDnsBrokenResult` (`src/tools/scan-domain.ts`) return a
null score with no findings and no per-category scores when the apex does not
resolve at all — the non-resolving gate in `computeScanScore`
(`packages/dns-checks/src/scoring/engine.ts:476-489`) enforces the same rule
scan-side: a dead or unresolvable zone has no measurable posture, so scoring it
would fabricate "absence = missing control" passes instead of reporting
nothing. DoH-verified reason classes behind these rows:

  - **NXDOMAIN** — the apex does not resolve at all; the domain is not
    registered or has no delegation.
  - **SERVFAIL, `dnssec_bogus`** — the validating query SERVFAILs but a
    checking-disabled (`cd=1`) retry succeeds: the zone's DNSSEC signatures are
    bogus or expired.
  - **SERVFAIL, `unresolvable`** — both the validating query and the `cd=1`
    retry SERVFAIL: a broken or lame delegation, not a DNSSEC issue.
  - **Timeout before enough was gathered** — the scan's per-check budget expired
    with too little collected (e.g. no NS or A records observed) to assess.

The stored shape is `result_json = {"score":null,"grade":null,"maturityStage":
0-or-null,"findings":[]}` with `finding_count` 0 — no `error` key, which is
what distinguishes it from a DLQ row.

**The same small set of public-sector domains (`.gov`/`.us` TLDs observed) recur
in this bucket every cycle** — broken or lame NS delegation that has not been
fixed upstream, not a scanner regression. Do not re-investigate a domain that
was already confirmed ungraded-by-design in a prior cycle; check whether it
recurs before treating it as new.

Identify which is which (placeholder tenant, read-only first):

```sql
SELECT
  CASE
    WHEN result_json IS NULL                               THEN 'pre_fix_capture_gap'
    WHEN json_extract(result_json,'$.error') IS NOT NULL    THEN 'dlq'
    WHEN json_extract(result_json,'$.findings') IS NOT NULL THEN 'ungraded_by_design'
    ELSE 'other'
  END AS kind,
  COUNT(*) AS rows, MIN(scan_at), MAX(scan_at)
FROM scans WHERE score IS NULL GROUP BY kind;
```

Recommended handling:

- **Flag, don't fabricate.** Leave the columns null. `/report/:cycle_id` computes
  `mean_score` over measured rows only and returns `measured_domains` alongside
  `domains`, so the shrunken denominator is visible rather than inferred; a cycle
  with nothing measured reports `mean_score: null`, not `0`. Do not reintroduce a
  `?? 0` coercion anywhere that aggregates this column — a coerced zero reads as
  "measured and terrible" instead of "never measured".
- **Treat pre-fix `mean_score` / `grade_dist` as void**, not merely inaccurate.
  Before the capture fix, `mean_score` was always `0` and `grade_dist` always
  `{ unknown: N }`. Any report, alert threshold, or customer-facing trend derived
  from such a cycle should be withdrawn rather than reinterpreted.
- **Re-scan forward.** Run a fresh cycle per affected tenant to establish a valid
  current baseline, and label it as a new baseline in customer communication.
- **A persistent DLQ population is an operational signal, not a data-quality
  one.** A domain that DLQs every cycle is failing to scan; chase the queue
  troubleshooting table above rather than the row's null score.

Older snapshots remain readable for history. Reuse requires a graded snapshot
less than 24 hours old with the current scoring model and configuration hash,
zero recorded refusals and a verified fingerprint matching both the saved domain
and current DNS. Expect extra fresh scans as older snapshots are replaced.

Tenant scans derive the fingerprint from the DNS answers used by that scan.
The scheduled consumer compares it with the observation sent by the producer.
Missing, inconclusive or mismatched answers prevent promotion and reuse.
Shared scan cache entries lack this binding, so tenant scans bypass them.

## Cost Governance

Quota changes must be explicit and audited. The public quota maps in
`src/lib/config.ts` are the SSOT for daily tool limits; brand audit has an
additional monthly quota in `src/lib/brand-audit-quota.ts`.

- identity-secops tools are paid-only and capped per principal because they proxy
  Microsoft Graph-backed M365 reads through bv-web.
- brand audit writes are capped daily and monthly; async starts debit quota at
  submission time, not in the queue consumer.
- weekly tenant rescans cap active-tenant and due-domain enumeration per tick.
- alert on quota-coordinator fallback, tail exceptions, and repeated queue
  failures before raising any cap.

## QuotaCoordinator sharding cutover

The per-IP / per-principal quota counters can be sharded off the single
`global-quota-coordinator` Durable Object onto `QUOTA_SHARD_COUNT` (16) instances
to lift the single-DO throughput ceiling. This is **disabled by default** and
gated behind a feature flag.

Bindings (`vars`, plus one secret):

- `QUOTA_SHARDING_ENABLED` — set to the exact string `"true"` to enable. Unset or
  anything else keeps every quota check on the singleton (today's behavior).
- `QUOTA_SHARD_SALT` — a deploy-time secret mixed into the shard-key hash so an
  IP-range / botnet operator cannot precompute which addresses map to a shard.
  Store it in the secret manager; do not commit it.

**One-time cutover relaxation (must be signed off before flipping).** There is no
dual-read. The instant routing moves to the shards, every per-IP / per-principal
counter reads from a fresh, zeroed shard, so each counter grants up to **one extra
window of allowance, once**:

- `tool-daily` → up to **one full extra day** of per-tool free quota for every free
  caller.
- per-IP minute / hour rate limits → up to one extra minute / hour.
- The **global-daily cost ceiling does NOT reset** — it stays on the singleton and
  remains exact.

Because the free-tier per-IP / per-tool caps are the abuse control, the relaxation
is bounded but real. Treat the flip as a release gate.

Cutover procedure:

1. Ship the code with the flag OFF (a normal release). Behavior is unchanged.
2. Deploy dark via `npm run deploy:prod` (rebuild dns-checks first). Flag still OFF.
3. Pick a **low-traffic window**. Set `QUOTA_SHARDING_ENABLED=true` (and
   `QUOTA_SHARD_SALT`) and redeploy (or update the runtime var).
4. Watch the `degradation` analytics dataset (`quota_coordinator_fallback`
   component) and the `rate_limit` analytics for the next windows.
5. **Rollback lever:** if shards misbehave or the degradation rate spikes, set
   `QUOTA_SHARDING_ENABLED=false` — routing returns to the singleton with no code
   redeploy.

`QUOTA_SHARD_COUNT` is a **frozen constant** for the life of a deployment. Changing
it (or the salt) re-maps every caller's shard and strands its in-flight counter —
that is the SAME windowed-relaxation event as the initial flip, not a hot edit.
Schedule it the same way and run `resetQuotaCoordinatorShards()` to sweep stranded
quota counters without deleting global spend limits or authorization state.

## Security Notes

- `/internal/tenants/scan` charges the daily quota per validated domain before
  dispatch. With `QUOTA_COORDINATOR` bound the weighted reservation is atomic;
  coordinator failure rejects the scan before queue or inline work. Explicit
  synchronous scans are capped at 50 domains — larger sets must use the queue.
- Do not commit real tenant IDs, target lists, queue names, database IDs, bearer
  tokens, webhook URLs, or production-only binding values.
- Keep generated production config ignored.
- Use synthetic domains under reserved namespaces such as `example.test` for
  tests, fixtures, and docs.
- Tenant-route examples should use placeholders and require the dedicated
  strong, unique 32+ byte `BV_MCP_TENANT_KEY` plus a credential-bound
  `TENANT_KEY_SCOPE`. If the map is absent, that key is intentionally an
  all-tenant orchestrator authority and every request must carry a narrowed
  `X-Tenant-Scope`; never provision it to a tenant or customer-facing worker.
