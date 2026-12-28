# bv-ct-index operator runbook

Operator-authorized; nothing here runs automatically in CI. Provisioning scratch resources, changing credentials and activating
the production binding require explicit approval for those actions. `bv-ct-index` is the owned Certificate Transparency names index that
replaces the third-party-backed `BV_CERTSTREAM` source for `discover_subdomains` and SAN correlation (US-12). What it is and how it
works: [`packages/bv-ct-index/README.md`](../packages/bv-ct-index/README.md). The short deploy reference:
[`packages/bv-ct-index/DEPLOY.md`](../packages/bv-ct-index/DEPLOY.md).

Run every command from the **repo root**. Start with `nvm use` and `npm ci`.

## Local CT chaos suite

```sh
npm run test:chaos:ct
```

The command builds the DNS checks and runs the complete CT index project plus the MCP suites that consume CT data.
It uses local Workers, Miniflare D1 and R2, synthetic log responses, queue deliveries and service bindings. It needs
no production credentials. The runner checks the Vitest report against the selected files and fails on skipped CT
tests. The mixed binding suite has one inactive TLS feature-flag case, reported separately.

| Failure injected | Required result |
| --- | --- |
| Log throttling, gaps, interrupted sends and a failed cursor commit after a successful send | The tailer resumes at the first unsent entry. Reversed duplicate deliveries produce one result per distinct name. |
| Mixed full and short RFC 6962 pages, or HTTP 429 on a static checkpoint or tile | A larger reply anywhere in the window rules out a smaller cap. A static log keeps its longest Retry-After across restarts, including replies after a gap. |
| Backfill HTTP 429 with a ten-minute Retry-After | Only that row waits for the longer of three minutes and the latest valid deadline, even after a short page or a missing tile. The next dispatch at expiry can resume from the saved cursor. |
| Corrupt envelopes, invalid observations, empty batches and a paused writer | No false freshness or index start. A later valid delivery becomes visible. |
| Partial object uploads, lost database acknowledgements and a catalog swap during a read | Uncommitted data stays invisible. Retries preserve names and siblings. A vanished run permits one fresh catalog lookup. |
| Short or missing blocks, a different first key, or inconsistent catalog bounds and byte counts | A failed integrity check on a required read causes a 503. Compaction retains its inputs on failure. The same job can run after repair. |
| A name or sibling disagrees with its key, or an input has the wrong row count | Reads validate the identity of each decoded row. Compaction also checks raw counts per input before swapping the catalog. Filtered and expired rows still count. |
| A sibling lookup exceeds the correlation page limit | The API keeps observed links, marks misses unassessed and reports truncated coverage. |
| Stalled metadata, catalog, object or later window page | No new reads after cancellation. At most six simultaneous block preparations per request. Only a completed raw page can supply a continuation. |
| Silent response streams, malformed answers and cancelled MCP calls | Release the stream. Keep missing evidence unavailable or unassessed. Fallbacks run only while the caller has budget. |

For `/enumerate`, inspect `ct_index_api_fault` for the fixed reason and `ct_index_page_budget` for a resumable early stop.
`metaMs` and `scanMs` are elapsed times to successful completion of concurrent operations. A null value means that operation
had no successful completion at the time of the event. `storage.catalog` and `storage.blocks` report starts, outstanding
operations and the maximum elapsed milliseconds of finished reads. `catalogRetries` counts retries after missing runs.
These events omit domains, cursors, credentials, object keys and raw exceptions.

For a production decision, retain the separate peak check in section 7. Local fault tests cannot establish real-index
latency. The existing acceptance gate still requires all 28 HTTP responses to succeed with p95 strictly below 1500 ms.

## Historical provisioning record (2026-10-17)

The sidecar Worker is **already live**, as a version that predates the query API: version `f8b4a245`, deployed 2026-10-17 06:40Z, `index_started_at`
`2026-10-17T06:46:25Z`. Resources that exist: R2 bucket `bv-ct-index`, D1 `bv-ct-index-cursors`, queues `bv-ct-index-entries` and
`bv-ct-index-compact`. It tails forward from that start time, so the index is young (see "Coverage" in the package README).

This is historical evidence, not a current deployment inventory. Re-read the live deployment, secrets **names**, health and
consumer service bindings before deciding which steps remain. Steps 1 to 4 are the provisioning record and fresh-account recipe.

The production overlay removed the foreign service binding; absence is expected until step 8. Never restore the old service.

## 1. Re-verify the name is free (fresh account only)

```bash
npx wrangler deployments list --name bv-ct-index
```

Before the **first** deploy this must say the Worker is not found. If it lists deployments on an account where you have not
deployed this package, STOP: the name is taken.

Worker names are one account-global namespace, and `wrangler deploy` / `cf deploy` is upsert-by-name with no ownership check. A
deploy under a name someone else owns silently overwrites their Worker. **NEVER deploy under the name `bv-certstream-worker`**: a
different application with that name is live on this account. The only name for this package is `bv-ct-index`, and
`npm run check:ct-index-deploy-ready` (part of `deploy:ct-index`) refuses any other.

## 2. Provision (fresh account only)

`npm run provision:ct-index` **prints** the ordered, idempotent commands and executes nothing. Run them one at a time. In order:
check the name, create the R2 bucket `bv-ct-index`, the queues `bv-ct-index-entries`, `bv-ct-index-compact`, `bv-ct-index-tail` and `bv-ct-index-catchup`, the D1 database
`bv-ct-index-cursors`, apply every file in `packages/bv-ct-index/migrations/` (currently 0001 to 0006: `log_cursors`, then
`runs` / `meta` / `ops_ledger`, the `log_cursors` error columns, the `runs_r2_key` index, then the `runs` key filter and
interval index, then the `log_backfill` work list of the catch-up reader), then deploy.

Two rules differ from older sidecar runbooks:

- **Never paste the D1 id into a tracked file.** Export it: `export BV_CT_INDEX_D1_ID=<database_id printed by d1 create>`
  (recover it with `npx wrangler d1 info bv-ct-index-cursors --json`). `cloudflare.config.ts` fails closed without it, and the
  sidecar gate needs a clean tree. Do not pass `--update-config` to `d1 create`.
- **Remote migrations and D1 queries use the gitignored `packages/bv-ct-index/.wrangler.migrate.jsonc`**, which the printed
  migration step creates from the test config with the id substituted. Pass it with `--config` on every `wrangler d1` command below.
  Without it wrangler reads the placeholder id from the tracked config.

Optional: create the R2 bucket with the same location hint the benchmark bucket reported (`bench/RUNBOOK.md` step 1), so the
benchmark numbers match production.

## 3. Separate administration from caller-specific reads

The admin key is for administration. Query routes require the caller's own read key and matching `X-BV-Caller` identity:

| Side     | Name                      | Where                                                              |
| -------- | ------------------------- | ------------------------------------------------------------------ |
| sidecar administration | `CT_INDEX_ADMIN_KEY` | Worker `bv-ct-index` secret; never use for query acceptance |
| sidecar bv-mcp reads | `CT_INDEX_KEY_BV_MCP` | Dedicated read secret on Worker `bv-ct-index` |
| bv-mcp reads | `BV_CERTSTREAM_ADMIN_KEY` | Same dedicated read value; legacy slot name does not grant admin authority |

Keep values in approved private storage and never echo them. Do not assume an existing MCP secret has the right read authority.
Validate a successful read with `X-BV-Caller: bv-mcp` and a rejected read with a different caller before activation. Provision or
rotate the paired read key only as an explicitly authorized action; retain a rollback plan before changing either slot.

**On a first deploy of a NEW Worker, `wrangler secret put` fails** ("This Worker does not exist yet, so secrets cannot be set in
advance", measured on the 2026-10-17 first deploy). Pass the secret to the deploy instead, from a file outside the repo (this keeps
the key out of git, and the tree must stay clean):

```bash
umask 077
printf 'CT_INDEX_ADMIN_KEY=%s\n' "$CT_INDEX_ADMIN_KEY" > "$HOME/ct-index-first-deploy.env"
npm run check:ct-index-deploy-ready && npm run check:deploy-freshness && npm run check:release-integrity:sidecar
npm -w packages/bv-ct-index run deploy -- --secrets-file "$HOME/ct-index-first-deploy.env"
rm -f "$HOME/ct-index-first-deploy.env"
```

(`cf deploy --secrets-file` accepts JSON or `.env`. The three `check:` commands are the gates `npm run deploy:ct-index` runs; they
are listed explicitly because `npm run deploy:ct-index -- <flag>` would hand the flag to the last command in a chain, and running
the inner `npm run deploy -- <flag>` yourself is unambiguous.)

An admin-key rotation changes only the sidecar's admin slot. A bv-mcp read-key rotation changes `CT_INDEX_KEY_BV_MCP` and the
legacy-named MCP slot together (step 8). A mismatch rejects reads and forces fallback. Preserve all unrelated secrets on deploy.

## 4. First deploy (fresh account only)

Covered by the block in step 3. Equivalent plain form once the secret exists: `npm run deploy:ct-index`.

`check:sidecar-freshness` probes `wrangler deployments list --name bv-ct-index`. It blocks `deploy:prod`, `deploy:prod:staged` and
`deploy-private.mjs` while the Worker is undeployed (an unreadable result reads as `unverified`) and, as with the other sidecars,
whenever its live deployment predates its source. The override `BV_ALLOW_STALE_SIDECARS=1` also waives the whois and infra-probe
checks; prefer deploying the sidecar.

## 5. Redeploy with the API

If the live version predates the intended query API, deploy from a clean checkout at the tag or commit you intend to ship, with
`BV_CT_INDEX_D1_ID` exported. A clean checkout has no `packages/bv-ct-index/.wrangler.migrate.jsonc` (it is gitignored), so the
first command regenerates it from the tracked test config, the same `sed` that `npm run provision:ct-index` prints in step 2.
Regenerate it on every redeploy rather than reusing an old copy, so it carries the current triggers and bindings.

```bash
sed "s/YOUR_BV_CT_INDEX_CURSORS_D1_DATABASE_ID/$BV_CT_INDEX_D1_ID/" packages/bv-ct-index/wrangler.jsonc > packages/bv-ct-index/.wrangler.migrate.jsonc
npx wrangler d1 migrations apply bv-ct-index-cursors --remote --config packages/bv-ct-index/.wrangler.migrate.jsonc   # 1. migrations
npm run deploy:ct-index                                                                                               # 2. then code
npx wrangler deployments list --name bv-ct-index   # record the new version id
```

The order is the guard: no CI or deploy-script check enforces it (SQ-404), so run the three commands in this order.
Apply pending migrations before the deploy, never after. From migration 0005 (SQ-401) on, the Worker writes and reads the
`runs.key_filter` and `runs.key_split` columns, so a version deployed before 0005 fails every T0 write and every read with
`no such column`. Rows written before 0005 keep NULL in both columns and are always read, so nothing needs backfilling: they
leave the catalog as compaction rewrites them. Rolling the code back after 0005 stays correct, because older code leaves
both columns NULL. It is slower: 0005 drops the `runs_generation_tier_range` index, so the old catalog query reads every
run of the current generation.

### First-page reads of frequent domains

A new T0 names run can record the first row of a two-label domain, whole, together with a prefix of the key that
follows it (#1147). A busy domain's first names recur: one name re-issued all day is the first row of the domain in
a large share of the fresh runs, and a lower bound alone cannot skip those runs because the tied row has to be folded
from each of them. The reader takes the recorded row as that run's current row without opening the run, then waits
on the next-key prefix as the lower bound of the rest. The merge still waits for every run that could contribute an
earlier or equal key, and tied rows still fold in input order.

Each hint line carries a checksum over the line and the run's immutable object key. A missing, overwritten, stale or
damaged line leaves the run to be read from its block index as before. When a hinted run is opened later, its first
row in range must equal the recorded row exactly; a different or absent row fails the read
(`disagrees with its first-row hint`). The next-key prefix is only a bound: it never supplies a row or establishes
truncation. If the scan decodes every block in a run, it also checks the catalog count before filtering the last
block. Partial pages and resumed ranges never fetch extra blocks solely to verify that count.

**Behaviour change from the bound-only hints.** A page that is filled from recorded first rows does not open those
runs, so it does not notice that one of their objects is missing from R2, and a live recorded row can establish
`truncated`. The next read that needs that run still fails as before.

The writer keeps the eight largest groups of at least 16 distinct keys in a run, the domain's own apex row included,
and skips a group whose first row is longer than 640 characters. The extra statement in the existing D1 batch updates
one of 4,096 shared `meta` slots named `ct_first_v2:`. A value holds at most 6,264 bytes of public CT data and
checksums (about 2.5 KB measured on the first runs after deploy), and the catalog query returns only the scanned
domain's line. Slots persist until overwritten and may outlive a run or a rollback. Older readers ignore them, and
this reader ignores the earlier `ct_first_v1:` slots, which are no longer written and are never cleaned up (at most
4,096 small rows). No migration, backfill, extra R2 PUT or change to the run format is required.

Only domains among a run's eight largest groups get a line. On the first runs after the 2026-12-17 deploy that
included `amazonaws.com` in every slot and none of `microsoft.com`, `x.com`, `spacex.com` or `govt.nz`; those read as
before. An offline replay of the reader over 77 live run objects (62 T0) needed 20 block reads for the first page of
`amazonaws.com`, against 50 with the bound-only hints and 79 with none, and returned the same page. That is a count of
reads, not a latency result.

During rollout compare D1 rows read and written, initial query payload size and R2 range reads at matching times in
the compaction cycle. One logical upsert can also write an index entry. A full page with interleaved keys may still
need every run. Keep the existing 28-request peak test and latency threshold.

### PUT-resilient fixed-eight trial — not accepted (#1147)

The merged candidate combined the five-minute/two-minute statement-clock planner and fixed eight-input ordinary minimum
with bounded immutable-output PUT retries. It was the **full fixed-eight-plus-PUT-retry change from the quarter-hour
baseline**, not a PUT-only production change. Its trial was rejected at the pre-full entry gate: the queue observation
reported **backlog count 4**, rather than the frozen zero-backlog requirement. **No peak benchmark requests were made**.
This rejection supplies no latency result and does not establish a runtime failure. The candidate is not retained or accepted.

This source restores the matched quarter-hour implementation, configuration, CT tests and root cadence audit to the known
baseline. Fifteen-minute windows, the ten-minute age floor and invocation-time T0 timestamps return; the independent six-slot
reader fix remains. The actual quarter-hour trigger was verified restored at `06:44:13.345` UTC on 2026-11-03. The full
fifteen-minute propagation interval was due to end at `06:59:13.345` UTC. At source-restoration preparation (`06:47` UTC), native
baseline-version restoration was pending; consult #1147 for subsequent serving-state verification.
Source restoration is not proof of the version serving in production. Verify matched code and registered triggers separately.

The unaccepted candidate retried only the verified PUT InternalError 10001 class, at most three attempts per immutable
output, with 1,100/2,200 ms backoffs; 429/10058 and other errors remained non-retryable under that policy. It kept each output
lease through backoff and counted output descriptors, actual PUT attempts and extra attempts separately. These offline
controls do not establish a production fix, causal cost neutrality or CPU/heap headroom. Failed, retried, in-flight and
uncaptured work remains incompletely attributed, and there is no automatic daily spend ceiling.

Preserve this entry-gate failure and its zero-call peak evidence separately from the earlier runtime/error and latency
trials below. Any future candidate must establish its own canonical full/drain proof, then pass one prospective same-hour
`:31` or `:45` peak while capture continues: all 28 responses HTTP 200, p95 strictly below 1500 ms, known-positive and
refused-caller controls, no 429 and before/after metadata parity. Closed-window cost/work review and the post-peak
owner-authenticated main-service product path remain required before retention. Do not reuse an earlier recovery or
retry a failed peak to declare this trial accepted.

### Size-aware five-minute candidate — rejected (#1147)

The five-minute candidate used phase-zero cutoffs, a two-minute floor and an eight-input ordinary T0 minimum. It accumulated
older eligible T0 runs by UTC creation hour; cap-closed chunks and full/recovery ticks bypassed the minimum. It also used
UTC D1 statement time after both R2 puts for T0 `created_at`, without changing object-attempt keys or metadata clocks.
The candidate is not retained. Its subsequent source restoration reinstated the matched quarter-hour trigger and fifteen-minute windows, invocation-time
T0 catalog timestamps and the ten-minute age floor. The independent six-slot reader limiter remains.

The 2026-11-03 `04:17` UTC canonical full plan contained **109 jobs over 2,450 inputs**. A compact-queue job raised an
exception, then retried and completed as applied with **10 outputs and 20 completion-reported GETs**.
All 109 unique full-plan jobs ultimately completed as applied. A successful retry does not satisfy the unchanged error-free full-recovery gate. **No peak benchmark requests were made**;
this trial has no latency result. A separate ordinary `04:22` plan also had a compact-queue exception, received at
`04:22:29.986` UTC (CPU 5,216 ms, wall 27,589 ms); it is not counted as a full-plan error. Authenticated dashboard
evidence identifies both recorded errors on the candidate as **PUT InternalError, code 10001**, at `17:18:16.194` and
`17:22:29.054` NZDT. This identifies the reported operation/error class, not the underlying cause; no retry fix is established.
The actual quarter-hour trigger was verified restored at `04:22:28.790` UTC. After the required fifteen-minute propagation
interval, the native version restoration completed successfully. Post-restore readbacks at `04:37:51` UTC verified the known
baseline version at **100%**, the quarter-hour trigger and unchanged main MCP; the current-secrets platform guard was
retained. An earlier timing-guard attempt at `04:37:26` UTC made zero API calls. Restoring source alone is not serving proof:
rollback must restore matched code **and actual registered triggers**, allow propagation, and verify both independently.

Preserve all earlier instrumentation failures and their zero-call peak evidence. In particular, the earlier `01:17` daily
full plan had **1,124 jobs over 4,994 inputs**; its old capture stopped after **850 unique applied jobs** with no exceptions
observed in that partial capture. Full completion was not verified, so it cannot establish acceptance. Other failed captures
and the local supervisor/authentication failures likewise cannot establish a latency result.

The bounded offline model reduced one late first-page query from **52 to 19 GETs**, while compaction GETs increased
**269 to 278**, output PUTs **39 to 48**, and planner SELECT executions **62 to 173**. These are modeled counts, not
production invoices or proof of CPU, heap, latency or workload headroom. Completion GETs/output descriptors do not fully account for failed attempts, retries,
in-flight and uncaptured work; global ledger changes do not establish causal candidate cost. There is no
claim of cost neutrality and no automatic daily spend ceiling. Existing row/input targets and exceptions, the API 1500 ms
deadline, six preparation slots, data formats and ENTRIES100/30/3 remain unchanged. Prior latency failures below remain rejected.

### Rejected experiments and restored baseline history

SQ-402 moved the compaction cron from `17 * * * *` to `2,17,32,47 * * * *`, planning T0 -> T1 every 15 minutes. It pairs
fifteen-minute T0 windows with that quarter-hour expression and a ten-minute age floor. The statement-clock/two-minute-floor
candidate below was rejected; hourly `:17` recovery, job row/input caps and read-memory budgets remain unchanged.
A five-minute paired cadence was evaluated but did not meet the
all-success latency gate, so it is not retained. Reader preparation and codec improvements remain independent of cadence.

An evaluated #1147 candidate kept that cadence and width, but aligned window ends to phase 7 minutes past each quarter hour:
`end = floor((now - age - phase) / width) * width + phase`, with a ten-minute age floor. At nominal ticks the cutoff
was ten minutes old rather than seventeen; delayed ticks could be older. It chunked eligible T0 inputs together across UTC
creation-hour boundaries, preserving the existing age ordering, input/row caps and coarse cuts. The experiment failed the
peak gate with **2/28 HTTP 503 responses and p95 1594.84 ms**, so it is not retained. The planner again uses UTC-aligned
fifteen-minute windows and creation-hour grouping. Compaction outputs keep job-time timestamps; downstream grouping rules and the existing
oversized-single-input exception are unchanged; no latency improvement or cost neutrality is established.

The next #1147 experiment changed T0 catalog scheduling from invocation time to canonical UTC D1 statement time after both
R2 puts, and lowered the age floor from ten to two minutes. It kept phase-zero windows, creation-hour grouping and cadence.
Statement time was not an exact transaction-commit timestamp; separate statements, clock skew or delayed publication could
still leave an old window for the next full `:17`. Earlier eligibility did not establish an actual residency bound.

The candidate's 2026-11-02 `19:17` UTC full recovery planned **102 jobs over 2,183 inputs**. All 102 unique jobs completed as
applied; the compact queue drained and the eligible T0 cutoff was clear. Caller refusal and positive controls passed. The
same-hour `19:31` peak then returned **27/28 HTTP 200 responses**, with **one HTTP 503 `ct_index_timeout`** and nearest-rank
**p95 1418.15 ms**. The unchanged gate requires every response to succeed as well as p95 below 1500 ms, so this candidate
was rejected despite its successful recovery and passing p95. No retry or relaxed threshold substitutes for that failed gate.

The prior production version was restored natively and independently verified at 100% on 2026-11-02 at `19:36` UTC; the main
MCP version and settings were unchanged. Source restoration returns the CT implementation to the pre-experiment baseline
(`e744fb57`): invocation-time T0 catalog timestamps, a ten-minute floor, UTC-aligned fifteen-minute windows and creation-hour
grouping. The independent six-slot reader limiter and catalog-retry regressions remain. No schema, object encoding, binding,
secret or registered trigger change is part of this restoration. Live latency acceptance remains open (#1147).

Recovery and the peak sample do not establish cost neutrality, downstream rewrite equivalence or a guaranteed residency
improvement. Completion-reported GETs and output descriptors omit failed or retried object operations; daily ledger deltas
include concurrent ingestion and compaction, and invocation CPU/wall metrics are not invoice totals or causal attribution.
Record actual queue health and catalog counts separately. The existing lack of an automatic daily spend ceiling remains.

On a forward phase-zero to phase-seven rollout, the first ordinary window can omit a seven-minute fragment from its
planning range. Those inputs remain readable. **Before retaining a future phase candidate, verify the first new full `:17` catch-up
plan includes all older eligible T0 inputs and its jobs drain successfully.** Record queue age, actual object GET/PUT and
CPU costs, then run both acceptance gates against the new source. Keep current secrets when rolling back to phase zero;
the reverse transition can overlap seven minutes of work, so preserve stale-input guards and verify a full recovery and drain.

Read preparation uses one six-slot read-and-decode limiter across the initial catalog scan and its single catalog retry.
Abandoned preparations retain their slots until they settle; retry rows cannot exceed that request-wide bound or leak
rows from the abandoned catalog. This does not cancel in-flight R2 reads or extend the API deadline.

For rollback from the five-minute pilot, restore the actual quarter-hour trigger while dual-compatible code is still serving,
allow fifteen minutes for trigger propagation, then deploy the matching fifteen-minute window. The handler also recognizes the
prior five-minute expression during propagation and recovers older eligible T0 windows; only an actual `:17` tick enables
snapshots and the other tiers. Only the quarter-hour expression is registered in configuration. Preserve the current caller read
credential and any separately authorized main service binding: an older version may carry obsolete secret metadata, so deploy
the matched source with current secrets inherited rather than blindly promoting an old artifact.

Check the first quarter-hour tick after deploy: one `ct_compaction_plan` line whose `tiers` is `[n,0,0]` away from `:17`, and a
`ct_compaction_job_done` line per job (`outputs`, `putMs`, `ms`, `outcome`). Measure actual T0 residency and queue age separately;
a planning window is not a guarantee that all resident T0 runs are younger than that window.

From SQ-491 on, a T0 -> T1 job closes its output at a coarse subset of the cuts (`coarseCuts` in `plan.ts`): at most 128
coarse ranges (`MAX_T1_RANGES`), down from about 940 cut ranges. Its `ct_compaction_job_done` line shows about one output per
coarse range that holds rows. It can show more than 128: `compact.ts` also closes a run at its size target (~36 MB raw), and
from SQ-518 on, a tier-1 run once its key filter reaches 32,768 entries (`KEY_FILTER_MAX_ENTRIES`), so every T1 run keeps a
filter. Roll-up jobs are tier 1 too. Each takes the runs of one stretch of a coarse range, in key order, and writes them back
at every cut inside it, one output per cut range it covers. A coarse range wider than one job (32 input runs) is rolled up
by several jobs. From SQ-518 on, a job whose runs are all key-disjoint is not planned, because merging it would only rewrite
them. So the hourly roll-up's job count levels off instead of rising each hour. To measure the saving, run `npx wrangler d1 insights bv-ct-index-cursors --sort-by writes --time-period 1d` once before the deploy
and again a day after it, and compare the compaction swap's `INSERT INTO runs` writes. Use that, not `ops_ledger.d1_rows`.
The ledger counts an insert as one row, but D1 bills each insert as five: the row plus its four index entries (measured locally
on the SQ-491 test catalog: 4,712 rows written for 942 output runs).

This redeploy is also required before `npm run deploy:prod` (step 8) will pass `check:sidecar-freshness`, because the live
version predates the sidecar source. The secret persists across versions, so no `--secrets-file` is needed. Rollback of a bad sidecar deploy:
`npx wrangler rollback --name bv-ct-index`.

## 6. Health checks and the first hour

The Worker has no `workers.dev` hostname and no route, so `/health` is only reachable through a service binding (or `wrangler dev
--remote`, step 7). Judge health from its own telemetry instead. All D1 commands are read-only:

```bash
D1="npx wrangler d1 execute bv-ct-index-cursors --remote --config packages/bv-ct-index/.wrangler.migrate.jsonc"

# a. Tailer ticks every minute: one ct_tailer_fanout line per tick, and one ct_tailer_tick line per shard (Ctrl-C to stop)
npx wrangler tail bv-ct-index --format json | grep --line-buffered -E 'ct_tailer_(tick|fanout)'

# b. Cursors advancing: updated_at moves and next_index grows; last_error empty for most logs. `behind` is how far each
#    log's head was ahead of its cursor at the last write. fresh_through (check d) does NOT show this.
$D1 --command "SELECT log_id, url, tree_size - next_index AS behind, updated_at FROM log_cursors ORDER BY behind DESC LIMIT 15"
$D1 --command "SELECT log_id, kind, next_index, tree_size, updated_at, last_error, last_error_at FROM log_cursors ORDER BY updated_at DESC LIMIT 30"
$D1 --command "SELECT COUNT(*) AS logs, SUM(next_index IS NULL) AS never_read, SUM(last_error_at >= updated_at) AS erroring FROM log_cursors"

# c. Runs landing: tier-0 runs appear within minutes; tier 1 after the first :17 compaction, tier 2 after UTC midnight
$D1 --command "SELECT generation, tier, COUNT(*) AS runs, SUM(rows) AS rows, SUM(bytes) AS bytes FROM runs GROUP BY generation, tier ORDER BY generation, tier"

# d. Index meta: current_generation, index_started_at, fresh_through (must keep moving forward)
$D1 --command "SELECT k, v FROM meta WHERE k IN ('current_generation','index_started_at','fresh_through')"

# e. The day's ledger
$D1 --command "SELECT * FROM ops_ledger ORDER BY day DESC LIMIT 3"
```

What good looks like in the first hour:

- `ct_tailer_tick` lines show `killed:false`, `cursorsWritten` above zero, `precerts` in the thousands, `errors` small or empty.
  A `subrequests` count near 3,000 means the shard used its whole fetch budget; that is normal while it catches up.
- `ct_tailer_fanout` shows `shards: 4`, an empty `failed`, and a `backlog` that falls from tick to tick. See 6b.
- `log_cursors.updated_at` is within the last few minutes for most logs. `never_read` is zero after a few ticks. A log whose
  `last_error_at` is not older than `updated_at` is currently erroring: one or two is normal, most of them is not.
- `runs` has tier-0 rows with `meta.fresh_through` within a couple of minutes of now, then tier-1 rows after the first `:17` mark.
  There is no `meta/index.json` object and no R2 listing endpoint in `wrangler`: the D1 `runs` table **is** the index of R2 objects.
  `r2_key` values look like `runs/t0/<ms>-<uuid>`; fetch one with `npx wrangler r2 object get bv-ct-index/<r2_key> --remote` if you
  must eyeball it (it is binary).
- Dashboard (Workers & Pages, `bv-ct-index`): no sustained error rate on the queue consumers, and `bv-ct-index-entries` and
  `bv-ct-index-compact` drain rather than grow. `bv-ct-index-tail` never holds more than a tick's four messages.

If a kill-switch or generation problem appears, see steps 9 and 10.

### 6b. The tailer falls behind the logs

Seen on 2026-10-22. `fresh_through` was current, but the 2027h1 shards were 13M to 68M entries behind their heads, about 651M in
total, and the gap was growing. Over 6.7 minutes the logs grew by about 212k entries a minute and the tailer read about 22k. A
certificate logged then would reach the index days later.

Why: one invocation ticked every minute with six lanes for 20 seconds, so it could make about 280 fetches. Each visit read at most
1,024 entries before the log went to the back of the queue, so a busy log got about one visit, about 1k entries, a tick. Google's
RFC 6962 logs serve 32 entries a page however many are asked for. Head reads that timed out on small logs used up lane time too.

The fix, in the tailer since 2026-10-23:

- The cron splits the logs into four shards, furthest behind first. It runs the paced Nimbus shard in the scheduler after
  dispatching its siblings to `bv-ct-index-tail`, `bv-ct-index-tail-b` and `bv-ct-index-tail-c`. Separate queues prevent a
  long Hetu read from delaying the start of unrelated shards. Dispatch each shard once and preserve its original ID.
  Each queue consumer invocation is its own top-level invocation, so each shard gets its own six header slots and subrequest
  limit. A service binding to the Worker itself would not: a Worker reached through a service binding shares the caller's
  connection limit ([Workers limits](https://developers.cloudflare.com/workers/platform/limits/#simultaneous-open-connections)).
- A shard starting at least 50 seconds after its scheduled tick is dropped unread (`ct_tailer_shard_skipped`, `skipped: "stale"`).
  The next tick plans from the saved cursors. Compare `scheduledAgeMs` with `queueAgeMs` at consumer start to separate
  time before enqueue from time waiting in the queue. Neither includes the shard's own fetch time.
- A visit asks for up to four pages or tiles of one log at once. RFC 6962 logs need matching short replies in a window
  before a page cap is learned (two cuts, or four for fewer than eight entries). A timeout beyond a gap still reduces
  parallelism. After 24 successful pages at a learned cap, a subsequent tick can try a larger page at the cursor.
- A request's timeout starts when it gets a header slot, not while it waits for one. A request that gets its slot after the fetch
  phase has ended is not sent, so queued requests cannot run into the next tick.
- A log's rows count as sent, for skipping the same rows on another log, only once its own sends have resolved.
- Start reads for up to 35 seconds, stopping by second 50, with at most 3,000 fetches per shard. Hetu 2027 uses at most
  two concurrent data reads with up to 20 seconds per read, finishing by second 55. Rows are sent once a log holds 2,000 of them, so memory stays
  flat: a held row costs about 400 bytes, and the four shards may share one 128 MB isolate.

**Before the first deploy**, create any missing queues. A producer bound to a missing queue fails the deploy.

```bash
npx wrangler queues create bv-ct-index-tail
npx wrangler queues create bv-ct-index-tail-b
npx wrangler queues create bv-ct-index-tail-c
npx wrangler queues create bv-ct-index-catchup
```

`bv-ct-index-catchup` carries the bounded catch-up reader's dispatch (one message per `log_backfill` row, each run for about
two minutes; `src/tailer/catchup.ts`). Create it BEFORE deploying a version that binds it, or the deploy fails.

Watch after the deploy (read-only):

```bash
# Same population as the API's entriesBehind, including retained cursors for inactive logs.
$D1 --command "SELECT SUM(MAX(tree_size - next_index, 0)) AS behind, datetime('now') AS at FROM log_cursors"
```

Use `ct_tailer_fanout.backlog` for active logs only. Compare samples an hour apart with the same active log set.
If the gap grows, inspect `ct_tailer_tick.lagging` by log. Compare `entriesRead` and `entriesSent` (the contiguous
prefix covered by completed sends) with the saved cursor delta. A completed send can still lose the cursor race.
Check `timeouts`, `rateLimited`, and `shortPages` alongside the per-shard `errors`. Account for every planned shard
using both `ct_tailer_tick` and `ct_tailer_shard_skipped`. More traffic also means
more queue messages, more tier-0 runs and more compaction. Check the cost watch (step 11) daily for the first week.

Before running `npx wrangler rollback --name bv-ct-index`, check the stored row and queue formats in section 9.

### 6a. Compaction stalled: tier 0 grows and tier 1 does not (SQ-362)

Seen on 2026-10-17: only the first `:17` cron after the 06:46Z go-live produced tier-1 runs. The planner made one T1 job per
clock hour with every T0 run of that hour. The go-live hour was a 14-minute partial hour: about 50 runs and 0.8M rows, and that
job fit. A full hour is about 235 runs and 3.4M rows. A T1 merge opens every input at once, because all T0 runs span the whole
keyspace. Measured in V8 on synthetic rows, that merge runs out of a 96 MB heap and takes about 34 s of CPU, so it cannot finish
inside the Worker's 128 MB isolate or its 30 s default CPU limit. The queue then retries it 3 times and drops it, since there is no
DLQ. The next hour re-plans the same oversized hours plus one more. The fix caps every T1 and T2 job at `MAX_JOB_INPUTS` (32) runs
and `MAX_JOB_ROWS` rows (`src/indexer/plan.ts`), and raises `limits.cpu_ms` to 300000. A 32-run job measured 4.5 s of CPU
and fit the 96 MB heap. `MAX_JOB_ROWS` was 1.5M at first; it is 750k since the 00:17Z 2026-10-18 T2 jobs of about 1.4M rows ran
out of the 128 MB isolate (SQ-363, see below).

Open point: the 13:17Z tail showed no compact-consumer invocation at all, not failed ones. Confirm which it was with the probe
below. After the fix deploys, each `:17` cron logs one `ct_compaction_plan` line (`jobs`, `tiers`, `inputs`), and each job logs a
`ct_compaction_job` line before it starts. A job that then dies on a limit is still named in the tail.

Read-only probe (operator-run):

```bash
D1="npx wrangler d1 execute bv-ct-index-cursors --remote --config packages/bv-ct-index/.wrangler.migrate.jsonc"
# Job sizes the old planner would build: T0 runs and rows per clock hour.
$D1 --command "SELECT substr(created_at, 1, 13) AS hour, COUNT(*) AS runs, SUM(rows) AS rows FROM runs WHERE tier = 0 GROUP BY hour ORDER BY hour"
# Kill switch across ALL ledger rows (isKilled reads MAX(killed), not today's row only)
$D1 --command "SELECT MAX(killed) AS killed FROM ops_ledger"
# Consumer configuration
npx wrangler queues info bv-ct-index-compact
# Get the queue_id for the exact bv-ct-index-compact queue, then read its backlog metrics.
node_modules/.bin/cf queues list
node_modules/.bin/cf queues metrics get "${COMPACT_QUEUE_ID:?set the verified compact queue ID}"
# Across one :17 mark: the plan line, job starts, and any non-ok outcome
npx wrangler tail bv-ct-index --format json | grep --line-buffered -E 'ct_compaction_plan|ct_compaction_job|bv-ct-index-compact|exceeded'
```

Catch-up: no manual step. The first `:17` cron after the deploy plans every T0 run stamped before the current hour. At about
235 runs an hour, that is about 8 jobs of at most 32 runs per backlog hour. For example, 30 backlog hours become about 220 jobs,
sent 100 per `sendBatch`. The consumer takes one job per invocation and scales out. Each job writes its own T1 runs, so tier 1 grows
and tier 0 drains to the current hour within that hour. A job re-planned by a later cron while it still waits in the queue is
harmless: the first swap wins and the duplicate returns `stale`. The T1 runs it writes are stamped with the cron time, so the whole
backlog reaches T2 at the next UTC midnight, in jobs capped the same way. Watch it with check c in step 6.

**T3 job size and the run writer's heap (SQ-363).** Measured before the first day's T3 merge (01:17Z on 2026-10-18), in V8 on
synthetic T2 layers calibrated like SQ-362's (the Sidequest verification folder, `SQ-363/measure-t3.mts`; heap capped at 128 MB, workstation load
average 7 to 43 during the runs):

| Codec | Input rows (overlapping T2 layers) | Result |
| --- | --- | --- |
| main 8d097bf8 | 1.2M (1), about one T2 job | out of memory at 128 MB |
| fixed | 1.2M (1) | 15 s CPU, 41 MB peak |
| fixed | 4.8M (4) | 61 s CPU, 36 MB peak |
| fixed | 9.6M (8), a first-day T3 range | 134 s CPU, 49 MB peak |

Two findings:

1. **Memory, every tier.** `createRunWriter` kept each output block's first key as a slice of the decoded input block. V8 keeps
   a sliced string's parent alive, so every output block pinned about one input block's text (~64 KB), and `OutputSink` holds
   every block index until the commit. A job's heap grew by about 110 bytes per output row, whatever its input count. A T2 job at
   the 1.5M-row cap could not fit 128 MB, and neither could a T3 job. The writer now copies the keys it keeps (`detached` in
   `src/codec.ts`), and the heap stays flat at about 15 MB through 2M output rows. **Without this deploy, the 00:17Z T2 jobs and
   the 01:17Z T3 jobs fail on memory.** A failed job is retried 3 times and then dropped, but nothing is lost: its inputs stay in the
   catalog, and every later cron plans them again.
2. **CPU, T3.** On the first day there are no T3 shards, so `cutsFor` returns only the fixed cuts, and one range holds a whole day
   of T2 for its keyspace: about 10M rows at the 2026-10-17 ingest rate. That is about 134 s of CPU, inside the 300 s limit but
   without a 2x margin. The bound: a T3 job takes every T3 shard of its range plus the oldest T2 runs, up to `MAX_T3_JOB_ROWS`
   (1.5M rows, about 21 s) and at least one T2 run. `cutsFor` also closes a range once its shards reach `MAX_T3_RANGE_ROWS`
   (750k rows), so the shards never use up a job's budget. Memory, not CPU, set these numbers: they were 6M and 3M until the
   00:17Z 2026-10-18 T2 jobs of about 1.4M rows ran out of the 128 MB isolate, and `MAX_JOB_ROWS` (T1, T2, re-cut) was halved
   from 1.5M to 750k at the same time. T2 runs past the budget wait for the next cron. A first-day range drains in
   a few crons.

Why sequential bounded merges (option b) rather than more fixed cuts (a) or splitting T3 output by rows (c): (a) bounds the first
day only by guessing how keys are distributed. `.com` alone outweighs every other suffix, and a fixed cut never adapts. (c) bounds
the output runs but not the job, which still reads every row of the range. (b) bounds every T3 job by a measured row budget, on
every day, and it keeps the invariants. T3 shards stay key-disjoint, because a job replaces every shard of its range. A job
rewrites only its own range. Partial progress is safe: reads merge T2 and T3 with the commutative `mergeObservations`, so a row
reads the same in either tier, and a job planned again over the same inputs returns `stale`. Readers see one consistent
generation, because each swap is one guarded D1 batch.

**Re-cut of straddling T2 runs (SQ-363 follow-up).** A real-data rehearsal on the 2026-10-17 catalog (all 214 T1 runs fetched
read-only, planned with the deployed planner, merged with the deployed codec under a 128 MB heap) showed every planned job fits:
18 T2 jobs at most 28 s CPU and 55 MB, and the first T3 cron's largest job 109 s and 42 MB. But the first day's T2 runs are cut
only at the fixed cuts, so each spans about half the name keyspace. Once T3 shards add cuts, those runs straddle them, and the
planner joined every range they touch back into one T3 job. That job rewrote all of that keyspace's shards for about one T2 run a
cron: about 17 crons of about 7M rows each to finish day 1. Now a T2 run that spans a cut never goes to T3. A bounded T2 -> T2
job (`MAX_JOB_INPUTS` / `MAX_JOB_ROWS`) first rewrites it closed at the current cuts, and the next cron merges each range's pieces
in its own T3 job. On the rehearsal catalog, the second T3 cron plans 4 re-cut jobs (each at most 1.47M rows, under the 1.5M cap of the time; the cap is now 750k) plus a T3 job for
the one range that was already settled. If cuts move later, a run that straddles again is simply re-cut again.

**How the cuts are chosen (#1341).** `cutsFor` in `plan.ts` walks the T3 shards in key order and makes a shard's first key a
cut only by position: after 24 shards without a cut (`GROUP_MAX_SHARDS`), or when the shard would take its range's shards past
`MAX_T3_RANGE_ROWS` (750,000 rows). It always keeps the two fixed cuts at the edges of the sibling keyspace. No key is a cut
for its content, so the number of ranges follows rows / 750,000 (and is at least shards / 24), not the number of rewrites.
Until #1341 a first key was also a cut whenever its hash was 0 mod 8 (`GROUP_SHARDS`). Jobs close their output at every cut,
so such a key stayed a shard boundary and stayed a cut, and every rewrite made new size-made boundaries, each with a 1-in-8
chance of becoming another cut. Cuts only accumulated: 8,091 ranges for 9,758 shards on 2026-12-15. Each range costs the
hourly roll-up, the daily T1 -> T2 step and the T3 step at least one output run, which is an R2 put and a catalog insert.
Replayed on the 2026-12-15 catalog, the positional rule gives 1,819 ranges against 8,320 under the hash rule
(`indexer-cuts.test.ts` rewrites tier 3 thirty times: 34 ranges for 798 shards, against 1,264 for 1,661 under the old rule).
Positional cuts may move when shard boundaries move. The same replay measured zero re-cut outputs from that, because tier-2
runs are planned and consumed against the same cuts within one daily pass. On the first plan after the deploy most ranges
merge. Runs planned under the old cuts either sit inside one new range or straddle a new cut: a straddling T2 run is re-cut,
any other run joins its neighbours' job (`components`), and no T3 job passes `MAX_T3_JOB_ROWS` because the row cap still
closes each range.
Deploy this change outside 00:17 to 01:17 UTC: in that hour the day's tier-2 runs have been planned against the old cuts
and not yet consumed, so a switch there adds re-cut jobs and second T3 passes on the first day (about 800 extra
outputs in the replay).

Watch after the deploy: at 00:17Z, `ct_compaction_plan` should list tier-2 jobs, with no `exceeded` lines. From 01:17Z, tier-3
jobs should start, with at most one per range per cron. From 02:17Z, expect tier-2 re-cut jobs alongside them (the straddling first-day runs), then several tier-3 jobs a cron. Tier 2 should shrink over the next few crons. The step-6 probe above
shows tier 2 rows draining.

## 7. Benchmark and latency gate (before the repoint)

Both gates must pass before step 8. If either fails, **STOP**: that is the contract's "Reopen if" clause, and the repoint does not happen.

**7a. The benchmark.** Run `packages/bv-ct-index/bench/RUNBOOK.md` end to end unless its numbers are already recorded on the US-12
story. It deploys a throwaway `bv-ct-index-bench` Worker with its own bucket and database and deletes them at the end. Pass criteria,
from that file:

Measure the merge with `fetch=window`, which imports production's `windowedBlockReader` and shared memory budgets. Keep
`fetch=block` and `fetch=object` as separately reported diagnostics: the former serializes individual block GETs and does not
represent production compaction. Retain any failed diagnostic receipts. Changing the measurement to the shipped reader does
not change the CPU, wall-time or memory thresholds below; a failed production-window measurement still blocks activation.

| Measure                                   | Pass     | Hard ceiling |
| ----------------------------------------- | -------- | ------------ |
| Query p95, in-Worker, placement off       | < 600 ms | 1500 ms      |
| Merge CPU (`cpuTime` from `wrangler tail`) | < 30 s   | 30 s         |
| Merge wall time                           | < 30 s   | 30 s         |
| Merge memory (`peakBytesEstimate`)        | < 100 MB | 128 MB       |

**7b. Latency of the real index.** Time `/enumerate` against the live index for these seven domains: `govt.nz` (a public suffix,
a pure range scan), `amazonaws.com` and `microsoft.com` (apexes with rows in almost every run, so every live tier-0 run is opened),
and the ordinary `blackveilsecurity.com`, `example.co.nz`, `spacex.com` and `x.com`. The sidecar has no public URL, so use a remote
dev session: it runs the same code on Cloudflare against the **real** R2 and D1 bindings, serves on localhost, and does not fire the
crons or consume the queues.

**Run it at peak tier 0, between :30 and :45 past the hour**, and late in the UTC day if you can: that is when a read opens the most
runs (every live tier-0 run, plus each range's live tier-1 runs: the last roll-up's output, and the runs stamped :02, :17 and :32 of
this hour, which the roll-up leaves alone until the next :17). A run just after :17, or just after a drain,
measures the easy case and does not count. For the retained quarter-hour cadence, choose a pre-tick peak such as `:31`, finishing before the following `:32` tick. After a cadence transition, allow the first `:17` catch-up plan to drain
older windows before measuring the new steady state. Record the tier-0 count with the result:

```bash
npx wrangler d1 execute bv-ct-index-cursors --remote --config packages/bv-ct-index/.wrangler.migrate.jsonc \
  --command "SELECT tier, COUNT(*) AS runs FROM runs WHERE generation = COALESCE((SELECT CAST(v AS INTEGER) FROM meta WHERE k = 'current_generation'), 1) GROUP BY tier"
```

```bash
# Terminal 1 (leave running). Use a private preview-only read key, never the production admin key.
# In the gitignored remote-dev config, include CT_INDEX_KEY_BV_MCP in secrets.required:
# Wrangler filters .dev.vars / --env-file entries to the names declared there.
# These ephemeral preview credentials authenticate only the remote-dev instance; they rotate no production secrets.
umask 077
printf 'CT_INDEX_ADMIN_KEY=%s\nCT_INDEX_KEY_BV_MCP=%s\n' "$CT_PREVIEW_ADMIN_KEY" "$CT_PREVIEW_READ_KEY" > packages/bv-ct-index/.dev.vars
npx wrangler dev --remote --config packages/bv-ct-index/.wrangler.migrate.jsonc

# Terminal 2, between :30 and :45: 7 domains x 4 samples
umask 077
mkdir -p .dev
printf 'authorization: Bearer %s\nX-BV-Caller: bv-mcp\n' "$CT_PREVIEW_READ_KEY" > .dev/ct-index-preview.headers
for d in govt.nz amazonaws.com microsoft.com blackveilsecurity.com example.co.nz spacex.com x.com; do
  for i in 1 2 3 4; do
    curl -sS -o /dev/null -w "%{time_total} %{http_code} $d\n" \
      -H @.dev/ct-index-preview.headers "http://localhost:8787/enumerate?domain=$d"
  done
done | tee latency.txt
sort -n latency.txt | awk '{ t[NR] = $1 } END { i = int(0.95 * NR); if (i < 0.95 * NR) i++; print "n=" NR " p95_s=" t[i] }'
awk '$2 != 200' latency.txt    # must print nothing
```

Pass: **p95 under 1.5 s and every status 200, `amazonaws.com` and `microsoft.com` included**. There is no exemption for big apexes
(operator ruling, 2026-10-26). A `503` with `ct_index_timeout` means the API's own 1500 ms budget tripped, which is a failure of this
gate. The laptop round trip is inside the number, so it is conservative. The in-Worker figure is the one the
benchmark reports. Record the result with `story_log` on US-12.

For `ct_index_api_fault`, compare `storage.catalog.pending`, `storage.blocks.pending` and `storage.lookahead.pending`.
A pending block may be speculative. A pending lookahead means a full page is still waiting for evidence of another live
row or exhaustion. A zero pending count alone cannot establish the cause of a timeout.

The v3.129.10 measurement on 2026-12-17 (`22:31` UTC, after a reconciled `22:17` plan of 191 jobs over 4,559 inputs,
194 T0 runs at the peak) returned **27 of 28 HTTP 200 with one `amazonaws.com` 503 `ct_index_timeout`; p95 1220.96 ms**.
It failed on the all-success requirement and was not rerun. The fault line showed 43 block reads started and 6 pending
at the deadline. The first-row hints above are the response to it.

After the first-row hints were deployed (2026-12-17 `23:37` UTC), two entry gates failed and **no peak requests were
made**, so the candidate has no latency result yet. The `00:17` UTC plan (180 jobs over 4,230 inputs, mostly the daily
T1 to T2 roll-up) drained with all 180 unique jobs applied, but one compact-queue invocation raised an R2 PUT error
(code 10058, concurrent requests for the same object) before its retry applied. The `01:17` UTC plan was the daily T3
plan, **2,025 jobs over 11,062 inputs**; the compact queue still held 1,568 messages at `01:25:36` UTC. Avoid both
hours for a trial: measure after a quarter-past plan that is neither of the two daily ones.

The first trial that met its entry gate ran on 2026-12-18 at `02:31` UTC against the deployed first-row hints. The
`02:17` plan had 119 jobs over 3,507 inputs; all 119 unique jobs applied with no failed invocation, and the compact
queue was empty before and after. At the peak there were 252 T0 runs and 4,917 T1 runs. Caller controls passed
(matching caller 200, other caller 401, no credentials 401). The result was **28 of 28 HTTP 200, p95 1098.98 ms**
(median 289.95 ms, maximum 1205.08 ms, the first `amazonaws.com` request). This passes the unchanged gate at that
hour. It was early in the UTC day, when T1 holds the fewest runs, so a trial in the hour of the failed `22:31`
measurement was still required.

That trial ran the same day at `22:31` UTC. The `22:17` plan applied all 155 unique jobs with no failed invocation, the
compact queue was empty, and the caller controls passed. There were 166 T0 runs and 3,563 T1 runs before it. The result was
**28 of 28 HTTP 200, p95 972.91 ms** (maximum 1032.18 ms). Both hours pass the unchanged gate, so the latency acceptance is
settled. In production, all 1,086 `/enumerate` requests in the seven days to 2026-12-26 answered 200.

The retained-baseline #1147 measurement failed: **2 of 28 requests returned 503 and p95 was 1573.98 ms**. Keep that
failure with the evidence. The phase/coalescing candidate also failed its peak gate (2/28 HTTP 503, p95 1594.84 ms) and
was rejected. The request-wide retry limiter is retained as a correctness fix; passing offline regressions, a binding
activation, or a smaller planner job count does not satisfy either live gate.

Before counting samples, prove a known-domain read returns 200 with the matching caller and 401 with a different caller.
Authentication/setup failures are not latency samples. Keep failed acceptance runs as well as the rerun; a diagnostic route
outside the API deadline is not an acceptance substitute. Remove preview credentials and stop the remote-dev session afterward.

Doctrine-dependent handling follows bv-cc `2e2fc95` (2026-10-28): verify ownership, preserve secrets, obtain explicit approval
for provisioning and activation, and keep unavailable coverage explicit.

This remote-dev path was written without being run against the account (the documentation ticket had no account access). If `wrangler dev
--remote` refuses this config (for example over the queue bindings), do not work around it by giving the sidecar a `workers.dev`
route or by repointing first: record the refusal on the US-12 story and ask for a decision.

## 8. Repoint `BV_CERTSTREAM`

`BV_CERTSTREAM` is a service binding. It lives in the **private overlay** `.dev/wrangler.deploy.jsonc` (gitignored; the public
`wrangler.jsonc` does not declare it). Since 2026-08-21 the overlay has **no** `BV_CERTSTREAM` entry: it was removed because the name
`bv-certstream-worker` holds a foreign application (see the comment in the overlay). Add the entry, pointing at `bv-ct-index`:

```jsonc
"services": [
  { "binding": "BV_CERTSTREAM", "service": "bv-ct-index" }
]
```

Overlay `services` merge by `binding` name (`scripts/lib/overlay-merge.mjs`), so only this entry changes. Then, in this order:

1. Give bv-mcp its own read key, not the admin key. Generate one value, then set it on both sides:
   `printf %s "$BV_MCP_READ_KEY" | npx wrangler secret put CT_INDEX_KEY_BV_MCP --name bv-ct-index`, then
   `printf %s "$BV_MCP_READ_KEY" | npx wrangler secret put BV_CERTSTREAM_ADMIN_KEY --config .dev/wrangler.deploy.jsonc`. bv-mcp
   sends `X-BV-Caller: bv-mcp` with it, so it works for bv-mcp alone.
2. `npm run deploy:prod` (or `npm run deploy:prod:staged`, then `npm run deploy:prod:promote`, if you want the staged flow).
3. Verify through the product. Call `discover_subdomains` for a domain the index should know (use the owner key, see
   `bv-mcp-operations`), and look in `wrangler tail` for the `ct_source` log line: source `certstream` with outcome `ok`, not
   `http_error` (a 401 means the keys differ) and not `timeout`. Expect thin results for an apex whose certificates predate
   `indexStartedAt`: that is the forward-only index, not a fault.

bv-mcp spends up to 8 s on `/enumerate` and another 8 s on `/sans` of its 24 s budget, so a slow owned source starves crt.sh and
CertSpotter behind it. That is why the p95 gate in step 7 exists.

## 9. Rollback

- **Binding**: remove the `BV_CERTSTREAM` entry from `.dev/wrangler.deploy.jsonc` (never point it back at
  `bv-certstream-worker`) and `npm run deploy:prod`. bv-mcp then uses crt.sh and CertSpotter alone. The sidecar keeps running and
  indexing.
- **Sidecar deploy**: `npx wrangler rollback --name bv-ct-index`. **Exception:** once `CERT_DETAILS` has been on (section 9b),
  never roll back to a version older than the one that added it. Older versions cannot read the stored details.
  **Exception:** once `LAST_ISSUED` has been on (section 9c), a run with 9- or 15-column name rows may exist, so never roll
  back to a version older than the version ID recorded in §9c step 1. Older versions throw on those rows, and compaction carries them
  forward. The safe retreat is to turn `LAST_ISSUED` off and deploy: new rows go back to the old widths, and stored ones
  stay readable.
  **Queue compression (#1341)** requires a consumer that reads both formats whenever compressed messages might be in
  flight. Follow section 9d before changing versions.
  **Cron schedule (SQ-402, SQ-412):** a rollback restores the old code, not the schedule. The schedule can retain the newer
  trigger string, while dispatch matches the exact `COMPACTION_CRON` string compiled into the code. A mismatch
  in older code can disable **all** compaction ticks, including `:17`, while ingestion continues. The transition-compatible
  version accepts both expressions. To return to a pre-compatible version, restore the old trigger while compatible code is
  still running, observe propagation and old-schedule execution, then restore the old code/window. Restore matching code, T0 window length and
  actual trigger string together. After any rollback, watch `wrangler tail` across a configured firing: the sign that compaction stopped is that NO
  `ct_compaction_plan` line appears. Do not rely on a `ct_cron_unmatched` line: the current code logs one for any schedule it
  has no case for, but a rolled-back version older than SQ-412 logs nothing at all. After a rollback past SQ-402, re-deploy
  the triggers from that version's commit, or roll forward instead.
- **Known cost, not a defect (SQ-402 N2):** the `:17` full tick re-plans T0 runs from earlier windows whose job is still queued or
  unswapped, under new job ids. The swap guard makes this safe: the second job to reach a shared input returns `stale` and writes
  no catalog rows. The cost is wasted merge work, an orphan output object the weekly GC removes, and, when the first job is slow,
  an extra hour before that window's runs leave tier 0.
- **Index contents** (a bad compaction, a bad snapshot): roll the catalog back to a retained generation. The previous generation is
  kept for a week after each weekly snapshot.

  ```bash
  $D1 --command "SELECT generation, COUNT(*) AS runs FROM runs GROUP BY generation"
  $D1 --command "UPDATE meta SET v = '<generation to restore>' WHERE k = 'current_generation'"
  ```

  Pick a generation that has `runs` rows: pointing at one with none leaves the index empty for readers. This is one write and takes
  effect on the next request. Objects are only deleted when no generation references them, so the older
  generation's files are intact.

### 9b. Certificate details (`CERT_DETAILS`)

The tailer can store, on each name, the details of the certificate it came from: its start date, serial number, key type and
size, signature algorithm, and how many names it covers. `/cert-meta` returns them, so callers can show key strength without asking
CertSpotter. The details come from the CT log entry itself. The certificate-chain check is not among them, because that needs the
site's live certificate chain.

The `CERT_DETAILS` var switches this. Unset, or any value other than `on`, stores no details. It is off by default for one reason:
**older versions of this Worker cannot read a row that has details**, and compaction carries the details forward, so they never
disappear by themselves. Turn it on in two steps:

1. Deploy a version that contains the details reader (any version since this section was added), with `CERT_DETAILS` unset. Watch
   a day of normal health (section 6). Rolling back is still safe at this point.
2. Set `CERT_DETAILS: bindings.text('on')` in `cloudflare.config.ts` (and `"vars": { "CERT_DETAILS": "on" }` in `wrangler.jsonc`),
   merge, and deploy. From here on, a rollback must go to a version that reads details, never to an older one.

What to expect: details appear only for certificates logged after step 2. A name whose latest certificate was logged earlier
answers `/cert-meta` with null detail fields, so callers keep their other source for those. Most certificates renew within 90
days, so coverage grows over the following weeks. Each name row grows by about 80 bytes before compression (six fields; a typical serial alone is 32 to 36 hex characters).

Turning it off again stops new details but does not remove stored ones.

### 9c. Latest issue date (`LAST_ISSUED`)

Each name row holds `firstSeen`, the earliest start date of any certificate seen for it. With this switch on, it also holds
`lastIssued`, the latest one, so a name re-issued on an incident day shows even when its first certificate is old. `/enumerate`
entries and `/cert-meta` return it (see `docs/design/bv-ct-index-query-api.md`).

The `LAST_ISSUED` var switches this. Unset, or any value other than `on`, records nothing: the tailer queues no `lastIssued`,
the indexer drops any it is sent, and every stored row is byte for byte what the code before it wrote (7, 8, 13 or 14 columns).
The reader takes rows with or without it whatever the switch says. It is off by default for one reason: **older versions of
this Worker cannot read a row that has it** (9 or 15 columns), and compaction carries it forward. Turn it on in two steps:

1. Deploy a version that contains the latest-issue-date reader (any version since this section was added), with `LAST_ISSUED`
   unset. Then record its Worker version ID:

   ```bash
   npx wrangler deployments list --name bv-ct-index   # record the new version id, shown at 100%
   ```

   Write that ID down where the next operator will find it (the release notes or the deploy ticket): it is the rollback floor
   for this feature. Then watch a day of normal health (section 6): compaction applying, `/health` fresh, no
   `ct_index_api_fault` lines in `wrangler tail`. Rolling back is still safe at this point.
2. Set `LAST_ISSUED: bindings.text('on')` in `cloudflare.config.ts` (and `"LAST_ISSUED": "on"` under `vars` in `wrangler.jsonc`),
   merge, and deploy. From here on, never roll back to a version older than the version ID recorded in §9c step 1 (section 9).
   To check it took: an hour later, `/cert-meta` for a name issued since step 2 answers `lastIssued.status: "observed"`.

What to expect: values appear only for certificates logged after step 2. Every other name answers `lastIssued` as
`not-assessed` with reason `last-issued-not-recorded`. An observed value carries `coverage: "since-recording-began"`: when the
name's row also holds certificates from before step 2, a later one among those was never recorded, so the value is a lower
bound. Each name row that has it grows by about 11 bytes before compression (12 when it has no `loggedAt`); on synthetic rows
that was about 1 to 2.5 bytes per row compressed.

Turning it off again stops new values but does not remove stored ones, and the reader keeps reading them. That is the safe
retreat if something goes wrong after step 2.

### 9d. Entries queue compression (`QUEUE_COMPRESSION`)

An old consumer acknowledges and drops a compressed message as malformed. The sender has already advanced its cursor,
so that loses observations. Deploy the reader before enabling either writer.

1. Deploy the dual-format reader with `QUEUE_COMPRESSION` unset. Both the live tailer and catch-up reader still write plain
   batches. Record the Worker version ID from `npx wrangler deployments list --name bv-ct-index` at 100%. Verify that
   the deployment has propagated, consumers are processing entries and older consumers have finished.
2. In a separate change, set `QUEUE_COMPRESSION: bindings.text('on')` in the CT Worker’s `cloudflare.config.ts` and
   `"QUEUE_COMPRESSION": "on"` under `vars` in its test `wrangler.jsonc`. Deploy and check the entries backlog, index
   freshness and malformed-message logs. Producers send a v2 envelope only when it is smaller than the plain JSON.
   Both formats can arrive in the same batch.

**Switching it off.** Either of these:

- `npx wrangler rollback b93238c1-021e-43db-ad7a-117875a1add9 --name bv-ct-index` (version 47: reads both formats, writes
  plain). This also undoes anything deployed after version 47.
- Remove the two `QUEUE_COMPRESSION` lines (`cloudflare.config.ts`, `wrangler.jsonc`) with their audit test in
  `test/audits/infra-probe-wrangler.audit.test.ts`, and deploy. In `wrangler.jsonc`, also remove the comma left after
  `"CERT_DETAILS": "on"`, or the audit file cannot parse it.

**Never roll back past version 42.** Versions before it cannot read compressed messages, and queued messages, retries and
deliveries in flight can still be compressed after the producers stop. The kill switch (step 10) also stops the consumer
that reads them, so the queue does not drain while it is on. Do not remove the code that reads compressed messages until all
compressed producers have stopped and the queue, retries and deliveries in flight have drained.

**What to watch.** Lines containing `dropping malformed message` stay at 0, and the average entries queue message falls to
under 64 KB (`backlog_bytes` divided by `backlog_count` from `cf queues metrics get`).

## 10. Kill switch and the ops ledger

`ops_ledger` has one row per UTC day (`r2_class_a`, `r2_class_b`, `d1_rows`, `killed`). **`killed = 1` on any row** stops every
writer (tailer, indexer, compaction planner and jobs, weekly snapshot). Reads continue, so bv-mcp keeps working on what is already
indexed. A kill survives UTC midnight until cleared. Queue messages wait: the indexer retries with a long delay, and a message survives about 3 hours of kill under `max_retries 3`.

```bash
# Stop all writers now
$D1 --command "INSERT INTO ops_ledger (day, killed) VALUES (date('now'), 1) ON CONFLICT (day) DO UPDATE SET killed = 1"
# Resume
$D1 --command "UPDATE ops_ledger SET killed = 0"
```

**There is no automatic spend ceiling.** Nothing compares the ledger to a threshold and flips `killed`: the switch is manual, so the
cost watch below has to be done by a person, or by a scheduled check someone adds later.

## 11. Cost watch

Estimate to compare against: **about $20 to $35 per month** (SQ-340, R2-backed forward-only index). It is an estimate from
a 58-second CT sample and ±30% volume, not a measurement. The first tick projected about 115M precerts/day against the ~41M the
estimate assumed (single-tick extrapolation, **unverified**), so check the real daily totals in the first days, not the first month.

**Daily automatic check.** The main Worker's daily cron (`0 8 * * *`, `handleDailyDigest`) reads yesterday's (UTC) row of the ledger
through `BV_CERTSTREAM` (the read-only `GET /ops/ledger?days=N` route, N from 1 to 14, which answers the admin caller and the `bv-mcp`
caller only; the main Worker's key slot holds the `bv-mcp` read key, and every other read caller is refused) and sends one alert when
`r2_class_a` is above 250,000 or `d1_rows` is above 1,700,000 for that day. Equality does not trigger an alert. The alert names the day, both numbers and both ceilings. It only alerts: it never sets the kill switch, and it sends nothing when
the binding or token is absent or the sidecar does not answer 200 (a non-200 answer is logged as `ct_index_ledger_unavailable`). When the ledger has
no row for yesterday it sends nothing and logs `ct_index_ledger_day_missing`; it never alerts on an older day. On 2026-12-25 UTC the ledger recorded 119,453 R2 Class A writes and
1,152,946 D1 rows. The ceilings are about 2.09 and 1.47 times those counts, respectively. Track queue operations separately.
Adjust the ceilings when the baseline changes (`CT_INDEX_R2_CLASS_A_DAILY_CEILING`, `CT_INDEX_D1_ROWS_DAILY_CEILING` in `src/scheduled.ts`).

Daily, for the first week and weekly after:

```bash
$D1 --command "SELECT day, r2_class_a, r2_class_b, d1_rows, killed FROM ops_ledger ORDER BY day DESC LIMIT 7"
```

Read the columns carefully, because they do not mean the same thing across writers:

- `r2_class_a` is the indexer's and compactor's R2 puts. This is the one that is billed as R2 Class A.
- `r2_class_b` is **not** R2 reads. The tailer adds its CT-log fetches and queue sends here.
- `d1_rows` mixes two measures: the tailer adds D1 rows read plus written, the other writers add an estimate of rows written. Use
  it as a trend, not a bill.

Price R2 against the current list price (Standard storage as checked 2026-10-17: Class A $4.50 per million, Class B $0.36 per
million, storage $0.015 per GB-month; free tier 1M Class A, 10M Class B, 10 GB-month per month; re-check the pricing page). At
that price a ledger `r2_class_a` of 1M per day (30M a month) is about $130 per month after the free tier. For R2 Class B (reads by queries), R2 storage, and **Queue
messages per day**, use the dashboard: R2 > `bv-ct-index` > Metrics, and Queues > `bv-ct-index-entries` and `bv-ct-index-compact` >
Metrics. If the projection for the month is well past the estimate, set the kill switch (step 10), then decide.

## 12. Fleet registration (cross-repo operator step)

This is a change in **bv-web-prod**, not here. bv-web-prod's `check:fleet-drift`, `check:fleet-ownership-labels` and the
worker-fleet census must know the Worker exists, or it reads as UNATTRIBUTED. The precedent is the other bv-mcp sidecars:
`bv-whois` and `bv-infra-probe` are recorded under `attributed` in `config/fleet/foreign-worker-attribution.json` (owner `bv-mcp`)
and appear in neither `config/fleet/deploy-manifest.json` nor `config/ops/technical-ownership.json`, because the deploy manifest
requires a one-to-one match with a wrangler config **on disk in bv-web-prod** and `bv-ct-index`'s config lives here. Add this under
`attributed` (checked against bv-web-prod at commit `e1574a574`; the checks themselves were not run from this repo):

```json
"bv-ct-index": {
	"owner": "bv-mcp",
	"evidence": "declared in bv-mcp packages/bv-ct-index (cloudflare.config.ts); bv-mcp service-binds it as BV_CERTSTREAM once the repoint lands; sibling of bv-whois and bv-infra-probe",
	"disposal": "NEVER DELETE after the repoint: it is discover_subdomains' primary CT source and a missing deployment blocks bv-mcp's next deploy (check:sidecar-freshness). It owns R2 bucket bv-ct-index, D1 bv-ct-index-cursors and queues bv-ct-index-entries, bv-ct-index-compact, bv-ct-index-tail and bv-ct-index-catchup; the index is forward-only and cannot be rebuilt from the logs."
}
```

If bv-web-prod's gates still ask for the two files named in the original ticket, the manifest entry shape (schema
`config/fleet/deploy-manifest.schema.json`; `config` must name a real file in that repo, so add a stub only if that repo agrees
to hold one) and the ownership row are:

```json
{ "name": "bv-ct-index", "owner": "bv-mcp", "config": "<path of a config that exists in bv-web-prod>", "deployClass": "standalone", "dependsOn": [], "requiredSecrets": ["CT_INDEX_ADMIN_KEY"] }
```

```json
{
	"systemKey": "ct-names-index",
	"title": "Owned Certificate Transparency names index",
	"workerNames": ["bv-ct-index"],
	"technicalOwnerRef": null,
	"statusReason": "No owner review has occurred.",
	"evidence": null,
	"runbookUrl": null,
	"reviewDueAt": "2026-11-27"
}
```

`deployClass: "standalone"` and the `dependsOn` / `requiredSecrets` values are a proposal, not a measured fit; adopt only what
bv-web-prod's schema and checks accept.
