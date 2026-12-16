# bv-ct-index

An owned Certificate Transparency (CT) names index, deployed as the Cloudflare Worker `bv-ct-index` (US-12). It reads new
certificates straight from the public CT logs, keeps one row per distinct hostname, and answers the three routes bv-mcp already
calls on its `BV_CERTSTREAM` service binding: `/enumerate`, `/sans` and `/cert-meta`. It replaces the third-party-backed
`bv-certstream-worker` path for `discover_subdomains` and SAN correlation, so those tools no longer depend on a CertSpotter plan
quota or on crt.sh being reachable.

- Operator runbook (provision, deploy, latency gate, repoint, rollback, kill switch, cost watch, fleet registration):
  [`docs/bv-ct-index-runbook.md`](../../docs/bv-ct-index-runbook.md)
- Short deploy reference: [`DEPLOY.md`](./DEPLOY.md)
- Query API, status codes and 503 codes: [`docs/design/bv-ct-index-query-api.md`](../../docs/design/bv-ct-index-query-api.md)
- Benchmark that gates the first production use: [`bench/RUNBOOK.md`](./bench/RUNBOOK.md)

## Architecture

One Worker, two cron triggers, two queue consumers, three bindings. Source of truth: [`wrangler.jsonc`](./wrangler.jsonc) (test-only
config) and [`cloudflare.config.ts`](./cloudflare.config.ts) (deploy config); an audit asserts they agree.

```
(cron * * * * *) fan-out ──> queue bv-ct-index-tail ──> one tailer shard per message
CT logs ──> tailer shards ──> queue bv-ct-index-entries ──> indexer ──> R2 sorted runs (tier 0) + D1 catalog
                                                                                          │
                     (cron 2,17,32,47 * * * *) planner ──> queue bv-ct-index-compact ──> compaction jobs
                                                                                          │
bv-mcp  ──(service binding BV_CERTSTREAM)──> fetch: /enumerate /sans /cert-meta ──> IndexReader (D1 range select + R2 range GETs)
```

| Piece          | Where                 | What it does                                                                                                                                                                                                                                                                                                             |
| -------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Tailer         | `src/tailer/`         | Every minute, the cron splits the logs into four shards, the logs furthest behind first, and sends each shard as one message to the `bv-ct-index-tail` queue (`src/tailer/fanout.ts`), so each shard runs in its own consumer invocation with its own connection limit. Each shard reads the Chrome CT log list (cached up to an hour) and tails its share of every usable or qualified log whose temporal interval has not ended, except the Geomys and IPng operators, each from its cursor. It asks a log for up to four pages or tiles at once, keeps at most six requests waiting for headers (the platform limit per invocation), learns a log's page size (Google's logs serve 32 entries a page), and sends rows as it goes so its memory stays flat. It parses **precert leaves only** (23,414 of 23,417 sampled final certs embed their SCTs, so tailing precerts avoids counting each cert twice) and sends `ObservationBatch` messages. A log seen for the first time starts at its current tree size: the index is **forward-only**. |
| Indexer        | `src/indexer/write.ts` | Queue consumer (batch 100). Validates each observation against the key helpers and writes exactly one tier-0 sorted run to R2 plus a `runs` row in D1.                                                                                                                                                                  |
| Compactor      | `src/indexer/plan.ts`, `compact.ts` | Every 15 min the planner enqueues tier 0 → 1 jobs for the 15-min window that just came due; at :17 it also enqueues the rest (one key range each): the hourly tier-1 roll-up (a range's overlapping T1 runs from earlier hours of the day merge into one), 1 → 2 (per UTC day), 2 + 3 → 3 (shards of about 10 MB). T1 and T2 chunks target `MAX_JOB_INPUTS` (32) runs and `MAX_JOB_ROWS` (750k) rows, with the existing oversized-single-input exception; T3 targets `MAX_T3_JOB_ROWS` (1.5M) rows but must include all existing T3 shards of its range, and a T2 run that straddles a T3 cut is first re-cut T2 → T2. Output is streamed through `createRunWriter`, so a job holds one block per input, never a whole run; its output runs are put up to six at a time. |
| Generations    | `src/indexer/generations.ts` | Once a week the planner snapshots the catalog under a new generation. The previous generation stays for a week, so a rollback is one `UPDATE` (see the runbook).                                                                                                                                                         |
| Reader         | `src/indexer/read.ts` | `scan`, `siblings` and `meta`. One D1 overlap query selects the runs of the current generation whose key range overlaps the query, then block-index-guided R2 range GETs read only the blocks needed.                                                                                                                  |
| Query API      | `src/api/`            | The three routes plus open `GET /health`. Bearer auth. Budget 1500 ms per request.                                                                                                                                                                                                                                       |

The later PUT-resilient fixed-eight trial was not accepted: its pre-full queue observation reported backlog count 4 against a frozen zero-backlog entry gate, and no peak benchmark requests were made. This is an entry-gate rejection with no latency result or established runtime failure. This source restores the matched quarter-hour baseline and independent six-slot reader fix. The actual quarter-hour trigger was restored at 2026-11-03 06:44:13.345 UTC; at source-restoration preparation (06:47 UTC), native baseline-version restoration was pending, with the propagation interval due to end at 06:59:13.345 UTC; consult #1147 for subsequent serving-state verification. Prior trial history and cost limitations remain in the runbook.

The #1147 size-aware five-minute candidate was rejected after a compact-queue exception during its 2026-11-03 `04:17` UTC full plan (109 jobs, 2,450 inputs). All 109 unique full-plan jobs ultimately applied, including the affected job on retry (10 outputs, 20 reported GETs); authenticated dashboard evidence classifies the recorded errors as PUT InternalError code 10001, without establishing the underlying cause, and no peak benchmark requests were made. This source restores the matched quarter-hour baseline; the quarter-hour trigger was restored at 04:22:28.790 UTC and post-restore readbacks at 04:37:51 UTC verified the known baseline version at 100%, matching triggers and unchanged main MCP, retaining the current-secrets platform guard. See the runbook for historical failures and cost limitations.

### Data model

- **One row per distinct (apex, name)**: `firstSeen` (min), `notAfter` (max), `issuer`, `wildcard`. `*.x` is folded into `x` with
  `wildcard: true`. About 37.5 B/row raw and about 25 B/row compressed on disk (SQ-348/SQ-352 measurements).
- **Keys sort by reversed labels** (`nameKey` in `src/codec.ts`), so every name under an apex, or under a public suffix, is one
  contiguous key range. Labels must be printable ASCII; the tailer skips and counts anything else.
- **Sibling rows** (other apexes seen on the same certificates) live in a separate keyspace and are written only from certs with at
  most 32 apexes. They feed `/sans`.
- **Runs** are immutable sorted objects in R2 (`runs/t<tier>/...`), each split into ~64 KB deflate blocks with a block index stored in
  D1. The D1 catalog (`runs`, `meta`, `ops_ledger`, `log_cursors`) is the only index of what exists: R2 has no list-and-read path
  in the query route.

### Public suffixes (no rollup list)

An earlier draft kept a rollup table for allowlisted public suffixes such as `govt.nz`. The chosen design deleted it: because the
sort order is reversed labels, a query for `govt.nz` is an ordinary range scan over every name ending in `.govt.nz`, paged with a
cursor like any other large apex. There is no suffix allowlist to maintain. The apex rule is bv-mcp's own registrable-domain rule
(`tldts` with `allowPrivateDomains: true`), so `workers.dev` children are their own apexes. On `/sans`, a public suffix has no
registrable apex and answers a healthy empty list.

## Routes and auth

All routes are `GET ?domain=<hostname>` and need a bearer key (constant-time compare; an unset secret fails closed with 401). Two
kinds of key work:

- `CT_INDEX_ADMIN_KEY`, on its own.
- A **read key per calling Worker**, accepted only when the request names that Worker in `X-BV-Caller`: `bv-mcp`
  (`CT_INDEX_KEY_BV_MCP`), `bv-web-prod` (`CT_INDEX_KEY_BV_WEB_PROD`), `bv2-ops` (`CT_INDEX_KEY_BV2_OPS`), `bv2-recon`
  (`CT_INDEX_KEY_BV2_RECON`) and `bv2-certstream` (`CT_INDEX_KEY_BV2_CERTSTREAM`). The list is `READ_CALLERS` in
  `src/api/auth.ts`. Each is optional: an unset key refuses that caller, and rotating one touches no other caller.

Every answer carries `coverage.entriesBehind`: the log entries the tailer has not read yet, summed over every log. `freshThrough`
alone hides that, as it moves with every write however far behind the tailer is. A caller that needs recent certificates should
treat a large `entriesBehind` as "recent names may be missing" and keep its other sources. `GET /health` is the only open route and returns `{"ok":true,"worker":"bv-ct-index"}`. The Worker has no
`workers.dev` hostname and no route: it is reachable only through the `BV_CERTSTREAM` service binding.

bv-mcp sends `X-BV-Caller: bv-mcp` and its `BV_CERTSTREAM_ADMIN_KEY` secret as the bearer (bv-mcp falls back to
`BV_INTERNAL_DEV_KEY` when it is unset). That value must equal `CT_INDEX_KEY_BV_MCP` here, or the admin key. Setting only one side
makes every call 401, and bv-mcp then falls through to crt.sh.

| Route                 | Used by                                           | Notes                                                                    |
| --------------------- | ------------------------------------------------- | ------------------------------------------------------------------------ |
| `/enumerate?domain=d` | `discover_subdomains`                             | Up to 500 names per page; `&cursor=` for the next page.                  |
| `/sans?domain=d`      | `discover_subdomains`, SAN correlation            | Sibling apexes on shared certificates, up to 500.                        |
| `/ops/ledger?days=N`  | bv-mcp daily cost check                           | Read-only. The last N ledger days (1 to 14, default 2), newest first: `day`, `r2ClassA`, `r2ClassB`, `d1Rows`, `killed`. Answers the admin caller and the `bv-mcp` caller only; any other caller gets the same 401 as an unknown one. |
| `/cert-meta?domain=d` | `scan_domain` Cloudflare-CDN attribution          | Issuer of the exact name; `issuer: null` (HTTP 200) when never seen. With `CERT_DETAILS` on (runbook 9b), also `notBefore`, `serial`, `keyType`, `keyBits`, `sigAlg` and `sanCount` of the same certificate; each is null on a row written without them. `lastIssued` (also on `/enumerate` entries) is the latest issue date, recorded only with `LAST_ISSUED` on (runbook 9c), else `not-assessed`. |

Full status-code table and the `ct_index_unavailable` / `ct_index_timeout` / `index_not_ready` 503 bodies:
[`docs/design/bv-ct-index-query-api.md`](../../docs/design/bv-ct-index-query-api.md). A reader fault is **never** an empty 200,
because bv-mcp treats any non-null answer as final and an empty 200 would stop it falling back to crt.sh.

## Coverage semantics

The index is **forward-only**: it contains only certificates logged after it started tailing. Every response carries a `coverage`
object:

```json
{ "source": "bv-ct-index", "indexStartedAt": "...", "freshThrough": "...", "historyWindow": "forward-from", "truncated": false }
```

- `indexStartedAt` is when the first tier-0 run was written (`meta.index_started_at`). Nothing logged before it is present, so a
  quiet apex whose certificates were issued earlier can legitimately return zero names.
- `freshThrough` is the commit time of the latest indexed batch (`meta.fresh_through`). It is **not** a CT-log timestamp.
- The index approaches full coverage of the **unexpired** certificate population as certificates issued before the start age out.
  SQ-340's measured curve from a stock sample: about 87% at day 90, 94% at day 150, 97% at day 180, and about 100% at day 200 (that is,
  roughly 200 days to full unexpired coverage). Treat an apex with few or no names inside the first 200 days as **unmeasured**, not clean.
- `truncated: true` means the page hit the 500-name limit and a `cursor` is present.

bv-mcp reads `coverage` and `truncated` (`src/lib/ct-coverage.ts`, SQ-345). An answer that is truncated, from an index younger than
200 days, or whose `freshThrough` is more than 6 hours old counts as partial: `discover_subdomains` keeps its names as a supplement
and still consults crt.sh and CertSpotter, instead of returning it as final.

## Develop

```bash
npm -w packages/bv-ct-index run typecheck
npm -w packages/bv-ct-index test          # vitest in the Workers pool (miniflare D1 and R2)
```

Run from the repo root. Never symlink `node_modules` into a worktree (see the root `CLAUDE.md`). Every source file carries the
`BUSL-1.1` SPDX header.
