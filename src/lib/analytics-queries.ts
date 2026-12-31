// SPDX-License-Identifier: BUSL-1.1
// bv-oversize-ok: cohesive flat SSOT of pre-built AE SQL query builders (one fn per
// query); splitting by consumer would scatter the telemetry-schema contract.

/**
 * Pre-built SQL queries for Cloudflare Analytics Engine.
 *
 * Returns query strings for the Analytics Engine SQL API.
 *
 * IMPORTANT — dataset vs binding name: AE's SQL API queries by DATASET name, NOT
 * by Worker binding name. The binding `MCP_ANALYTICS` maps to the dataset
 * `bv_dns_security_mcp` in prod (and `bv_mcp_usage_reporting` locally). Querying
 * `FROM MCP_ANALYTICS` (the binding name) silently returns 0 rows. The dataset is
 * therefore injected per-call (defaulting to {@link DEFAULT_ANALYTICS_DATASET}) and
 * validated against `/^[a-z0-9_]+$/` before interpolation. Override via the
 * `ANALYTICS_DATASET` env var, threaded from the query call sites the same way
 * `CF_ACCOUNT_ID` / `CF_ANALYTICS_TOKEN` are.
 *
 * Callers must account for _sample_interval in aggregations.
 *
 * Blob positions (mcp_request): blob1=method, blob2=transport, blob3=status,
 *   blob4=auth, blob5=jsonrpc, blob6=country, blob7=clientType, blob8=tier, blob9=sessionHash,
 *   blob10=keyHash, blob11=ipHash, blob12=colo, blob13=outcome (append-only).
 *   Double positions: double1=durationMs, double2=abs(jsonRpcErrorCode) (0 when no error).
 * Blob positions (tool_call): blob1=toolName, blob2=status, blob3=isError,
 *   blob4=hashedDomain, blob5=country, blob6=clientType, blob7=tier, blob8=cacheStatus,
 *   blob9=keyHash, blob10=ipHash, blob11=colo, blob12=priorTool,
 *   blob13=region, blob14=city, blob15=asn, blob16=outcomeReason (append-only).
 * Double positions (tool_call): double1=durationMs, double2=score,
 *   double3=unitsAttempted, double4=unitsCompleted (append-only).
 * Blob positions (rate_limit): blob1=limitType, blob2=toolName, blob3=country, blob4=tier
 * Blob positions (session): blob1=action, blob2=country, blob3=clientType, blob4=tier,
 *   blob5=method, blob6=keyHash, blob7=declaredClient, blob8=sessionHash (append-only).
 * HTTP failures (mcp_http_error): blob1=method category, blob2=clientType, blob3=reason, double1=HTTP status.
 */

import { QUEUE_FAILURE_CAUSES } from './queue-failure-causes';
import { DELEGATION_PROBE_COMPONENT } from './binding-degradation';
import { LONG_RUNNING_TOOLS } from './config';

/**
 * Default Analytics Engine DATASET name (not the Worker binding name). This is the
 * prod dataset the `MCP_ANALYTICS` binding writes to; using it as the in-code default
 * means prod works with zero config. Overridable per-deploy via `ANALYTICS_DATASET`.
 */
export const DEFAULT_ANALYTICS_DATASET = 'bv_dns_security_mcp';

/**
 * Resolve + validate a dataset name for safe SQL interpolation. Since the name can
 * now come from env, it is validated against `/^[a-z0-9_]+$/` (defense-in-depth) and
 * any empty/invalid value falls back to {@link DEFAULT_ANALYTICS_DATASET}. Idempotent,
 * so call sites and the builders can both apply it.
 */
export function resolveAnalyticsDataset(name: string | undefined): string {
	return name && /^[a-z0-9_]+$/.test(name) ? name : DEFAULT_ANALYTICS_DATASET;
}

/** Sanitize interval parameter to prevent SQL injection. */
function safeInterval(value: string): string {
	const parsed = parseInt(value, 10);
	return String(Number.isFinite(parsed) && parsed > 0 ? parsed : 1);
}

/** Unique sessions (by hashed session ID) in the given interval. */
export function queryDailyActiveUsers(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  toStartOfDay(timestamp) AS day,
  COUNT(DISTINCT blob9) AS unique_sessions,
  SUM(_sample_interval) AS total_requests
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'mcp_request'
  AND blob9 != 'none'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY day
ORDER BY day DESC`;
}

/** Tool call counts ranked by popularity. */
export function queryToolPopularity(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob1 AS tool_name,
  SUM(_sample_interval) AS call_count,
  SUM(if(blob2 = 'pass', _sample_interval, 0)) AS pass_count,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS error_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY tool_name
ORDER BY call_count DESC`;
}

/**
 * Error rate per tool over the given interval.
 *
 * Splits errors into `input_errors` (blob3='error' AND blob4='none' — the request
 * failed at pre-dispatch arg validation, e.g. a missing/invalid domain, so no tool
 * work ran) and `real_errors` (blob3='error' AND blob4!='none' — the tool actually
 * executed and errored). `real_error_pct` is the honest per-tool failure signal;
 * `error_pct` (kept for back-compat) conflates both. Rationale: a small fixed floor
 * of fuzz/probe calls with no domain otherwise inflates the error % of low-volume
 * domain-required tools (e.g. check_mx read ~16% but was ~0% real failures).
 */
export function queryErrorRate(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob1 AS tool_name,
  SUM(_sample_interval) AS total,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS errors,
  SUM(if(blob3 = 'error' AND blob4 = 'none', _sample_interval, 0)) AS input_errors,
  SUM(if(blob3 = 'error' AND blob4 != 'none', _sample_interval, 0)) AS real_errors,
  SUM(if(blob3 = 'error', _sample_interval, 0)) * 100.0 / SUM(_sample_interval) AS error_pct,
  SUM(if(blob3 = 'error' AND blob4 != 'none', _sample_interval, 0)) * 100.0 / SUM(_sample_interval) AS real_error_pct
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY tool_name
HAVING total > 10
ORDER BY real_error_pct DESC`;
}

/** Latency percentiles per tool. */
export function queryLatencyPercentiles(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob1 AS tool_name,
  SUM(_sample_interval) AS call_count,
  quantileExactWeighted(0.50)(double1, _sample_interval) AS p50_ms,
  quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms,
  quantileExactWeighted(0.99)(double1, _sample_interval) AS p99_ms
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY tool_name
ORDER BY call_count DESC`;
}

/** Request breakdown by MCP client type. */
export function queryClientBreakdown(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob7 AS client_type,
  SUM(_sample_interval) AS request_count,
  COUNT(DISTINCT blob9) AS unique_sessions
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'mcp_request'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY client_type
ORDER BY request_count DESC`;
}

/** Geographic distribution by country. */
export function queryGeoDistribution(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob6 AS country,
  SUM(_sample_interval) AS request_count,
  COUNT(DISTINCT blob9) AS unique_sessions
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'mcp_request'
  AND blob6 != 'unknown'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY country
ORDER BY request_count DESC
LIMIT 30`;
}

/**
 * Geographic rollup for heatmaps — request volume per country/region/city/asn
 * from `tool_call`. The geo dimensions are append-only blobs (blob5=country,
 * blob13=region, blob14=city, blob15=asn — see analytics.ts), so positions
 * 1–12 are untouched. Sampled: sums `_sample_interval`.
 */
export function queryGeoRollup(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob5 AS country,
  blob13 AS region,
  blob14 AS city,
  blob15 AS asn,
  SUM(_sample_interval) AS calls
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY country, region, city, asn
ORDER BY calls DESC
LIMIT 1000`;
}

// Older Workers logged these explicit zero allowances as daily_tool. Match the
// historical tool and caller combinations too: an absent AE double also reads
// as zero. Positive caps, other limiters and unrecognized rows remain visible.
const THROTTLES_ONLY = `blob1 != 'gated_tool'
  AND NOT (blob1 = 'daily_tool' AND double1 = 0 AND (
    (blob4 IN ('anon', 'agent') AND blob2 IN ('brand_audit_status', 'brand_audit_get_report'))
    OR (blob4 = 'anon' AND blob2 IN ('discover_brand_domains_status', 'discover_brand_domains_findings'))
  ))`;

/** Rate limit hit counts by type. */
export function queryRateLimitHits(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob1 AS limit_type,
  blob2 AS tool_name,
  SUM(_sample_interval) AS hit_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'rate_limit'
  AND ${THROTTLES_ONLY}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY limit_type, tool_name
ORDER BY hit_count DESC`;
}

/** Auth tier distribution. */
export function queryTierBreakdown(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob8 AS tier,
  SUM(_sample_interval) AS request_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'mcp_request'
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY tier
ORDER BY request_count DESC`;
}

/**
 * Anomaly detection query for alerting. Returns error rate and p95 latency for the
 * last N minutes.
 *
 * Carries an input-vs-real error split like {@link queryErrorRate}, and for the
 * same reason — except here it is load-bearing rather than diagnostic, because this
 * is the query that PAGES. `input_error_count` (blob16='input_error') is a request
 * rejected at pre-dispatch arg validation: no tool ran, nothing was measured, and the
 * caller is overwhelmingly a fuzzer or a probe hitting the public endpoint.
 * `real_error_count` (blob16!='input_error') is a tool that actually executed and
 * failed — the only class of error that means the service is unhealthy.
 *
 * The split keys on blob16 (the bounded outcome reason `classifyToolFailure` writes), NOT
 * on blob4='none': blob4 is the domain fingerprint, 'none' for every tool without a required
 * domain (batch_scan, scan_buckets_*, osint_*, brand_audit_*), so that proxy filed their real
 * failures under input errors and the page never saw them (T10).
 *
 * `error_pct` is retained (unused by the alert, kept for back-compat with any reader
 * that selects it) but MUST NOT be what the alert judges: at low volume a single
 * unauthenticated fuzz call is 100% of the window. See the `anomalies` lane in
 * `scheduled.ts` for the sample floor that guards the denominator.
 */
export function queryRecentAnomalies(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  SUM(_sample_interval) AS total_calls,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS error_count,
  SUM(if(blob3 = 'error' AND blob16 = 'input_error', _sample_interval, 0)) AS input_error_count,
  SUM(if(blob3 = 'error' AND blob16 != 'input_error', _sample_interval, 0)) AS real_error_count,
  SUM(if(blob3 = 'error', _sample_interval, 0)) * 100.0
    / if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1) AS error_pct,
  SUM(if(blob3 = 'error' AND blob16 != 'input_error', _sample_interval, 0)) * 100.0
    / if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1) AS real_error_pct,
  quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE`;
}

/**
 * Sanitize a tool-name list for SQL interpolation.
 *
 * Tool names are `/^[a-z_]+$/` everywhere else in this codebase (the internal
 * batch endpoint already enforces exactly that pattern), so anything else is
 * dropped rather than escaped — an allowlist, not a quoting scheme. Returns the
 * quoted, comma-joined form ready for an `IN (...)`, or `''` when nothing
 * survives, which callers must treat as "no partition".
 */
function safeToolList(tools: readonly string[]): string {
	return tools
		.filter((t) => /^[a-z_]+$/.test(t))
		.map((t) => `'${t}'`)
		.join(', ');
}

/** The completed UTC interval is pinned to the cron tick, independent of dispatch or query latency. */
export function latencyWindow(lookbackMinutes: number, tickMs: number): { startMs: number; endMs: number } {
	const width = lookbackMinutes * 60_000;
	const endMs = Math.floor(tickMs / width) * width;
	if (!Number.isSafeInteger(width) || width <= 0 || !Number.isSafeInteger(endMs) || endMs < width) {
		throw new RangeError('Invalid latency window');
	}
	return { startMs: endMs - width, endMs };
}

interface LatencySnapshot {
	endMs: number;
	interactiveMs: number;
	batchMs: number;
}

/** Only numeric timestamps reach the AE date literal, including on a manual replay. */
function aeUtc(ms: number): string {
	return `toDateTime('${new Date(ms).toISOString().slice(0, 19).replace('T', ' ')}')`;
}

/**
 * Latency detection for alerting, PARTITIONED BY WORKLOAD CLASS (#729).
 *
 * A single p95 across every tool cannot be interpreted: `batch_scan` has a 25s
 * budget by design while a `check_*` call is bounded at 8s, so one number is
 * either too high to catch a real interactive regression or too low to leave the
 * enumeration tools alone. Measured 2026-08-18..21, the pooled query paged
 * `critical` on tools working exactly as designed and NEVER once on
 * `scan_domain`, which is the thing the alert exists to protect.
 *
 * Emits one row per class so each can be judged against its own threshold and —
 * critically — against its OWN `total_calls`, which is what lets the caller
 * refuse to report a percentile it does not have the samples to compute.
 *
 * `longRunningTools` DEFAULTS to `LONG_RUNNING_TOOLS` (`lib/config.ts`, the SSOT)
 * rather than being a required argument, so a bare `queryLatencyByWorkloadClass(m)`
 * builds the real production SQL. That matters beyond ergonomics: the dialect audit
 * in `analytics-queries-ae-dialect.spec.ts` calls every exported builder with one
 * argument, so a required list would have made this the ONE builder whose SQL that
 * audit never checked. The parameter stays overridable for tests.
 *
 * An empty or fully-invalid list degrades to a single `interactive` partition —
 * fail-safe, since every tool is then judged by the STRICTER threshold — rather
 * than emitting `IN ()`, which AE rejects.
 */
export function queryLatencyByWorkloadClass(
	minutes: string,
	dataset?: string,
	longRunningTools: readonly string[] = [...LONG_RUNNING_TOOLS],
	snapshot?: LatencySnapshot,
): string {
	minutes = safeInterval(minutes);
	const inList = safeToolList(longRunningTools);
	const classExpr = inList ? `if(blob1 IN (${inList}), 'batch', 'interactive')` : `'interactive'`;
	let timeFilter = `timestamp > NOW() - INTERVAL '${minutes}' MINUTE`;
	let tail = '';
	if (snapshot) {
		const { startMs, endMs } = latencyWindow(Number(minutes), snapshot.endMs);
		timeFilter = `timestamp >= ${aeUtc(startMs)} AND timestamp < ${aeUtc(endMs)}`;
		const { batchMs, interactiveMs } = snapshot;
		if (!Number.isFinite(batchMs) || !Number.isFinite(interactiveMs)) throw new RangeError('Invalid latency threshold');
		// Compare as predicates, so fractional and integer thresholds do not mix IF branch types in AE.
		const slow = inList ? `if(blob1 IN (${inList}), double1 > ${batchMs}, double1 > ${interactiveMs})` : `double1 > ${interactiveMs}`;
		tail = `
  SUM(if(${slow}, 1, 0)) AS slow_rows,
  SUM(if(${slow}, _sample_interval, 0)) AS slow_calls,`;
	}
	return `SELECT
  ${classExpr} AS workload_class,
  SUM(_sample_interval) AS total_calls,
  COUNT() AS sample_rows,
  MAX(_sample_interval) AS max_sample_interval,${tail}
  quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms,
  MAX(double1) AS max_ms
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND ${timeFilter}
GROUP BY workload_class
HAVING total_calls > 0
ORDER BY p95_ms DESC`;
}

/**
 * Per-colo anomaly detection for alerting. Same error-rate / p95 shape as
 * {@link queryRecentAnomalies} but GROUPed BY edge datacenter (`tool_call` blob11),
 * so a single-colo regression that averages out in the global aggregate is
 * surfaced on its own row and can trip ALERT_P95_THRESHOLD / error-rate alerts.
 * `HAVING total_calls > 0` drops empty colos. Excludes the `'unknown'` colo
 * (off-CF / local) so it doesn't pollute the per-datacenter view.
 */
export function queryRecentAnomaliesByColo(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  blob11 AS colo,
  SUM(_sample_interval) AS total_calls,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS error_count,
  SUM(if(blob3 = 'error', _sample_interval, 0)) * 100.0
    / if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1) AS error_pct,
  quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND blob11 != 'unknown'
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE
GROUP BY colo
HAVING total_calls > 0
ORDER BY p95_ms DESC`;
}

/** Rate limit surge detection for alerting. */
export function queryRateLimitSurge(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  SUM(_sample_interval) AS total_hits
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'rate_limit'
  AND ${THROTTLES_ONLY}
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE`;
}

/**
 * Sessions created in the last N hours whose DECLARED client name (`initialize`
 * params.clientInfo.name, stored lowercased in session blob7) contains one of the
 * operator-supplied fragments. A fragment that is not lowercase alphanumeric is
 * dropped (defense-in-depth: it is interpolated into a LIKE pattern, where `_` and
 * `%` are wildcards); with none left the query matches nothing.
 */
export function queryWatchedClientSessions(hours: string, fragments: readonly string[] = [], dataset?: string): string {
	hours = safeInterval(hours);
	// Array.isArray: the fragments reach here from env-derived config, so a non-array is treated as an empty list.
	const safe = (Array.isArray(fragments) ? fragments : []).filter(
		(fragment) => typeof fragment === 'string' && /^[a-z0-9]+$/.test(fragment),
	);
	const match = safe.length > 0 ? safe.map((fragment) => `blob7 LIKE '%${fragment}%'`).join(' OR ') : '1 = 0';
	return `SELECT
  blob7 AS client,
  blob2 AS country,
  blob4 AS tier,
  SUM(_sample_interval) AS sessions
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'session'
  AND blob1 = 'created'
  AND (${match})
  AND timestamp > NOW() - INTERVAL '${hours}' HOUR
GROUP BY client, country, tier
ORDER BY sessions DESC
LIMIT 20`;
}

/**
 * Paid-tool refusals served to ANONYMOUS callers in the last N hours, by country.
 * The `rate_limit` event has no per-caller key, so country is the finest grouping.
 */
export function queryAnonGatedRefusalsByCountry(hours: string, dataset?: string): string {
	hours = safeInterval(hours);
	return `SELECT
  blob3 AS country,
  SUM(_sample_interval) AS refusals,
  COUNT(DISTINCT blob2) AS tools
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'rate_limit'
  AND blob1 = 'gated_tool'
  AND blob4 = 'anon'
  AND timestamp > NOW() - INTERVAL '${hours}' HOUR
GROUP BY country
HAVING refusals > 0
ORDER BY refusals DESC
LIMIT 20`;
}

/** Terminal tool outcomes and incomplete-work counters, grouped by fixed reason. */
export function queryToolOutcomeReasons(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  blob16 AS outcome_reason,
  SUM(_sample_interval) AS total_calls,
  SUM(double3 * _sample_interval) AS units_attempted,
  SUM(double4 * _sample_interval) AS units_completed
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND blob16 != ''
  AND blob16 != 'completed'
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE
GROUP BY outcome_reason
HAVING total_calls > 0
ORDER BY total_calls DESC`;
}

/**
 * Degradation-event detection for alerting. Counts `degradation` events over the
 * last N minutes, grouped by component + kind. The signal families that land here:
 *  - operator-only service-binding failures (BV_RECON / BV_TLS_PROBE 5xx /
 *    timeout / unavailable), and
 *  - `cost_ceiling_degraded` (component `global_cost_ceiling`) when the
 *    QuotaCoordinator DO breaker is OPEN and the global cost ceiling is running on
 *    a degraded fallback (R9 — this MUST reach the alert).
 *
 * Excludes the `kv_fallback` member (deliberate session-store noise, alerted
 * separately if at all), the `quota_coordinator_fallback` member (R8 — a
 * quota-guardrail concern queried/alerted separately, NOT a service-binding
 * failure), and `shard_below_benchmark_floor` (a per-profile accumulator shard's
 * expected cold-start warm-up while `PROFILE_ACCUMULATOR_SHARDING='profile'` — the
 * alert threshold is 1, so a single benign warm-up read would otherwise page), and
 * `binding_route_absent` (a recon 404 on /osint/check — the standing "bv2-recon does
 * not serve this route yet" condition, SQ-514; kept in AE so the day it stops
 * appearing is visible, but not a page-worthy outage).
 * The filter keys on degradationType (blob1), NOT component (blob2) --
 * a new alertable signal must therefore use a non-excluded degradationType, not
 * merely a distinct component.
 *
 * Blob positions (degradation): blob1=degradationType, blob2=component.
 */
export function queryBindingDegradation(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  blob2 AS component,
  blob1 AS degradation_type,
  SUM(_sample_interval) AS event_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'degradation'
  AND blob1 != 'kv_fallback'
  AND blob1 != 'quota_coordinator_fallback'
  AND blob1 != 'quota_shard_salt_missing'
  AND blob1 != 'shard_below_benchmark_floor'
  AND blob1 != 'binding_route_absent'
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE
GROUP BY component, degradation_type
ORDER BY event_count DESC`;
}

/**
 * Calls of the delegation probe: the denominator for its timeout and cut-short rate.
 * `withInfraProbeTelemetry` records one event per call at the point where it also records
 * the failures, so both sides cover the same callers: direct checks, scans and brand
 * audits, through every door and queue. The other BV_INFRA_PROBE routes are in neither.
 *
 * Blob positions (binding_call): blob1=component.
 */
export function queryDelegationProbeCalls(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  SUM(_sample_interval) AS probe_calls
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'binding_call'
  AND blob1 = '${DELEGATION_PROBE_COMPONENT}'
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE`;
}

/**
 * R8 per-shard load-SKEW detection. Aggregates `quota_shard` events (emitted only
 * while QuotaCoordinator sharding is ON — see `emitQuotaShardEvent` in analytics.ts)
 * into per-shard load, then returns the MAX-shard load, the MEAN across active shards,
 * and their ratio. A healthy fan-out keeps `skew_ratio` near 1; a hot shard (an
 * IP-range concentrating onto one DO, or a missing salt making the mapping
 * precomputable) pushes it up — the signal an operator watches after flipping the flag.
 * `if(avg(...) > 1.0, avg(...), 1.0)` guards the divide when no shard traffic exists
 * (AE has no GREATEST, and its IF() requires both branches to share a type — avg()
 * returns Double, so the literal must be `1.0`; see analytics-queries-ae-dialect.spec.ts).
 *
 * Blob positions (quota_shard): blob1=shardIndex, blob2=country, blob3=tier.
 */
export function queryQuotaShardSkew(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  max(shard_load) AS max_shard_load,
  avg(shard_load) AS mean_shard_load,
  max(shard_load) / if(avg(shard_load) > 1.0, avg(shard_load), 1.0) AS skew_ratio,
  count() AS active_shards
FROM (
  SELECT
    blob1 AS shard,
    SUM(_sample_interval) AS shard_load
  FROM ${resolveAnalyticsDataset(dataset)}
  WHERE index1 = 'quota_shard'
    AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE
  GROUP BY shard
)`;
}

/**
 * Async-path (queue/cron) batch-failure detection for alerting. The queue
 * consumer + cron handlers emit a `queue_batch` event per run (see
 * `emitQueueBatchEvent` in analytics.ts) so a brand-audit queue batch that
 * throws — invisible to `queryRecentAnomalies` (which filters
 * `index1='tool_call'`) — becomes alertable. Counts errored batches and the
 * total failed messages/sub-tasks per handler over the last N minutes.
 *
 * Blob positions (queue_batch): blob1=handler, blob2=outcome. Doubles:
 *   double1=durationMs, double2=failureCount, double3=messageCount, then one
 *   count per `QUEUE_FAILURE_CAUSES` entry, returned as `cause_<name>`.
 */
export function queryQueueFailures(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	return `SELECT
  blob1 AS handler,
  SUM(_sample_interval) AS batch_count,
  SUM(if(blob2 = 'error', _sample_interval, 0)) AS error_batch_count,
  SUM(double2 * _sample_interval) AS failure_count,
  ${QUEUE_FAILURE_CAUSES.map((cause, i) => `SUM(double${4 + i} * _sample_interval) AS cause_${cause}`).join(',\n  ')}
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'queue_batch'
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE
GROUP BY handler
HAVING error_batch_count > 0 OR failure_count > 0
ORDER BY failure_count DESC`;
}

/** Fatal Worker exception detection from Tail Worker exports. */
export function queryTailExceptions(minutes: string, dataset?: string): string {
	minutes = safeInterval(minutes);
	// emitTailAggregate (analytics.ts) writes blob1=colo, blob2=outcome,
	// double1=invocations in the bucket. Fatal invocations are the ones in
	// outcome='exception' buckets; double1 × _sample_interval is the
	// sampled-correct invocation count (mirrors queryQueueFailures above).
	return `SELECT
  SUM(double1 * _sample_interval) AS exception_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tail'
  AND blob2 = 'exception'
  AND timestamp > NOW() - INTERVAL '${minutes}' MINUTE`;
}

// ---------------------------------------------------------------------------
// Per-Tier Analytics Queries
// ---------------------------------------------------------------------------
// All accept an optional `tier` parameter. When provided, results are filtered
// to that tier. When omitted, results are grouped by tier.

/** Sanitize tier value: lowercase, alphanumeric/underscore only, max 20 chars. */
function safeTier(value: string | undefined): string | undefined {
	if (!value) return undefined;
	const cleaned = value
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9_]/g, '')
		.slice(0, 20);
	return cleaned || undefined;
}

/** Helper: builds WHERE clause fragment for optional tier filter on a given blob position. */
function tierClause(tier: string | undefined, blobPosition: string): string {
	return tier ? `\n  AND ${blobPosition} = '${tier}'` : '';
}

/** Helper: builds GROUP BY / ORDER BY for tier column when no filter is specified. */
function tierGroupBy(tier: string | undefined, alias: string): string {
	return tier ? '' : `\nGROUP BY ${alias}`;
}

/** Tool popularity breakdown per tier. Which tools does each tier use most? */
export function queryTierToolUsage(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob7 AS tier,'}
  blob1 AS tool_name,
  SUM(_sample_interval) AS call_count,
  SUM(if(blob2 = 'pass', _sample_interval, 0)) AS pass_count,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS error_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'${tierClause(tier, 'blob7')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY ${tier ? 'tool_name' : 'tier, tool_name'}
ORDER BY ${tier ? 'call_count DESC' : 'tier, call_count DESC'}`;
}

/** P50/P95/P99 latency per tier. */
export function queryTierLatency(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob7 AS tier,'}
  SUM(_sample_interval) AS call_count,
  quantileExactWeighted(0.50)(double1, _sample_interval) AS p50_ms,
  quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms,
  quantileExactWeighted(0.99)(double1, _sample_interval) AS p99_ms
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'${tierClause(tier, 'blob7')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY${tierGroupBy(tier, 'tier')}
ORDER BY ${tier ? 'call_count DESC' : 'tier'}`;
}

/**
 * Error rate per tier. Adds the same input-vs-real error split as {@link queryErrorRate}:
 * `input_errors` (pre-dispatch validation rejections, blob4='none') vs `real_errors`
 * (the tool actually ran and errored, blob4!='none'), with `real_error_pct` as the
 * honest signal. `error_pct` is kept for back-compat.
 */
export function queryTierErrorRate(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob7 AS tier,'}
  SUM(_sample_interval) AS total,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS errors,
  SUM(if(blob3 = 'error' AND blob4 = 'none', _sample_interval, 0)) AS input_errors,
  SUM(if(blob3 = 'error' AND blob4 != 'none', _sample_interval, 0)) AS real_errors,
  SUM(if(blob3 = 'error', _sample_interval, 0)) * 100.0
    / if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1) AS error_pct,
  SUM(if(blob3 = 'error' AND blob4 != 'none', _sample_interval, 0)) * 100.0
    / if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1) AS real_error_pct
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'${tierClause(tier, 'blob7')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY${tierGroupBy(tier, 'tier')}
HAVING total > 0
ORDER BY ${tier ? 'real_error_pct DESC' : 'tier'}`;
}

/** Cache hit/miss ratio per tier. */
export function queryTierCachePerformance(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob7 AS tier,'}
  blob8 AS cache_status,
  SUM(_sample_interval) AS call_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND blob8 != 'n/a'${tierClause(tier, 'blob7')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY ${tier ? 'cache_status' : 'tier, cache_status'}
ORDER BY ${tier ? 'call_count DESC' : 'tier, call_count DESC'}`;
}

/** Rate limit hits per tier. */
export function queryTierRateLimits(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob4 AS tier,'}
  blob1 AS limit_type,
  blob2 AS tool_name,
  SUM(_sample_interval) AS hit_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'rate_limit'${tierClause(tier, 'blob4')}
  AND ${THROTTLES_ONLY}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY ${tier ? 'limit_type, tool_name' : 'tier, limit_type, tool_name'}
ORDER BY ${tier ? 'hit_count DESC' : 'tier, hit_count DESC'}`;
}

/** Session creation/termination per tier. */
export function queryTierSessions(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob4 AS tier,'}
  blob1 AS action,
  SUM(_sample_interval) AS event_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'session'${tierClause(tier, 'blob4')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY ${tier ? 'action' : 'tier, action'}
ORDER BY ${tier ? 'event_count DESC' : 'tier, event_count DESC'}`;
}

/** Unique domains scanned per tier. */
export function queryTierDomainDiversity(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob7 AS tier,'}
  COUNT(DISTINCT blob4) AS unique_domains,
  SUM(_sample_interval) AS total_calls
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND blob4 != 'none'${tierClause(tier, 'blob7')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY${tierGroupBy(tier, 'tier')}
ORDER BY ${tier ? 'total_calls DESC' : 'tier'}`;
}

/** Scan score distribution per tier (average, min, max). */
export function queryTierScoreDistribution(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob7 AS tier,'}
  SUM(_sample_interval) AS scan_count,
  avg(double2) AS avg_score,
  min(double2) AS min_score,
  max(double2) AS max_score,
  quantileExactWeighted(0.50)(double2, _sample_interval) AS median_score
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND blob1 = 'scan_domain'
  AND double2 > 0${tierClause(tier, 'blob7')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY${tierGroupBy(tier, 'tier')}
ORDER BY ${tier ? 'scan_count DESC' : 'tier'}`;
}

/** Daily request volume trended over time, per tier. */
export function queryTierDailyTrend(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT
  toStartOfDay(timestamp) AS day,${tier ? '' : '\n  blob8 AS tier,'}
  SUM(_sample_interval) AS request_count,
  COUNT(DISTINCT blob9) AS unique_sessions
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'mcp_request'${tierClause(tier, 'blob8')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY ${tier ? 'day' : 'day, tier'}
ORDER BY day DESC${tier ? '' : ', tier'}`;
}

/** MCP client type distribution per tier. */
export function queryTierClientTypes(days: string, tier?: string, dataset?: string): string {
	days = safeInterval(days);
	tier = safeTier(tier);
	return `SELECT${tier ? '' : '\n  blob8 AS tier,'}
  blob7 AS client_type,
  SUM(_sample_interval) AS request_count,
  COUNT(DISTINCT blob9) AS unique_sessions
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'mcp_request'${tierClause(tier, 'blob8')}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY ${tier ? 'client_type' : 'tier, client_type'}
ORDER BY ${tier ? 'request_count DESC' : 'tier, request_count DESC'}`;
}

/** Per-API-key usage breakdown. Requires keyHash blob (blob9 in tool_call). */
export function queryKeyUsage(days: string, keyHash?: string, dataset?: string): string {
	days = safeInterval(days);
	const keyFilter = keyHash ? `\n  AND blob9 = '${safeTier(keyHash) ?? 'none'}'` : `\n  AND blob9 != 'none'`;
	return `SELECT
  blob9 AS key_hash,
  blob7 AS tier,
  SUM(_sample_interval) AS call_count,
  COUNT(DISTINCT blob1) AS unique_tools,
  COUNT(DISTINCT blob4) AS unique_domains,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS error_count,
  quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'${keyFilter}
  AND timestamp > NOW() - INTERVAL '${days}' DAY
GROUP BY key_hash, tier
ORDER BY call_count DESC
LIMIT 50`;
}

/** Daily tier usage digest — all tiers in one query, aggregated for the past N hours. */
export function queryTierDigest(hours: string, dataset?: string): string {
	hours = safeInterval(hours);
	return `SELECT
  blob7 AS tier,
  SUM(_sample_interval) AS total_calls,
  COUNT(DISTINCT blob4) AS unique_domains,
  SUM(if(blob3 = 'error', _sample_interval, 0)) AS error_count,
  SUM(if(blob3 = 'error', _sample_interval, 0)) * 100.0
    / if(SUM(_sample_interval) > 0, SUM(_sample_interval), 1) AS error_pct,
  quantileExactWeighted(0.50)(double1, _sample_interval) AS p50_ms,
  quantileExactWeighted(0.95)(double1, _sample_interval) AS p95_ms,
  SUM(if(blob8 = 'hit', _sample_interval, 0)) AS cache_hits,
  SUM(if(blob8 = 'miss', _sample_interval, 0)) AS cache_misses,
  SUM(if(blob8 = 'stale', _sample_interval, 0)) AS cache_stale
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND timestamp > NOW() - INTERVAL '${hours}' HOUR
GROUP BY tier
ORDER BY total_calls DESC`;
}

/** Top tools per tier for digest. */
export function queryTierTopTools(hours: string, dataset?: string): string {
	hours = safeInterval(hours);
	return `SELECT
  blob7 AS tier,
  blob1 AS tool_name,
  SUM(_sample_interval) AS call_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'tool_call'
  AND timestamp > NOW() - INTERVAL '${hours}' HOUR
GROUP BY tier, tool_name
ORDER BY tier, call_count DESC`;
}

// ─── Directory-style health figures (/internal/analytics/health) ────────────

/**
 * First instant every request in a total could also have a failure row: the first whole hour after the first
 * `mcp_http_error` event (2026-12-14T03:xx UTC). Requests before it are in no total.
 */
export const HEALTH_SERIES_START = '2026-12-14T04:00:00Z';

/** The client type the Claude directory's own traffic carries (set from the connector's request header by `detectMcpClient`). */
export const DIRECTORY_CLIENT = 'claude_connector';

/** Window lengths, in days, answered by the health route. */
export const HEALTH_WINDOW_DAYS = [1, 7, 30] as const;

/**
 * `mcp_http_error` reasons a POST to `/mcp` can only get before it reaches execution, so it writes no
 * `mcp_request` row and is added to the request total. Each is an explicit label set at its return
 * (src/index.ts `/mcp` middleware and POST handler, `rejectUnsupportedVersion`).
 *
 * Never list a reason `emitMcpHttpError` derives from the status alone (`invalid_request`,
 * `auth_required`, `forbidden`, `content_type`, `rate_limited`, `server_error`, `other`): those are
 * also written after execution, which already counted the request. A POST refused for its session
 * (`session_missing` / `session_invalid`) is executed too. Stream GET and session DELETE failures are
 * counted by method instead, whatever their reason. Pinned against the emitting code by
 * test/audits/health-pre-execution-reasons.audit.test.ts.
 */
export const PRE_EXECUTION_HTTP_REASONS = [
	'auth_missing',
	'credential_rejected',
	'auth_throttled',
	'auth_unavailable',
	'batch_too_large',
	'protocol_unsupported',
	'session_unavailable',
	'content_type_rejected',
	'owner_reconciliation_failed',
	'legacy_owner_proof_invalid',
	'pre_execution_error',
] as const;

/** The window's lower bound: its own length, and never earlier than the series start (no diluted totals). */
function healthTimeBounds(days: string): string {
	const seriesStart = HEALTH_SERIES_START.replace('T', ' ').replace('Z', '');
	return `AND timestamp > NOW() - INTERVAL '${days}' DAY
  AND timestamp >= toDateTime('${seriesStart}')`;
}

/**
 * Request and error counts per client type for one window, in one pass over two event types. Every count is
 * weighted by `_sample_interval`. `requests` = executed + pre_execution, no request counted twice:
 *
 * - `executed`: every `mcp_request` row, i.e. every executed request, including calls from the bound
 *   door and the legacy `/mcp/messages` endpoint.
 * - `pre_execution`: failures refused before execution on the public `/mcp` endpoint. Every stream GET
 *   or session DELETE failure (they never execute), and a POST failure whose reason is in
 *   `PRE_EXECUTION_HTTP_REASONS`. Failures on the bound door and the legacy endpoint are not recorded.
 * - `tool_calls` / `tool_errors`: executed requests by outcome (blob13), so they share the total's scope.
 *
 * Column layouts this reads (src/lib/analytics.ts): `mcp_request` blob7 = client type, blob13 = outcome;
 * `mcp_http_error` blob1 = method label, blob2 = client type, blob3 = reason, double1 = status. The client
 * is one expression over both so one GROUP BY serves both event types. Rows are summed over clients for the
 * all-clients figure (`buildHealthWindow`), so that figure equals the sum by construction.
 */
export function queryHealthCounts(days: string, dataset?: string): string {
	days = safeInterval(days);
	const preExecutionReasons = PRE_EXECUTION_HTTP_REASONS.map((r) => `'${r}'`).join(', ');
	return `SELECT
  if(index1 = 'mcp_request', blob7, blob2) AS client,
  SUM(if(index1 = 'mcp_request', _sample_interval, 0)) AS executed,
  SUM(if(index1 = 'mcp_http_error' AND (blob1 IN ('GET', 'DELETE') OR blob3 IN (${preExecutionReasons})), _sample_interval, 0)) AS pre_execution,
  SUM(if(index1 = 'mcp_http_error', _sample_interval, 0)) AS http_errors,
  SUM(if(index1 = 'mcp_http_error' AND double1 >= 500, _sample_interval, 0)) AS http_server_errors,
  SUM(if(index1 = 'mcp_http_error' AND blob1 = 'server/discover' AND blob3 = 'protocol_unsupported', _sample_interval, 0)) AS discovery_rejections,
  SUM(if(index1 = 'mcp_http_error' AND blob3 = 'session_invalid', _sample_interval, 0)) AS invalid_sessions,
  SUM(if(index1 = 'mcp_request' AND blob1 = 'initialize' AND blob13 = 'rpc_ok', _sample_interval, 0)) AS initialized,
  SUM(if(index1 = 'mcp_request' AND blob1 = 'tools/list' AND blob13 = 'rpc_ok', _sample_interval, 0)) AS listed,
  SUM(if(index1 = 'mcp_request' AND blob1 = 'tools/call' AND blob13 = 'auth_required', _sample_interval, 0)) AS auth_challenges,
  SUM(if(index1 = 'mcp_request' AND blob13 IN ('tool_ok', 'tool_error'), _sample_interval, 0)) AS tool_calls,
  SUM(if(index1 = 'mcp_request' AND blob13 = 'tool_error', _sample_interval, 0)) AS tool_errors
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 IN ('mcp_request', 'mcp_http_error')
  ${healthTimeBounds(days)}
GROUP BY client`;
}

/**
 * `mcp_http_error` reasons per client type (blob2 = client, blob3 = reason). Grouped by client so the same
 * rows give the all-clients and the connector top five; ordered by count, bounded by clients x reasons.
 */
export function queryHealthTopErrorReasons(days: string, dataset?: string): string {
	days = safeInterval(days);
	return `SELECT
  blob2 AS client,
  blob3 AS reason,
  SUM(_sample_interval) AS error_count
FROM ${resolveAnalyticsDataset(dataset)}
WHERE index1 = 'mcp_http_error'
  ${healthTimeBounds(days)}
GROUP BY client, reason
ORDER BY error_count DESC
LIMIT 500`;
}

export type HealthBand = 'healthy' | 'worth_a_look' | 'degraded';

/** Directory bands: at most 2% healthy, above 2% worth a look, above 5% degraded. */
export function healthBand(requestErrorPct: number): HealthBand {
	if (requestErrorPct > 5) return 'degraded';
	if (requestErrorPct > 2) return 'worth_a_look';
	return 'healthy';
}

/** Request-error figures for one slice of traffic. */
export interface HealthFigures {
	requests: number;
	requestErrors: number;
	requestErrorPct: number;
	band: HealthBand;
	topErrorReasons: Array<{ reason: string; count: number }>;
}

export interface HealthWindow extends HealthFigures {
	days: number;
	/** The window reaches back before the failure series began, so it is counted only from `since`. */
	partial: boolean;
	/** When counting began, if `partial`; null for a window wholly after the series start. */
	since: string | null;
	toolCalls: number;
	toolErrors: number;
	errorPct: number;
	/** The same figures for `claude_connector` traffic alone: the one to hold against the directory's badge. */
	directory: HealthFigures;
	/** Weighted connector request counts. Discovery rejections remain in requestErrors. These events
	 * are not joined to sessions and cannot establish recovery, unique users or listing attribution. */
	directoryDiagnostics: {
		unsupportedDiscoveryRequests: number;
		invalidSessionRequests: number;
		successfulInitializations: number;
		successfulToolListings: number;
		toolAuthChallenges: number;
		successfulToolCalls: number;
		toolErrors: number;
	};
}

const round2 = (n: number) => Math.round(n * 100) / 100;
const num = (v: unknown) => Number(v ?? 0) || 0;

/** Sum count rows over the clients that pass `keep`. */
function sumRows(rows: Array<Record<string, unknown>>, keep: (client: string) => boolean) {
	const t = {
		executed: 0,
		pre_execution: 0,
		http_errors: 0,
		http_server_errors: 0,
		tool_calls: 0,
		tool_errors: 0,
		discovery_rejections: 0,
		invalid_sessions: 0,
		initialized: 0,
		listed: 0,
		auth_challenges: 0,
	};
	for (const r of rows) {
		if (!keep(String(r.client ?? ''))) continue;
		for (const k of Object.keys(t) as Array<keyof typeof t>) t[k] += num(r[k]);
	}
	return t;
}

/** Top five reasons over the clients that pass `keep`; rows arrive ordered by count, so ties keep that order. */
function topReasons(rows: Array<Record<string, unknown>>, keep: (client: string) => boolean) {
	const byReason = new Map<string, number>();
	for (const r of rows) {
		if (!keep(String(r.client ?? ''))) continue;
		const reason = String(r.reason ?? '');
		byReason.set(reason, (byReason.get(reason) ?? 0) + num(r.error_count));
	}
	return [...byReason].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([reason, count]) => ({ reason, count }));
}

function figures(requests: number, requestErrors: number, topErrorReasons: HealthFigures['topErrorReasons']): HealthFigures & { rawPct: number } {
	// The band is judged on the unrounded figure; only the response is rounded.
	const rawPct = requests > 0 ? (requestErrors * 100) / requests : 0;
	return { requests, requestErrors, requestErrorPct: round2(rawPct), band: healthBand(rawPct), topErrorReasons, rawPct };
}

/**
 * Shape one window from the two query results (rows per client type). The SQL API returns counts as
 * strings: `Number()` them.
 */
export function buildHealthWindow(
	days: number,
	countRows: Array<Record<string, unknown>>,
	reasonRows: Array<Record<string, unknown>>,
	now: number = Date.now(),
): HealthWindow {
	const all = sumRows(countRows, () => true);
	const requests = all.executed + all.pre_execution;
	const total = figures(requests, all.http_errors, topReasons(reasonRows, () => true));
	const conn = sumRows(countRows, (c) => c === DIRECTORY_CLIENT);
	const dir = figures(conn.executed + conn.pre_execution, conn.http_errors, topReasons(reasonRows, (c) => c === DIRECTORY_CLIENT));
	const seriesStart = Date.parse(HEALTH_SERIES_START);
	const partial = now - days * 86_400_000 < seriesStart;
	const errorPct = requests > 0 ? ((all.http_server_errors + all.tool_errors) * 100) / requests : 0;
	return {
		days,
		partial,
		since: partial ? HEALTH_SERIES_START : null,
		requests,
		requestErrors: total.requestErrors,
		requestErrorPct: total.requestErrorPct,
		toolCalls: all.tool_calls,
		toolErrors: all.tool_errors,
		errorPct: round2(errorPct),
		band: total.band,
		topErrorReasons: total.topErrorReasons,
		directoryDiagnostics: {
			unsupportedDiscoveryRequests: conn.discovery_rejections,
			invalidSessionRequests: conn.invalid_sessions,
			successfulInitializations: conn.initialized,
			successfulToolListings: conn.listed,
			toolAuthChallenges: conn.auth_challenges,
			successfulToolCalls: conn.tool_calls - conn.tool_errors,
			toolErrors: conn.tool_errors,
		},
		directory: {
			requests: dir.requests,
			requestErrors: dir.requestErrors,
			requestErrorPct: dir.requestErrorPct,
			band: dir.band,
			topErrorReasons: dir.topErrorReasons,
		},
	};
}
