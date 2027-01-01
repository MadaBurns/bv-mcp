// SPDX-License-Identifier: BUSL-1.1

/**
 * Cron Trigger handler for periodic analytics alerting.
 *
 * Queries Analytics Engine SQL API for recent anomalies and sends
 * Slack/Discord webhook alerts when thresholds are breached.
 *
 * Required env vars: CF_ACCOUNT_ID, CF_ANALYTICS_TOKEN, ALERT_WEBHOOK_URL
 * Optional env vars: ALERT_ERROR_THRESHOLD (default 5%), ALERT_P95_THRESHOLD (default 15000ms),
 *   ALERT_RATE_LIMIT_THRESHOLD (default 50 hits), ALERT_LOOKBACK_MINUTES (default 15)
 *
 * A handful of alert thresholds (minimum error samples, SPF-canary null rate, binding
 * degradation, queue failure, tail exception, tool-outcome) are NOT operator-configurable —
 * no `wrangler.jsonc` or deploy file declares an env var for them, so a `ScheduledEnv`
 * field would always read as unset and silently resolve to its code default. They are
 * plain `DEFAULT_*` constants below instead, so the effective value is visible at the
 * point of use rather than implied by a fallback nobody can ever trigger.
 *
 * Every RATE-based lane here pairs its threshold with a minimum-sample floor and
 * abstains below it. A percentage over a handful of events is not a measurement, and
 * a threshold cannot tell a real 100% from a single stray call. Absolute-count lanes
 * (tail exceptions, binding degradation, queue failures) carry the low-volume case.
 */

import {
	queryRecentAnomalies,
	latencyWindow,
	queryLatencyByWorkloadClass,
	queryRateLimitSurge,
	queryTierDigest,
	queryDelegationProbeCalls,
	queryBindingDegradation,
	queryQueueFailures,
	queryTailExceptions,
	queryToolOutcomeReasons,
	resolveAnalyticsDataset,
} from './lib/analytics-queries';
import { buildAlertPayload, buildDigestPayload, sendAlert, sendFuzzingAlert } from './lib/alerting';
import { QUEUE_FAILURE_CAUSES, type QueueFailureCause } from './lib/queue-failure-causes';
import { shouldSendRepeat, armRepeatCooldown, recoverRepeatAlert } from './lib/alert-repeat';
import { readJsonResponseCapped } from './lib/response-body';
import type { SendAlertOptions } from './lib/alerting';
import { queryAnalyticsEngine, type AnalyticsRow } from './lib/analytics-engine';
import { DELEGATION_PROBE_COMPONENT } from './lib/binding-degradation';
import { runAbuseWatch } from './lib/abuse-watch';
import { logEvent, logError } from './lib/log';
import { scoreWindow } from './lib/fuzzing-detector';
import { readWindow, COUNTER_TTL_SECONDS } from './lib/fuzzing-counter';
import { buildFuzzingAlertPayload } from './schemas/alerting';
import { FUZZ_THRESHOLDS, LONG_RUNNING_TOOLS } from './lib/config';
import {
	CLIENT_IP_AUDIT_MAX_MISSING_RATIO,
	CLIENT_IP_AUDIT_MIN_SAMPLES,
	CLIENT_IP_AUDIT_WINDOW_HOURS,
	CLIENT_IP_AUDIT_FALLBACK_WINDOW_HOURS,
	CLIENT_IP_HEADER_MISSING_ALERT_KIND,
	assessClientIpHeaders,
	clientIpHeaderAuditSql,
	coerceClientIpAuditRow,
} from './lib/client-ip-audit';
import type { ClientIpAuditAssessment } from './lib/client-ip-audit';
import { reapStuckBrandAudits } from './lib/brand-audit-reaper';
import type { EnforceBrandAuditQuotaArgs } from './lib/brand-audit-quota';
import { isMissingWatchQuotaColumn } from './lib/brand-audit-watch-columns';
import { runSpfCanary, shouldAlertOnCanary } from './lib/spf-canary';
import {
	assessScanCanary,
	isScanCanaryEnabled,
	nextScanCanaryState,
	parseFailureCount,
	resolveScanCanaryDomain,
	runScanCanary,
} from './lib/scan-canary';
import type { ScanCanaryAssessment, ScanCanaryTransition } from './lib/scan-canary';
import { resolveAlertWebhookUrl } from './lib/operator-webhook-binding';
import { certstreamHeaders } from './lib/certstream-headers';

interface AnomalyRow {
	total_calls?: number;
	error_count?: number;
	/** Pre-dispatch arg-validation rejections (blob16='input_error') — no tool ran. */
	input_error_count?: number;
	/** Errors from tools that actually EXECUTED (blob16!='input_error') — the honest signal. */
	real_error_count?: number;
	error_pct?: number;
	real_error_pct?: number;
	p95_ms?: number;
}

// AE serializes integer aggregates as strings. A missing count must never
// look like a valid low-volume window or silently suppress the alert lane.
function readLatencyRow(row: AnalyticsRow) {
	const number = (field: string) => {
		const value = row[field];
		if (typeof value === 'number' || (typeof value === 'string' && value.trim())) return Number(value);
		return NaN;
	};
	const samples = number('sample_rows');
	const calls = number('total_calls');
	const maxWeight = number('max_sample_interval');
	const slowRows = number('slow_rows');
	const slowCalls = number('slow_calls');
	const p95 = number('p95_ms');
	const max = number('max_ms');
	if (
		![samples, calls, maxWeight].every((n) => Number.isSafeInteger(n) && n > 0) ||
		![slowRows, slowCalls].every((n) => Number.isSafeInteger(n) && n >= 0) ||
		calls < samples ||
		calls > samples * maxWeight ||
		maxWeight > calls ||
		slowRows > samples ||
		slowCalls > calls ||
		slowRows > slowCalls ||
		!Number.isFinite(p95) ||
		!Number.isFinite(max) ||
		p95 < 0 ||
		max < p95
	)
		throw new Error('Inconsistent latency sample or missing aggregate');
	const workloadClass = row.workload_class === 'batch' ? 'batch' : 'interactive';
	return { workloadClass, calls, samples, maxWeight, slowRows, slowCalls, p95, max };
}

interface RateLimitRow {
	total_hits?: number;
}

interface BindingDegradationRow {
	component?: string;
	degradation_type?: string;
	event_count?: number;
}

type QueueFailureRow = {
	handler?: string;
	batch_count?: number;
	error_batch_count?: number;
	failure_count?: number;
} & { [cause in `cause_${QueueFailureCause}`]?: number };

interface QueueFault {
	cause: string;
	critical: boolean;
}

const isCriticalQueueCount = (count: number) => count > DEFAULT_QUEUE_FAILURE_THRESHOLD * 5;

/**
 * What failed in a queue, from a fixed set of names. `unattributed` is only for rows written before the causes
 * existed. A thrown batch counts all its messages as failed, so its failure count names no other cause.
 */
function queueFaults(row: QueueFailureRow): QueueFault[] {
	const named = QUEUE_FAILURE_CAUSES.map((cause) => ({ cause, count: Number(row[`cause_${cause}`]) || 0 })).filter(({ count }) => count > 0);
	const faults: QueueFault[] = named.map(({ cause, count }) => ({ cause, critical: isCriticalQueueCount(count) }));
	const errors = Number(row.error_batch_count) || 0;
	const unnamed = (Number(row.failure_count) || 0) - named.reduce((sum, { count }) => sum + count, 0);
	if (errors > 0) faults.push({ cause: 'batch_threw', critical: isCriticalQueueCount(Math.max(errors, unnamed)) });
	return faults.length > 0 ? faults : [{ cause: 'unattributed', critical: isCriticalQueueCount(unnamed) }];
}

// Only queue names from the dispatchers can be part of a repeat key.
const QUEUE_HANDLERS = new Set([
	'brand-audit-queue',
	'brand-audit-pdf-queue',
	'bv-scanner-queue',
	'async-batch-scan-queue',
	'mcp-analytics-queue',
	'tenant_weekly_rescan_queue_send',
]);

/**
 * A new failure must neither repeat another cause nor move its next reminder. A critical failure has its own
 * cooldown, so that an earlier warning for the same cause cannot hide it.
 */
async function dueQueueFailures(env: ScheduledEnv, row: QueueFailureRow) {
	const handler = row.handler && QUEUE_HANDLERS.has(row.handler) ? row.handler : 'unknown';
	const faults = queueFaults(row).map(({ cause, critical }) => {
		const key = `queue_failures:${handler}:${cause}`;
		// An accepted critical alert also counts as the warning: a fault that eases off is not news.
		return { cause, critical, keys: critical ? [`${key}:critical`, key] : [key] };
	});
	const due = await Promise.all(faults.map(({ keys }) => shouldSendRepeat(env, keys[0]!, QUEUE_FAILURE_REPEAT_REASON)));
	return {
		handler,
		faults: faults.filter((_, i) => due[i]),
		errors: Number(row.error_batch_count) || 0,
		failures: Number(row.failure_count) || 0,
	};
}

/** Combine newly due causes in one alert. Quiet windows cannot prove recovery for infrequent watches. */
async function sendQueueFailureAlert(env: ScheduledEnv, webhookUrl: string, rows: QueueFailureRow[], lookback: string) {
	// With cooldown storage the current producers can trigger at most 16 alerts in 24 hours, or 32 if every fault also
	// turns critical: brand audit 8, scanner 3, brand PDF 2, and 1 each for batch scan, analytics and the weekly rescan.
	const due = (await Promise.all(rows.map((row) => dueQueueFailures(env, row)))).filter((q) => q.faults.length > 0);
	if (due.length === 0) return;

	const handlers = [...new Set(due.map((q) => q.handler))].join(', ');
	const breakdown = due
		.map(({ handler, errors, failures, faults }) => `${handler}:errors=${errors}/failures=${failures} (${faults.map((f) => f.cause).join(', ')})`)
		.join(' · ');
	// Only the queues named in this alert count: one still in its cooldown must not raise the totals or the severity.
	const failures = due.reduce((sum, q) => sum + q.failures, 0);
	const errors = due.reduce((sum, q) => sum + q.errors, 0);
	const delivered = await sendAlert(
		webhookUrl,
		buildAlertPayload({
			title: `Async-path failures: ${failures} failed message(s), ${errors} errored batch(es) (${handlers}, last ${lookback}m)`,
			severity: due.some((q) => q.faults.some((fault) => fault.critical)) ? 'critical' : 'warning',
			metrics: { queue_failures: failures, error_batches: errors, breakdown },
			threshold: `queue_failures >= ${DEFAULT_QUEUE_FAILURE_THRESHOLD}`,
		}),
		alertOptions(env),
	).catch(() => false);
	if (!delivered) return;
	const keys = new Set(due.flatMap((q) => q.faults.flatMap((fault) => fault.keys)));
	await Promise.all([...keys].map((key) => armRepeatCooldown(env, key, QUEUE_FAILURE_REPEAT_REASON, Date.now())));
}

interface TailExceptionRow {
	exception_count?: number;
}

interface ToolOutcomeRow {
	outcome_reason?: string;
	total_calls?: number;
	units_attempted?: number;
	units_completed?: number;
}

export interface ScheduledEnv {
	/** Service binding to the bv-ct-index sidecar; the daily cost check reads its ops ledger. Absent = the check sends nothing. */
	BV_CERTSTREAM?: Fetcher;
	/** Key the cron presents to the sidecar's /ops/ledger route as the bv-mcp caller; despite the slot name it holds the read key, not the admin key. */
	BV_CERTSTREAM_ADMIN_KEY?: string;
	CF_ACCOUNT_ID?: string;
	CF_ANALYTICS_TOKEN?: string;
	/**
	 * Optional override for the Analytics Engine DATASET name the alert queries read
	 * FROM. Defaults in code to `bv_dns_security_mcp` (the prod dataset the
	 * `MCP_ANALYTICS` binding writes to) — see `resolveAnalyticsDataset`. Set only if a
	 * deploy writes telemetry to a differently-named dataset (e.g. local
	 * `bv_mcp_usage_reporting`). NOT the Worker binding name.
	 */
	ANALYTICS_DATASET?: string;
	ALERT_WEBHOOK_URL?: string;
	ALERT_ERROR_THRESHOLD?: string;
	ALERT_P95_THRESHOLD?: string;
	ALERT_RATE_LIMIT_THRESHOLD?: string;
	ALERT_LOOKBACK_MINUTES?: string;
	/** Daily abuse watch (src/lib/abuse-watch.ts): comma-separated declared-client-name fragments. Unset = that signal is off. */
	ABUSE_WATCH_CLIENT_FRAGMENTS?: string;
	/** Daily abuse watch: anonymous gated-tool refusals per country per day before alerting. Unset = in-code default. */
	ABUSE_WATCH_GATED_REFUSAL_THRESHOLD?: string;
	/** p95 ceiling for the BATCH/enumeration workload class (default 30000ms). Separate from ALERT_P95_THRESHOLD, which governs the interactive class. */
	ALERT_BATCH_P95_THRESHOLD?: string;
	/** Lookback for the latency lane ONLY (default 360m). Latency needs a far wider window than error-rate to collect enough samples for a percentile. */
	ALERT_LATENCY_LOOKBACK_MINUTES?: string;
	/** Minimum tool calls in a class before its p95 is believed (default 20). Below this, p95 degenerates toward max. */
	ALERT_MIN_LATENCY_SAMPLES?: string;
	/** Control domain for the 15-minute scan-path canary (default `blackveilsecurity.com`; see `src/lib/scan-canary.ts`). */
	SCAN_CANARY_DOMAIN?: string;
	/** Kill switch for the scan-path canary: the literal string `false` disables it; anything else runs it. */
	SCAN_CANARY_ENABLED?: string;
	// ALERT_MIN_ERROR_SAMPLES, ALERT_SPF_NULL_RATE_THRESHOLD, ALERT_BINDING_DEGRADATION_THRESHOLD,
	// ALERT_QUEUE_FAILURE_THRESHOLD, ALERT_TAIL_EXCEPTION_THRESHOLD, and ALERT_TOOL_OUTCOME_THRESHOLD
	// are NOT env-configurable — see the file-header comment. Their effective values are the
	// DEFAULT_* constants used directly at each call site below.
	RATE_LIMIT?: KVNamespace;
	BRAND_AUDIT_DB?: D1Database;
	BRAND_AUDIT_PDF_QUEUE?: { send(message: unknown, options?: { contentType?: 'json' }): Promise<void> };
	INTELLIGENCE_DB?: D1Database;
	ANALYTICS_RETENTION_DAYS?: string;
	/**
	 * Phase 1, decision #2 (default-off). Mirrors the producer flag. The write path
	 * (`src/mcp/execute.ts`) routes on it; the cron only uses it to decide whether the
	 * `mcp_access_rollup` provisioning probe ({@link checkAccessRollupProvisioned}) is
	 * relevant at all. The retention cron itself does not branch on it.
	 */
	ANALYTICS_ROLLUP_INTERNAL?: string;
	/**
	 * Phase 1, decision #3 (default-off). `'true'` + `MCP_ACCESS_LOG_ARCHIVE` present
	 * switches the retention cron from a hard DELETE to archive-then-delete (gzipped
	 * NDJSON, non-PII columns only) to R2. Flag off or binding absent → today's DELETE.
	 */
	ANALYTICS_ARCHIVE_ENABLED?: string;
	/** Phase 1, decision #3 — R2 object lifetime (days) for archived NDJSON. Documentation-only; enforced by the bucket lifecycle rule, not code. */
	ANALYTICS_ARCHIVE_RETENTION_DAYS?: string;
	/** Phase 1, decision #3 — R2 bucket for the short-bridge access-log archive. Absent → retention cron keeps today's hard DELETE. */
	MCP_ACCESS_LOG_ARCHIVE?: R2Bucket;
	/** Service binding to bv-web-prod. Absent on BSL self-hosts — dynamic webhook resolution falls back to ALERT_WEBHOOK_URL. */
	BV_WEB?: Fetcher;
	/** Bearer token for BV_WEB internal calls. Already a live secret on production — see docs/plans/2026-07-09-operator-alert-webhook-binding.md. */
	BV_WEB_INTERNAL_KEY?: string;
	/** General-purpose cache KV. Used here as the operator-webhook last-known-good fallback (key: operator-webhook:last-known-good, 24h TTL). */
	SCAN_CACHE?: KVNamespace;
}

/** Clamp ANALYTICS_RETENTION_DAYS to [1, 365]; default 90 on missing/invalid. */
export function clampRetentionDays(raw: string | undefined): number {
	const n = Number(raw);
	if (!Number.isFinite(n)) return 90;
	return Math.min(365, Math.max(1, Math.floor(n)));
}

/**
 * Phase 1, decision #3 — NON-PII columns archived to R2. Deliberately EXCLUDES
 * the PII-gated set (`ip_ciphertext`, `ip_key_version`, `ptr_hostname`, `city`,
 * `latitude`, `longitude`, `user_agent`). Allowlist, not denylist, so a future
 * column never leaks into the archive by default. Projection happens in code (the
 * SELECT also names these columns, but the projection is the load-bearing guard).
 */
const ARCHIVE_COLUMNS = [
	'id',
	'created_at',
	'ip_hash',
	'ip_masked',
	'tool_name',
	'domain',
	'country',
	'region',
	'asn',
	'as_org',
	'key_hash',
	'client_type',
	'colo',
	'session_hash',
	'method',
	'transport',
	'status',
	'source',
	'response_ms',
	'rate_limited',
] as const;

/** Keyset page size for the archive SELECT — bounds per-iteration memory + the gzip buffer. */
const ARCHIVE_PAGE_SIZE = 5000;

/** Project a raw access-log row to the non-PII archive shape (drops any PII column the SELECT didn't). */
function projectArchiveRow(row: Record<string, unknown>): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const col of ARCHIVE_COLUMNS) {
		if (col in row) out[col] = row[col];
	}
	return out;
}

/** Gzip UTF-8 text via the Workers-native CompressionStream (no Node APIs). */
async function gzipText(text: string): Promise<Uint8Array> {
	const compressed = new Response(text).body!.pipeThrough(new CompressionStream('gzip'));
	return new Uint8Array(await new Response(compressed).arrayBuffer());
}

/**
 * Content-addressed R2 key for one non-empty page of ordered rows: the day bucket
 * plus the page's first and last row id. The ids name the object, so a non-numeric
 * id throws — the caller then holds the rows rather than archiving unnamed data.
 */
function archivePageKey(windowBucket: number, rows: Record<string, unknown>[]): { key: string; lastRowId: number } {
	const firstRowId = Number(rows[0].id);
	const lastRowId = Number(rows[rows.length - 1].id);
	if (!Number.isFinite(firstRowId) || !Number.isFinite(lastRowId)) throw new Error('access-log archive page has a non-numeric id');
	const pad = (n: number) => String(n).padStart(12, '0');
	return { key: `mcp-access-log/v1/window=${windowBucket}/part-${pad(firstRowId)}-${pad(lastRowId)}.ndjson.gz`, lastRowId };
}

/**
 * Phase 1, decision #3 — archive aging `mcp_access_log` rows to R2 as gzipped
 * NDJSON before the retention DELETE. Keyset-paginated by `id`; each page is a
 * separate `mcp-access-log/v1/window=<bucket>/part-<firstId>-<lastId>.ndjson.gz`
 * object. PII columns are stripped via {@link projectArchiveRow}. Returns `true`
 * when every page archived cleanly (a throw is caught by the caller); the caller
 * deletes only on `true` so a failed archive holds the rows.
 *
 * `cutoffSeconds` is the single retention boundary (epoch seconds) computed ONCE
 * by the caller and bound verbatim to the SELECT — the same literal also drives
 * the caller's DELETE, so no statement re-evaluates `strftime('now')` and a row
 * can't cross the boundary between SELECT and DELETE (S1, TOCTOU).
 *
 * Object keys are content-addressed, not cutoff-addressed. The cron fires every
 * tick and many cutoffs share one UTC day bucket, so a key built from the bucket
 * plus a per-run page counter would be overwritten by the next tick's (different,
 * newer) rows, losing the earlier archive after its rows were deleted. Naming
 * each page by its first and last row id (the keyset cursor) means the same page
 * of rows always maps to the same key (a retry replaces an identical object, S3)
 * while different rows never collide.
 */
async function archiveExpiringAccessLogRows(db: D1Database, archive: R2Bucket, cutoffSeconds: number): Promise<boolean> {
	const windowBucket = Math.floor(cutoffSeconds / 86_400);
	const selectSql = `SELECT ${ARCHIVE_COLUMNS.join(', ')} FROM mcp_access_log WHERE created_at < ? AND id > ? ORDER BY id ASC LIMIT ?`;
	let lastId = 0;
	for (;;) {
		const result = await db.prepare(selectSql).bind(cutoffSeconds, lastId, ARCHIVE_PAGE_SIZE).all<Record<string, unknown>>();
		const rows = result.results ?? [];
		if (rows.length === 0) break;

		const { key, lastRowId: nextId } = archivePageKey(windowBucket, rows);
		const ndjson = rows.map((row) => JSON.stringify(projectArchiveRow(row))).join('\n') + '\n';
		await archive.put(key, await gzipText(ndjson), {
			httpMetadata: { contentType: 'application/x-ndjson', contentEncoding: 'gzip' },
		});

		if (nextId <= lastId) break; // non-advancing keyset guard
		lastId = nextId;
		if (rows.length < ARCHIVE_PAGE_SIZE) break; // last (partial) page
	}
	return true;
}

const DEFAULT_ERROR_THRESHOLD = 5;
/**
 * Ceiling for the INTERACTIVE class. Derived from `SCAN_TIMEOUT_MS` (15s), not
 * picked round: `scan_domain` is ~90% of interactive volume and is designed to run
 * up to that budget, so an interactive p95 at or above it means scans are
 * systematically hitting their timeout — an incident. The previous 10s sat BELOW
 * that design envelope, leaving only ~10% headroom over the measured p95 of 8,952ms
 * (7d, 6,762 calls), so ordinary upper-normal scan latency was one blip from paging.
 */
const DEFAULT_P95_THRESHOLD = 15_000;
const DEFAULT_RATE_LIMIT_THRESHOLD = 50;
const DEFAULT_LOOKBACK_MINUTES = 15;
/**
 * Ceiling for the BATCH/enumeration class. Above `batch_scan`'s own 25s budget so a
 * tool finishing inside its documented budget is never an anomaly (#729).
 */
const DEFAULT_BATCH_P95_THRESHOLD = 30_000;
/**
 * The latency lane looks back MUCH further than the 15m error-rate lane. At the
 * measured traffic (~11 tool calls/hour) a 15m window holds ~3 calls, and
 * `quantileExactWeighted(0.95)` over 3 samples returns the MAXIMUM — the alert
 * was reporting the slowest call in the window and calling it a percentile.
 */
const DEFAULT_LATENCY_LOOKBACK_MINUTES = 360;
/**
 * Below this many samples a p95 is not a tail estimate, so the lane abstains and
 * says so in the log rather than paging on a number it cannot support.
 */
const DEFAULT_MIN_LATENCY_SAMPLES = 20;
/**
 * Minimum tool calls in the error-rate window before a PERCENTAGE computed over it
 * is believed. Not picked round — it is derived from the threshold it guards: at the
 * default 5% ceiling, 20 is the smallest denominator at which ONE error cannot trip
 * the alert (1/20 = 5.0%, which is not > 5%). Any smaller window is one stray call
 * away from paging, which is exactly what happened: `error_count: 1 total_calls: 1`
 * → 100% → `critical`, because 100 > 5 x 2.
 *
 * The same floor already guards the latency lane ({@link DEFAULT_MIN_LATENCY_SAMPLES})
 * and the per-tool error query (`HAVING total > 10` in `queryErrorRate`). The alerting
 * error lane was the one rate estimator with no denominator guard at all.
 */
const DEFAULT_MIN_ERROR_SAMPLES = 20;
/** Cron cadence in minutes (the every-15-minutes trigger). Used to evaluate the latency lane once per NON-OVERLAPPING lookback window. */
const CRON_INTERVAL_MINUTES = 15;
/** A single present-binding failure (mis-rotated key, bv-recon 5xx) is worth surfacing. */
const DEFAULT_BINDING_DEGRADATION_THRESHOLD = 1;
/**
 * Delegation probe timeouts and cut-short answers are the exception to the above: one
 * slow name server causes one, and about 8% of direct name server checks timed out in
 * normal running (54 of 672 over seven days, about 2 in a batch of 24). They alert only
 * when they reach this share of the window's calls of that route AND this many. If 8% of
 * calls fail independently, 6 or more of 24 happens in about 1% of batches; 5 or more
 * would be about 4%.
 */
const PROBE_FAILURE_MIN_RATE = 0.25;
const PROBE_FAILURE_MIN_COUNT = 3;
/**
 * In a window too quiet to reach that count, this many calls alert when every one of them
 * failed. That keeps an outage visible, as a warning, at the cost of an occasional false one:
 * a brand audit asks about an unanswered domain twice, so one slow domain can be 2 of 2.
 * One of one says nothing.
 */
const PROBE_FAILURE_MIN_COUNT_ALL_FAILED = 2;
/** From this share, and the full count, the probe is closer to down than slow, and the alert is critical. */
const PROBE_FAILURE_CRITICAL_RATE = 0.5;
/** A single errored async-path batch (brand-audit queue throw, cron failure) is worth surfacing. */
const DEFAULT_QUEUE_FAILURE_THRESHOLD = 1;
/** The counts change from window to window, so they are not part of the reason: the same fault must stay the same alert. */
const QUEUE_FAILURE_REPEAT_REASON = 'async path failures';
/** A single fatal Worker exception exported by the tail consumer is worth surfacing. */
const DEFAULT_TAIL_EXCEPTION_THRESHOLD = 1;
/** Minimum non-completed tool outcomes in the lookback window before alerting. */
const DEFAULT_TOOL_OUTCOME_THRESHOLD = 3;

/** Lookback window used to size the "how much traffic went uncounted" context on the {@link checkAccessRollupProvisioned} alert. */
const ROLLUP_HEALTH_LOOKBACK_HOURS = 24;

/**
 * Fail-open measurement guard (SQ-72 #3): `mcp_access_rollup` (Phase 1, decision #2,
 * `scripts/intelligence/sql/0004_mcp_access_rollup.sql`) is shipped in-repo but may NOT
 * be provisioned in production. With `ANALYTICS_ROLLUP_INTERNAL=true` and no table, every
 * write throws `SQLITE_ERROR: no such table`
 * (code 7500), and the write site (`incrementAccessRollup` in `src/mcp/execute.ts`)
 * is a best-effort `fireAndForget` that logs one `warn` per request. That per-request
 * warn is indistinguishable from any other transient D1 hiccup, so a permanently
 * unprovisioned table reads as ordinary background noise — nobody can tell "the table
 * doesn't exist" from "zero internal traffic this tick", and D1's only `auth_tier`
 * column sits behind it.
 *
 * This probes the table ONCE per cron tick (not per request) and, on a missing-table
 * error, correlates it against real `mcp_access_log` volume in the same window so the
 * alert carries a magnitude ("N requests went uncounted") instead of a bare boolean.
 * Any other D1 error (not "no such table") is left alone — that is a different,
 * already-covered failure mode, not this ticket's fail-open gap.
 *
 * Does NOT run or provision the migration — provisioning production D1 is
 * operator-gated (see CLAUDE.md pre-commit / deploy doctrine).
 *
 * ⚠️ UNIT TRAP: `mcp_access_log.created_at` is SECONDS (epoch), unlike
 * `brand_audits.created_at` which is MILLISECONDS — the two tables do not share a
 * convention. The cutoff below is computed in seconds to match.
 */
async function checkAccessRollupProvisioned(env: ScheduledEnv, webhookUrl: string): Promise<void> {
	const db = env.INTELLIGENCE_DB;
	if (!db) return;
	// Flag off (the default): nothing writes to the rollup, so a missing table loses no telemetry
	// and the probe would only page about a table nobody asked for, plus pay a 24h indexed COUNT
	// over mcp_access_log every tick to size that page. The fail-open gap exists only once the
	// flag is on and the table is absent, which is exactly when this still runs.
	if (env.ANALYTICS_ROLLUP_INTERNAL !== 'true') return;

	try {
		await db.prepare('SELECT 1 FROM mcp_access_rollup LIMIT 1').first();
		await recoverRepeatAlert(env, webhookUrl, 'mcp_access_rollup_table_exists');
		return; // table exists — nothing to report
	} catch (err) {
		const message = err instanceof Error ? err.message : String(err);
		if (!/no such table/i.test(message)) return; // a different D1 error is not this gap

		let uncountedRequests: number | null = null;
		try {
			const cutoffSeconds = Math.floor(Date.now() / 1000) - ROLLUP_HEALTH_LOOKBACK_HOURS * 3600;
			const row = await db
				.prepare(`SELECT COUNT(*) AS cnt FROM mcp_access_log WHERE source = 'internal' AND created_at >= ?`)
				.bind(cutoffSeconds)
				.first<{ cnt: number }>();
			uncountedRequests = row?.cnt ?? null;
		} catch {
			// Best-effort context only — the missing-table alert below fires regardless.
		}

		logError(
			'mcp_access_rollup is not provisioned in production: auth_tier adoption telemetry is fail-open (masquerading as zero, not measured)',
			{
				category: 'scheduled',
				result: 'access_rollup_unprovisioned',
				details: {
					migration: 'scripts/intelligence/sql/0004_mcp_access_rollup.sql',
					dbError: message,
					uncountedInternalRequests: uncountedRequests,
					lookbackHours: ROLLUP_HEALTH_LOOKBACK_HOURS,
				},
			},
		);

		// #1164: the table stays missing until an operator runs the migration, so
		// without suppression this pages on every 15-min tick indefinitely.
		if (await shouldSendRepeat(env, 'mcp_access_rollup_table_exists', message)) {
			const delivered = await sendAlert(
				webhookUrl,
				buildAlertPayload({
					title: 'mcp_access_rollup table missing in production — auth_tier telemetry is fail-open, not zero',
					severity: 'warning',
					metrics: {
						uncounted_internal_requests_24h: uncountedRequests ?? 'unknown (mcp_access_log query also failed)',
						migration: '0004_mcp_access_rollup.sql (not applied)',
					},
					threshold: 'mcp_access_rollup_table_exists',
				}),
				alertOptions(env),
			).catch(() => false);
			// Arm the cooldown only on an accepted delivery: a down webhook must not suppress the page after recovery.
			if (delivered) await armRepeatCooldown(env, 'mcp_access_rollup_table_exists', message, Date.now());
		}
	}
}

/** Main scheduled handler — called by Cron Trigger. */
export async function handleScheduled(env: ScheduledEnv, scheduledTime = Date.now()): Promise<void> {
	// Brand-audit reaper — safety-net for `running` rows the consumer can't
	// self-flip. The consumer's catch handler runs an `UPDATE ... status='failed'`
	// on budget exhaustion, but Cloudflare can kill the worker mid-flight when
	// the unbudgeted DNS fan-out blows the per-request CPU budget, and the
	// failure-flip never commits. This cron is the ONLY thing that can
	// resurrect those rows. Runs every 15 min, idempotent (WHERE status='running'
	// AND created_at < threshold), bounded MAX_REAP_PER_TICK.
	if (env.BRAND_AUDIT_DB) {
		try {
			const reap = await reapStuckBrandAudits({ db: env.BRAND_AUDIT_DB, pdfQueue: env.BRAND_AUDIT_PDF_QUEUE });
			if (reap.reapedTargets > 0 || reap.scannedRows > 0) {
				logEvent({
					timestamp: new Date().toISOString(),
					category: 'scheduled',
					result: 'brand_audit_reaper',
					severity: reap.skippedOverCap ? 'warn' : 'info',
					details: {
						scanned: reap.scannedRows,
						reaped: reap.reapedTargets,
						restored: reap.restoredTargets,
						finalized: reap.finalizedAudits,
						skippedOverCap: reap.skippedOverCap,
					},
				});
			}
		} catch (err) {
			logError(err instanceof Error ? err : String(err), {
				category: 'scheduled',
				result: 'brand_audit_reaper_failed',
			});
		}
	}

	if (env.INTELLIGENCE_DB) {
		// S1 (TOCTOU): compute the retention boundary ONCE in JS and bind the same
		// literal to BOTH the archive SELECT and the DELETE. Neither statement calls
		// strftime('now'), so the two no longer evaluate the boundary at different
		// wall-clock instants — a row can't cross the cutoff between SELECT and DELETE
		// and get deleted without being archived (the archive-before-delete guarantee).
		const cutoffSeconds = Math.floor(Date.now() / 1000) - clampRetentionDays(env.ANALYTICS_RETENTION_DAYS) * 86_400;

		// Phase 1, decision #3: archive-then-delete. When enabled AND the R2 binding
		// is present, stream the aging rows to R2 as gzipped NDJSON (non-PII columns
		// only) before deleting. A failed archive HOLDS the rows for the next tick (no
		// data loss). Flag off or binding absent → today's hard DELETE (byte-for-byte
		// unchanged). Best-effort, fail-soft throughout.
		const archiveEnabled = env.ANALYTICS_ARCHIVE_ENABLED === 'true' && !!env.MCP_ACCESS_LOG_ARCHIVE;
		let archiveOk = true;
		if (archiveEnabled) {
			archiveOk = await archiveExpiringAccessLogRows(env.INTELLIGENCE_DB, env.MCP_ACCESS_LOG_ARCHIVE!, cutoffSeconds).catch((err) => {
				logError(err instanceof Error ? err : String(err), {
					category: 'retention',
					details: { table: 'mcp_access_log', operation: 'archive_before_delete' },
				});
				return false;
			});
		}

		if (!archiveEnabled || archiveOk) {
			await env.INTELLIGENCE_DB.prepare('DELETE FROM mcp_access_log WHERE created_at < ?')
				.bind(cutoffSeconds)
				.run()
				.catch((err) => {
					logError(err instanceof Error ? err : String(err), {
						category: 'retention',
						details: { table: 'mcp_access_log', operation: 'delete_older_than_configured' },
					});
				});
		}
	}

	// PRECEDENCE IS DELIBERATE: resolveAlertWebhookUrl prefers the dynamic
	// (bv-web-prod admin-managed) value over env.ALERT_WEBHOOK_URL when both
	// are available. Do not reorder this to "static wins" — see
	// src/lib/operator-webhook-binding.ts and
	// docs/plans/2026-07-09-operator-alert-webhook-binding.md.
	const webhookUrl = await resolveAlertWebhookUrl(env);
	if (!webhookUrl) {
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'ok',
			severity: 'warn',
			details: { message: 'Analytics alerting skipped: no alert webhook resolved' },
		});
		return;
	}

	// D1-only lane — runs even when AE credentials below are absent (self-hosts).
	await checkAccessRollupProvisioned(env, webhookUrl);

	if (!env.CF_ACCOUNT_ID || !env.CF_ANALYTICS_TOKEN) {
		// Self-host design — most self-hosts never configure Analytics Engine
		// credentials, so this is expected steady state, not a fault. Info, never warn.
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'ok',
			severity: 'info',
			details: { message: 'Analytics alerting skipped: AE credentials absent' },
		});
		return;
	}

	// Scan-path canary: one synthetic scan, so a scan outage at low traffic pages even while the
	// traffic-driven lanes below abstain. Rides the fully-configured path (webhook + AE credentials),
	// like every other lane here, so an unconfigured self-host makes no outbound scan. Never throws.
	await handleScanCanary(env);

	// Resolve the AE DATASET name once (defaults to bv_dns_security_mcp — the prod
	// dataset the MCP_ANALYTICS binding writes to; NOT the binding name). Threaded
	// into every query builder below the same way accountId/token are.
	const dataset = resolveAnalyticsDataset(env.ANALYTICS_DATASET);

	const parsedError = parseFloat(env.ALERT_ERROR_THRESHOLD ?? '');
	const errorThreshold = Number.isFinite(parsedError) ? parsedError : DEFAULT_ERROR_THRESHOLD;
	const parsedP95 = parseFloat(env.ALERT_P95_THRESHOLD ?? '');
	const p95Threshold = Number.isFinite(parsedP95) ? parsedP95 : DEFAULT_P95_THRESHOLD;
	const parsedRateLimit = parseFloat(env.ALERT_RATE_LIMIT_THRESHOLD ?? '');
	const rateLimitThreshold = Number.isFinite(parsedRateLimit) ? parsedRateLimit : DEFAULT_RATE_LIMIT_THRESHOLD;
	// Not env-configurable — see the file-header comment: no deploy config declares these,
	// so an env-parse-with-fallback here would always silently take the fallback. The
	// DEFAULT_* constant IS the effective value.
	const bindingDegradationThreshold = DEFAULT_BINDING_DEGRADATION_THRESHOLD;
	const queueFailureThreshold = DEFAULT_QUEUE_FAILURE_THRESHOLD;
	const tailExceptionThreshold = DEFAULT_TAIL_EXCEPTION_THRESHOLD;
	const toolOutcomeThreshold = DEFAULT_TOOL_OUTCOME_THRESHOLD;
	const lookback = env.ALERT_LOOKBACK_MINUTES ?? String(DEFAULT_LOOKBACK_MINUTES);
	const parsedBatchP95 = parseFloat(env.ALERT_BATCH_P95_THRESHOLD ?? '');
	const batchP95Threshold = Number.isFinite(parsedBatchP95) ? parsedBatchP95 : DEFAULT_BATCH_P95_THRESHOLD;
	const parsedLatencyLookback = parseInt(env.ALERT_LATENCY_LOOKBACK_MINUTES ?? '', 10);
	const latencyLookbackMinutes =
		Number.isFinite(parsedLatencyLookback) && parsedLatencyLookback > 0 ? parsedLatencyLookback : DEFAULT_LATENCY_LOOKBACK_MINUTES;
	const parsedMinSamples = parseInt(env.ALERT_MIN_LATENCY_SAMPLES ?? '', 10);
	const minLatencySamples = Number.isFinite(parsedMinSamples) && parsedMinSamples >= 0 ? parsedMinSamples : DEFAULT_MIN_LATENCY_SAMPLES;
	// Not env-configurable (see above) — the effective value is always DEFAULT_MIN_ERROR_SAMPLES.
	const minErrorSamples = DEFAULT_MIN_ERROR_SAMPLES;

	// EACH QUERY GETS ITS OWN try. Running all six inside a single try meant the
	// FIRST rejection aborted the whole check, taking every later alert down with
	// it — how one malformed-SQL 422 disabled the entire alerting pipeline for 610
	// consecutive ticks (PR #708), including the fatal-exception alert. A broken
	// query's blast radius must be that query alone.
	//
	// `lane()` never rethrows: it records the failure and returns `fallback`, so the
	// lanes after it still run. What each failure costs is then reported ONCE at the
	// end — degraded (some lanes) vs the total-failure watchdog (all lanes).
	const laneFailures: Array<{ lane: string; reason: string }> = [];
	// COUNTED, not a constant (#729). The latency lane runs only on a window boundary,
	// so the number of lanes attempted varies per tick — a hardcoded total would report
	// a genuine 5-of-5 whole-pipeline outage as "5 of 6 degraded" and lose the loud
	// page. Counting also removes the bump-me-when-you-add-a-lane drift hazard.
	let lanesAttempted = 0;

	async function lane<T>(name: string, fallback: T, run: () => Promise<T>): Promise<T> {
		lanesAttempted += 1;
		try {
			return await run();
		} catch (err) {
			const reason = (err instanceof Error ? err.message : String(err)).replace(/\s+/g, ' ').trim().slice(0, 200);
			laneFailures.push({ lane: name, reason });
			logError(err instanceof Error ? err : String(err), {
				severity: 'error',
				category: 'scheduled',
				details: { message: 'Analytics alerting lane failed', lane: name },
			});
			return fallback;
		}
	}

	// Every lane below is independent: it queries, evaluates its own thresholds and
	// dispatches its own alert. A lane that throws contributes a `laneFailures` entry
	// and nothing else. A lane is a QUERY, not an alert: error-rate keeps the
	// `anomalies` lane, while latency moved to its own `latency` lane (#729) because it
	// needs a different lookback and a per-workload-class threshold.

	try {
		const anomalyRows = await lane<AnomalyRow[]>(
			'anomalies',
			[],
			async () =>
				(await queryAnalyticsEngine(env.CF_ACCOUNT_ID!, env.CF_ANALYTICS_TOKEN!, queryRecentAnomalies(lookback, dataset))) as AnomalyRow[],
		);
		const anomaly = anomalyRows[0];

		// Reader-blind self-check (log-only, non-paging). For a live service that
		// receives traffic, an anomaly query returning ZERO tool_call rows over the
		// lookback window almost always means the reader is querying the wrong/empty
		// AE dataset (the exact failure this fix addresses — binding name vs dataset
		// name) rather than a genuine traffic lull. We only LOG (never sendAlert) so a
		// genuinely idle self-host that opted into analytics can't be paged — the line
		// is greppable in tail/logpush where the misconfig is diagnosable.
		if (!anomaly || !anomaly.total_calls || anomaly.total_calls <= 0) {
			logEvent({
				timestamp: new Date().toISOString(),
				category: 'scheduled',
				result: 'ok',
				severity: 'warn',
				details: {
					message:
						'Analytics reader saw 0 tool_call rows over the lookback window — if this service is receiving traffic, the AE reader may be querying the wrong/empty dataset (check ANALYTICS_DATASET vs the MCP_ANALYTICS binding dataset).',
					dataset,
					lookbackMinutes: lookback,
				},
			});
		}

		if (anomaly && anomaly.total_calls && anomaly.total_calls > 0) {
			const totalCalls = anomaly.total_calls;
			const p95Ms = anomaly.p95_ms ?? 0;

			// JUDGE THE REAL ERROR RATE, NOT THE CONFLATED ONE.
			//
			// `error_pct` counts pre-dispatch arg-validation rejections (blob16='input_error') as
			// service errors. Those are a fuzzer or a probe sending a bad/absent domain to a
			// public endpoint — no tool ran, so nothing about the service was measured. The
			// split already existed in `queryErrorRate` for the per-tool report (where it
			// moved check_mx from ~16% to ~0%); the lane that actually PAGES was still
			// reading the conflated number.
			//
			// `real_error_pct` is absent on a reader pinned to an older query shape, so fall
			// back to the conflated value rather than silently reporting 0% — a fallback that
			// over-reports is safe here; one that under-reports would hide an outage.
			const errorPct = anomaly.real_error_pct ?? anomaly.error_pct ?? 0;
			const realErrorCount = anomaly.real_error_count ?? anomaly.error_count ?? 0;

			// ABSTAIN rather than page on a rate we cannot compute. A percentage over a
			// handful of calls is not a rate — at the measured traffic (~11 tool calls/hour)
			// a 15m window holds ~3 calls, so ONE stray error is 33%, and one call that is
			// also the only call is 100%. Both paged `critical` against a 5% threshold.
			//
			// This deliberately makes the lane quiet on a low-traffic deploy, and that is the
			// correct trade: at n < 20 a "100% error rate" is genuinely indistinguishable
			// from one bad probe, so there is no threshold that separates them. A real
			// low-volume incident is not left uncovered — the tail-exception, binding-
			// degradation and queue-failure lanes all alert on ABSOLUTE counts (threshold 1)
			// and so do not depend on rate inference at all. That division of labour is what
			// makes the floor safe: rate detectors abstain, count detectors cover.
			//
			// Logged (never alerted) so a permanently-quiet lane is greppable rather than
			// indistinguishable from a healthy one — same posture as the latency lane.
			if (totalCalls < minErrorSamples) {
				logEvent({
					timestamp: new Date().toISOString(),
					category: 'scheduled',
					result: 'ok',
					severity: 'info',
					details: {
						message: 'Error-rate lane abstained: too few calls for an error percentage to be meaningful.',
						totalCalls,
						realErrorCount,
						minSamples: minErrorSamples,
						lookbackMinutes: Number(lookback),
					},
				});
			} else if (errorPct > errorThreshold) {
				const severity = errorPct > errorThreshold * 2 ? 'critical' : 'warning';
				await sendAlert(
					webhookUrl,
					buildAlertPayload({
						// total_calls is in the TITLE, not just the metrics block: "5 of 11 calls"
						// reads very differently from "45.5%", and the reader sees the title first.
						// Same lesson as the latency lane (#729).
						title: `Error rate ${errorPct.toFixed(1)}% — ${realErrorCount} of ${totalCalls} calls (last ${lookback}m)`,
						severity,
						metrics: {
							real_error_pct: errorPct.toFixed(1) + '%',
							real_error_count: realErrorCount,
							// Reported so the reader can see how much of the raw error count was
							// fuzz/probe noise that the alert deliberately did NOT judge.
							input_error_count: anomaly.input_error_count ?? 0,
							total_calls: totalCalls,
							p95_ms: Math.round(p95Ms),
						},
						threshold: `real_error_pct > ${errorThreshold}% over >= ${minErrorSamples} calls`,
					}),
					alertOptions(env),
				);
			}

			// p95 is NOT alerted here any more (#729). It stays in the error payload above
			// as context, but judging it needs a wider window and a per-workload-class
			// threshold — see the `latency` lane below.
		}

		// LATENCY LANE (#729) — deliberately NOT part of the `anomalies` lane above.
		//
		// It needs a different window (a percentile needs samples the 15m error-rate
		// window does not have) and a different threshold per workload class, so it is
		// its own query and its own lane.
		//
		// Evaluated only on a NON-OVERLAPPING window boundary. A 6h lookback read every
		// 15m would re-report the same slow window up to 24 times — turning one true
		// finding into 24 pages, which is the failure this issue is about, with the sign
		// flipped. The trade-off is that a missed cron tick skips that window entirely;
		// for a trend alert that is the right way to be wrong.
		const minutesSinceEpoch = Math.floor(scheduledTime / 60_000);
		const atLatencyWindowBoundary = minutesSinceEpoch % latencyLookbackMinutes < CRON_INTERVAL_MINUTES;

		if (atLatencyWindowBoundary) {
			const measurements = await lane('latency', [], async () => {
				const { startMs, endMs } = latencyWindow(latencyLookbackMinutes, scheduledTime);
				const batchTools = [...LONG_RUNNING_TOOLS];
				const sql = queryLatencyByWorkloadClass(String(latencyLookbackMinutes), dataset, batchTools, {
					endMs,
					interactiveMs: p95Threshold,
					batchMs: batchP95Threshold,
				});
				const data = await queryAnalyticsEngine(env.CF_ACCOUNT_ID!, env.CF_ANALYTICS_TOKEN!, sql);
				const context = {
					window_start_utc: new Date(startMs).toISOString(),
					window_end_utc_exclusive: new Date(endMs).toISOString(),
					dataset,
					batch_tools: batchTools.join(','),
					aggregation: 'quantileExactWeighted(0.95)(double1, _sample_interval)',
					min_samples: minLatencySamples,
				};
				return data.map((row) => ({ ...readLatencyRow(row), context }));
			});

			for (const { workloadClass, calls, samples, p95, max, maxWeight, slowRows, slowCalls, context } of measurements) {
				const classThreshold = workloadClass === 'batch' ? batchP95Threshold : p95Threshold;

				// ABSTAIN rather than page on a percentile we cannot compute. At n below the
				// floor, quantileExactWeighted(0.95) converges on the MAXIMUM, so a single
				// long call becomes "the p95" — measured at ~3 calls per 15m window, that is
				// exactly how a tool running inside its own budget paged `critical`.
				// Logged (never alerted) so a permanently-quiet lane is greppable rather
				// than indistinguishable from a healthy one.
				if (samples < minLatencySamples) {
					logEvent({
						timestamp: new Date().toISOString(),
						category: 'scheduled',
						result: 'ok',
						severity: 'info',
						details: {
							message: 'Latency lane abstained: too few samples for a p95 to be meaningful.',
							workloadClass,
							totalCalls: calls,
							sampleRows: samples,
							minSamples: minLatencySamples,
							lookbackMinutes: latencyLookbackMinutes,
						},
					});
					continue;
				}

				if (p95 > classThreshold) {
					await sendAlert(
						webhookUrl,
						buildAlertPayload({
							// total_calls is in the TITLE, not just the metrics block: "p95 22612ms
							// over 35 calls" reads very differently from "p95 22612ms", and the
							// reader sees the title first.
							title: `P95 latency ${Math.round(p95)}ms over ${calls} ${workloadClass} calls (${samples} samples, ${latencyLookbackMinutes}m)`,
							severity: p95 > classThreshold * 2 ? 'critical' : 'warning',
							metrics: {
								workload_class: workloadClass,
								p95_ms: p95,
								max_ms: max,
								threshold_ms: classThreshold,
								total_calls: calls,
								sample_rows: samples,
								max_sample_interval: maxWeight,
								slow_rows: slowRows,
								slow_calls: slowCalls,
								...context,
							},
							threshold: `p95_ms > ${classThreshold}ms (${workloadClass})`,
						}),
						alertOptions(env),
					);
				}
			}
		}

		const rateLimitRows = await lane<RateLimitRow[]>(
			'rate_limit',
			[],
			async () =>
				(await queryAnalyticsEngine(env.CF_ACCOUNT_ID!, env.CF_ANALYTICS_TOKEN!, queryRateLimitSurge(lookback, dataset))) as RateLimitRow[],
		);
		const rateLimitData = rateLimitRows[0];

		if (rateLimitData && (rateLimitData.total_hits ?? 0) > rateLimitThreshold) {
			await sendAlert(
				webhookUrl,
				buildAlertPayload({
					title: `Rate limit surge: ${rateLimitData.total_hits} hits (last ${lookback}m)`,
					severity: (rateLimitData.total_hits ?? 0) > rateLimitThreshold * 3 ? 'critical' : 'warning',
					metrics: { total_hits: rateLimitData.total_hits },
					threshold: `rate_limit_hits > ${rateLimitThreshold}`,
				}),
				alertOptions(env),
			);
		}

		const toolOutcomeRows = await lane<ToolOutcomeRow[]>(
			'tool_outcomes',
			[],
			async () =>
				(await queryAnalyticsEngine(
					env.CF_ACCOUNT_ID!,
					env.CF_ANALYTICS_TOKEN!,
					queryToolOutcomeReasons(lookback, dataset),
				)) as ToolOutcomeRow[],
		);
		// Allowlist the fixed producer vocabulary. This also makes mixed-version rollout
		// safe: old/unknown blob16 values cannot accidentally page this lane.
		const actionableReasons = new Set([
			'upstream_timeout',
			'scan_timeout',
			'batch_budget_exceeded',
			'upstream_rate_limited',
			'upstream_unavailable',
			'client_aborted',
			'internal_error',
		]);
		const actionableOutcomes = toolOutcomeRows.filter((row) => row.outcome_reason && actionableReasons.has(row.outcome_reason));
		const outcomeCount = actionableOutcomes.reduce((sum, row) => sum + (Number(row.total_calls) || 0), 0);
		if (outcomeCount >= toolOutcomeThreshold) {
			const breakdown = actionableOutcomes.map((row) => `${row.outcome_reason ?? 'unknown'}=${row.total_calls ?? 0}`).join(' · ');
			await sendAlert(
				webhookUrl,
				buildAlertPayload({
					title: `Tool timeouts/aborts: ${outcomeCount} event(s) (last ${lookback}m)`,
					severity: outcomeCount > toolOutcomeThreshold * 5 ? 'critical' : 'warning',
					metrics: { outcome_count: outcomeCount, breakdown: breakdown || '(none)' },
					threshold: `non_input_tool_outcomes >= ${toolOutcomeThreshold}`,
				}),
				alertOptions(env),
			);
		}

		// Present-binding degradation (BV_RECON / BV_TLS_PROBE / BV_INFRA_PROBE /
		// BV_WHOIS / BV_CERTSTREAM 5xx / timeout / unreachable). A
		// mis-rotated key or upstream outage is invisible without this — the
		// fail-soft bindings null out silently otherwise. Absent bindings never reach
		// the `degradation` dataset, and `queryBindingDegradation` excludes the
		// standing `binding_route_absent` (recon 404 on /osint/check, SQ-514), so any
		// row here is a real, present-binding failure worth surfacing.
		const allDegradationRows = await lane<BindingDegradationRow[]>(
			'binding_degradation',
			[],
			async () =>
				(await queryAnalyticsEngine(
					env.CF_ACCOUNT_ID!,
					env.CF_ANALYTICS_TOKEN!,
					queryBindingDegradation(lookback, dataset),
				)) as BindingDegradationRow[],
		);
		const isProbeFailure = (r: BindingDegradationRow) =>
			r.component === DELEGATION_PROBE_COMPONENT && (r.degradation_type === 'binding_timeout' || r.degradation_type === 'binding_partial');
		const sumEvents = (rows: BindingDegradationRow[]) => rows.reduce((sum, r) => sum + (Number(r.event_count) || 0), 0);
		const probeFailures = sumEvents(allDegradationRows.filter(isProbeFailure));
		let probeCalls = 0;
		if (probeFailures > 0) {
			const callRows = await lane<Array<{ probe_calls?: number }>>(
				'delegation_probe_calls',
				[],
				async () =>
					(await queryAnalyticsEngine(
						env.CF_ACCOUNT_ID!,
						env.CF_ANALYTICS_TOKEN!,
						queryDelegationProbeCalls(lookback, dataset),
					)) as Array<{ probe_calls?: number }>,
			);
			probeCalls = Number(callRows[0]?.probe_calls) || 0;
		}
		// Each failure is also a call. Fewer calls than failures (a failed query, no rows, lost
		// events) is no rate at all, and then the probe alerts like any other binding: on the
		// first event, with the severity taken from the count.
		const isRated = (r: BindingDegradationRow) => isProbeFailure(r) && probeCalls >= probeFailures;
		const probeFailureRate = probeCalls > 0 ? probeFailures / probeCalls : 0;
		const probeFailuresSustained =
			(probeFailures >= PROBE_FAILURE_MIN_COUNT && probeFailureRate >= PROBE_FAILURE_MIN_RATE) ||
			(probeFailures >= PROBE_FAILURE_MIN_COUNT_ALL_FAILED && probeFailures === probeCalls);
		const degradationRows = allDegradationRows.filter((r) => !isRated(r) || probeFailuresSustained);
		const totalDegradations = sumEvents(degradationRows);
		// Rated failures are graded by their rate, so their count does not also raise the severity.
		const firstEventDegradations = sumEvents(degradationRows.filter((r) => !isRated(r)));
		const probeFailuresCritical =
			degradationRows.some(isRated) && probeFailures >= PROBE_FAILURE_MIN_COUNT && probeFailureRate >= PROBE_FAILURE_CRITICAL_RATE;

		if (totalDegradations >= bindingDegradationThreshold) {
			const components = [...new Set(degradationRows.map((r) => r.component ?? 'unknown'))].join(', ');
			const breakdown = degradationRows
				.map((r) => `${r.component ?? 'unknown'}:${r.degradation_type ?? 'unknown'}=${r.event_count ?? 0}`)
				.join(' · ');
			// The degradation dataset now carries both service-binding failures and the
			// global cost-ceiling degraded-fallback signal (cost_ceiling_degraded /
			// component global_cost_ceiling). Title the alert per whichever signals are
			// present so a cost-ceiling outage doesn't read as a binding failure.
			const hasCostCeiling = degradationRows.some((r) => r.degradation_type === 'cost_ceiling_degraded');
			const hasBinding = degradationRows.some((r) => r.degradation_type !== 'cost_ceiling_degraded');
			const subject =
				hasCostCeiling && hasBinding ? 'Degradation' : hasCostCeiling ? 'Global cost-ceiling degraded' : 'Service-binding degradation';
			await sendAlert(
				webhookUrl,
				buildAlertPayload({
					title: `${subject}: ${totalDegradations} event(s) (${components}, last ${lookback}m)`,
					severity: firstEventDegradations > bindingDegradationThreshold * 5 || probeFailuresCritical ? 'critical' : 'warning',
					metrics: { total_events: totalDegradations, breakdown: breakdown || '(none)' },
					threshold: [
						...(firstEventDegradations > 0 ? [`binding_degradation_events >= ${bindingDegradationThreshold}`] : []),
						...(degradationRows.some(isRated)
							? [
									`${DELEGATION_PROBE_COMPONENT} timeouts and cut-short answers >= ${PROBE_FAILURE_MIN_COUNT} and >= ${PROBE_FAILURE_MIN_RATE * 100}% of delegation probe calls, or all of ${PROBE_FAILURE_MIN_COUNT_ALL_FAILED} or more (${probeFailures} of ${probeCalls})`,
								]
							: []),
					].join('; '),
				}),
				alertOptions(env),
			);
		}

		// Async-path (queue/cron) batch failures. The brand-audit queue consumer,
		// the tenant-scan consumer, and the cron sweep emit a `queue_batch` event
		// per run; an errored batch or any failed sub-task is otherwise invisible to
		// `queryRecentAnomalies` (which only sees `tool_call`). Surface it here so a
		// queue retry-storm or a cron that keeps throwing is alertable.
		const queueFailureRows = await lane<QueueFailureRow[]>(
			'queue_failures',
			[],
			async () =>
				(await queryAnalyticsEngine(
					env.CF_ACCOUNT_ID!,
					env.CF_ANALYTICS_TOKEN!,
					queryQueueFailures(lookback, dataset),
				)) as QueueFailureRow[],
		);
		const totalQueueFailures = queueFailureRows.reduce((sum, r) => sum + (Number(r.failure_count) || 0), 0);
		const totalErrorBatches = queueFailureRows.reduce((sum, r) => sum + (Number(r.error_batch_count) || 0), 0);

		if (totalQueueFailures >= queueFailureThreshold || totalErrorBatches > 0) {
			await sendQueueFailureAlert(env, webhookUrl, queueFailureRows, lookback);
		}

		const tailExceptionRows = await lane<TailExceptionRow[]>(
			'tail_exceptions',
			[],
			async () =>
				(await queryAnalyticsEngine(
					env.CF_ACCOUNT_ID!,
					env.CF_ANALYTICS_TOKEN!,
					queryTailExceptions(lookback, dataset),
				)) as TailExceptionRow[],
		);
		const tailExceptionCount = Number(tailExceptionRows[0]?.exception_count) || 0;

		if (tailExceptionCount >= tailExceptionThreshold) {
			await sendAlert(
				webhookUrl,
				buildAlertPayload({
					title: `Fatal Worker exceptions: ${tailExceptionCount} event(s) (last ${lookback}m)`,
					severity: tailExceptionCount > tailExceptionThreshold * 5 ? 'critical' : 'warning',
					metrics: { exception_count: tailExceptionCount },
					threshold: `tail_exceptions >= ${tailExceptionThreshold}`,
				}),
				alertOptions(env),
			);
		}

		// EVERY lane failed ⇒ this is a whole-pipeline outage (expired token, AE down,
		// network), not several coincidental query bugs. Throw to the watchdog below so
		// it keeps its single loud page rather than fragmenting into degraded notices.
		if (lanesAttempted > 0 && laneFailures.length >= lanesAttempted) {
			throw new Error(laneFailures[0].reason);
		}

		// SOME lanes failed ⇒ partial outage. The surviving alerts have already been
		// dispatched above; say which lanes are blind and why, so a broken query is
		// visible on its own rather than only as an absence of alerts. Non-critical:
		// the pipeline is still working, just not completely.
		if (laneFailures.length > 0) {
			await recoverRepeatAlert(env, webhookUrl, 'alerting_self_check');
			const degradedDetail = laneFailures
				.map((f) => `${f.lane}: ${f.reason}`)
				.join(' · ')
				.slice(0, 400);
			// #1164: the same broken lane(s) fail with the same reason on every tick until
			// an operator fixes the query — suppress the repeat, not the first page.
			if (await shouldSendRepeat(env, 'alerting_lane_partial_failure', degradedDetail)) {
				const delivered = await sendAlert(
					webhookUrl,
					buildAlertPayload({
						title: `Alerting check degraded: ${laneFailures.length} of ${lanesAttempted} analytics queries failed`,
						severity: 'warning',
						metrics: {
							failed_lanes: laneFailures.map((f) => f.lane).join(', '),
							detail: degradedDetail,
						},
						threshold: 'alerting_lane_partial_failure',
					}),
					alertOptions(env),
				).catch(() => false);
				if (delivered) await armRepeatCooldown(env, 'alerting_lane_partial_failure', degradedDetail, Date.now());
			}
		}

		if (laneFailures.length === 0) {
			await recoverRepeatAlert(env, webhookUrl, 'alerting_self_check');
			await recoverRepeatAlert(env, webhookUrl, 'alerting_lane_partial_failure');
		}

		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'ok',
			severity: laneFailures.length > 0 ? 'warn' : 'info',
			details: {
				message: laneFailures.length > 0 ? 'Analytics alerting check completed with degraded lanes' : 'Analytics alerting check completed',
				failedLanes: laneFailures.map((f) => f.lane).join(', '),
				errorPct: anomaly?.error_pct ?? 0,
				p95Ms: anomaly?.p95_ms ?? 0,
				rateLimitHits: rateLimitData?.total_hits ?? 0,
				bindingDegradations: totalDegradations,
				queueFailures: totalQueueFailures,
				tailExceptions: tailExceptionCount,
			},
		});
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'scheduled',
			details: { message: 'Analytics alerting check failed' },
		});
		// Watchdog: the alerting pipeline ITSELF failed (AE query error, expired
		// token, network) — every threshold alert above is silently disabled.
		// The webhook is configured (guard at the top of this function), so page
		// through it. Best-effort: if the webhook is down too there is nothing
		// left to do in-band.
		//
		// CARRY THE REASON. A watchdog that pages "could not run" with no cause forces
		// the operator to reconstruct it by probing the live API by hand — measured
		// cost of the 2026-08 outage, where a malformed-SQL 422 ran for the full
		// retention window looking identical to an expired token. `queryAnalyticsEngine`
		// now puts the AE rejection body in the message (analytics-engine.ts), so the
		// distinguishing detail is already here; truncated to keep the payload one-line.
		const reason = (err instanceof Error ? err.message : String(err)).replace(/\s+/g, ' ').trim().slice(0, 300);
		// #1164: an unresolved pipeline outage throws the SAME reason on every tick —
		// suppress the repeat, not the first page.
		if (await shouldSendRepeat(env, 'alerting_self_check', reason || '(no detail)')) {
			const delivered = await sendAlert(
				webhookUrl,
				buildAlertPayload({
					title: 'Alerting pipeline failure: analytics check could not run',
					severity: 'critical',
					metrics: { pipeline_failed: 1, reason: reason || '(no detail)' },
					threshold: 'alerting_self_check',
				}),
				alertOptions(env),
			).catch(() => false);
			if (delivered) await armRepeatCooldown(env, 'alerting_self_check', reason || '(no detail)', Date.now());
		}
	}
}

/**
 * Transport options for this cron tick's alert dispatches.
 *
 * Passing `BV_WEB` lets `sendAlert`/`sendFuzzingAlert` deliver bv-web's own
 * ingest URL over the service binding instead of the public hostname, which the
 * zone's Cloudflare bot challenge intercepts with a 403 before the request ever
 * reaches bv-web. Undefined on BSL self-hosts, where the public-URL path is kept.
 */
function alertOptions(env: ScheduledEnv): SendAlertOptions {
	return { bvWeb: env.BV_WEB };
}

/**
 * Per-principal alert suppression window. A principal who trips the threshold
 * gets one alert; further alerts are silenced for FUZZ_ALERT_COOLDOWN_SECONDS
 * to prevent the cron job from re-firing every 15 min while the same fuzz
 * keys are still in their 10-min window. Empirical sustained attacks
 * therefore generate ~1 alert/hour rather than ~4 alerts/hour.
 */
const FUZZ_ALERT_COOLDOWN_SECONDS = 60 * 60;

/**
 * Hard ceiling on outbound webhook calls per cron tick. Caps amplification
 * when many principals trip simultaneously (e.g., distributed/rotating-IP
 * attack) and protects against Slack incoming-webhook rate limits.
 */
const MAX_ALERTS_PER_TICK = 10;

/**
 * Fuzzing-detection scan: lists every principal with recent fuzz events in
 * RATE_LIMIT KV, scores their sliding window against FUZZ_THRESHOLDS, and posts
 * a `fuzzing_suspected` alert to ALERT_WEBHOOK_URL when the verdict trips.
 *
 * M4 fix (2026-05-08): per-principal dedup via `fuzz:alerted:<principalId>` KV
 * marker (1h TTL) and a per-tick cap of MAX_ALERTS_PER_TICK to bound outbound
 * webhook fan-out under sustained or distributed attack.
 *
 * Designed to fail-soft: KV unavailable or webhook 500 must not throw.
 * See docs/plans/2026-05-07-fuzzing-detection-tdd-plan.md.
 */
export async function handleFuzzingScan(env: ScheduledEnv): Promise<void> {
	const fuzzingWebhookUrl = await resolveAlertWebhookUrl(env);
	if (!fuzzingWebhookUrl || !env.RATE_LIMIT) return;

	const nowSec = Math.floor(Date.now() / 1000);
	const observedAt = new Date().toISOString();

	// fuzz:p:<principalId>:e:<bucket>:<kind> — scan to find all unique principals.
	let cursor: string | undefined;
	const principals = new Set<string>();
	try {
		do {
			const list = await env.RATE_LIMIT.list({ prefix: 'fuzz:p:', cursor, limit: 1000 });
			for (const k of list.keys) {
				// Extract `<principalId>` between `fuzz:p:` and `:e:`.
				const rest = k.name.slice('fuzz:p:'.length);
				const eIdx = rest.indexOf(':e:');
				if (eIdx > 0) principals.add(rest.slice(0, eIdx));
			}
			cursor = list.list_complete ? undefined : list.cursor;
		} while (cursor);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'scheduled',
			details: { message: 'fuzz_scan_list_failed' },
		});
		return;
	}

	let alertsSent = 0;
	for (const principalId of principals) {
		if (alertsSent >= MAX_ALERTS_PER_TICK) {
			logEvent({
				timestamp: new Date().toISOString(),
				category: 'scheduled',
				severity: 'warn',
				details: { message: 'fuzz_scan_alert_cap_reached', cap: MAX_ALERTS_PER_TICK, remaining: principals.size - alertsSent },
			});
			break;
		}
		try {
			// Look back over the whole counter lifetime, NOT one FUZZ_THRESHOLDS.windowSeconds: the cron
			// ticks every 15 min, so a 60 s read would only score bursts that ended within the last
			// minute. scoreWindow still applies the per-windowSeconds threshold by sliding that window
			// across the events, so the longer read does not sum sub-threshold bursts.
			const events = await readWindow(env.RATE_LIMIT, principalId, nowSec, COUNTER_TTL_SECONDS);
			const verdict = scoreWindow(events, FUZZ_THRESHOLDS);
			if (!verdict.suspected) continue;

			// Per-principal cooldown: skip if we've alerted on this principal within
			// the suppression window. Fail-soft on KV errors — logging an alert is
			// preferable to silently swallowing on a transient KV blip.
			const cooldownKey = `fuzz:alerted:${principalId}`;
			let alreadyAlerted = false;
			try {
				alreadyAlerted = (await env.RATE_LIMIT.get(cooldownKey)) !== null;
			} catch {
				// KV down — proceed with alert (fail-loud rather than silent).
			}
			if (alreadyAlerted) continue;

			// principalIdHash invariant: 16 hex chars. The recorder writes either keyHash
			// (already 16 hex from tier-auth) or ipHash (`i_<hex>` from analytics).
			// Strip the `i_` prefix and pad/trim to 16 hex chars to satisfy the schema.
			const principalKind: 'ip' | 'keyHash' = principalId.startsWith('i_') ? 'ip' : 'keyHash';
			const rawHash = principalId.startsWith('i_') ? principalId.slice(2) : principalId;
			const principalIdHash = rawHash.padEnd(16, '0').slice(0, 16);
			const payload = buildFuzzingAlertPayload(verdict, { principalKind, principalIdHash, observedAt });
			await sendFuzzingAlert(fuzzingWebhookUrl, payload, alertOptions(env));
			alertsSent++;

			// Mark suppression AFTER successful dispatch attempt. sendFuzzingAlert is
			// itself fail-soft so a webhook 500 still increments the cooldown — that's
			// intentional, retrying every 15 min during an outage isn't useful.
			try {
				await env.RATE_LIMIT.put(cooldownKey, '1', { expirationTtl: FUZZ_ALERT_COOLDOWN_SECONDS });
			} catch {
				// KV write failed — next tick will alert again, acceptable degradation.
			}
		} catch (err) {
			logError(err instanceof Error ? err : String(err), {
				severity: 'warn',
				category: 'scheduled',
				details: { message: 'fuzz_scan_principal_failed', principalId: principalId.slice(0, 8) },
			});
		}
	}
}

/**
 * Suppression window for the `client_ip_header_missing` alert. The regression it
 * reports is a zone-config change that stays broken until an operator fixes it,
 * so the lane would otherwise re-page every 15 minutes for days. One page per
 * six hours (4/day) keeps it visible without flooding the channel.
 */
const CLIENT_IP_ALERT_COOLDOWN_SECONDS = 6 * 60 * 60;

/** KV marker (RATE_LIMIT namespace) written after a `client_ip_header_missing` dispatch. */
export const CLIENT_IP_ALERT_COOLDOWN_KEY = 'client-ip-audit:alerted';

/**
 * Public-door `cf-connecting-ip` presence lane (#896). Runs on the 15-min cron
 * beside `handleFuzzingScan`, dispatched by its own `ctx.waitUntil` in
 * `src/index.ts` so a failure here cannot mask the analytics lanes and vice versa.
 *
 * Why a separate handler and not a lane inside `handleScheduled`: that function
 * gates on `CF_ACCOUNT_ID` + `CF_ANALYTICS_TOKEN` because every lane there reads
 * Analytics Engine. This lane reads D1 (`mcp_access_log`, where the
 * `ip_masked = 'no-cf-header'` marker lives) and must keep running on a deploy
 * with no AE token at all.
 *
 * Cost: ONE aggregate SELECT (`clientIpHeaderAuditSql`) per tick, one KV read
 * only when degraded, one KV write only after a dispatch. Stays well inside the
 * cron's CPU budget and D1's per-invocation query cap.
 *
 * Verdicts (SSOT: `src/lib/client-ip-audit.ts`, shared with
 * `npm run audit:client-ip-headers`):
 *   - `degraded` (total >= 20 AND missing/total > 0.05) → one alert per
 *     CLIENT_IP_ALERT_COOLDOWN_SECONDS, aggregates only (never raw IPs, key
 *     hashes or session IDs);
 *   - `unknown`  (total < 20, or a malformed row) → logged, never alerted, and
 *     NEVER reported as healthy — "0 missing of 0" is absence of evidence;
 *   - `healthy`  → logged at info.
 *
 * Fail-soft throughout: a D1 error or KV blip is logged and the tick moves on.
 * The enforcement fix is the operator's zone-config change; this lane only
 * makes the regression visible.
 */
export async function handleClientIpHeaderAudit(env: ScheduledEnv): Promise<void> {
	const loaded = await loadClientIpHeaderAudit(env);
	if (!loaded) return;
	const { webhookUrl, assessment, windowHours } = loaded;

	const logDetails = clientIpAuditLogDetails(assessment, windowHours);

	if (assessment.status !== 'degraded') {
		// `unknown` is logged as unknown — a quiet lane must be greppable, and an
		// empty window must never read as a pass.
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'client_ip_header_audit',
			severity: 'info',
			details: logDetails,
		});
		return;
	}

	await alertOnClientIpHeaderDegradation(env, webhookUrl, assessment, windowHours, logDetails);
}

/**
 * Gate + measure for the alerting lane: needs the D1 binding and an alert
 * webhook (same gate as every other alerting handler: no webhook → alerting is
 * off), then runs the escalating read. `undefined` means "nothing to report".
 */
async function loadClientIpHeaderAudit(
	env: ScheduledEnv,
): Promise<{ webhookUrl: string; assessment: ClientIpAuditAssessment; windowHours: number } | undefined> {
	if (!env.INTELLIGENCE_DB) return undefined;
	const webhookUrl = await resolveAlertWebhookUrl(env);
	if (!webhookUrl) return undefined;

	const escalated = await queryClientIpHeaderAuditEscalating(env.INTELLIGENCE_DB);
	return escalated && { webhookUrl, ...escalated };
}

function roundMissingRatio(ratio: number | null): number | null {
	return ratio === null ? null : Math.round(ratio * 1000) / 1000;
}

function clientIpAuditLogDetails(assessment: ClientIpAuditAssessment, windowHours: number) {
	return {
		message: 'client_ip_header_audit',
		status: assessment.status,
		reason: assessment.reason,
		total: assessment.total,
		missing: assessment.missing,
		missingRatio: roundMissingRatio(assessment.missingRatio ?? null),
		windowHours,
		// True when the 24h window was below the floor and the wider window answered
		// instead (#1066) — a `healthy` read over 168h is a weaker statement about
		// today than the same verdict over 24h, so the two must stay greppable apart.
		widenedWindow: windowHours !== CLIENT_IP_AUDIT_WINDOW_HOURS,
		minSamples: CLIENT_IP_AUDIT_MIN_SAMPLES,
		maxMissingRatio: CLIENT_IP_AUDIT_MAX_MISSING_RATIO,
	};
}

/**
 * Per-lane cooldown, same mechanism as the fuzzing scan. Fail-soft on KV
 * errors: paging twice beats staying silent on a transient KV blip.
 */
async function isClientIpAlertCoolingDown(env: ScheduledEnv): Promise<boolean> {
	if (!env.RATE_LIMIT) return false;
	try {
		return (await env.RATE_LIMIT.get(CLIENT_IP_ALERT_COOLDOWN_KEY)) !== null;
	} catch {
		// KV down — proceed with alert (fail-loud rather than silent).
		return false;
	}
}

function clientIpAlertSeverity(ratio: number | null): 'critical' | 'warning' {
	// Above half the traffic every per-IP control (rate limits, quotas,
	// owner-tier gate) is effectively collapsed onto one 'unknown' bucket.
	return ratio !== null && ratio > 0.5 ? 'critical' : 'warning';
}

function buildClientIpHeaderAlertPayload(assessment: ClientIpAuditAssessment, windowHours: number) {
	const ratio = assessment.missingRatio ?? null;
	const total = assessment.total ?? 0;
	const pct = ratio === null ? 'n/a' : `${(ratio * 100).toFixed(1)}%`;
	return buildAlertPayload({
		title: `cf-connecting-ip missing on ${pct} of ${total} public-door calls (last ${windowHours}h) — zone-config regression, see #896`,
		severity: clientIpAlertSeverity(ratio),
		metrics: {
			alert_kind: CLIENT_IP_HEADER_MISSING_ALERT_KIND,
			total_public_calls: total,
			missing_header: assessment.missing ?? 0,
			missing_ratio: roundMissingRatio(ratio),
			window_hours: windowHours,
			// #1066: this string is what a paged operator actually types, so it has to run
			// as printed. The bare form exited `unknown` / `audit_failed` EVERY time,
			// because the script requires both flags — a guaranteed non-answer wearing the
			// same word as the real low-sample verdict. The npm script now supplies these
			// defaults; they are named here too so the command survives a changed default.
			runbook:
				'npm run audit:client-ip-headers -- --config wrangler.production.jsonc --database INTELLIGENCE_DB (SSOT: src/lib/client-ip-audit.ts)',
		},
		threshold: `${CLIENT_IP_HEADER_MISSING_ALERT_KIND}: missing/total > ${CLIENT_IP_AUDIT_MAX_MISSING_RATIO} with total >= ${CLIENT_IP_AUDIT_MIN_SAMPLES}`,
	});
}

/**
 * Arm the cooldown ONLY on an accepted (2xx) delivery — the caller gates on
 * `sendAlert`'s boolean for exactly this. A rejected/unreachable webhook leaves
 * the marker unset so the next tick retries and the page lands as soon as the
 * webhook recovers, instead of being swallowed for six hours.
 */
async function armClientIpAlertCooldown(env: ScheduledEnv): Promise<void> {
	if (!env.RATE_LIMIT) return;
	try {
		await env.RATE_LIMIT.put(CLIENT_IP_ALERT_COOLDOWN_KEY, '1', { expirationTtl: CLIENT_IP_ALERT_COOLDOWN_SECONDS });
	} catch {
		// KV write failed — next tick will alert again, acceptable degradation.
	}
}

async function alertOnClientIpHeaderDegradation(
	env: ScheduledEnv,
	webhookUrl: string,
	assessment: ClientIpAuditAssessment,
	windowHours: number,
	logDetails: ReturnType<typeof clientIpAuditLogDetails>,
): Promise<void> {
	const alreadyAlerted = await isClientIpAlertCoolingDown(env);
	logEvent({
		timestamp: new Date().toISOString(),
		category: 'scheduled',
		result: 'client_ip_header_audit',
		severity: 'warn',
		details: { ...logDetails, suppressedByCooldown: alreadyAlerted },
	});
	if (alreadyAlerted) return;

	const delivered = await sendAlert(webhookUrl, buildClientIpHeaderAlertPayload(assessment, windowHours), alertOptions(env));
	if (delivered) await armClientIpAlertCooldown(env);
}

/**
 * Run the SSOT aggregate once and classify it. Returns `undefined` (after
 * logging `client_ip_header_audit_failed`) when D1 throws — the callers treat
 * that as "could not measure", never as healthy.
 */
async function queryClientIpHeaderAudit(db: D1Database, windowHours: number): Promise<ClientIpAuditAssessment | undefined> {
	try {
		const raw = await db.prepare(clientIpHeaderAuditSql(windowHours)).first<Record<string, unknown>>();
		return assessClientIpHeaders(coerceClientIpAuditRow(raw));
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'scheduled',
			details: { message: 'client_ip_header_audit_failed', windowHours },
		});
		return undefined;
	}
}

/**
 * Run the SSOT aggregate over the standard window, and retry ONCE over the wider
 * window when the first read is below the sample floor (#1066).
 *
 * Shared by the alerting lane and the daily digest so the blind spot cannot be
 * fixed in one and left in the other. Returns the window the returned verdict was
 * actually computed over — callers must report that number rather than assume 24h.
 *
 * Only `insufficient_samples` escalates: an `invalid_aggregate` row is a schema or
 * driver fault, and re-running the same broken read over more hours just spends a
 * second D1 query to reach the same verdict.
 */
async function queryClientIpHeaderAuditEscalating(
	db: D1Database,
): Promise<{ assessment: ClientIpAuditAssessment; windowHours: number } | undefined> {
	const assessment = await queryClientIpHeaderAudit(db, CLIENT_IP_AUDIT_WINDOW_HOURS);
	if (!assessment) return undefined;
	if (assessment.status === 'unknown' && assessment.reason === 'insufficient_samples') {
		const widened = await queryClientIpHeaderAudit(db, CLIENT_IP_AUDIT_FALLBACK_WINDOW_HOURS);
		if (widened) return { assessment: widened, windowHours: CLIENT_IP_AUDIT_FALLBACK_WINDOW_HOURS };
	}
	return { assessment, windowHours: CLIENT_IP_AUDIT_WINDOW_HOURS };
}

/**
 * One-line summary for the daily digest (#896 positive control). A lane stuck
 * at `unknown` or erroring on schema drift is otherwise only an info/warn log
 * line that nobody reads (invocation logs are off in prod); the digest puts the
 * verdict in front of a human once a day. Fail-soft: an absent binding or a D1
 * error becomes a visible `unbound` / `error` word, never a missing line.
 *
 * #1066: shares the escalating read, so a low-traffic day reports a real verdict
 * here too instead of a daily `unknown` that a reader learns to skip.
 */
async function clientIpAuditDigestLine(env: ScheduledEnv): Promise<string> {
	if (!env.INTELLIGENCE_DB) return `client_ip_audit: unbound (no INTELLIGENCE_DB)`;
	const escalated = await queryClientIpHeaderAuditEscalating(env.INTELLIGENCE_DB);
	if (!escalated) return `client_ip_audit: error (query failed, last ${CLIENT_IP_AUDIT_WINDOW_HOURS}h)`;
	const { assessment, windowHours } = escalated;
	const counts = assessment.total === undefined ? assessment.reason : `${assessment.missing}/${assessment.total}`;
	return `client_ip_audit: ${assessment.status} (${counts}, last ${windowHours}h)`;
}

/** R2 Class A writes per UTC day on the CT index ledger above which the daily check alerts: about 2.09 times the 119,453 recorded on 2026-12-25. */
export const CT_INDEX_R2_CLASS_A_DAILY_CEILING = 250_000;
/**
 * Ledger D1 rows per UTC day above which the daily check alerts: about 1.47 times the 1,152,946 recorded on 2026-12-25.
 */
export const CT_INDEX_D1_ROWS_DAILY_CEILING = 1_700_000;

/** The digest and the abuse watch run after this check, so a call that never answers must not hold them up. */
const CT_INDEX_LEDGER_TIMEOUT_MS = 8_000;
/** The answer is a few numbers for each of two days. */
const CT_INDEX_LEDGER_MAX_BYTES = 64 * 1024;

interface CtIndexLedgerDay {
	day: string;
	r2ClassA: number;
	d1Rows: number;
}

/**
 * Reads the CT index's ops ledger through BV_CERTSTREAM and alerts when yesterday (UTC) passed a ceiling. Alert
 * only: it never sets the kill switch and never writes to the ledger. An absent binding or token, a non-200
 * answer or an unparseable body sends nothing. A ledger with no row for yesterday sends nothing either and is
 * logged: an older day is never alerted on again, and a ledger that stopped being written does not read as clear.
 */
export async function checkCtIndexCost(env: ScheduledEnv, now: Date = new Date()): Promise<void> {
	if (!env.BV_CERTSTREAM) return;
	// Loaded on demand: runtime-config pulls in the quota Durable Object, which only resolves inside the Workers runtime.
	const { resolveCertstreamAuthToken } = await import('./worker/runtime-config');
	const token = resolveCertstreamAuthToken(env);
	if (!token) return;
	const signal = AbortSignal.timeout(CT_INDEX_LEDGER_TIMEOUT_MS);
	const response = await env.BV_CERTSTREAM.fetch('https://certstream/ops/ledger?days=2', { headers: certstreamHeaders(token), signal });
	if (response.status !== 200) {
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'ct_index_ledger_unavailable',
			severity: 'warn',
			details: { status: response.status },
		});
		return;
	}
	// This reader stops at the time limit even if the service binding ignores the signal.
	const body = await readJsonResponseCapped<{ days?: unknown }>(response, CT_INDEX_LEDGER_MAX_BYTES, signal);
	// A body cut off by the time limit is a failed check, not an unparseable answer.
	signal.throwIfAborted();
	if (!body || !Array.isArray(body.days)) return;
	const yesterday = new Date(now.getTime() - 86_400_000).toISOString().slice(0, 10);
	const complete = (body.days as CtIndexLedgerDay[]).find(
		(d) => d && d.day === yesterday && Number.isFinite(d.r2ClassA) && Number.isFinite(d.d1Rows),
	);
	if (!complete) {
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'ct_index_ledger_day_missing',
			severity: 'warn',
			details: { day: yesterday },
		});
		return;
	}
	if (complete.r2ClassA <= CT_INDEX_R2_CLASS_A_DAILY_CEILING && complete.d1Rows <= CT_INDEX_D1_ROWS_DAILY_CEILING) return;
	const webhookUrl = await resolveAlertWebhookUrl(env);
	if (!webhookUrl) return;
	await sendAlert(
		webhookUrl,
		buildAlertPayload({
			title: `CT index writes passed the daily ceiling on ${complete.day}`,
			severity: 'warning',
			metrics: {
				day: complete.day,
				r2_class_a: complete.r2ClassA,
				r2_class_a_ceiling: CT_INDEX_R2_CLASS_A_DAILY_CEILING,
				d1_rows: complete.d1Rows,
				d1_rows_ceiling: CT_INDEX_D1_ROWS_DAILY_CEILING,
			},
			threshold: `ct_index_r2_class_a > ${CT_INDEX_R2_CLASS_A_DAILY_CEILING} or ct_index_d1_rows > ${CT_INDEX_D1_ROWS_DAILY_CEILING}`,
		}),
		alertOptions(env),
	);
}

/**
 * Daily tier digest — sends a summary of per-tier usage to the alert webhook.
 * Called by a separate daily Cron Trigger (e.g., `0 8 * * *`).
 */
export async function handleDailyDigest(env: ScheduledEnv): Promise<void> {
	// SPF canary runs even when analytics are unconfigured — it does its own
	// outbound DoH probes and resolves its own webhook URL via
	// resolveAlertWebhookUrl (dynamic-first, ALERT_WEBHOOK_URL fallback).
	await handleSpfCanary(env);

	// Alert-only CT index cost check. Its own try/catch: a failure is logged and never stops the digest.
	try {
		await checkCtIndexCost(env);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'scheduled',
			details: { message: 'CT index cost check failed' },
		});
	}

	const digestWebhookUrl = await resolveAlertWebhookUrl(env);
	if (!digestWebhookUrl) return;
	if (!env.CF_ACCOUNT_ID || !env.CF_ANALYTICS_TOKEN) return;

	try {
		const rows = await queryAnalyticsEngine(
			env.CF_ACCOUNT_ID,
			env.CF_ANALYTICS_TOKEN,
			queryTierDigest('24', resolveAnalyticsDataset(env.ANALYTICS_DATASET)),
		);
		// #896 positive control: the client-IP lane's verdict rides along in the
		// digest so `unknown` / `error` is seen by a human daily, not only logged.
		const payload = buildDigestPayload(rows, 1, [await clientIpAuditDigestLine(env)]);
		await sendAlert(digestWebhookUrl, payload, alertOptions(env));

		// Alert-only abuse signals over the same daily window. Isolated and
		// non-throwing, so a failure here cannot cost the digest above.
		await runAbuseWatch(env, digestWebhookUrl, resolveAnalyticsDataset(env.ANALYTICS_DATASET), alertOptions(env));

		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'ok',
			severity: 'info',
			details: { message: 'Daily tier digest sent', tierCount: rows.length },
		});
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'scheduled',
			details: { message: 'Daily tier digest failed' },
		});
	}
}

/**
 * Null-rate threshold (15%): with 20 canaries, 3+ nulls trips it. Not env-configurable
 * — see the file-header comment: no deploy config declares an override, so this
 * constant IS the effective value.
 */
const DEFAULT_SPF_NULL_RATE_THRESHOLD = 0.15;

/**
 * SPF canary — daily synthetic probe of a curated stable-SPF domain set. When
 * the null rate breaches {@link DEFAULT_SPF_NULL_RATE_THRESHOLD} (15%), emits a
 * webhook alert listing the failing domains so the next responder has a
 * concrete reproducer instead of a dashboard impression.
 *
 * Always logs the canary outcome — even at null=0 — so the absence of an alert
 * is distinguishable from a silently-skipped run.
 */
export async function handleSpfCanary(env: ScheduledEnv): Promise<void> {
	try {
		const result = await runSpfCanary();
		const threshold = DEFAULT_SPF_NULL_RATE_THRESHOLD;

		logEvent({
			timestamp: new Date().toISOString(),
			category: 'scheduled',
			result: 'spf_canary',
			severity: result.nullCount > 0 || result.errorCount > 0 ? 'warn' : 'info',
			details: {
				probed: result.totalProbed,
				nullCount: result.nullCount,
				errorCount: result.errorCount,
				nullRatePct: Number((result.nullRate * 100).toFixed(2)),
				thresholdPct: Number((threshold * 100).toFixed(2)),
				nullDomains: result.nullDomains,
				errorDomains: result.errorDomains,
			},
		});

		const spfWebhookUrl = await resolveAlertWebhookUrl(env);
		if (!spfWebhookUrl) return;
		if (!shouldAlertOnCanary(result, threshold)) return;

		await sendAlert(
			spfWebhookUrl,
			buildAlertPayload({
				title: `SPF canary null rate ${(result.nullRate * 100).toFixed(1)}% (${result.nullCount}/${result.totalProbed})`,
				severity: result.nullRate >= threshold * 2 ? 'critical' : 'warning',
				metrics: {
					probed: result.totalProbed,
					null_count: result.nullCount,
					error_count: result.errorCount,
					null_domains: result.nullDomains.join(', ') || '(none)',
					error_domains: result.errorDomains.join(', ') || '(none)',
				},
				threshold: `spf_null_rate >= ${(threshold * 100).toFixed(0)}%`,
			}),
			alertOptions(env),
		);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'scheduled',
			details: { message: 'SPF canary failed' },
		});
	}
}

/** KV key (alert-state namespace, `RATE_LIMIT`) holding the scan canary's consecutive-unhealthy-run count. */
const SCAN_CANARY_COUNTER_KEY = 'scan-canary:consecutive-failures';
/** Outlives several 15-min ticks, so a counter stranded by a lost clear self-expires instead of lingering. */
const SCAN_CANARY_COUNTER_TTL_SECONDS = 3600;
/** `threshold` label shared by the page, its repeat-suppression key and the recovery notice. */
const SCAN_CANARY_THRESHOLD = 'scan_canary';

/** Counter-state KV faults are logged and swallowed: the canary degrades to "no history", never throws. */
function logScanCanaryStateFault(err: unknown, message: string): void {
	logError(err instanceof Error ? err : String(err), { severity: 'warn', category: 'scheduled', details: { message } });
}

async function readScanCanaryFailures(kv: KVNamespace | undefined): Promise<number> {
	if (!kv) return 0;
	try {
		return parseFailureCount(await kv.get(SCAN_CANARY_COUNTER_KEY));
	} catch (err) {
		logScanCanaryStateFault(err, 'scan_canary_state_read_failed');
		return 0;
	}
}

async function writeScanCanaryFailures(kv: KVNamespace | undefined, previous: number, failures: number): Promise<void> {
	if (!kv || failures === previous) return;
	try {
		if (failures > 0) {
			await kv.put(SCAN_CANARY_COUNTER_KEY, String(failures), { expirationTtl: SCAN_CANARY_COUNTER_TTL_SECONDS });
		} else {
			await kv.delete(SCAN_CANARY_COUNTER_KEY);
		}
	} catch (err) {
		logScanCanaryStateFault(err, 'scan_canary_state_write_failed');
	}
}

function scanCanaryAlertMetrics(
	domain: string,
	assessment: ScanCanaryAssessment,
	failures: number,
	durationMs: number,
): Record<string, string | number> {
	return {
		control_domain: domain,
		reason: assessment.reason,
		consecutive_failures: failures,
		duration_ms: durationMs,
		evidence_ratio: assessment.evidenceRatio ?? 'n/a',
		detail: assessment.detail ?? '(none)',
	};
}

/** Send the critical page unless an identical one is still inside its repeat-suppression window. */
async function pageScanCanary(
	env: ScheduledEnv,
	webhookUrl: string,
	domain: string,
	assessment: ScanCanaryAssessment,
	failures: number,
	durationMs: number,
): Promise<void> {
	// Coarse, run-independent reason: a failure mode that flaps (timeout <-> threw) must not re-page every tick.
	const repeatReason = `scan canary unhealthy for ${domain}`;
	if (!(await shouldSendRepeat(env, SCAN_CANARY_THRESHOLD, repeatReason))) return;
	const delivered = await sendAlert(
		webhookUrl,
		buildAlertPayload({
			title: `Scan path canary failing: ${assessment.reason} (${failures} consecutive runs)`,
			severity: 'critical',
			metrics: scanCanaryAlertMetrics(domain, assessment, failures, durationMs),
			threshold: SCAN_CANARY_THRESHOLD,
		}),
		alertOptions(env),
	).catch(() => false);
	if (delivered) await armRepeatCooldown(env, SCAN_CANARY_THRESHOLD, repeatReason, Date.now());
}

/** Page (critical) on a sustained failure, or send the recovery notice after one. Repeat suppression bounds the paging. */
async function notifyScanCanary(
	env: ScheduledEnv,
	domain: string,
	assessment: ScanCanaryAssessment,
	transition: ScanCanaryTransition,
	durationMs: number,
): Promise<void> {
	if (!transition.page && !transition.recover) return;
	const webhookUrl = await resolveAlertWebhookUrl(env);
	if (!webhookUrl) return; // fail-open: an unconfigured alert sink only logs (the outcome is already logged)
	if (transition.recover) {
		await recoverRepeatAlert(env, webhookUrl, SCAN_CANARY_THRESHOLD);
	} else {
		await pageScanCanary(env, webhookUrl, domain, assessment, transition.failures, durationMs);
	}
}

function logScanCanaryOutcome(
	env: ScheduledEnv,
	domain: string,
	assessment: ScanCanaryAssessment,
	transition: ScanCanaryTransition,
	durationMs: number,
): void {
	logEvent({
		timestamp: new Date().toISOString(),
		category: 'scheduled',
		result: 'scan_canary',
		severity: assessment.healthy ? 'info' : 'warn',
		details: {
			domain,
			healthy: assessment.healthy,
			reason: assessment.reason,
			durationMs,
			evidenceRatio: assessment.evidenceRatio ?? null,
			consecutiveFailures: transition.failures,
			paging: transition.page,
			recovering: transition.recover,
			stateAvailable: !!env.RATE_LIMIT,
			detail: assessment.detail,
		},
	});
}

/**
 * Scan-path canary — one synthetic `scanDomain` of a fixed control domain per 15-minute tick. Pages
 * (critical) on the SECOND consecutive unhealthy run, suppresses repeats, and sends a recovery notice
 * on the first healthy run after a page. Always logs the outcome so the absence of an alert is
 * verifiable. Never throws: a canary fault must not block the other scheduled lanes.
 *
 * The kill switch (`SCAN_CANARY_ENABLED=false`) skips the scan entirely. Without the `RATE_LIMIT` KV
 * there is no run-to-run state, so it logs but cannot page (a single unhealthy run never pages).
 */
export async function handleScanCanary(env: ScheduledEnv): Promise<void> {
	try {
		if (!isScanCanaryEnabled(env.SCAN_CANARY_ENABLED)) {
			logEvent({ timestamp: new Date().toISOString(), category: 'scheduled', result: 'scan_canary_disabled', severity: 'info' });
			return;
		}
		const domain = resolveScanCanaryDomain(env.SCAN_CANARY_DOMAIN);
		const { outcome, durationMs } = await runScanCanary(domain);
		const assessment = assessScanCanary(outcome);
		const previous = await readScanCanaryFailures(env.RATE_LIMIT);
		const transition = nextScanCanaryState(previous, assessment.healthy);
		await writeScanCanaryFailures(env.RATE_LIMIT, previous, transition.failures);

		logScanCanaryOutcome(env, domain, assessment, transition, durationMs);
		await notifyScanCanary(env, domain, assessment, transition, durationMs);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'scheduled',
			details: { message: 'Scan canary failed' },
		});
	}
}

// ----------------------------------------------------------------------------
// Phase 4 (v2.21.0): brand-audit watch scheduler
// ----------------------------------------------------------------------------

/**
 * Cap on watches enumerated per cron tick. Prevents a runaway-growth scenario
 * where 10k+ watches drain the worker's wall-clock budget. Watches not picked
 * up this tick get a fair-share opportunity the next time the cron fires
 * (every 15 min).
 */
export const MAX_WATCHES_PER_TICK = 100;

/** Interval → due-after milliseconds. Used to filter `last_run_at`. */
const INTERVAL_MS: Record<'daily' | 'weekly' | 'monthly', number> = {
	daily: 24 * 60 * 60 * 1000,
	weekly: 7 * 24 * 60 * 60 * 1000,
	monthly: 30 * 24 * 60 * 60 * 1000,
};

interface DueWatchRow {
	id: string;
	owner_id: string;
	domain: string;
	interval: 'daily' | 'weekly' | 'monthly';
	webhook_url: string | null;
	last_run_at: number | null;
	last_classification_hash: string | null;
	/** Null or absent on a watch registered before the quota columns: its owner_id counts. */
	quota_principal_id?: string | null;
	/** Null or absent on a first-party watch and on one registered before the quota columns: its runs are not charged. */
	quota_tier?: string | null;
}

interface BrandAuditWatchEnv {
	BRAND_AUDIT_DB?: D1Database;
	BRAND_AUDIT_QUEUE?: { send(message: unknown, options?: { contentType?: 'json' }): Promise<void> };
	/** Mirror and counter of the monthly brand audit budget. Without them a charged run is retried on later ticks. */
	RATE_LIMIT?: EnforceBrandAuditQuotaArgs['kv'];
	QUOTA_COORDINATOR?: EnforceBrandAuditQuotaArgs['quotaCoordinator'];
}

interface PersistedWatchAuditRow {
	owner_id: string;
	total_targets: number;
	format: string;
	target: string;
	created_at: number;
}

async function deterministicWatchAuditId(row: DueWatchRow): Promise<string> {
	const anchor = row.last_run_at === null ? 'initial' : String(row.last_run_at);
	const material = `${row.id}\0${row.owner_id}\0${row.domain}\0${anchor}`;
	const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(material)));
	const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
	return `watch_${hex.slice(0, 58)}`;
}

type WatchQueue = NonNullable<BrandAuditWatchEnv['BRAND_AUDIT_QUEUE']>;

/**
 * Due, active watches in fair-share order. With the quota columns, a watch whose
 * monthly budget is spent stays out until it resumes, so it cannot fill the page.
 */
function dueWatchesSql(quotaColumns: boolean): string {
	return `SELECT id, owner_id, domain, interval, webhook_url, last_run_at, last_classification_hash${quotaColumns ? ', quota_principal_id, quota_tier' : ''}
			 FROM brand_audit_watches
			 WHERE active = 1
			   AND interval IN ('daily', 'weekly', 'monthly')
			   AND (
			     last_run_at IS NULL
			     OR (interval = 'daily' AND last_run_at <= ?)
			     OR (interval = 'weekly' AND last_run_at <= ?)
			     OR (interval = 'monthly' AND last_run_at <= ?)
			   )
			   ${quotaColumns ? 'AND (quota_resume_at IS NULL OR quota_resume_at <= ?)' : ''}
			 ORDER BY last_run_at ASC NULLS FIRST, id ASC
			 LIMIT ?`;
}

async function queryDueWatches(db: D1Database, now: number): Promise<D1Result<DueWatchRow>> {
	const cutoffs = [now - INTERVAL_MS.daily, now - INTERVAL_MS.weekly, now - INTERVAL_MS.monthly];
	try {
		return await db
			.prepare(dueWatchesSql(true))
			.bind(...cutoffs, now, MAX_WATCHES_PER_TICK)
			.all<DueWatchRow>();
	} catch (err) {
		if (!isMissingWatchQuotaColumn(err)) throw err;
		return db
			.prepare(dueWatchesSql(false))
			.bind(...cutoffs, MAX_WATCHES_PER_TICK)
			.all<DueWatchRow>();
	}
}

/**
 * Enumerate the due, active watches (capped at {@link MAX_WATCHES_PER_TICK}).
 * Returns `undefined` after logging when the enumeration query fails — the
 * tick then ends, exactly as before.
 */
async function fetchDueWatches(db: D1Database, now: number): Promise<DueWatchRow[] | undefined> {
	try {
		const result = await queryDueWatches(db, now);
		return result.results ?? [];
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'scheduled',
			details: { message: 'brand-audit watch enumeration failed' },
		});
		return undefined;
	}
}

/** True when the re-read parent/target rows are exactly the single-target audit we just inserted. */
function watchPersistenceMatches(persisted: PersistedWatchAuditRow | null, row: DueWatchRow): boolean {
	return (
		!!persisted &&
		persisted.owner_id === row.owner_id &&
		persisted.total_targets === 1 &&
		persisted.format === 'json' &&
		persisted.target === row.domain
	);
}

/**
 * Charge one run to the watch's monthly budget. True when it may be enqueued.
 *
 * The budget counter remembers the audit ID, so every attempt asks and only one
 * is charged. A spent budget unstages the run and parks the watch until the
 * next month. An unavailable counter may have charged the run and lost the
 * answer: the staged rows keep the start time, and the next tick asks again.
 */
async function chargeWatchRun(
	env: BrandAuditWatchEnv,
	db: D1Database,
	row: DueWatchRow,
	run: { id: string; startedAt: number },
	now: number,
): Promise<boolean> {
	const { enforceBrandAuditQuota } = await import('./lib/brand-audit-quota');
	const verdict = await enforceBrandAuditQuota({
		kv: env.RATE_LIMIT,
		quotaCoordinator: env.QUOTA_COORDINATOR,
		principalId: row.quota_principal_id ?? row.owner_id,
		tier: row.quota_tier as EnforceBrandAuditQuotaArgs['tier'],
		count: 1,
		now,
		run,
	});
	if (verdict.allowed) return true;

	const resumeAt = now + (verdict.retryAfterMs ?? 0);
	// A refusal from a month that ended during this tick says nothing about the new one.
	const parked = !verdict.unavailable && resumeAt > Date.now();
	logEvent({
		timestamp: new Date().toISOString(),
		category: 'scheduled',
		result: parked ? 'brand_watch_budget_spent' : 'brand_watch_budget_unavailable',
		severity: 'warn',
		details: { watchId: row.id, tier: row.quota_tier, limit: verdict.limit, resumeAt: parked ? resumeAt : null },
	});
	if (parked) {
		// Another tick may have paid for this run from the new month and sent it
		// since. It then moved `last_run_at`, and its rows must stay.
		const stillDue = 'EXISTS (SELECT 1 FROM brand_audit_watches WHERE id = ? AND last_run_at IS ?)';
		await db.batch([
			db.prepare(`DELETE FROM brand_audit_targets WHERE audit_id = ? AND ${stillDue}`).bind(run.id, row.id, row.last_run_at),
			db.prepare(`DELETE FROM brand_audits WHERE id = ? AND ${stillDue}`).bind(run.id, row.id, row.last_run_at),
			db
				.prepare('UPDATE brand_audit_watches SET quota_resume_at = ? WHERE id = ? AND last_run_at IS ?')
				.bind(resumeAt, row.id, row.last_run_at),
		]);
	}
	return false;
}

/** Stage the audit rows, verify them, charge the run, enqueue the one-target batch, then CAS `last_run_at`. */
async function enqueueDueWatch(env: BrandAuditWatchEnv, db: D1Database, queue: WatchQueue, row: DueWatchRow, now: number): Promise<void> {
	const auditId = await deterministicWatchAuditId(row);
	// D1 batch is transactional: the queue producer must never observe an
	// audit message before both the parent and its exact target precondition
	// exist. INSERT OR IGNORE makes an enqueue/update retry use the same rows.
	await db.batch([
		db
			.prepare(
				'INSERT OR IGNORE INTO brand_audits (id, owner_id, status, total_targets, completed_targets, format, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
			)
			.bind(auditId, row.owner_id, 'queued', 1, 0, 'json', now, now),
		db
			.prepare('INSERT OR IGNORE INTO brand_audit_targets (audit_id, target, status, created_at) VALUES (?, ?, ?, ?)')
			.bind(auditId, row.domain, 'queued', now),
	]);

	const persisted = (await db
		.prepare(
			`SELECT a.owner_id, a.total_targets, a.format, a.created_at, t.target
				 FROM brand_audits a
				 JOIN brand_audit_targets t ON t.audit_id = a.id
				 WHERE a.id = ? AND t.target = ?
				 LIMIT 1`,
		)
		.bind(auditId, row.domain)
		.first()) as PersistedWatchAuditRow | null;
	if (!persisted || !watchPersistenceMatches(persisted, row)) {
		throw new Error('brand-audit watch persistence precondition mismatch');
	}

	// A watch stored without a tier (older, or first-party) is not charged.
	if (row.quota_tier && !(await chargeWatchRun(env, db, row, { id: auditId, startedAt: persisted.created_at }, now))) return;

	// One-target batch — every watch is single-domain. A successful enqueue
	// followed by a failed CAS is safe: the next tick reuses this audit ID and
	// the consumer's target claim makes the duplicate delivery idempotent.
	await queue.send({ auditId, target: row.domain, format: 'json', watchId: row.id, ownerId: row.owner_id }, { contentType: 'json' });
	await db
		.prepare('UPDATE brand_audit_watches SET last_run_at = ? WHERE id = ? AND active = 1 AND last_run_at IS ?')
		.bind(now, row.id, row.last_run_at)
		.run();
}

/** One watch's tick: skip corrupt intervals, otherwise enqueue; a failure is logged and isolated to this watch. */
async function processDueWatch(env: BrandAuditWatchEnv, db: D1Database, queue: WatchQueue, row: DueWatchRow, now: number): Promise<void> {
	// SQL excludes corrupt intervals before LIMIT so they cannot consume the
	// fair-share page. Keep this runtime guard for defensive fake/adaptor rows.
	if (!Object.prototype.hasOwnProperty.call(INTERVAL_MS, row.interval)) return;
	try {
		await enqueueDueWatch(env, db, queue, row, now);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'scheduled',
			details: { message: 'brand-audit watch enqueue failed', watchId: row.id },
		});
	}
}

/**
 * Enumerate active brand-audit watches whose `last_run_at` is older than their
 * interval (or null), enqueue a fresh `brand_audit_batch_start` for each, and
 * bump `last_run_at` so they don't re-fire in the next tick. Each run is
 * charged once to the monthly brand audit budget stored with the watch.
 *
 * The handler does NOT compute classification-hash diffs here — that's done
 * downstream when the audit completes and the consumer compares the new
 * classification fingerprint to `last_classification_hash`. v2.21.0 ships the
 * enqueue side; the diff-and-webhook delivery side is the next slice on the
 * Phase-4 work-list.
 */
export async function handleBrandAuditWatches(env: BrandAuditWatchEnv, _ctx: ExecutionContext): Promise<void> {
	const { BRAND_AUDIT_DB: db, BRAND_AUDIT_QUEUE: queue } = env;
	if (!db || !queue) return;
	const now = Date.now();

	const rows = await fetchDueWatches(db, now);
	if (!rows) return;

	for (const row of rows) {
		await processDueWatch(env, db, queue, row, now);
	}
}
