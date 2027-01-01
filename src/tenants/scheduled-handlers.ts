// SPDX-License-Identifier: BUSL-1.1

/**
 * Tenant cron orchestration — wires the DNS fingerprint, cycle-diff alerts,
 * and scanner queue producer primitives into two scheduled handlers driven by
 * Cloudflare Cron Triggers.
 *
 * Handlers:
 *   - {@link handleTenantWeeklyRescan} — Sunday 02:00 UTC. Enumerates active
 *     sub-tenants, finds domains whose `last_scanned_at + watch_interval` has
 *     elapsed, computes a DNS fingerprint per domain, and enqueues only the
 *     domains whose fingerprint actually changed. Inserts one `tenant_cycles`
 *     row per (sub_tenant, run) so progress can be tracked. A double-delivered
 *     or overlapping tick is refused by the guarded insert.
 *   - {@link handleTenantCycleAlerts} — every 15 min, alongside the existing
 *     fuzzing scan. Finds settled cycles with a pending alert, computes the
 *     diff vs the previous completed cycle, claims the cycle with a guarded
 *     `alert_sent_at` stamp, and fires the webhook only from the claiming
 *     sweep. Idempotent across ticks and overlapping sweeps.
 *
 * Both handlers are fail-soft: missing bindings / D1 errors / queue errors
 * never throw out of the cron tick (which would surface in Cloudflare's
 * scheduled-event analytics as `outcome=exception` and mask other handlers
 * sharing the same trigger). Errors are logged via `logError`.
 */

import { synchronizeCycleProgress } from './cycle-progress';
import { computeFingerprint, fingerprintsDiffer, type DnsQueryFn } from './dns-fingerprint';
import { comparableFindings, computeCycleDiff, needsOlderScan, sendTenantAlert, type FindingRow, type StoredScan } from './alerts';
import { buildAlertPayload, sendAlert, type AlertPayloadInput } from '../lib/alerting';
import { createAnalyticsClient } from '../lib/analytics';
import { logEvent, logError } from '../lib/log';
import { mapConcurrent } from '../lib/map-concurrent';
import { resolveAlertWebhookUrl } from '../lib/operator-webhook-binding';
import { resolveTenantUncached, TenantInactiveOrMissingError, type TenantDbHandle } from './tenant-resolver';
import { TENANT_ID_REGEX, type ScanQueueMessage } from '../schemas/tenant-internal';

/** Cloudflare Queue producer shape — same minimal type used by routes.ts. */
type ScanQueueProducer = {
	send(message: ScanQueueMessage, options?: { contentType?: 'json' }): Promise<unknown>;
};

export type TenantScheduledEnv = {
	TENANT_REGISTRY_DB?: D1Database;
	BV_SCANNER_QUEUE?: ScanQueueProducer;
	ALERT_WEBHOOK_URL?: string;
	/** bv-web-prod binding: operator alerts to its ingest route go over it (see `sendAlert`). */
	BV_WEB?: Fetcher;
	/**
	 * `bv_dns_security_mcp` dataset binding. Optional/fail-open — when absent,
	 * `createAnalyticsClient` returns a no-op client and the weekly-rescan send
	 * loop still completes (see the `queue_batch` emission on send failure below).
	 */
	MCP_ANALYTICS?: AnalyticsEngineDataset;
};

/** Default watch interval (hours) when a domain row has it NULL. Matches the schema default. */
const DEFAULT_WATCH_INTERVAL_HOURS = 168;

/** Above this multiple of the watch interval, force a rescan even when the fingerprint is unchanged. */
const STALE_RESCAN_MULTIPLIER = 2;

/**
 * Slack applied to the interval checks (SQ-496). The queue consumer stamps
 * `last_scanned_at` when a scan completes, which is minutes after the tick
 * that dispatched it. Without slack, a 168h domain scanned at 02:05 is still
 * not due at the next Sunday 02:00 tick, so it would be checked only every
 * other week and rescanned only every third. Matches the dispatch dedup
 * window: a scan finishing that close to its tick belongs to that tick.
 *
 * The grace assumes the weekly batch drains in under 6h. A drain longer than
 * that stamps a scan past the grace, so the domain is not due at the next
 * tick and skips a cycle. Do not raise this to paper over a slow drain: it
 * also widens the stale-rescan check below.
 */
const DUE_GRACE_MS = 6 * 3600 * 1000;

/** Per-tick cap on number of cycles processed in the alert sweep — defense against runaway batches. */
const MAX_CYCLES_PER_ALERT_TICK = 100;
/** Per-tick cap on active tenants inspected by the weekly rescan dispatcher. */
const MAX_ACTIVE_TENANTS_PER_WEEKLY_TICK = 100;
/** The weekly rescan looks up its tenants in rounds. The pause before each round; from the second on, it asks only for those that failed. */
const TENANT_LOOKUP_ROUND_PAUSES_MS = [0, 500, 2000];
/** Lookups at a time. One that hangs then holds up only its own place. */
const TENANT_LOOKUP_CONCURRENCY = 5;
const TENANT_LOOKUP_TIMEOUT_MS = 5_000;
/**
 * Limit for all lookups of one run. Cloudflare ends a scheduled run after 15 minutes, so
 * this leaves 14 of them for the scans. Without an outage the lookups take seconds.
 */
const TENANT_LOOKUP_BUDGET_MS = 60_000;
/** Most tenant ids that one operator alert lists. */
const MAX_ALERTED_TENANT_IDS = 10;
/** Per-tick cap on due domains inspected for one tenant by the weekly rescan dispatcher. */
const MAX_DUE_DOMAINS_PER_TENANT_TICK = 500;

// Advance by one batch per UTC week, wrapping at the end of the active list.
// Retries in the same week see the same slice of an unchanged registry.
const ACTIVE_TENANTS_SQL = `
	WITH ranked AS (
		SELECT id, super_tenant_id, row_number() OVER (ORDER BY id) - 1 AS position, count(*) OVER () AS total
		FROM sub_tenants WHERE active = 1
	)
	SELECT id, super_tenant_id, total FROM ranked
	ORDER BY (position + total - (? % total)) % total
	LIMIT ?
`;

/** True for an empty list, or for one of different tenants that is as long as the total in each of its rows allows. */
function isCompleteTenantList(rows: unknown, limit: number): rows is ActiveTenantRow[] {
	if (!Array.isArray(rows)) return false;
	if (rows.length === 0) return true;
	const total: unknown = rows[0]?.total;
	return (
		typeof total === 'number' &&
		Number.isSafeInteger(total) &&
		rows.length === Math.min(total, limit) &&
		rows.every((row) => typeof row?.id === 'string' && typeof row.super_tenant_id === 'string' && row.total === total) &&
		new Set(rows.map(({ id }) => id)).size === rows.length
	);
}

/** Throws for an answer that is not a complete list of tenants. An empty list is a week without tenants. */
export async function weeklyTenantBatch(registry: D1Database, now: number): Promise<ActiveTenantRow[]> {
	const week = Math.floor(now / (7 * 24 * 3600 * 1000));
	const limit = MAX_ACTIVE_TENANTS_PER_WEEKLY_TICK;
	const result = await registry.prepare(ACTIVE_TENANTS_SQL).bind(week * limit, limit).all<ActiveTenantRow>();
	if (result.success !== true || !isCompleteTenantList(result.results, limit)) throw new Error('tenant_list_unreadable');
	return result.results;
}

// Oldest-touched first. A domain's place in line is its later of last_scanned_at and
// fingerprint_at, and fingerprint_at is refreshed for every due domain this dispatcher
// fingerprints. A domain that is scanned but never grades keeps last_scanned_at NULL
// (SQ-496), so ordering by last_scanned_at alone put the same ungradeable domains first
// every tick and let 500 of them starve a tenant's other domains. Now an inspected
// domain moves behind domains not yet inspected.
const DUE_DOMAINS_SQL = `
	SELECT domain, last_scanned_at, watch_interval_hours, fingerprint
	FROM domains
	WHERE watch = 1
	  AND (last_scanned_at IS NULL
	       OR last_scanned_at + COALESCE(watch_interval_hours, ?) * 3600000 < ?)
	ORDER BY max(COALESCE(last_scanned_at, 0), COALESCE(fingerprint_at, 0)), domain
	LIMIT ?
`;
const TOUCH_INSPECTION_SQL =
	'UPDATE domains SET fingerprint_at = ? WHERE domain = ? AND (fingerprint_at IS NULL OR fingerprint_at < ?)';
/**
 * Cloudflare can deliver the weekly `0 2 * * SUN` event twice or let a slow tick
 * overlap the next invocation. A tenant cycle that started this recently belongs
 * to the same tick, never to a new week (168h apart), so a second dispatch for the
 * tenant inside this window is refused.
 */
const WEEKLY_DISPATCH_DEDUP_WINDOW_MS = 6 * 3600 * 1000;
// One guarded statement rather than a read-then-write: D1 runs each statement
// atomically against a single SQLite primary, so two overlapping invocations
// cannot both pass the NOT EXISTS probe. The loser sees `meta.changes === 0` and
// publishes nothing. Resolve the baseline atomically here so a registry read
// failure aborts the insert instead of recording a first-ever cycle.
const INSERT_CYCLE_SQL = `
	INSERT INTO tenant_cycles (id, super_tenant_id, sub_tenant_id, started_at, expected_total, completed_total, errored_total, baseline_cycle_id)
	SELECT ?, ?, ?, ?, ?, 0, ?, (
		SELECT id FROM tenant_cycles WHERE sub_tenant_id = ? AND alert_sent_at IS NOT NULL
		ORDER BY started_at DESC, id DESC LIMIT 1
	)
	WHERE NOT EXISTS (SELECT 1 FROM tenant_cycles WHERE sub_tenant_id = ? AND started_at > ?)
`;
const RECENT_CYCLE_SQL = 'SELECT id FROM tenant_cycles WHERE sub_tenant_id = ? AND started_at > ? ORDER BY started_at DESC LIMIT 1';
const INCREMENT_ERRORED_SQL =
	'UPDATE tenant_cycles SET errored_total = errored_total + ? WHERE id = ?';
// Rotate one bounded page per 15-minute tick. A retrying page cannot
// monopolize reconciliation or delivery. Stable IDs break started_at ties.
const ALERT_TICK_MS = 15 * 60 * 1000;
function cyclePage(comparison: '<' | '>=', order: 'ASC' | 'DESC'): string {
	const filter = `FROM tenant_cycles WHERE alert_sent_at IS NULL AND completed_total + errored_total ${comparison} expected_total`;
	const size = MAX_CYCLES_PER_ALERT_TICK;
	return `${filter} ORDER BY started_at ${order}, id ASC
		LIMIT ? OFFSET (? % MAX(1, (SELECT (COUNT(*) + ${size - 1}) / ${size} ${filter}))) * ${size}`;
}
const UNSETTLED_CYCLES_SQL = `
	SELECT id, super_tenant_id, sub_tenant_id, started_at ${cyclePage('<', 'DESC')}
`;
/**
 * A cycle still short of `expected_total` this long after it started will not
 * complete. The queue drops a message after `max_retries` with no durable marker
 * (bv-scanner-queue has no dead-letter queue). Healthy 500-domain cycles finish
 * in under 10 minutes. Without a deadline such a cycle never settles, never
 * alerts and is re-reconciled every tick forever (SQ-167: 09-13 and 09-20 cycles).
 */
const STALLED_CYCLE_SETTLE_MS = 6 * 3600 * 1000;
/**
 * Total retry budget for a cycle whose reconcile or alert step keeps failing
 * transiently. Every 15-minute tick re-reads the tenant D1 for such a cycle, and
 * nothing else ever removes it: a tenant that stays unreadable or unresolvable
 * would be re-queried forever. Cycles are weekly, so a cycle still failing after a
 * full week is superseded by newer ones; it is stamped terminal and one operator
 * alert is raised. Age-based on purpose: no per-cycle attempt counter is persisted.
 */
const CYCLE_RETRY_BUDGET_MS = 7 * 24 * 3600 * 1000;
const ALERT_OUTCOME_ABANDONED = 'abandoned_retry_budget';
// Count every domain that never reported as errored so the cycle settles into
// the normal alert path. The guard makes this idempotent and race-safe.
const SETTLE_STALLED_CYCLE_SQL = `
	UPDATE tenant_cycles SET errored_total = expected_total - completed_total
	WHERE id = ? AND alert_sent_at IS NULL AND completed_total + errored_total < expected_total
	RETURNING expected_total, completed_total, errored_total
`;
/** Marks a stalled cycle whose progress could not be read (see {@link escalateUnreconcilableCycle}). */
const ALERT_OUTCOME_UNRECONCILABLE = 'unreconcilable';
// Moves alert_outcome NULL -> 'unreconcilable' but leaves alert_sent_at NULL, so
// the cycle stays in the reconcile loop while its operator alert fires only once.
const MARK_UNRECONCILABLE_SQL =
	'UPDATE tenant_cycles SET alert_outcome = ? WHERE id = ? AND alert_sent_at IS NULL AND alert_outcome IS NULL';
const PENDING_CYCLES_SQL = `
	SELECT id, super_tenant_id, sub_tenant_id, started_at, expected_total, completed_total, errored_total, baseline_cycle_id
	${cyclePage('>=', 'ASC')}
`;
// Guarded so only the sweep whose UPDATE changes the row owns the cycle's alert
// stage. Overlapping sweeps can both list the same pending cycle (SQ-197).
const STAMP_ALERT_SQL = 'UPDATE tenant_cycles SET alert_sent_at = ?, alert_outcome = ? WHERE id = ? AND alert_sent_at IS NULL';
/**
 * Provisional outcome the claiming sweep stamps BEFORE it delivers the customer
 * alert, then replaces with `sent` or `webhook_failed`. Delivery is therefore at
 * most once: a row left at `sending` means the isolate died mid-delivery.
 */
const ALERT_OUTCOME_SENDING = 'sending';
const RECORD_ALERT_OUTCOME_SQL = 'UPDATE tenant_cycles SET alert_outcome = ? WHERE id = ? AND alert_outcome = ?';
// Preserve durable queue failure markers as operational alerts while excluding
// unmeasured security findings from posture comparisons.
//
// Drive the query from the cycle's scans and join their findings. The previous
// form, `FROM findings f WHERE f.scan_id IN (... f.category ...)`, correlated
// the IN-subquery with the outer row. It scanned the whole findings table and
// re-ran the cycle subquery for every row. On prod, 2026-09-24, a 500-scan
// cycle over ~100k findings exceeded D1's CPU limit and reset the database even
// with idx_findings_scan_id present. The join returns the same rows in 14 ms.
// Every findings count also matches `domain`, so each stays bounded by the
// base-schema domain index when idx_findings_scan_id is missing (SQ-167).
const FINDINGS_FOR_CYCLE_SQL = `
	SELECT f.domain, f.category, f.severity, f.title
	FROM scans s
	JOIN findings f ON f.scan_id = s.id AND f.domain = s.domain
	WHERE s.cycle_id = ?
	  AND (s.score IS NOT NULL OR (f.category = 'queue' AND f.title = 'queue_dlq'))
	  AND (SELECT COUNT(*) FROM findings measured WHERE measured.scan_id = s.id AND measured.domain = s.domain) >= COALESCE(s.finding_count, 0)
`;

// A cycle measures only selected domains. Find each measured domain's latest
// complete, successful observation before this cycle, even when an intervening
// partial cycle skipped that domain. Failed/partial rows never replace knowledge.
// Correlated to the `current` scan row; its one bind is the scan_at bound.
const LATEST_PRIOR_SCAN_ID_SQL = `
		SELECT prior.id FROM scans prior
		WHERE prior.domain = current.domain AND prior.scan_at < ?
		  AND prior.cycle_id IS NOT current.cycle_id AND prior.score IS NOT NULL
		  AND (SELECT COUNT(*) FROM findings pf WHERE pf.scan_id = prior.id AND pf.domain = prior.domain) >= COALESCE(prior.finding_count, 0)
		ORDER BY prior.scan_at DESC, prior.id DESC LIMIT 1
`;
// Joined from the cycle's scans like FINDINGS_FOR_CYCLE_SQL, so no findings
// access is a whole-table scan when idx_findings_scan_id is missing (SQ-167).
// Bind order: the scan_at bound comes before the cycle id.
const BASELINE_FINDINGS_SQL = `
	SELECT f.domain, f.category, f.severity, f.title
	FROM scans current
	JOIN findings f ON f.domain = current.domain AND f.scan_id = (${LATEST_PRIOR_SCAN_ID_SQL})
	WHERE current.cycle_id = ? AND current.score IS NOT NULL
	  AND (SELECT COUNT(*) FROM findings cf WHERE cf.scan_id = current.id AND cf.domain = current.domain) >= COALESCE(current.finding_count, 0)
`;

// The checks that did not complete, as JSON text, from the stored scan copy (see
// TenantScanSnapshot.unmeasured). NULL for a row that predates the field and for an
// unreadable copy: such a scan is compared as if every check had completed.
const unmeasuredSql = (scan: string) => `CASE WHEN json_valid(${scan}.result_json) THEN ${scan}.result_json -> '$.unmeasured' END`;

// Report only transitions between known policies. Missing or invalid legacy fields
// cannot establish a change. Keep the details out of the customer finding diff.
const policyChangedSql = (field: 'scoringModelVersion' | 'scoringConfigHash') => `CASE
	WHEN json_valid(current.result_json) AND json_valid(earlier.result_json) THEN
		json_type(current.result_json, '$.${field}') = 'text' AND json_type(earlier.result_json, '$.${field}') = 'text'
		AND NULLIF(current.result_json ->> '$.${field}', '') <> NULLIF(earlier.result_json ->> '$.${field}', '')
	END`;

// Both compared scans of each domain. A separate statement so the JSON is parsed once
// per scan, not once per finding. Same rows and bind order as BASELINE_FINDINGS_SQL.
const UNMEASURED_CHECKS_SQL = `
	SELECT current.domain, earlier.id AS baseline_id,
	       ${unmeasuredSql('current')} AS current_unmeasured,
	       ${unmeasuredSql('earlier')} AS baseline_unmeasured,
	       ${policyChangedSql('scoringModelVersion')} AS model_changed,
	       ${policyChangedSql('scoringConfigHash')} AS config_changed
	FROM scans current
	LEFT JOIN scans earlier ON earlier.id = (${LATEST_PRIOR_SCAN_ID_SQL})
	WHERE current.cycle_id = ? AND current.score IS NOT NULL
	  AND (SELECT COUNT(*) FROM findings cf WHERE cf.scan_id = current.id AND cf.domain = current.domain) >= COALESCE(current.finding_count, 0)
`;

// One step further back for a JSON list of scan ids: the usable scan before each, chosen
// like LATEST_PRIOR_SCAN_ID_SQL. Binds: the id list, then the cycle being alerted.
const OLDER_SCANS_SQL = `
	SELECT older.id, older.domain, ${unmeasuredSql('older')} AS unmeasured
	FROM json_each(?) wanted
	CROSS JOIN scans newer ON newer.id = wanted.value
	JOIN scans older ON older.id = (
		SELECT prior.id FROM scans prior
		WHERE prior.domain = newer.domain AND (prior.scan_at, prior.id) < (newer.scan_at, newer.id)
		  AND prior.cycle_id IS NOT ? AND prior.score IS NOT NULL
		  AND (SELECT COUNT(*) FROM findings pf WHERE pf.scan_id = prior.id AND pf.domain = prior.domain) >= COALESCE(prior.finding_count, 0)
		ORDER BY prior.scan_at DESC, prior.id DESC LIMIT 1
	)
`;
const FINDINGS_FOR_SCANS_SQL = `
	SELECT f.domain, f.category, f.severity, f.title
	FROM json_each(?) wanted
	CROSS JOIN scans s ON s.id = wanted.value
	JOIN findings f ON f.scan_id = s.id AND f.domain = s.domain
`;
/**
 * How many scans before the latest one a comparison reads to find the last week that
 * measured a check: half a year of weekly cycles. Only domains with an unmeasured check
 * are read further back, so the usual cycle takes no step at all.
 */
const MAX_OLDER_SCANS = 26;

interface ActiveTenantRow {
	id: string;
	super_tenant_id: string;
	/** Number of active tenants in the registry, the same in each row. */
	total: number;
}

interface DueDomainRow {
	domain: string;
	last_scanned_at: number | null;
	watch_interval_hours: number | null;
	fingerprint: string | null;
}

interface UnsettledCycleRow {
	id: string;
	super_tenant_id: string;
	sub_tenant_id: string;
	started_at: number;
}

interface PendingCycleRow {
	id: string;
	super_tenant_id: string;
	sub_tenant_id: string;
	started_at: number;
	expected_total: number;
	completed_total: number;
	errored_total: number;
	baseline_cycle_id: string | null;
}

interface FindingRowDb {
	domain: string;
	category: string;
	severity: string;
	title: string;
}

interface UnmeasuredChecksRowDb {
	domain: string;
	baseline_id: string | null;
	current_unmeasured: string | null;
	baseline_unmeasured: string | null;
	model_changed: number | null;
	config_changed: number | null;
}

interface OlderScanRowDb {
	id: string;
	domain: string;
	unmeasured: string | null;
}

function toCategorySet(json: string | null | undefined): Set<string> {
	const parsed: unknown = json ? JSON.parse(json) : [];
	return new Set(Array.isArray(parsed) ? parsed.map(String) : []);
}

function groupByDomain(rows: FindingRowDb[] | undefined): Map<string, FindingRow[]> {
	const byDomain = new Map<string, FindingRow[]>();
	for (const row of (rows ?? []).map(toFindingRow)) {
		const group = byDomain.get(row.domain);
		if (group) group.push(row);
		else byDomain.set(row.domain, [row]);
	}
	return byDomain;
}

const ALLOWED_SEVERITIES: ReadonlySet<string> = new Set([
	'critical',
	'high',
	'medium',
	'low',
	'info',
]);

/**
 * Map a per-tenant `findings` row into the diff engine's `FindingRow` shape.
 * Defensive: rows with unrecognised severity get clamped to `'info'` rather
 * than crash the sweep, which would block every other cycle on the same tick.
 */
function toFindingRow(row: FindingRowDb): FindingRow {
	const severity = ALLOWED_SEVERITIES.has(row.severity) ? row.severity : 'info';
	return {
		domain: row.domain,
		category: row.category,
		severity: severity as FindingRow['severity'],
		title: row.title,
	};
}

/**
 * Read the two sides of a cycle's comparison. Each domain is compared with its latest
 * earlier scan; where a check did not complete there, older scans are read until one
 * measured it, so a change made in a failed week is still found (see `./alerts/unmeasured`).
 */
async function readComparedFindings(
	tenantDb: TenantDbHandle,
	cycle: PendingCycleRow,
): Promise<{ current: FindingRow[]; baseline: FindingRow[]; modelChanges: number; configChanges: number }> {
	const [currentRows, baselineRows, unmeasuredRows] = await Promise.all([
		tenantDb.prepare(FINDINGS_FOR_CYCLE_SQL).bind(cycle.id).all<FindingRowDb>(),
		tenantDb.prepare(BASELINE_FINDINGS_SQL).bind(cycle.started_at, cycle.id).all<FindingRowDb>(),
		tenantDb.prepare(UNMEASURED_CHECKS_SQL).bind(cycle.started_at, cycle.id).all<UnmeasuredChecksRowDb>(),
	]);
	const currentFindings = groupByDomain(currentRows.results);
	const baselineFindings = groupByDomain(baselineRows.results);
	const lists = new Map((unmeasuredRows.results ?? []).map((row) => [row.domain, row]));

	let modelChanges = 0;
	let configChanges = 0;
	for (const row of lists.values()) {
		if (row.model_changed) modelChanges++;
		if (row.config_changed) configChanges++;
	}
	const compared = new Map<string, { current: StoredScan; earlier: StoredScan[] }>();
	/** Per domain that still needs an older scan, the id of the oldest one read. */
	let open = new Map<string, string>();
	for (const domain of new Set([...currentFindings.keys(), ...baselineFindings.keys(), ...lists.keys()])) {
		const row = lists.get(domain);
		const current = { findings: currentFindings.get(domain) ?? [], unmeasured: toCategorySet(row?.current_unmeasured) };
		const baseline = baselineFindings.get(domain);
		const earlier = row?.baseline_id || baseline ? [{ findings: baseline ?? [], unmeasured: toCategorySet(row?.baseline_unmeasured) }] : [];
		compared.set(domain, { current, earlier });
		if (row?.baseline_id && needsOlderScan(current, earlier)) open.set(domain, row.baseline_id);
	}

	for (let step = 0; step < MAX_OLDER_SCANS && open.size > 0; step++) {
		const newerIds = JSON.stringify([...open.values()]);
		const older = (await tenantDb.prepare(OLDER_SCANS_SQL).bind(newerIds, cycle.id).all<OlderScanRowDb>()).results ?? [];
		if (older.length === 0) break;
		const ids = JSON.stringify(older.map(({ id }) => id));
		const findings = groupByDomain((await tenantDb.prepare(FINDINGS_FOR_SCANS_SQL).bind(ids).all<FindingRowDb>()).results);
		open = new Map();
		for (const { id, domain, unmeasured } of older) {
			const scans = compared.get(domain)!;
			scans.earlier.push({ findings: findings.get(domain) ?? [], unmeasured: toCategorySet(unmeasured) });
			if (needsOlderScan(scans.current, scans.earlier)) open.set(domain, id);
		}
	}

	const sides = [...compared.values()].map(({ current, earlier }) => comparableFindings(current, earlier));
	return { modelChanges, configChanges, current: sides.flatMap((side) => side.current), baseline: sides.flatMap((side) => side.baseline) };
}

/**
 * Hook the Phase 3 weekly rescan into the {@link TenantScheduledEnv}.
 *
 * Algorithm:
 *   1. Enumerate active sub_tenants from the shared registry.
 *   2. Look up the per-tenant D1 binding of each, before any scan work. Failed
 *      lookups are repeated twice, within {@link TENANT_LOOKUP_BUDGET_MS} for all.
 *      Tenants that still fail are logged and named in one operator alert; the
 *      others go on. An unreadable tenant list in step 1 raises an alert as well.
 *   3. Query domains where watch=1 AND (last_scanned_at IS NULL OR
 *      last_scanned_at + watch_interval_hours*3600000 < now + DUE_GRACE_MS).
 *      The queue consumer stamps `last_scanned_at` when each scan completes.
 *   4. Compute fingerprint for each due domain.
 *   5. Decide whether to enqueue:
 *      - fingerprint differs from stored → enqueue
 *      - last_scanned_at NULL → enqueue (no baseline)
 *      - now - last_scanned_at > 2 * interval → enqueue (stale-rescan bypass)
 *      - otherwise → update fingerprint_at and skip
 *   6. Insert one `tenant_cycles` row per sub-tenant with `expected_total`
 *      = selected domains + DNS errors, then publish the selected scans.
 *      DNS errors initialize `errored_total` so the cycle can settle. The
 *      insert is refused, and nothing is published, when the tenant already
 *      has a cycle inside {@link WEEKLY_DISPATCH_DEDUP_WINDOW_MS}.
 *
 * Fail-soft: missing TENANT_REGISTRY_DB or BV_SCANNER_QUEUE → return early.
 * Per-domain or per-tenant errors are logged and the loop continues.
 */
export async function handleTenantWeeklyRescan(
	env: TenantScheduledEnv,
	ctx: { waitUntil: (p: Promise<unknown>) => void },
	options: {
		/** Test seam — defaults to `Date.now()`. */
		now?: () => number;
		/** Test seam — defaults to the production `queryDns`. */
		dnsQuery?: DnsQueryFn;
		/** Test seam — generate a cycle id. Defaults to `crypto.randomUUID()`. */
		newCycleId?: () => string;
		/** Test seam — the pause between two rounds of tenant lookups. Defaults to `setTimeout`. */
		sleep?: (ms: number) => Promise<void>;
	} = {},
): Promise<void> {
	void ctx; // ctx is reserved for future async telemetry
	if (!env.TENANT_REGISTRY_DB) {
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'tenant.scheduled',
			severity: 'warn',
			details: { message: 'tenant_weekly_rescan_skipped_no_registry' },
		});
		return;
	}
	if (!env.BV_SCANNER_QUEUE) {
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'tenant.scheduled',
			severity: 'warn',
			details: { message: 'tenant_weekly_rescan_skipped_no_queue' },
		});
		return;
	}

	const now = options.now ?? (() => Date.now());
	const newCycleId = options.newCycleId ?? (() => crypto.randomUUID());

	let tenants: ActiveTenantRow[];
	try {
		tenants = await weeklyTenantBatch(env.TENANT_REGISTRY_DB, now());
	} catch {
		logError('registry_read_failed', {
			severity: 'error',
			category: 'tenant.scheduled',
			details: { message: 'tenant_weekly_rescan_tenant_enum_failed' },
		});
		await alertWeeklyRescan(env, {
			title: 'Tenant weekly rescan did not start: the tenant list could not be read',
			severity: 'critical',
			metrics: { reason: 'registry_read_failed' },
			threshold: 'tenant list readable',
		});
		return;
	}

	const sleep = options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
	for (const { tenant, tenantDb } of await lookUpTenants(env, tenants, sleep)) {
		try {
			await rescanTenant(env, tenant, tenantDb, { now, dnsQuery: options.dnsQuery, newCycleId });
		} catch (err) {
			// Catch-all — never let one tenant block the rest of the tick.
			logError(err instanceof Error ? err : String(err), {
				severity: 'error',
				category: 'tenant.scheduled',
				details: { message: 'tenant_weekly_rescan_tenant_failed', subTenantId: tenant.id },
			});
		}
	}
}

/** Why a tenant was not looked up. These fixed codes are logged, not the text of the error. */
type LookupFailure = 'registry_read_failed' | 'database_not_bound' | 'invalid_tenant_id' | 'timed_out' | 'not_reached';

function lookupFailure(err: unknown): LookupFailure {
	const message = err instanceof Error ? err.message : '';
	if (message === 'timed_out') return 'timed_out';
	if (message === 'Invalid tenant identifier') return 'invalid_tenant_id';
	return message.startsWith('Tenant not found') ? 'database_not_bound' : 'registry_read_failed';
}

/** Settles as `work` does, or fails after `ms`. A lookup cannot be cancelled; a late answer is ignored. */
async function within<T>(work: Promise<T>, ms: number): Promise<T> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	const timeout = new Promise<never>((_, reject) => {
		timer = setTimeout(() => reject(new Error('timed_out')), ms);
	});
	try {
		return await Promise.race([work, timeout]);
	} finally {
		clearTimeout(timer);
	}
}

/**
 * Look up the D1 handle of each tenant, WITHOUT the request-scoped cache (cron must
 * not populate it). Only a tenant that the registry says is gone or inactive is left
 * out quietly. All lookups come before the scan work, so one alert can name every
 * tenant that failed. They only read, so a repeat cannot create a second cycle.
 */
async function lookUpTenants(
	env: TenantScheduledEnv,
	tenants: readonly ActiveTenantRow[],
	sleep: (ms: number) => Promise<void>,
): Promise<{ tenant: ActiveTenantRow; tenantDb: TenantDbHandle }[]> {
	const deadline = Date.now() + TENANT_LOOKUP_BUDGET_MS;
	const found = new Map<string, TenantDbHandle>();
	const failed = new Map<string, LookupFailure>(tenants.map(({ id }) => [id, 'not_reached']));

	async function lookUp({ id }: ActiveTenantRow): Promise<void> {
		const left = deadline - Date.now();
		if (left <= 0) return;
		try {
			found.set(id, (await within(resolveTenantUncached(env, id), Math.min(left, TENANT_LOOKUP_TIMEOUT_MS))).db);
			failed.delete(id);
		} catch (err) {
			if (!(err instanceof TenantInactiveOrMissingError)) {
				failed.set(id, lookupFailure(err));
				return;
			}
			failed.delete(id);
			logEvent({
				timestamp: new Date().toISOString(),
				category: 'tenant.scheduled',
				severity: 'info',
				details: { message: 'tenant_weekly_rescan_skipped_inactive', subTenantId: id },
			});
		}
	}

	for (const pause of TENANT_LOOKUP_ROUND_PAUSES_MS) {
		if (failed.size === 0 || Date.now() + pause >= deadline) break;
		if (pause > 0) await sleep(pause);
		await mapConcurrent(
			tenants.filter(({ id }) => failed.has(id)),
			TENANT_LOOKUP_CONCURRENCY,
			lookUp,
		);
	}

	const shownId = (id: string) => (TENANT_ID_REGEX.test(id) ? id : '(invalid id)');
	for (const [id, reason] of failed) {
		logError(reason, {
			severity: 'error',
			category: 'tenant.scheduled',
			details: { message: 'tenant_weekly_rescan_lookup_failed', subTenantId: shownId(id) },
		});
	}
	if (failed.size > 0) {
		const listed = [...failed.keys()].slice(0, MAX_ALERTED_TENANT_IDS).map(shownId);
		const more = failed.size - listed.length;
		await alertWeeklyRescan(env, {
			title: `Tenant weekly rescan skipped: lookup failed for ${failed.size} of ${tenants.length} tenants`,
			severity: 'warning',
			metrics: {
				sub_tenant_ids: listed.join(', ') + (more > 0 ? ` and ${more} more` : ''),
				reasons: [...new Set(failed.values())].join(', '),
			},
			threshold: `tenant lookup answered within ${TENANT_LOOKUP_ROUND_PAUSES_MS.length} tries and ${TENANT_LOOKUP_BUDGET_MS / 1000} seconds`,
		});
	}
	return tenants.flatMap((tenant) => {
		const tenantDb = found.get(tenant.id);
		return tenantDb ? [{ tenant, tenantDb }] : [];
	});
}

/** Try to send one operator alert about this run. Nothing throws; an alert that was not accepted leaves a warning. */
async function alertWeeklyRescan(env: TenantScheduledEnv, alert: AlertPayloadInput): Promise<void> {
	const delivered = await resolveAlertWebhookUrl(env)
		.then((url) => sendAlert(url ?? '', buildAlertPayload(alert), { bvWeb: env.BV_WEB }))
		.catch(() => false);
	if (delivered) return;
	logEvent({
		timestamp: new Date().toISOString(),
		category: 'tenant.scheduled',
		severity: 'warn',
		details: { message: 'tenant_weekly_rescan_alert_not_sent' },
	});
}

async function rescanTenant(
	env: TenantScheduledEnv,
	tenant: ActiveTenantRow,
	tenantDb: TenantDbHandle,
	deps: {
		now: () => number;
		dnsQuery?: DnsQueryFn;
		newCycleId: () => string;
	},
): Promise<void> {
	const tNow = deps.now();
	let dueDomains: DueDomainRow[];
	try {
		const result = await tenantDb
			.prepare(DUE_DOMAINS_SQL)
			.bind(DEFAULT_WATCH_INTERVAL_HOURS, tNow + DUE_GRACE_MS, MAX_DUE_DOMAINS_PER_TENANT_TICK)
			.all<DueDomainRow>();
		dueDomains = result.results ?? [];
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'tenant.scheduled',
			details: { message: 'tenant_weekly_rescan_due_query_failed', subTenantId: tenant.id },
		});
		return;
	}

	if (dueDomains.length === 0) return;

	const cycleId = deps.newCycleId();
	let queuedCount = 0;
	const failedInspections: string[] = [];
	const selectedDomains: (ScanQueueMessage & { fingerprint_at: number })[] = [];

	// Rotate even ungraded domains through the capped due list (SQ-533).
	// Only a completed scan may publish the observed hash.
	async function touchInspection(domain: string, at: number) {
		try {
			await tenantDb.prepare(TOUCH_INSPECTION_SQL).bind(at, domain, at).run();
		} catch {
			// Best-effort rotation. Never suppress a due scan on a failed touch.
		}
	}

	for (const row of dueDomains) {
		try {
			const fp = await computeFingerprint(row.domain, {
				dnsQuery: deps.dnsQuery, now: deps.now, requireComplete: true, dnsOptions: { skipEdgeCache: true },
			});
			if (fp.kind === 'error') {
				failedInspections.push(row.domain);
				continue;
			}

			const intervalMs = (row.watch_interval_hours ?? DEFAULT_WATCH_INTERVAL_HOURS) * 3600 * 1000;
			const stale = row.last_scanned_at !== null && tNow + DUE_GRACE_MS - row.last_scanned_at > intervalMs * STALE_RESCAN_MULTIPLIER;

			const shouldEnqueue = row.last_scanned_at === null || fingerprintsDiffer(fp.fingerprint, row.fingerprint) || stale;

			if (!shouldEnqueue) {
				await touchInspection(row.domain, fp.capturedAt);
				continue;
			}

			selectedDomains.push({
				cycle_id: cycleId,
				sub_tenant_id: tenant.id,
				domain: row.domain,
				force_refresh: true,
				fingerprint: fp.fingerprint,
				fingerprint_at: fp.capturedAt,
			});
		} catch (err) {
			failedInspections.push(row.domain);
			logError(err instanceof Error ? err : String(err), {
				severity: 'warn',
				category: 'tenant.scheduled',
				details: {
					message: 'tenant_weekly_rescan_domain_failed',
					subTenantId: tenant.id,
					domain: row.domain,
				},
			});
		}
	}

	let erroredCount = failedInspections.length;
	const expectedTotal = selectedDomains.length + erroredCount;
	if (expectedTotal === 0) return;

	const dedupAfter = tNow - WEEKLY_DISPATCH_DEDUP_WINDOW_MS;
	try {
		const inserted = await env
			.TENANT_REGISTRY_DB!.prepare(INSERT_CYCLE_SQL)
			.bind(cycleId, tenant.super_tenant_id, tenant.id, tNow, expectedTotal, erroredCount, tenant.id, tenant.id, dedupAfter)
			.run();
		if (inserted.meta.changes === 0) {
			// The other delivery of this tick owns the tenant's cycle and its sends.
			const existing = await env
				.TENANT_REGISTRY_DB!.prepare(RECENT_CYCLE_SQL)
				.bind(tenant.id, dedupAfter)
				.first<{ id: string }>()
				.catch(() => null);
			logEvent({
				timestamp: new Date().toISOString(),
				category: 'tenant.scheduled',
				severity: 'warn',
				details: {
					message: 'tenant_weekly_rescan_skipped_duplicate',
					subTenantId: tenant.id,
					existingCycleId: existing?.id ?? null,
				},
			});
			return;
		}
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'tenant.scheduled',
			details: {
				message: 'tenant_weekly_rescan_cycle_insert_failed',
				subTenantId: tenant.id,
				cycleId,
			},
		});
		return;
	}

	// Only the winning cycle rotates failed inspections. Persistent DNS failures
	// would otherwise occupy the entire capped due list on every tick.
	for (const domain of failedInspections) await touchInspection(domain, tNow);

	// The complete expected count and fingerprint errors must exist before any
	// consumer can run. A failed insert above publishes no work.
	let sendErrors = 0;
	const sendLoopStartedAt = Date.now();
	for (const message of selectedDomains) {
		// Only the winning dispatch can touch queued work. Otherwise a duplicate
		// tick would invalidate an observation that is still in flight.
		await touchInspection(message.domain, message.fingerprint_at);
		try {
			await env.BV_SCANNER_QUEUE!.send(message, { contentType: 'json' });
			queuedCount += 1;
		} catch (err) {
			sendErrors += 1;
			logError(err instanceof Error ? err : String(err), {
				severity: 'warn',
				category: 'tenant.scheduled',
				details: { message: 'tenant_weekly_rescan_queue_send_failed', subTenantId: tenant.id, cycleId },
			});
		}
	}
	if (sendErrors > 0) {
		await env.TENANT_REGISTRY_DB!.prepare(INCREMENT_ERRORED_SQL).bind(sendErrors, cycleId).run();
		erroredCount += sendErrors;
		// SQ-184: mirror the console-only failure above into `bv_dns_security_mcp`
		// via the SAME writer + `queue_batch` field conventions as the queue
		// consumer's batch-outcome counter (src/index.ts `worker.queue`), so a
		// failed BV_SCANNER_QUEUE.send during the Sunday dispatch is queryable by
		// `queryQueueFailures`/the daily digest instead of being console-only.
		// Fail-open: `createAnalyticsClient` no-ops when MCP_ANALYTICS is unbound,
		// and its internal write is already try/catch-guarded. No domain names —
		// only the aggregate failure count, matching the batch schema (no blob
		// slot exists for subTenantId/cycleId; those stay in the logError above).
		createAnalyticsClient(env.MCP_ANALYTICS).emitQueueBatchEvent({
			handler: 'tenant_weekly_rescan_queue_send',
			outcome: 'error',
			durationMs: Date.now() - sendLoopStartedAt,
			messageCount: selectedDomains.length,
			failureCount: sendErrors,
		});
	}

	logEvent({
		timestamp: new Date().toISOString(),
		category: 'tenant.scheduled',
		severity: 'info',
		details: {
			message: 'tenant_weekly_rescan_dispatched',
			subTenantId: tenant.id,
			cycleId,
			queued: queuedCount,
			errored: erroredCount,
		},
	});
}

/**
 * Settle a cycle that passed {@link STALLED_CYCLE_SETTLE_MS} still short of its
 * expected total. Every domain that never reported is counted as errored, so the
 * cycle reaches the normal alert path in the same sweep. That path compares only
 * the measured domains; unmeasured ones keep their prior knowledge. Because some
 * domains were never measured, one operator alert fires when the guarded UPDATE
 * settles the cycle. Delivery is fail-open.
 */
async function settleStalledCycle(env: TenantScheduledEnv, cycle: UnsettledCycleRow, nowMs: number): Promise<void> {
	const settled = await env
		.TENANT_REGISTRY_DB!.prepare(SETTLE_STALLED_CYCLE_SQL)
		.bind(cycle.id)
		.first<{ expected_total: number; completed_total: number; errored_total: number }>();
	if (!settled) return; // Settled concurrently (late completions or another tick).

	const details = {
		cycleId: cycle.id,
		superTenantId: cycle.super_tenant_id,
		subTenantId: cycle.sub_tenant_id,
		expected: settled.expected_total,
		completed: settled.completed_total,
		notCompleted: settled.errored_total,
		ageHours: Math.round((nowMs - cycle.started_at) / 3_600_000),
	};
	logError('tenant_cycle_settled_partial', { severity: 'error', category: 'tenant.scheduled', details });
	await sendAlert(
		env.ALERT_WEBHOOK_URL ?? '',
		buildAlertPayload({
			title: `Tenant monitoring cycle settled partial: ${details.notCompleted} of ${details.expected} domains never completed`,
			severity: 'warning',
			metrics: {
				cycle_id: details.cycleId,
				sub_tenant_id: details.subTenantId,
				expected: details.expected,
				completed: details.completed,
				not_completed: details.notCompleted,
				age_hours: details.ageHours,
			},
			threshold: `cycle complete within ${STALLED_CYCLE_SETTLE_MS / 3_600_000}h of start`,
		}),
		{ bvWeb: env.BV_WEB },
	).catch(() => {});
}

/**
 * Escalate a cycle past {@link STALLED_CYCLE_SETTLE_MS} whose progress could not
 * be reconciled this sweep: its per-tenant D1 is unreadable, or the tenant no
 * longer resolves (`Tenant not found`). Could-not-measure is not stalled, so the
 * cycle is not settled. It stays in the reconcile loop and settles normally once
 * it can be measured, and that later settle and alert stamp overwrite the marker.
 * It must not stay silent, though: the guarded mark lets exactly one sweep raise
 * ONE operator alert. Fail-open like {@link settleStalledCycle}: nothing throws.
 */
async function escalateUnreconcilableCycle(
	env: TenantScheduledEnv,
	cycle: UnsettledCycleRow,
	nowMs: number,
	reason: unknown,
): Promise<void> {
	const marked = await env
		.TENANT_REGISTRY_DB!.prepare(MARK_UNRECONCILABLE_SQL)
		.bind(ALERT_OUTCOME_UNRECONCILABLE, cycle.id)
		.run()
		.catch((err: unknown) => {
			logError(err instanceof Error ? err : String(err), {
				severity: 'warn',
				category: 'tenant.scheduled',
				details: { message: 'tenant_cycle_unreconcilable_mark_failed', cycleId: cycle.id },
			});
			return null;
		});
	if (!marked || marked.meta.changes === 0) return; // Mark failed, or already escalated by an earlier or concurrent sweep.

	const details = {
		cycleId: cycle.id,
		superTenantId: cycle.super_tenant_id,
		subTenantId: cycle.sub_tenant_id,
		ageHours: Math.round((nowMs - cycle.started_at) / 3_600_000),
		reason: reason instanceof Error ? reason.message : String(reason),
	};
	logError('tenant_cycle_unreconcilable', { severity: 'error', category: 'tenant.scheduled', details });
	await sendAlert(
		env.ALERT_WEBHOOK_URL ?? '',
		buildAlertPayload({
			title: 'Tenant monitoring cycle unreconcilable',
			severity: 'warning',
			metrics: {
				cycle_id: details.cycleId,
				sub_tenant_id: details.subTenantId,
				age_hours: details.ageHours,
				reason: details.reason,
			},
			threshold: `cycle progress readable within ${STALLED_CYCLE_SETTLE_MS / 3_600_000}h of start`,
		}),
		{ bvWeb: env.BV_WEB },
	).catch(() => {});
}

/**
 * Give up on a cycle whose reconcile or alert step is still failing after
 * {@link CYCLE_RETRY_BUDGET_MS}: stamp it terminal so the sweep stops re-reading
 * its tenant D1 every tick, and raise ONE operator alert (the guarded stamp lets
 * exactly one sweep win). Returns whether the cycle is past the budget. Fail-open:
 * nothing throws, and a failed stamp leaves the cycle retryable.
 */
async function abandonCycleIfPastRetryBudget(
	env: TenantScheduledEnv,
	cycle: UnsettledCycleRow,
	nowMs: number,
	reason: unknown,
): Promise<boolean> {
	if (nowMs - cycle.started_at <= CYCLE_RETRY_BUDGET_MS) return false;
	const stamped = await env
		.TENANT_REGISTRY_DB!.prepare(STAMP_ALERT_SQL)
		.bind(nowMs, ALERT_OUTCOME_ABANDONED, cycle.id)
		.run()
		.catch(() => null);
	if (!stamped || stamped.meta.changes === 0) return true; // Stamp failed (retry next tick), or already abandoned/alerted.

	const details = {
		cycleId: cycle.id,
		superTenantId: cycle.super_tenant_id,
		subTenantId: cycle.sub_tenant_id,
		ageHours: Math.round((nowMs - cycle.started_at) / 3_600_000),
		reason: reason instanceof Error ? reason.message : String(reason),
	};
	logError('tenant_cycle_abandoned', { severity: 'error', category: 'tenant.scheduled', details });
	await sendAlert(
		env.ALERT_WEBHOOK_URL ?? '',
		buildAlertPayload({
			title: 'Tenant monitoring cycle abandoned after retry budget',
			severity: 'warning',
			metrics: {
				cycle_id: details.cycleId,
				sub_tenant_id: details.subTenantId,
				age_hours: details.ageHours,
				reason: details.reason,
			},
			threshold: `cycle reconciled and alerted within ${CYCLE_RETRY_BUDGET_MS / 3_600_000}h of start`,
		}),
		{ bvWeb: env.BV_WEB },
	).catch(() => {});
	return true;
}

/**
 * Per-cycle alert sweep. Runs alongside the existing fuzzing scan on the
 * 15-minute trigger.
 *
 * First, reconcile a page of unsettled cycles against tenant D1. Past
 * {@link STALLED_CYCLE_SETTLE_MS} a measured cycle is settled partial, and one
 * whose progress cannot be read is escalated once as unreconcilable.
 *
 * For each settled cycle on this tick’s pending page:
 *   1. Pull current findings (`scan_id IN (SELECT id FROM scans WHERE cycle_id = ?)`)
 *   2. Pull each measured domain's latest successful prior findings when a
 *      baseline exists; skipped and failed domains retain their prior knowledge.
 *      A check that did not complete in that scan is compared with the latest
 *      older scan that measured it, and left out when this cycle missed it.
 *   3. `computeCycleDiff` produces a `TenantCycleAlert` payload.
 *   4. If totals.deltas === 0 → mark `'no_diff'`, no webhook call.
 *   5. Else claim the cycle: stamp `alert_sent_at` with outcome `'sending'`,
 *      guarded on `alert_sent_at IS NULL`. Only the sweep whose stamp changed
 *      the row calls `sendTenantAlert(payload, env)`, then records `'sent'` or
 *      `'webhook_failed'`. Either way the cycle never loops or sends twice.
 *
 * Fail-soft per cycle — one failure does not stop the rest.
 */
export async function handleTenantCycleAlerts(
	env: TenantScheduledEnv,
	ctx: { waitUntil: (p: Promise<unknown>) => void },
	options: {
		/** Test seam — defaults to `Date.now()`. */
		now?: () => number;
		/** Test seam — override `sendTenantAlert` for unit/chaos tests. */
		sendAlert?: typeof sendTenantAlert;
	} = {},
): Promise<void> {
	void ctx;
	if (!env.TENANT_REGISTRY_DB) return;

	const now = options.now ?? (() => Date.now());
	const send = options.sendAlert ?? sendTenantAlert;
	const tick = Math.floor(now() / ALERT_TICK_MS);

	// Recover completion writes lost during a registry outage, including when the
	// queue exhausted delivery retries after the tenant scan was already durable.
	try {
		const unsettled = await env.TENANT_REGISTRY_DB.prepare(UNSETTLED_CYCLES_SQL)
			.bind(MAX_CYCLES_PER_ALERT_TICK, tick)
			.all<UnsettledCycleRow>();
		for (const cycle of unsettled.results ?? []) {
			const stalled = now() - cycle.started_at > STALLED_CYCLE_SETTLE_MS;
			let reconciled = false;
			try {
				const { db } = await resolveTenantUncached(env, cycle.sub_tenant_id);
				await synchronizeCycleProgress(env.TENANT_REGISTRY_DB, db, cycle.sub_tenant_id, cycle.id);
				reconciled = true;
				if (stalled) {
					await settleStalledCycle(env, cycle, now());
				}
			} catch (err) {
				logError(err instanceof Error ? err : String(err), {
					severity: 'warn',
					category: 'tenant.scheduled',
					details: { message: 'tenant_cycle_reconcile_failed', cycleId: cycle.id },
				});
				// A settle failure is retried next tick. A cycle that cannot even be
				// measured past the deadline would otherwise fail here silently forever.
				// Past the retry budget it is abandoned instead (the abandon alert covers it).
				if (stalled && !(await abandonCycleIfPastRetryBudget(env, cycle, now(), err)) && !reconciled) {
					await escalateUnreconcilableCycle(env, cycle, now(), err);
				}
			}
		}
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'tenant.scheduled',
			details: { message: 'tenant_cycle_reconcile_query_failed' },
		});
	}

	let pending: PendingCycleRow[];
	try {
		const result = await env.TENANT_REGISTRY_DB.prepare(PENDING_CYCLES_SQL)
			.bind(MAX_CYCLES_PER_ALERT_TICK, tick)
			.all<PendingCycleRow>();
		pending = result.results ?? [];
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'tenant.scheduled',
			details: { message: 'tenant_alert_sweep_query_failed' },
		});
		return;
	}

	for (const cycle of pending) {
		try {
			await processCycleAlert(env, cycle, { now, send });
		} catch (err) {
			logError(err instanceof Error ? err : String(err), {
				severity: 'warn',
				category: 'tenant.scheduled',
				details: {
					message: 'tenant_alert_sweep_cycle_failed',
					cycleId: cycle.id,
					subTenantId: cycle.sub_tenant_id,
				},
			});
			await abandonCycleIfPastRetryBudget(env, cycle, now(), err);
		}
	}
}

async function processCycleAlert(
	env: TenantScheduledEnv,
	cycle: PendingCycleRow,
	deps: {
		now: () => number;
		send: typeof sendTenantAlert;
	},
): Promise<void> {
	// Resolves whether this sweep's write changed the row. With `claimed`, it
	// records the final outcome over this sweep's own `sending` claim.
	const stamp = async (outcome: string, claimed = false): Promise<boolean> => {
		try {
			const result = claimed
				? await env.TENANT_REGISTRY_DB!.prepare(RECORD_ALERT_OUTCOME_SQL).bind(outcome, cycle.id, ALERT_OUTCOME_SENDING).run()
				: await env.TENANT_REGISTRY_DB!.prepare(STAMP_ALERT_SQL).bind(deps.now(), outcome, cycle.id).run();
			return result.meta.changes !== 0;
		} catch (err) {
			logError(err instanceof Error ? err : String(err), {
				severity: 'warn',
				category: 'tenant.scheduled',
				details: {
					message: 'tenant_alert_stamp_failed',
					cycleId: cycle.id,
					outcome,
				},
			});
			return false;
		}
	};

	// Phase 4: cache-bypassing resolve (cron context).
	let tenantDb: TenantDbHandle;
	try {
		tenantDb = (await resolveTenantUncached(env, cycle.sub_tenant_id)).db;
	} catch (err) {
		// A missing backend for an active tenant can recover on a later tick.
		if (err instanceof TenantInactiveOrMissingError || !TENANT_ID_REGEX.test(cycle.sub_tenant_id)) {
			await stamp('skipped_no_tenant_binding');
			return;
		}
		// Transient registry/D1 error — do NOT stamp permanently skipped; leave retryable.
		throw err;
	}

	if (cycle.baseline_cycle_id === null) {
		await stamp('skipped_no_baseline');
		return;
	}

	let findings: Awaited<ReturnType<typeof readComparedFindings>>;
	try {
		findings = await readComparedFindings(tenantDb, cycle);
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'tenant.scheduled',
			details: {
				message: 'tenant_alert_findings_query_failed',
				cycleId: cycle.id,
			},
		});
		// Leave the cycle retryable: a transient read must not permanently lose its alert,
		// until the retry budget is spent.
		await abandonCycleIfPastRetryBudget(env, cycle, deps.now(), err);
		return;
	}

	// Same precedence as every other cron alert sender: the bv-web-prod
	// admin-managed URL wins over the static ALERT_WEBHOOK_URL secret when
	// resolvable (see resolveAlertWebhookUrl's docblock — do not reorder).
	const webhookUrl = (await resolveAlertWebhookUrl(env)) ?? '';
	const payload = computeCycleDiff(findings.current, findings.baseline, {
		currentCycleId: cycle.id,
		baselineCycleId: cycle.baseline_cycle_id,
		superTenantId: cycle.super_tenant_id,
		subTenantId: cycle.sub_tenant_id,
		domainsScanned: cycle.completed_total,
		scanAt: cycle.started_at,
		emittedAt: deps.now(),
		webhookUrl: webhookUrl || 'https://placeholder.invalid/',
	});

	// Only the winning sweep owns the transition event and any delivery.
	const noDiff = payload.totals.deltas === 0;
	if (!(await stamp(noDiff ? 'no_diff' : ALERT_OUTCOME_SENDING))) return;
	const { modelChanges, configChanges } = findings;
	if (modelChanges || configChanges) {
		logEvent({
			timestamp: new Date().toISOString(),
			category: 'tenant.scheduled',
			severity: 'info',
			details: { message: 'tenant_alert_scoring_change', cycleId: cycle.id, modelChanges, configChanges },
		});
	}

	if (noDiff) return;
	const result = await deps.send(payload, { ALERT_WEBHOOK_URL: webhookUrl }, { bvWeb: env.BV_WEB });
	await stamp(result.delivered ? 'sent' : 'webhook_failed', true);
}
