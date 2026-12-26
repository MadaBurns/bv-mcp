// SPDX-License-Identifier: BUSL-1.1

/**
 * Tenant scanner-queue consumer (Phase 2).
 *
 * Counterpart to the producer in `src/tenants/routes.ts` (`/internal/tenants/scan`,
 * `mode === 'queue'`). For each message in a `MessageBatch`:
 *
 *   1. Validate the body against `ScanQueueMessageSchema`.
 *   2. Resolve the tenant via the existing `resolveTenant()` cache.
 *   3. Skip if a scan row for `(cycle_id, domain)` already exists (idempotent
 *      across retries — design doc §7.1).
 *   4. Call `handleToolsCall('scan_domain', {domain})` with a 20s budget.
 *   5. Persist the scan + findings rows to the per-tenant D1.
 *   6. ack() on success. throw() on transient error so Cloudflare Queue
 *      retries — until `attempts >= MAX_ATTEMPTS`, at which point we write a
 *      DLQ findings row and ack() to drain.
 *
 * Out-of-scope (deliberate): a separate writer queue. The design doc §2.2
 * leaves the door open for splitting D1 writes onto a second queue once
 * per-message Worker CPU budget proves tight; for the first cut we fold writes
 * into the scanner consumer to keep the blast radius small. If this becomes a
 * bottleneck, introduce `BV_SCAN_WRITER_QUEUE` and have the scanner emit its
 * captured `CheckResult` to it instead of inserting directly.
 */

import { z, ZodError } from 'zod';
import { handleToolsCall } from '../handlers/tools';
import { createAnalyticsClient, hashDomain } from '../lib/analytics';
import { parseScoringConfigCached } from '../lib/scoring-config';
import { parseCacheTtl, parsePerCheckTimeout, parseScanTimeout } from '../lib/config';
import { ScanQueueMessageSchema, TENANT_ID_REGEX, type ScanQueueMessage } from '../schemas/tenant-internal';
import { synchronizeCycleProgressIfDue } from './cycle-progress';
import { resolveTenant, type ResolverEnv, type TenantDbHandle, type TenantPreparedStatement } from './tenant-resolver';
import { certificateIndexOptions, type CertificateIndexEnv } from '../worker/runtime-config';
import { resolveAccumulatorShardModeFromEnv } from '../lib/profile-accumulator';
import { computeScoringConfigHash } from '../lib/scoring-version';
import { computeFingerprint, type DnsQueryFn } from './dns-fingerprint';
import { acceptCachedMeasurement, scanPreflight } from './scan-reuse';
import { toTenantScanSnapshot, type TenantScanSnapshot } from './scan-snapshot';
import { logError, sanitizeString } from '../lib/log';
import type { Finding } from '../lib/scoring';

/** Wall-clock budget for one message — covers handleToolsCall + the D1 inserts. */
export const QUEUE_MESSAGE_TIMEOUT_MS = 20_000;
/** After this many delivery attempts, the consumer writes a DLQ row and acks. */
export const MAX_ATTEMPTS = 3;
/** Wait before a scan with DNS lookups still refused (HTTP 429) is delivered again, so the resolver's limit can clear. */
export const REFUSED_LOOKUPS_RETRY_DELAY_SECONDS = 60;
/** Wait per attempt already made before any other failed message is delivered again (30 s, 60 s, ...). */
const FAILURE_RETRY_DELAY_SECONDS = 30;
/**
 * Bound on the sanitised error message carried into the log line and the
 * `queue_dlq` finding (SQ-179). D1 error text is a diagnostic string, never
 * customer data or the failing SQL itself — this only guards against an
 * unexpectedly long driver message bloating the finding row.
 */
const MAX_PERSIST_ERROR_MESSAGE_LENGTH = 200;
/**
 * Bound on the sanitised zod issue message carried into the poison-message
 * log line (SQ-196). The raw message body is never logged — only the issue
 * paths and a bounded excerpt of the first issue's message.
 */
const MAX_POISON_ISSUE_MESSAGE_LENGTH = 200;

/**
 * Lenient recovery shape for a poison message (SQ-196): just the three
 * identifying fields, permissive about anything else in the body
 * (`.passthrough()`). A message that fails the strict `ScanQueueMessageSchema`
 * — e.g. an unexpected extra field, or a future producer field rolled out
 * ahead of the consumer — may still carry a trustworthy `(sub_tenant_id,
 * cycle_id, domain)` triple. Recovering it lets the domain still surface in
 * its cycle's report via a `queue_dlq` marker instead of vanishing silently
 * (chaos SQ-191, H1).
 */
const PoisonRecoverySchema = z
	.object({
		sub_tenant_id: z.string().regex(TENANT_ID_REGEX),
		cycle_id: z.string().min(1).max(128).regex(/^[A-Za-z0-9_-]+$/),
		domain: z.string().min(1).max(253),
	})
	.passthrough();

// `f.domain = s.domain` keeps the join bounded by the base-schema domain index
// when `idx_findings_scan_id` is missing (see COMPLETED_SCANS_SQL in cycle-progress.ts).
const SCAN_COMPLETION_PROBE_SQL =
	'SELECT s.id, s.finding_count, COUNT(f.id) AS persisted_findings ' +
	'FROM scans s LEFT JOIN findings f ON f.scan_id = s.id AND f.domain = s.domain ' +
	'WHERE s.cycle_id = ? AND s.domain = ? ' +
	'GROUP BY s.id, s.finding_count ' +
	'LIMIT 1';
const SCANS_INSERT_SQL =
	'INSERT INTO scans (id, domain, scan_at, score, grade, maturity_stage, finding_count, result_json, cycle_id) ' +
	'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)';
const FINDINGS_INSERT_SQL =
	'INSERT INTO findings (id, scan_id, domain, category, severity, title, detail, metadata) ' +
	'VALUES (?, ?, ?, ?, ?, ?, ?, ?)';
/**
 * Stamps the domain row once its scan row is durable (SQ-496). The weekly
 * dispatcher's due query reads `last_scanned_at`. Before this, nothing wrote
 * it, so every domain stayed NULL. That forced a full rescan of the same first
 * 500 rows each tick (starving the rest) and the fingerprint skip never fired.
 *
 * Only a GRADED scan (non-null score) stamps. An ungraded or inconclusive scan
 * measured nothing, so it must leave the domain due at the next tick and must
 * never write a fabricated grade (see `stampDomainScanned`).
 *
 * The `last_scanned_at` guard makes the stamp idempotent and monotonic: a
 * redelivery of the same scan is a no-op, and a stale redelivery from an older
 * cycle cannot move the stamp backwards.
 */
// last_grade keeps a stale letter if a graded scan somehow carries no grade: every reader must go through displayGradeFor (src/lib/ungraded-display.ts) and never trust it directly.
const MARK_DOMAIN_SCANNED_SQL =
	'UPDATE domains SET last_scanned_at = ?, last_score = ?, last_grade = COALESCE(?, last_grade) ' +
	'WHERE domain = ? AND (last_scanned_at IS NULL OR last_scanned_at < ?)';
// The scheduler may already have touched fingerprint_at at inspection. Equality
// is safe only until a scan has claimed that instant. Keep both fields together
// even on backends where the final UPDATE runs outside a transaction.
const MARK_OBSERVATION_SQL =
	'UPDATE domains SET last_scanned_at = ?, last_score = ?, last_grade = ?, fingerprint = ?, fingerprint_at = ? ' +
	'WHERE domain = ? AND (fingerprint_at IS NULL OR fingerprint_at <= ?) AND (last_scanned_at IS NULL OR last_scanned_at < ?)';

/** The persisted scan a `'complete'` redelivery re-stamps from. */
const SCAN_STAMP_SOURCE_SQL = 'SELECT scan_at, score, grade FROM scans WHERE id = ?';
const DELETE_FINDINGS_FOR_SCAN_SQL = 'DELETE FROM findings WHERE scan_id = ?';
const DELETE_SCAN_SQL = 'DELETE FROM scans WHERE id = ?';

/**
 * T3 (write amplification): persist findings as a small number of multi-row
 * INSERTs instead of one `.run()` per finding. On the `dispatch`/`rest`
 * TenantDbHandle backends every `.run()` is a separate HTTP round-trip, so an
 * N-finding loop (20 findings = ~21 calls) blew the per-invocation budget and
 * left scans half-persisted. A chunked multi-row INSERT issues
 * `ceil(N / FINDINGS_INSERT_CHUNK)` statements and works across ALL backends —
 * `convention` AND the exec-backed `dispatch`/`rest` (which THROW on
 * `batch()`/`exec()`, so a single statement per chunk is the only portable form).
 */
const FINDINGS_COLUMNS = 8;
/** 12 rows × 8 cols = 96 bound params ≤ D1/workerd's 100-param-per-statement cap. */
const FINDINGS_INSERT_CHUNK = Math.floor(100 / FINDINGS_COLUMNS);
const FINDINGS_INSERT_PREFIX =
	'INSERT INTO findings (id, scan_id, domain, category, severity, title, detail, metadata) VALUES ';
const FINDINGS_ROW_PLACEHOLDERS = '(?, ?, ?, ?, ?, ?, ?, ?)';

/**
 * Write findings in chunked multi-row INSERTs (see {@link FINDINGS_INSERT_CHUNK}).
 * Equivalent end-state to the prior per-row loop on the convention backend, but
 * bounded statement count on every backend.
 */
function findingsStatements(
	tenantDb: TenantDbHandle,
	scanId: string,
	domain: string,
	findings: readonly Finding[],
): TenantPreparedStatement[] {
	const statements: TenantPreparedStatement[] = [];
	for (let i = 0; i < findings.length; i += FINDINGS_INSERT_CHUNK) {
		const chunk = findings.slice(i, i + FINDINGS_INSERT_CHUNK);
		const sql = FINDINGS_INSERT_PREFIX + chunk.map(() => FINDINGS_ROW_PLACEHOLDERS).join(', ');
		const binds: unknown[] = [];
		for (const f of chunk) {
			binds.push(
				newRowId(),
				scanId,
				domain,
				f.category ?? 'unknown',
				f.severity ?? 'info',
				f.title ?? '',
				f.detail ?? null,
				f.metadata ? JSON.stringify(f.metadata) : null,
			);
		}
		statements.push(tenantDb.prepare(sql).bind(...binds));
	}
	return statements;
}

export type ScanQueueConsumerEnv = ResolverEnv & CertificateIndexEnv & {
	SCAN_CACHE?: KVNamespace;
	PROFILE_ACCUMULATOR?: DurableObjectNamespace;
	/** R10 - ProfileAccumulator write-sharding mode (default-off). See BvMcpEnv in index.ts. */
	PROFILE_ACCUMULATOR_SHARDING?: string;
	MCP_ANALYTICS?: AnalyticsEngineDataset;
	/** Optional AE dataset-name override; defaults to `bv_dns_security_mcp` (see `resolveAnalyticsDataset`). NOT the binding name. */
	ANALYTICS_DATASET?: string;
	PROVIDER_SIGNATURES_URL?: string;
	PROVIDER_SIGNATURES_ALLOWED_HOSTS?: string;
	PROVIDER_SIGNATURES_SHA256?: string;
	SCORING_CONFIG?: string;
	CACHE_TTL_SECONDS?: string;
	SCAN_TIMEOUT_MS?: string;
	PER_CHECK_TIMEOUT_MS?: string;
	WEB_POSTURE_ENABLED?: string;
	BV_DOH_ENDPOINT?: string;
	BV_DOH_TOKEN?: string;
};

// DNS may have changed during delivery or retry. Recheck after measurement,
// spending at most two seconds of the remaining queue budget. Failure only
// withholds promotion and reuse, never the scan itself.
async function verifyObservation(
	domain: string,
	expected: string,
	deadline: number,
	dnsQuery?: DnsQueryFn,
): Promise<string | null> {
	const ms = Math.min(2000, deadline - Date.now());
	if (ms <= 0) return null;
	try {
		const result = await withTimeout(computeFingerprint(domain, {
			dnsQuery,
			requireComplete: true,
			dnsOptions: { retries: 0, skipEdgeCache: true, signal: AbortSignal.timeout(ms) },
		}), ms);
		return result.kind === 'ok' && result.fingerprint === expected ? expected : null;
	} catch {
		return null;
	}
}

/** Generate a per-row id (scans, findings). */
function newRowId(): string {
	return crypto.randomUUID();
}

/** Race a promise against a wall-clock budget. Rejects with `queue_timeout` on miss. */
async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
	return Promise.race<T>([
		promise,
		new Promise<T>((_, reject) => setTimeout(() => reject(new Error('queue_timeout')), ms)),
	]);
}

/**
 * Persist a DLQ marker so the cycle report still includes the domain.
 *
 * `score` is deliberately NULL, not 0. A DLQ row means the domain was never
 * successfully measured — the scan timed out or exhausted its retries — which
 * is a different fact from "measured, and scored zero". Writing 0 made the row
 * indistinguishable from a genuinely catastrophic domain and dragged the cycle's
 * `mean_score` down as if it were one; because 0 is not null, a null-skipping
 * aggregate could not filter it out either. The report's mean now counts only
 * rows that carry a real score (see `/report/:cycle_id`), and the domain still
 * appears in the cycle via its `queue_dlq` finding and its `grade_dist`
 * `unknown` bucket.
 */
async function writeDlqRow(
	tenantDb: TenantDbHandle,
	msg: ScanQueueMessage,
	reason: string,
): Promise<void> {
	const scanId = newRowId();
	await tenantDb
		.prepare(SCANS_INSERT_SQL)
		.bind(scanId, msg.domain, Date.now(), null, null, null, 1, JSON.stringify({ error: reason }), msg.cycle_id)
		.run();
	await tenantDb
		.prepare(FINDINGS_INSERT_SQL)
		.bind(newRowId(), scanId, msg.domain, 'queue', 'high', 'queue_dlq', reason, JSON.stringify({ source: 'queue_dlq', reason }))
		.run();
}

/** Delete one scan row and its findings (findings first: they reference the scan). */
async function deleteScan(tenantDb: TenantDbHandle, scanId: string): Promise<void> {
	await tenantDb.prepare(DELETE_FINDINGS_FOR_SCAN_SQL).bind(scanId).run();
	await tenantDb.prepare(DELETE_SCAN_SQL).bind(scanId).run();
}

/**
 * Persist a successful scan + its findings to the per-tenant D1. Shared with the
 * synchronous scan route. Throws when the scan was not saved; `now` supplies the
 * time the domain was measured.
 */
export async function persistScan(
	tenantDb: TenantDbHandle,
	msg: ScanQueueMessage,
	captured: TenantScanSnapshot | null,
	now: () => number,
): Promise<void> {
	const scanId = newRowId();
	const scanAt = now();
	const insertScan = tenantDb
		.prepare(SCANS_INSERT_SQL)
		.bind(
			scanId,
			msg.domain,
			scanAt,
			captured?.score ?? null,
			captured?.grade ?? null,
			captured?.maturityStage ?? null,
			captured?.findings.length ?? 0,
			captured ? JSON.stringify(captured) : null,
			msg.cycle_id,
		);
	const insertFindings = findingsStatements(tenantDb, scanId, msg.domain, captured?.findings ?? []);

	const stamp = msg.fingerprint && captured?.observedFingerprint !== msg.fingerprint
		? null
		: domainStamp(tenantDb, msg, scanAt, captured?.score ?? null, captured?.grade ?? null, captured?.refusedLookups);
	// One database trip, all or nothing. The other backends have no batch and keep one trip per statement.
	if (tenantDb.backend === 'convention') {
		await tenantDb.batch([insertScan, ...insertFindings, ...(stamp ? [stamp] : [])]);
		return;
	}

	await insertScan.run();
	try {
		for (const statement of insertFindings) await statement.run();
	} catch (err) {
		// The cycle report counts scan rows, so a scan reported as failed must not
		// leave one behind. Best-effort: a retry repairs what this cannot delete.
		await deleteScan(tenantDb, scanId).catch(() => undefined);
		throw err;
	}

	// Last, so a failed scan or findings write never marks the domain scanned.
	// This write is the only one that can fail after the scan row is durable,
	// and a retry would find the scan complete. It stays best-effort, and the
	// `'complete'` redelivery path re-stamps from the persisted row
	// (`restampCompletedScan`), except for guarded scheduled observations.
	await stampDomainScanned(msg, stamp);
}

function domainStamp(
	tenantDb: TenantDbHandle,
	msg: Omit<ScanQueueMessage, 'sub_tenant_id'>,
	scanAt: number,
	score: number | null,
	grade: string | null,
	refusedLookups?: number,
) {
	if (typeof score !== 'number') return null;
	if (msg.force_refresh && msg.fingerprint && msg.fingerprint_at !== undefined && grade && refusedLookups === 0) {
		if (msg.fingerprint_at > scanAt) return null;
		return tenantDb.prepare(MARK_OBSERVATION_SQL)
			.bind(scanAt, score, grade, msg.fingerprint, msg.fingerprint_at, msg.domain, msg.fingerprint_at, msg.fingerprint_at);
	}
	return tenantDb.prepare(MARK_DOMAIN_SCANNED_SQL).bind(scanAt, score, grade, msg.domain, scanAt);
}

/**
 * Best-effort stamp of `domains.last_scanned_at` from a durable scan. Never
 * throws: a missed stamp only leaves the domain due, and the `'complete'`
 * redelivery path retries it.
 *
 * An ungraded scan (score null) does NOT stamp: it keeps the existing
 * `last_scanned_at`, `last_score` and `last_grade`, so the domain stays due at
 * the next tick and no fabricated grade is ever written (CLAUDE.md:
 * `displayGradeFor` returns null for ungraded scans).
 */
async function stampDomainScanned(
	msg: { cycle_id: string; domain: string },
	stamp: ReturnType<typeof domainStamp>,
): Promise<void> {
	if (!stamp) return;
	try {
		await stamp.run();
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'tenant.queue',
			details: { message: 'tenant_queue_mark_scanned_failed', cycleId: msg.cycle_id, domainHash: hashDomain(msg.domain) },
		});
	}
}

/**
 * Repairs a missed stamp (SQ-496): when the stamp UPDATE failed after the scan
 * row was durable, every redelivery takes the `'complete'` fast path and would
 * never stamp. Re-stamp from the persisted scan row, under the same
 * null-score rule. Idempotent (see `MARK_DOMAIN_SCANNED_SQL`) and best-effort.
 */
async function restampCompletedScan(tenantDb: TenantDbHandle, cycleId: string, domain: string, scanId: string): Promise<void> {
	try {
		const row = await tenantDb
			.prepare(SCAN_STAMP_SOURCE_SQL)
			.bind(scanId)
			.first<{ scan_at: number; score: number | null; grade: string | null }>();
		if (!row) return;
		const msg = { cycle_id: cycleId, domain };
		await stampDomainScanned(msg, domainStamp(tenantDb, msg, Number(row.scan_at), row.score ?? null, row.grade ?? null));
	} catch (err) {
		logError(err instanceof Error ? err : String(err), {
			severity: 'warn',
			category: 'tenant.queue',
			details: { message: 'tenant_queue_restamp_failed', cycleId, domainHash: hashDomain(domain) },
		});
	}
}

/** True when the cycle holds a scan of this domain with all of its findings. Changes nothing. */
export async function cycleHoldsScan(tenantDb: TenantDbHandle, cycleId: string, domain: string): Promise<boolean> {
	const existing = await tenantDb
		.prepare(SCAN_COMPLETION_PROBE_SQL)
		.bind(cycleId, domain)
		.first<{ finding_count: number | null; persisted_findings: number | null }>();
	return existing !== null && Number(existing.persisted_findings ?? 0) >= Number(existing.finding_count ?? 0);
}

export async function repairPartialScanIfNeeded(
	tenantDb: TenantDbHandle,
	cycleId: string,
	domain: string,
	restamp = true,
): Promise<'complete' | 'repaired' | 'missing'> {
	const existing = await tenantDb
		.prepare(SCAN_COMPLETION_PROBE_SQL)
		.bind(cycleId, domain)
		.first<{ id: string; finding_count: number | null; persisted_findings: number | null }>();
	if (!existing) return 'missing';

	const expectedFindings = Number(existing.finding_count ?? 0);
	const persistedFindings = Number(existing.persisted_findings ?? 0);
	if (persistedFindings >= expectedFindings) {
		// Replaying a scheduled scan without the original observation guards
		// could promote a stale result. A missed fallback stamp costs a rescan.
		if (restamp) await restampCompletedScan(tenantDb, cycleId, domain, existing.id);
		return 'complete';
	}

	await deleteScan(tenantDb, existing.id);
	return 'repaired';
}

/** Registry writes are retryable even after the scan's attempt budget is spent. */
async function finishMessage(env: ScanQueueConsumerEnv, tenantDb: TenantDbHandle, msg: ScanQueueMessage): Promise<'ack' | 'retry'> {
	try {
		await synchronizeCycleProgressIfDue(env.TENANT_REGISTRY_DB, tenantDb, msg.sub_tenant_id, msg.cycle_id);
		return 'ack';
	} catch {
		return 'retry';
	}
}

async function deadLetterMessage(
	env: ScanQueueConsumerEnv,
	tenantDb: TenantDbHandle,
	msg: ScanQueueMessage,
	reason: string,
): Promise<'ack' | 'retry'> {
	try {
		// Persistence may have failed after creating a partial scan. Repair it
		// before inserting the marker, while preserving a concurrently completed scan.
		if ((await repairPartialScanIfNeeded(tenantDb, msg.cycle_id, msg.domain, msg.fingerprint === undefined)) !== 'complete') {
			await writeDlqRow(tenantDb, msg, reason);
		}
		return finishMessage(env, tenantDb, msg);
	} catch {
		// Never acknowledge work whose scan and DLQ marker both failed to persist.
		return 'retry';
	}
}

/**
 * A message whose body failed `ScanQueueMessageSchema` (SQ-196, chaos SQ-191
 * H1). Never retried — a malformed producer payload does not become valid by
 * waiting — but no longer silently dropped: always logs a structured reason
 * naming the zod issue paths (never the raw body, which may carry arbitrary
 * producer data), and writes a `queue_dlq` row when the three identifying
 * fields recover under {@link PoisonRecoverySchema} and the tenant resolves,
 * so the domain still surfaces in its cycle's report.
 */
async function handlePoisonMessage(
	rawBody: unknown,
	err: unknown,
	env: ScanQueueConsumerEnv,
	ctx: { onPoisonAck?: () => void },
): Promise<'ack'> {
	const issuePaths = err instanceof ZodError ? err.issues.map((issue) => issue.path.join('.') || '(root)') : [];
	const firstIssueMessage =
		err instanceof ZodError && err.issues[0]
			? sanitizeString(err.issues[0].message, MAX_POISON_ISSUE_MESSAGE_LENGTH)
			: 'unknown';
	logError(err instanceof Error ? err : String(err), {
		severity: 'error',
		category: 'tenant.queue',
		details: { message: 'tenant_queue_poison_message', issuePaths, firstIssueMessage },
	});

	// Every dropped/DLQ'd poison message is an ack the batch outcome's
	// failureCount should reflect (SQ-196 contract #3).
	ctx.onPoisonAck?.();

	const recovery = PoisonRecoverySchema.safeParse(rawBody);
	if (recovery.success) {
		try {
			const tenant = await resolveTenant(env, recovery.data.sub_tenant_id);
			const recoveredMsg: ScanQueueMessage = {
				cycle_id: recovery.data.cycle_id,
				sub_tenant_id: recovery.data.sub_tenant_id,
				domain: recovery.data.domain,
			};
			await deadLetterMessage(env, tenant.db, recoveredMsg, `schema_invalid:${issuePaths[0] ?? '(root)'}`);
		} catch {
			// Tenant didn't resolve, or the DLQ write itself failed — already
			// logged above; a poison message is never retried regardless.
		}
	}

	return 'ack';
}

/**
 * Process one message. Returns:
 *   - `'ack'`     → caller should `message.ack()`
 *   - `'retry'`   → caller should `message.retry()` after {@link retryDelaySeconds}
 *   - `'retry-later'` → as `'retry'`, after `REFUSED_LOOKUPS_RETRY_DELAY_SECONDS`: the scan had DNS
 *     lookups the resolver refused and never answered, so nothing was saved. Never on the last
 *     attempt, where the scan is saved as measured so the domain stays in its cycle.
 *
 * Idempotency: a completed `(cycle_id, domain)` repairs progress before acking.
 * DLQ: when `attempts >= MAX_ATTEMPTS`, writes a marker row and returns `'ack'`
 * after durable persistence and progress synchronization. The cycle report
 * surfaces it via the high-severity `queue_dlq` finding.
 */
export async function processScanMessage(
	rawBody: unknown,
	attempts: number,
	env: ScanQueueConsumerEnv,
	ctx: {
		waitUntil: (p: Promise<unknown>) => void;
		onPoisonAck?: () => void;
		dnsQuery?: DnsQueryFn;
		/** Test seam: clock for `scans.scan_at` and the stamp. Defaults to `Date.now`. */
		now?: () => number;
	},
): Promise<'ack' | 'retry' | 'retry-later'> {
	const clock = ctx.now ?? Date.now;
	let parsed: ScanQueueMessage;
	try {
		parsed = ScanQueueMessageSchema.parse(rawBody);
	} catch (err) {
		// Malformed message — never retry-able (SQ-196): logged + best-effort
		// DLQ'd via handlePoisonMessage rather than silently dropped.
		return handlePoisonMessage(rawBody, err, env, ctx);
	}

	let tenant;
	try {
		tenant = await resolveTenant(env, parsed.sub_tenant_id);
	} catch {
		// Registry or tenant-binding resolution can fail transiently. Retry before
		// the final attempt so a brief D1/binding outage does not silently drop work.
		return attempts >= MAX_ATTEMPTS ? 'ack' : 'retry';
	}

	// Phase 4: the resolver returns a backend-agnostic handle; an absent backend
	// would already have thrown above (→ caught → 'ack'), so no env probe here.
	const tenantDb = tenant.db;

	// Idempotency probe — survives retries and re-deliveries without producing
	// duplicate scan rows. A partial scan row is not considered complete until
	// the expected findings are present; retry repairs the stale row first.
	try {
		const status = await repairPartialScanIfNeeded(tenantDb, parsed.cycle_id, parsed.domain, parsed.fingerprint === undefined);
		if (status === 'complete') {
			return finishMessage(env, tenantDb, parsed);
		}
	} catch {
		// Probe/repair failed — retry rather than risk UNIQUE conflicts or silently
		// accepting an incomplete scan.
		return 'retry';
	}

	// On the LAST allowed attempt the budget can still time out — record a DLQ
	// row before acking so the cycle isn't silently incomplete.
	const isLastAttempt = attempts >= MAX_ATTEMPTS;

	const cacheTtlSeconds = parsed.runtime_options?.cacheTtlSeconds ?? parseCacheTtl(env.CACHE_TTL_SECONDS);
	const runtimeOptions = {
		providerSignaturesUrl: env.PROVIDER_SIGNATURES_URL,
		providerSignaturesAllowedHosts: env.PROVIDER_SIGNATURES_ALLOWED_HOSTS?.split(',')
			.map((h) => h.trim())
			.filter(Boolean),
		providerSignaturesSha256: env.PROVIDER_SIGNATURES_SHA256,
		analytics: createAnalyticsClient(env.MCP_ANALYTICS),
		profileAccumulator: env.PROFILE_ACCUMULATOR,
		profileAccumulatorShardMode: resolveAccumulatorShardModeFromEnv(env.PROFILE_ACCUMULATOR_SHARDING),
		waitUntil: ctx.waitUntil,
		scoringConfig: parseScoringConfigCached(env.SCORING_CONFIG),
		cacheTtlSeconds,
		scanTimeoutMs: parseScanTimeout(env.SCAN_TIMEOUT_MS),
		perCheckTimeoutMs: parsePerCheckTimeout(env.PER_CHECK_TIMEOUT_MS),
		secondaryDoh: env.BV_DOH_ENDPOINT ? { endpoint: env.BV_DOH_ENDPOINT, token: env.BV_DOH_TOKEN } : undefined,
		...certificateIndexOptions(env),
		// The saved snapshot holds no web posture section, so a queued scan does not run it.
		webPostureEnabled: false,
	};
	const configHash = computeScoringConfigHash(runtimeOptions.scoringConfig);
	const { measurement, forceRefresh } = await scanPreflight(tenantDb, parsed.domain, clock, configHash, parsed.force_refresh);
	let measuredAt = measurement?.measuredAt;
	const deadline = Date.now() + QUEUE_MESSAGE_TIMEOUT_MS;
	let captured: TenantScanSnapshot | null = measurement?.snapshot ?? null;
	try {
		if (!captured) {
			let refusedLookups = 0;
			const result = await withTimeout(
				handleToolsCall(
					{ name: 'scan_domain', arguments: { domain: parsed.domain } },
					env.SCAN_CACHE,
					{
						...runtimeOptions,
						forceRefresh,
						acceptCachedScan: (r) => acceptCachedMeasurement(r, clock(), configHash),
						// scan_domain is an orchestrator and never invokes `resultCapture`
						// (a single-CheckResult hook). Using that hook here left `captured`
						// null on every scan, so every persisted row carried null
						// score/grade/result_json, no findings rows, and the fingerprint
						// pre-flight above could never find a payload to reuse.
						scanResultCapture: (r) => {
							captured = toTenantScanSnapshot(r);
							if (r.cached) measuredAt = Date.parse(r.timestamp);
							refusedLookups = r.refusedLookups ?? 0;
						},
					},
				),
				QUEUE_MESSAGE_TIMEOUT_MS,
			);
			if (result.isError) {
				if (isLastAttempt) {
					return deadLetterMessage(env, tenantDb, parsed, 'queue_dlq');
				}
				return 'retry';
			}
			if (refusedLookups > 0 && !isLastAttempt) return 'retry-later';
		}
	} catch (err) {
		const reason = err instanceof Error ? err.message : 'queue_error';
		if (isLastAttempt) {
			return deadLetterMessage(env, tenantDb, parsed, reason === 'queue_timeout' ? 'queue_timeout' : 'queue_dlq');
		}
		return 'retry';
	}

	try {
		const snapshot = captured as TenantScanSnapshot | null;
		const scanAt = measuredAt ?? clock();
		if (parsed.fingerprint && snapshot) {
			const fresh = measuredAt === undefined && snapshot.score !== null && snapshot.grade && snapshot.refusedLookups === 0;
			snapshot.observedFingerprint = fresh
				? await verifyObservation(parsed.domain, parsed.fingerprint, deadline, ctx.dnsQuery)
				: null;
		}
		await persistScan(tenantDb, parsed, snapshot, () => scanAt);
	} catch (err) {
		// Persistence failure is transient (D1 contention, throttling). Retry.
		// SQ-179: the prior `catch {}` discarded the thrown error entirely, so a
		// queue_dlq finding from this path could never distinguish a constraint
		// violation from a timeout or a size limit. Capture the error's name and
		// a bounded, sanitised message (never the raw SQL or bound values) so an
		// operator triaging the cycle report can tell them apart.
		const errorName = err instanceof Error ? err.name || 'Error' : 'UnknownError';
		const errorMessage = sanitizeString(err instanceof Error ? err.message : String(err), MAX_PERSIST_ERROR_MESSAGE_LENGTH);
		logError(err instanceof Error ? err : String(err), {
			severity: 'error',
			category: 'tenant.queue',
			details: { message: 'tenant_queue_persist_failed', cycleId: parsed.cycle_id, domainHash: hashDomain(parsed.domain), errorName },
		});
		if (isLastAttempt) {
			return deadLetterMessage(env, tenantDb, parsed, `persist_failed:${errorName}:${errorMessage}`);
		}
		return 'retry';
	}

	// Completion is durable only after registry synchronization. Redelivery can
	// repair a failed registry write without scanning or counting the domain twice.
	return finishMessage(env, tenantDb, parsed);
}

/**
 * How long a message waits before its next delivery. Without a wait, a short database or resolver
 * problem uses up every attempt within seconds and leaves the domain with a row that has no score.
 */
function retryDelaySeconds(outcome: 'retry' | 'retry-later', attempts: number): number {
	return outcome === 'retry-later' ? REFUSED_LOOKUPS_RETRY_DELAY_SECONDS : FAILURE_RETRY_DELAY_SECONDS * attempts;
}

/**
 * Cloudflare Queue consumer entrypoint. Iterates a batch of scan messages,
 * defers each to `processScanMessage`, and acks/retries individually.
 *
 * Throwing from this function before all messages are explicitly acked tells
 * Cloudflare Queue to retry only the un-acked ones (per their docs). We use
 * `message.ack()` / `message.retry()` for individual control rather than
 * relying on default whole-batch behavior.
 *
 * `counters`, when supplied, is incremented once per poison-message ack
 * (SQ-196) so the caller's `emitQueueBatchEvent` can fold poison acks into
 * the batch's `failureCount` without this function's own resolved value
 * changing shape (it always resolves `undefined`).
 */
export async function handleScanQueue(
	batch: MessageBatch<unknown>,
	env: ScanQueueConsumerEnv,
	ctx: ExecutionContext,
	counters?: { poison: number },
): Promise<void> {
	for (const message of batch.messages) {
		const attempts = message.attempts ?? 1;
		let outcome: 'ack' | 'retry' | 'retry-later';
		try {
			outcome = await processScanMessage(message.body, attempts, env, {
				waitUntil: (p) => ctx.waitUntil(p),
				onPoisonAck: counters
					? () => {
							counters.poison += 1;
						}
					: undefined,
			});
		} catch {
			// Defensive: any unexpected throw is treated as transient retry.
			outcome = 'retry';
		}
		if (outcome === 'ack') {
			message.ack();
		} else {
			message.retry({ delaySeconds: retryDelaySeconds(outcome, attempts) });
		}
	}
}
